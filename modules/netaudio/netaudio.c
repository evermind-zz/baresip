/**
 * @file netaudio.c  Authenticated UDP audio transport for baresip
 */
#include <stdatomic.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#include <re.h>
#include <rem.h>
#include <baresip.h>

#include <crypto_frame.h>

#include "netaudio.h"


/* Max TCP audio frame incl. length prefix (audio frames are ~211 bytes). */
#define TCP_AUDIO_MAX_FRAME 2048u
#define TCP_AUDIO_SOCKBUF (16u * 1024u)

/* One accepted TCP audio connection. Refcounted: shutdown() unblocks users
 * immediately, but the fd is closed only when the last reference is gone, so
 * an fd number can never be reused while a worker still holds it. */
struct tcp_client {
    int fd;
    unsigned refs;
    bool dead;
};

static struct {
    uint8_t session_id[CF_SESSION_ID_LEN];
    uint8_t tx_key[CF_KEY_LEN];
    uint8_t rx_key[CF_KEY_LEN];
    bool has_session;
    int sock;
    struct sockaddr_storage peer;
    _Atomic bool peer_set;
    uint16_t port;
    uint64_t tx_seq;
    struct cf_replay rx_replay;
    /* TCP audio transport (optional fallback). Single client: a new
       connection replaces the previous one. */
    int tcp_listen;
    struct tcp_client *tcp_client;   /* guarded by client_mtx */
    mtx_t client_mtx;
    thrd_t tcp_accept_thr;
    _Atomic bool tcp_accept_run;
    bool tcp_accept_started;
    uint16_t tcp_port;
} g_session;

static struct ausrc *ausrc;
static struct auplay *auplay;

/* G.711 A-law: use Baresip/libre's implementation (same as the g711 module). */

/* ---- TCP audio transport (optional fallback) ---- */

static void tcp_client_destroy(struct tcp_client *c)
{
    shutdown(c->fd, SHUT_RDWR);
    close(c->fd);
    free(c);
}

static void tcp_client_release(struct tcp_client *c)
{
    bool destroy = false;

    if (!c)
        return;
    mtx_lock(&g_session.client_mtx);
    if (--c->refs == 0 && c->dead)
        destroy = true;
    mtx_unlock(&g_session.client_mtx);
    if (destroy)
        tcp_client_destroy(c);
}

/* Take a reference for the duration of one read/write. */
static struct tcp_client *tcp_client_acquire(void)
{
    struct tcp_client *c;

    mtx_lock(&g_session.client_mtx);
    c = g_session.tcp_client;
    if (c)
        c->refs++;
    mtx_unlock(&g_session.client_mtx);
    return c;
}

/* Drop the global reference. shutdown() unblocks blocked workers; the fd is
 * closed by whoever releases the last reference. */
static void tcp_client_kill(void)
{
    struct tcp_client *c;

    mtx_lock(&g_session.client_mtx);
    c = g_session.tcp_client;
    g_session.tcp_client = NULL;
    if (c)
        c->dead = true;
    mtx_unlock(&g_session.client_mtx);
    if (!c)
        return;
    shutdown(c->fd, SHUT_RDWR);
    tcp_client_release(c);
}

/* A worker saw an error. Only tear down the connection if it is still the
 * current one; a stale error must not affect a fresh connection. */
static void tcp_client_fail(struct tcp_client *c)
{
    bool kill = false;

    mtx_lock(&g_session.client_mtx);
    if (g_session.tcp_client == c) {
        g_session.tcp_client = NULL;
        c->dead = true;
        kill = true;
    }
    mtx_unlock(&g_session.client_mtx);
    if (kill) {
        shutdown(c->fd, SHUT_RDWR);
        tcp_client_release(c);   /* the global reference */
    }
}

static void tcp_client_install(int fd)
{
    struct tcp_client *c = calloc(1, sizeof(*c));
    struct tcp_client *old;

    if (!c) {
        close(fd);
        return;
    }
    c->fd = fd;
    c->refs = 1;   /* the global reference */

    mtx_lock(&g_session.client_mtx);
    old = g_session.tcp_client;
    g_session.tcp_client = c;
    if (old)
        old->dead = true;
    mtx_unlock(&g_session.client_mtx);

    if (old) {
        shutdown(old->fd, SHUT_RDWR);
        tcp_client_release(old);
    }
}

static void netaudio_tcp_drop_client(void)
{
    tcp_client_kill();
}

/* Blocking read of exactly n bytes. Teardown unblocks it via shutdown(). */
static int tcp_read_full(int fd, uint8_t *buf, size_t n)
{
    while (n > 0) {
        ssize_t r = recv(fd, buf, n, 0);
        if (r <= 0)
            return -1;
        buf += r;
        n -= (size_t)r;
    }
    return 0;
}

/* Read one length-prefixed audio frame: [len:2 BE][frame].
 * Returns frame length on success, -1 on timeout/error. */
static int netaudio_tcp_read_frame(int fd, uint8_t *out, size_t out_size)
{
    uint8_t hdr[2];
    uint16_t len;

    if (tcp_read_full(fd, hdr, sizeof(hdr)) != 0)
        return -1;
    len = (uint16_t)((hdr[0] << 8) | hdr[1]);
    if (len == 0 || len > TCP_AUDIO_MAX_FRAME || len > out_size)
        return -1;
    if (tcp_read_full(fd, out, len) != 0)
        return -1;
    return (int)len;
}

/* Send one length-prefixed audio frame. Returns 0 on success. */
static int netaudio_tcp_send_frame(int fd, const uint8_t *frame, size_t len)
{
    uint8_t tmp[2 + TCP_AUDIO_MAX_FRAME];
    size_t left, off;

    if (len == 0 || len > TCP_AUDIO_MAX_FRAME)
        return -1;
    tmp[0] = (uint8_t)(len >> 8);
    tmp[1] = (uint8_t)(len & 0xFF);
    memcpy(tmp + 2, frame, len);
    left = 2 + len;
    off = 0;
    while (left > 0) {
        ssize_t w = send(fd, tmp + off, left, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w <= 0) {
            if ((errno == EAGAIN || errno == EWOULDBLOCK) && off == 0) {
                /* Socket buffer full before anything was written: drop the
                   frame (real-time audio is better lost than delayed) and
                   keep the connection. */
                return 0;
            }
            return -1;
        }
        off += (size_t)w;
        left -= (size_t)w;
    }
    return 0;
}

static int netaudio_tcp_accept_loop(void *arg)
{
    (void)arg;
    while (atomic_load_explicit(&g_session.tcp_accept_run, memory_order_relaxed)) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        int fd = accept(g_session.tcp_listen,
                        (struct sockaddr *)&from, &flen);
        if (fd < 0) {
            if (atomic_load_explicit(&g_session.tcp_accept_run, memory_order_relaxed))
                usleep(10000);
            continue;
        }
        /* Low latency: no Nagle, small buffers (one frame is ~211 bytes). */
        {
            int one = 1;
            int bufsz = TCP_AUDIO_SOCKBUF;
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufsz, sizeof(bufsz));
            setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufsz, sizeof(bufsz));
        }
        /* Single client: a new connection replaces the previous one. */
        tcp_client_install(fd);
        fprintf(stderr, "netaudio: tcp audio client connected\n");
    }
    return 0;
}

static int netaudio_tcp_ensure_listen(uint16_t port)
{
    struct sockaddr_in la;
    int reuse = 1;

    if (g_session.tcp_listen >= 0)
        return 0;
    g_session.tcp_listen = socket(AF_INET, SOCK_STREAM, 0);
    if (g_session.tcp_listen < 0)
        return -1;
    setsockopt(g_session.tcp_listen, SOL_SOCKET, SO_REUSEADDR,
               &reuse, sizeof(reuse));
    memset(&la, 0, sizeof(la));
    la.sin_family = AF_INET;
    la.sin_port = htons(port);
    la.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(g_session.tcp_listen, (struct sockaddr *)&la, sizeof(la)) < 0 ||
        listen(g_session.tcp_listen, 1) < 0) {
        close(g_session.tcp_listen);
        g_session.tcp_listen = -1;
        return -1;
    }
    atomic_store_explicit(&g_session.tcp_accept_run, true, memory_order_relaxed);
    if (thrd_create(&g_session.tcp_accept_thr, netaudio_tcp_accept_loop,
                    NULL) != thrd_success) {
        atomic_store_explicit(&g_session.tcp_accept_run, false, memory_order_relaxed);
        close(g_session.tcp_listen);
        g_session.tcp_listen = -1;
        return -1;
    }
    g_session.tcp_accept_started = true;
    return 0;
}

/* ---- session ---- */
static int netaudio_ensure_socket(void) {
    if (g_session.sock >= 0) return 0;
    g_session.sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (g_session.sock < 0) return -1;
    int reuse = 1;
    setsockopt(g_session.sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 50000; /* 50ms timeout so src_thread exits promptly on stop/Ctrl-C */
    setsockopt(g_session.sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in la;
    memset(&la, 0, sizeof(la));
    la.sin_family = AF_INET;
    la.sin_port = htons(g_session.port ? g_session.port : CF_DEFAULT_PORT);
    la.sin_addr.s_addr = htonl(INADDR_ANY);
    if (bind(g_session.sock, (struct sockaddr *)&la, sizeof(la)) < 0) {
        close(g_session.sock);
        g_session.sock = -1;
        return -1;
    }
    return 0;
}

int netaudio_session_generate(void) {
    if (sodium_init() < 0) return -1;
    randombytes_buf(g_session.session_id, CF_SESSION_ID_LEN);
    randombytes_buf(g_session.tx_key, CF_KEY_LEN);
    randombytes_buf(g_session.rx_key, CF_KEY_LEN);
    g_session.has_session = true;
    g_session.peer_set = false;
    g_session.tx_seq = 0;
    cf_replay_reset(&g_session.rx_replay);
    netaudio_tcp_drop_client();
    return netaudio_ensure_socket();
}

int netaudio_set_session(const uint8_t *session_id, const uint8_t *tx_key,
                         const uint8_t *rx_key, uint16_t port) {
    if (!session_id || !tx_key || !rx_key) return -1;
    memcpy(g_session.session_id, session_id, CF_SESSION_ID_LEN);
    memcpy(g_session.tx_key, tx_key, CF_KEY_LEN);
    memcpy(g_session.rx_key, rx_key, CF_KEY_LEN);
    g_session.has_session = true;
    g_session.peer_set = false;
    g_session.tx_seq = 0;
    cf_replay_reset(&g_session.rx_replay);
    netaudio_tcp_drop_client();
    if (port) g_session.port = port;
    return netaudio_ensure_socket();
}

int netaudio_session_get(uint8_t *session_id, uint8_t *tx_key, uint8_t *rx_key) {
    if (!g_session.has_session) return -1;
    if (session_id) memcpy(session_id, g_session.session_id, CF_SESSION_ID_LEN);
    if (tx_key) memcpy(tx_key, g_session.tx_key, CF_KEY_LEN);
    if (rx_key) memcpy(rx_key, g_session.rx_key, CF_KEY_LEN);
    return 0;
}

uint16_t netaudio_port(void) {
    return g_session.port ? g_session.port : CF_DEFAULT_PORT;
}

/* ---- ausrc ---- */
struct ausrc_st {
    thrd_t thread;
    RE_ATOMIC bool run;
    void *sampv;
    size_t sampc;
    ausrc_read_h *rh;
    void *arg;
    struct ausrc_prm prm;
};

static void ausrc_destructor(void *arg) {
    struct ausrc_st *st = arg;
    /* Unblock a blocking TCP read before joining. */
    netaudio_tcp_drop_client();
    if (re_atomic_rlx(&st->run)) {
        re_atomic_rlx_set(&st->run, false);
        thrd_join(st->thread, NULL);
    }
    mem_deref(st->sampv);
}

static int src_thread(void *arg) {
    struct ausrc_st *st = arg;
    int num_frames = st->prm.srate * st->prm.ptime / 1000;
    if (num_frames <= 0) num_frames = CF_AUDIO_PAYLOAD;
    st->sampc = num_frames * st->prm.ch * 2;
    st->sampv = mem_zalloc(st->sampc, NULL);
    uint64_t frames = 0;
    unsigned char pkt[CF_HEADER_LEN + CF_AUDIO_PAYLOAD + CF_TAG_LEN];
    while (re_atomic_rlx(&st->run)) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        struct tcp_client *tc = tcp_client_acquire();
        bool via_tcp = tc != NULL;
        ssize_t n;
        if (tc) {
            /* TCP transport: one length-prefixed frame per read. */
            n = netaudio_tcp_read_frame(tc->fd, pkt, sizeof(pkt));
            if (n < 0) {
                /* Connection lost; only tears down this connection if it
                   is still the current one. */
                tcp_client_fail(tc);
                tcp_client_release(tc);
                usleep(1000);
                continue;
            }
            tcp_client_release(tc);
        }
        else {
            n = recvfrom(g_session.sock, pkt, sizeof(pkt), 0,
                         (struct sockaddr *)&from, &flen);
            if (n <= 0) {
                usleep(1000);
                continue;
            }
        }
        unsigned char pt[CF_AUDIO_PAYLOAD];
        size_t ptlen = 0;
        uint64_t seq = 0, ts = 0;
        if (!g_session.has_session) continue;
        if (cf_decrypt(g_session.rx_key, g_session.session_id, pkt, (size_t)n,
                       &seq, &ts, pt, sizeof(pt), &ptlen) != 0)
            continue;
        if (ptlen != CF_AUDIO_PAYLOAD) continue;
        if (!cf_replay_accept(&g_session.rx_replay, seq)) continue;
        if (!via_tcp) {
            /* Re-latch on every authenticated packet so a peer address change
               (NAT rebinding, client restart) is picked up automatically.
               On TCP the connection itself is the peer. */
            memcpy(&g_session.peer, &from, sizeof(from));
            atomic_store_explicit(&g_session.peer_set, true, memory_order_relaxed);
        }
        static unsigned rxcount = 0;
        if (++rxcount % 50 == 0) fprintf(stderr, "netaudio: rx %u packets\\n", rxcount);
        /* decode PCMA -> PCM */
        int16_t *samp = st->sampv;
        for (int i = 0; i < num_frames && (size_t)i < CF_AUDIO_PAYLOAD; i++) {
            samp[i] = g711_alaw2pcm(pt[i]);
        }
        struct auframe af;
        auframe_init(&af, st->prm.fmt, st->sampv, num_frames * st->prm.ch,
                     st->prm.srate, st->prm.ch);
        af.timestamp = frames * AUDIO_TIMEBASE / st->prm.srate;
        frames += num_frames;
        st->rh(&af, st->arg);
    }
    return 0;
}

static int netaudio_src_alloc(struct ausrc_st **stp, const struct ausrc *as,
                             struct ausrc_prm *prm, const char *device,
                             ausrc_read_h *rh, ausrc_error_h *errh, void *arg) {
    struct ausrc_st *st;
    (void)as; (void)device; (void)errh;
    if (!stp || !prm || !rh) return EINVAL;
    st = mem_zalloc(sizeof(*st), ausrc_destructor);
    if (!st) return ENOMEM;
    st->prm = *prm;
    st->rh = rh;
    st->arg = arg;
    st->run = true;
    re_atomic_rlx_set(&st->run, true);
    if (thrd_create(&st->thread, src_thread, st) != thrd_success) {
        mem_deref(st);
        return ENOMEM;
    }
    *stp = st;
    return 0;
}

/* ---- auplay ---- */
struct auplay_st {
    thrd_t thread;
    RE_ATOMIC bool run;
    void *sampv;
    size_t sampc;
    auplay_write_h *wh;
    void *arg;
    struct auplay_prm prm;
};

static void auplay_destructor(void *arg) {
    struct auplay_st *st = arg;
    netaudio_tcp_drop_client();
    if (re_atomic_rlx(&st->run)) {
        re_atomic_rlx_set(&st->run, false);
        thrd_join(st->thread, NULL);
    }
    mem_deref(st->sampv);
}

/* Sleep until the next 20 ms deadline on the monotonic clock. Using absolute
 * deadlines keeps the frame rate from drifting with scheduling jitter. */
static void pace_frame(struct timespec *next)
{
    struct timespec now;
    long long diff_ns;

    clock_gettime(CLOCK_MONOTONIC, &now);
    diff_ns = (long long)(next->tv_sec - now.tv_sec) * 1000000000LL
        + (long long)next->tv_nsec - (long long)now.tv_nsec;
    if (diff_ns > 0) {
        struct timespec rel = {
            diff_ns / 1000000000LL,
            diff_ns % 1000000000LL
        };
        nanosleep(&rel, NULL);
    }
    else if (diff_ns < -1000000000LL) {
        /* A long stall: resynchronise instead of bursting frames. */
        *next = now;
    }
    next->tv_nsec += 20000000L;
    if (next->tv_nsec >= 1000000000L) {
        next->tv_nsec -= 1000000000L;
        next->tv_sec++;
    }
}

static int play_thread(void *arg) {
    struct auplay_st *st = arg;
    int num_frames = st->prm.srate * st->prm.ptime / 1000;
    if (num_frames <= 0) num_frames = CF_AUDIO_PAYLOAD;
    st->sampc = num_frames * st->prm.ch * 2;
    st->sampv = mem_zalloc(st->sampc, NULL);
    struct auframe af;
    struct timespec next;
    auframe_init(&af, st->prm.fmt, st->sampv, num_frames * st->prm.ch,
                 st->prm.srate, st->prm.ch);
    clock_gettime(CLOCK_MONOTONIC, &next);
    while (re_atomic_rlx(&st->run)) {
        st->wh(&af, st->arg);
        struct tcp_client *probe = tcp_client_acquire();
        bool have_tcp = probe != NULL;
        tcp_client_release(probe);
        if (!have_tcp && !atomic_load_explicit(&g_session.peer_set, memory_order_relaxed)) {
            /* No route to the dialer on either transport yet. */
            usleep(20000);
            continue;
        }
        /* encode PCM -> PCMA */
        unsigned char payload[CF_AUDIO_PAYLOAD];
        int16_t *samp = st->sampv;
        for (int i = 0; i < num_frames && (size_t)i < CF_AUDIO_PAYLOAD; i++) {
            payload[i] = g711_pcm2alaw(samp[i]);
        }
        /* encrypt with the shared frame layout */
        unsigned char pkt[CF_HEADER_LEN + CF_AUDIO_PAYLOAD + CF_TAG_LEN];
        size_t total = 0;
        uint64_t seq = ++g_session.tx_seq;
        if (cf_encrypt(g_session.tx_key, g_session.session_id, seq, 0,
                       payload, CF_AUDIO_PAYLOAD, pkt, sizeof(pkt),
                       &total) != 0)
            continue;
        struct tcp_client *tc = tcp_client_acquire();
        if (tc) {
            if (netaudio_tcp_send_frame(tc->fd, pkt, total) != 0)
                tcp_client_fail(tc);
            tcp_client_release(tc);
        }
        else if (atomic_load_explicit(&g_session.peer_set, memory_order_relaxed)) {
            sendto(g_session.sock, pkt, total, 0,
                   (struct sockaddr *)&g_session.peer, sizeof(g_session.peer));
        }
        static unsigned txcount = 0;
        if (++txcount % 50 == 0) fprintf(stderr, "netaudio: tx %u packets\\n", txcount);
        /* pace ~20ms */
        usleep(20000);
    }
    return 0;
}

static int netaudio_play_alloc(struct auplay_st **stp, const struct auplay *ap,
                             struct auplay_prm *prm, const char *device,
                             auplay_write_h *wh, void *arg) {
    struct auplay_st *st;
    (void)ap; (void)device;
    if (!stp || !prm || !wh) return EINVAL;
    st = mem_zalloc(sizeof(*st), auplay_destructor);
    if (!st) return ENOMEM;
    st->prm = *prm;
    st->wh = wh;
    st->arg = arg;
    re_atomic_rlx_set(&st->run, true);
    if (thrd_create(&st->thread, play_thread, st) != thrd_success) {
        mem_deref(st);
        return ENOMEM;
    }
    *stp = st;
    return 0;
}

/* ---- module init/close ---- */
static int netaudio_init(void) {
    int err;
    uint32_t tcp_port = 0;
    if (sodium_init() < 0) return -1;
    g_session.sock = -1;
    g_session.tcp_listen = -1;
    g_session.tcp_client = NULL;
    if (mtx_init(&g_session.client_mtx, mtx_plain) != thrd_success)
        return -1;
    atomic_store_explicit(&g_session.tcp_accept_run, false, memory_order_relaxed);
    g_session.tcp_accept_started = false;
    g_session.tcp_port = 0;
    g_session.port = CF_DEFAULT_PORT;
    uint32_t p = g_session.port;
    conf_get_u32(conf_cur(), "netaudio_port", &p);
    g_session.port = (uint16_t)p;
    (void)conf_get_u32(conf_cur(), "netaudio_tcp_port", &tcp_port);
    if (tcp_port > 0 && tcp_port <= 65535) {
        if (netaudio_tcp_ensure_listen((uint16_t)tcp_port) == 0) {
            g_session.tcp_port = (uint16_t)tcp_port;
            info("netaudio: TCP audio listening on port %u\n",
                 (unsigned)tcp_port);
        }
        else {
            warning("netaudio: failed to listen for TCP audio on %u\n",
                    (unsigned)tcp_port);
        }
    }
    err = ausrc_register(&ausrc, baresip_ausrcl(), "netaudio", netaudio_src_alloc);
    err |= auplay_register(&auplay, baresip_auplayl(), "netaudio", netaudio_play_alloc);
    /* generate session on init? Keys generated when ctrl requests. But src/play need session; generate now. */
    netaudio_session_generate();
    return err;
}

static int netaudio_close(void) {
    ausrc = mem_deref(ausrc);
    auplay = mem_deref(auplay);
    atomic_store_explicit(&g_session.tcp_accept_run, false, memory_order_relaxed);
    if (g_session.tcp_listen >= 0) {
        /* Unblock the accept thread, then join it. */
        shutdown(g_session.tcp_listen, SHUT_RDWR);
        close(g_session.tcp_listen);
        g_session.tcp_listen = -1;
    }
    if (g_session.tcp_accept_started) {
        thrd_join(g_session.tcp_accept_thr, NULL);
        g_session.tcp_accept_started = false;
    }
    netaudio_tcp_drop_client();
    if (g_session.sock >= 0) close(g_session.sock);
    g_session.has_session = false;
    sodium_memzero(g_session.session_id, sizeof(g_session.session_id));
    sodium_memzero(g_session.tx_key, sizeof(g_session.tx_key));
    sodium_memzero(g_session.rx_key, sizeof(g_session.rx_key));
    return 0;
}

const struct mod_export DECL_EXPORTS(netaudio) = {
    "netaudio",
    "sound",
    netaudio_init,
    netaudio_close
};