/**
 * @file netaudio.c  Authenticated UDP audio transport for baresip
 */
#include <stdatomic.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <time.h>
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
#define TCP_AUDIO_MAX_FRAME CF_TCP_AUDIO_MAX_FRAME
#define TCP_AUDIO_SOCKBUF (16u * 1024u)
#define TCP_AUDIO_LEN_PREFIX CF_TCP_AUDIO_LEN_PREFIX
#define NET_AUDIO_BYTE_BITS CF_BITS_PER_BYTE
#define NET_AUDIO_BYTE_MASK 0xFFu
#define NET_AUDIO_MS_PER_SEC 1000u
#define NET_AUDIO_NS_PER_MS 1000000LL
#define NET_AUDIO_NS_PER_SEC 1000000000LL
#define NET_AUDIO_PTIME_NS 20000000L          /* 20 ms */
#define NET_AUDIO_PLAYBACK_SAMPLES (CF_AUDIO_RATE / 5u)  /* 200 ms */
#define NET_AUDIO_ACCEPT_RETRY_US 10000
#define NET_AUDIO_RETRY_US 1000
#define NET_AUDIO_RECV_TIMEOUT_US 50000
#define NET_AUDIO_TCP_PENDING_TIMEOUT_MS 500
/* A hold can pause the microphone stream; keep an authenticated connection
 * long enough to survive it, but still fall back to UDP after a real stall. */
#define NET_AUDIO_TCP_ACTIVE_TIMEOUT_MS 10000
#define NET_AUDIO_LISTEN_BACKLOG 1

/* One accepted TCP audio connection. Refcounted: shutdown() unblocks users
 * immediately, but the fd is closed only when the last reference is gone, so
 * an fd number can never be reused while a worker still holds it. */
struct tcp_client {
    int fd;
    unsigned refs;
    bool dead;
};

/* Immutable-per-session state. Replaced as a whole by the control thread,
 * read by the audio threads under session_mtx. Everything is embedded in the
 * static struct (no allocation) and copied locally before use. */
struct audio_session {
    uint8_t session_id[CF_SESSION_ID_LEN];
    uint8_t tx_key[CF_KEY_LEN];
    uint8_t rx_key[CF_KEY_LEN];
    bool valid;
    struct sockaddr_storage peer;
    socklen_t peer_len;
    bool peer_set;
};

static struct {
    struct audio_session sess;      /* guarded by session_mtx */
    mtx_t session_mtx;
    struct cf_replay rx_replay;     /* guarded by session_mtx */
    _Atomic uint64_t tx_seq;
    int sock;
    _Atomic uint16_t port;
    /* Listen address for UDP and TCP audio. Address only; the ports come from
       netaudio_port / netaudio_tcp_port. Defaults to 0.0.0.0 for compatibility;
       set netaudio_listen to :: for a dual-stack wildcard. */
    struct sa listen;
    /* TCP audio transport (optional fallback). Single client: a new
       connection replaces the previous one. */
    int tcp_listen;
    struct tcp_client *tcp_client;   /* verified, guarded by client_mtx */
    struct tcp_client *tcp_pending;  /* accepted, not yet verified */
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

static struct tcp_client *tcp_pending_acquire(void)
{
    struct tcp_client *c;

    mtx_lock(&g_session.client_mtx);
    c = g_session.tcp_pending;
    if (c)
        c->refs++;
    mtx_unlock(&g_session.client_mtx);
    return c;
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

    struct tcp_client *p;

    mtx_lock(&g_session.client_mtx);
    c = g_session.tcp_client;
    g_session.tcp_client = NULL;
    p = g_session.tcp_pending;
    g_session.tcp_pending = NULL;
    if (c)
        c->dead = true;
    if (p)
        p->dead = true;
    mtx_unlock(&g_session.client_mtx);
    if (c) {
        shutdown(c->fd, SHUT_RDWR);
        tcp_client_release(c);
    }
    if (p) {
        shutdown(p->fd, SHUT_RDWR);
        tcp_client_release(p);
    }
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

/* A worker reading the pending (unverified) connection saw an error. */
static void tcp_pending_fail(struct tcp_client *c)
{
    bool kill = false;

    mtx_lock(&g_session.client_mtx);
    if (g_session.tcp_pending == c) {
        g_session.tcp_pending = NULL;
        c->dead = true;
        kill = true;
    }
    mtx_unlock(&g_session.client_mtx);
    if (kill) {
        shutdown(c->fd, SHUT_RDWR);
        tcp_client_release(c);
    }
}

/* A pending connection produced a valid, authenticated frame. Promote it to
 * the active client (replacing the previous active one). */
static bool tcp_client_promote(struct tcp_client *c)
{
    struct tcp_client *old = NULL;
    bool ok = false;

    mtx_lock(&g_session.client_mtx);
    if (g_session.tcp_pending == c) {
        old = g_session.tcp_client;
        g_session.tcp_client = c;
        g_session.tcp_pending = NULL;
        if (old)
            old->dead = true;
        ok = true;
    }
    mtx_unlock(&g_session.client_mtx);
    if (old) {
        shutdown(old->fd, SHUT_RDWR);
        tcp_client_release(old);
    }
    return ok;
}

/* Accept a connection as pending. It only replaces the active client after
 * its first frame decrypts with the current session keys. */
static void tcp_pending_install(int fd)
{
    struct tcp_client *c = calloc(1, sizeof(*c));
    struct tcp_client *old;

    if (!c) {
        close(fd);
        return;
    }
    c->fd = fd;
    c->refs = 1;

    mtx_lock(&g_session.client_mtx);
    old = g_session.tcp_pending;
    g_session.tcp_pending = c;
    if (old)
        old->dead = true;
    mtx_unlock(&g_session.client_mtx);
    if (old) {
        shutdown(old->fd, SHUT_RDWR);
        tcp_client_release(old);
    }
}

static void session_install(const uint8_t *sid, const uint8_t *tx,
                            const uint8_t *rx, bool valid)
{
    mtx_lock(&g_session.session_mtx);
    if (valid) {
        memcpy(g_session.sess.session_id, sid, CF_SESSION_ID_LEN);
        memcpy(g_session.sess.tx_key, tx, CF_KEY_LEN);
        memcpy(g_session.sess.rx_key, rx, CF_KEY_LEN);
    }
    else {
        sodium_memzero(g_session.sess.session_id,
                       sizeof(g_session.sess.session_id));
        sodium_memzero(g_session.sess.tx_key, sizeof(g_session.sess.tx_key));
        sodium_memzero(g_session.sess.rx_key, sizeof(g_session.sess.rx_key));
    }
    g_session.sess.valid = valid;
    g_session.sess.peer_set = false;
    g_session.sess.peer_len = 0;
    atomic_store_explicit(&g_session.tx_seq, 0, memory_order_relaxed);
    cf_replay_reset(&g_session.rx_replay);
    mtx_unlock(&g_session.session_mtx);
}

static void netaudio_tcp_drop_client(void)
{
    tcp_client_kill();
}

/* Remaining time until an absolute monotonic deadline, in milliseconds.
 * Returns -1 once the deadline has passed. */
static int tcp_deadline_remaining_ms(const struct timespec *deadline)
{
    struct timespec now;
    long long diff_ns;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return -1;
    diff_ns = (long long)(deadline->tv_sec - now.tv_sec) * NET_AUDIO_NS_PER_SEC
        + (long long)deadline->tv_nsec - (long long)now.tv_nsec;
    if (diff_ns <= 0)
        return -1;
    return (int)((diff_ns + NET_AUDIO_NS_PER_MS - 1) / NET_AUDIO_NS_PER_MS);
}

/* Read exactly n bytes, bounded by the frame deadline. A peer that trickles
 * bytes or connects without sending cannot block the audio receive thread
 * indefinitely. Teardown also unblocks it via shutdown(). */
static int tcp_read_full(int fd, uint8_t *buf, size_t n, int timeout_ms)
{
    struct timespec deadline;

    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0)
        return -1;
    deadline.tv_sec += timeout_ms / (int)NET_AUDIO_MS_PER_SEC;
    deadline.tv_nsec += (long)(timeout_ms % (int)NET_AUDIO_MS_PER_SEC)
        * NET_AUDIO_NS_PER_MS;
    if (deadline.tv_nsec >= NET_AUDIO_NS_PER_SEC) {
        deadline.tv_nsec -= NET_AUDIO_NS_PER_SEC;
        deadline.tv_sec++;
    }

    while (n > 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int remaining_ms = tcp_deadline_remaining_ms(&deadline);
        int pr;
        ssize_t r;

        if (remaining_ms < 0)
            return -1;
        pr = poll(&pfd, 1, remaining_ms);
        if (pr < 0 && errno == EINTR)
            continue;
        if (pr <= 0)
            return -1;
        r = recv(fd, buf, n, 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        buf += r;
        n -= (size_t)r;
    }
    return 0;
}

/* Read one length-prefixed audio frame: [len:2 BE][frame].
 * Returns frame length on success, -1 on timeout/error. */
static int netaudio_tcp_read_frame(int fd, uint8_t *out, size_t out_size,
                                   int timeout_ms)
{
    uint8_t hdr[TCP_AUDIO_LEN_PREFIX];
    uint16_t len;

    if (tcp_read_full(fd, hdr, sizeof(hdr), timeout_ms) != 0)
        return -1;
    len = (uint16_t)((hdr[0] << NET_AUDIO_BYTE_BITS) | hdr[1]);
    if (len == 0 || len > TCP_AUDIO_MAX_FRAME || len > out_size)
        return -1;
    if (tcp_read_full(fd, out, len, timeout_ms) != 0)
        return -1;
    return (int)len;
}

/* Send one length-prefixed audio frame. Returns 0 on success. */
static int netaudio_tcp_send_frame(int fd, const uint8_t *frame, size_t len)
{
    uint8_t tmp[TCP_AUDIO_LEN_PREFIX + TCP_AUDIO_MAX_FRAME];
    size_t left, off;

    if (len == 0 || len > TCP_AUDIO_MAX_FRAME)
        return -1;
    tmp[0] = (uint8_t)(len >> NET_AUDIO_BYTE_BITS);
    tmp[1] = (uint8_t)(len & NET_AUDIO_BYTE_MASK);
    memcpy(tmp + TCP_AUDIO_LEN_PREFIX, frame, len);
    left = TCP_AUDIO_LEN_PREFIX + len;
    off = 0;
    while (left > 0) {
        ssize_t w = send(fd, tmp + off, left, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w < 0 && errno == EINTR)
            continue;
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
                usleep(NET_AUDIO_ACCEPT_RETRY_US);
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
        /* Accept as pending; it replaces the active client only after its
         * first frame authenticates. */
        tcp_pending_install(fd);
        fprintf(stderr, "netaudio: tcp audio client connected (pending)\n");
    }
    return 0;
}

/* Configured listen address. netaudio_listen is address-only because the
 * ports are configured separately; accept both "::" and "[::]" spellings. */
static int netaudio_listen_addr(struct sa *sa, uint16_t port)
{
    struct pl pl;
    char addr[64];
    size_t len;

    if (conf_get(conf_cur(), "netaudio_listen", &pl) != 0)
        return sa_set_str(sa, "0.0.0.0", port);

    if (!pl.p || pl.l == 0 || pl.l >= sizeof(addr))
        return EINVAL;

    memcpy(addr, pl.p, pl.l);
    addr[pl.l] = '\0';
    len = strlen(addr);
    if (len >= 2 && addr[0] == '[' && addr[len - 1] == ']') {
        memmove(addr, addr + 1, len - 2);
        addr[len - 2] = '\0';
    }
    return sa_set_str(sa, addr, port);
}

/* Create and bind one UDP/TCP audio socket. An IPv6 wildcard is made
 * dual-stack; if IPv6 is unavailable it falls back to an IPv4 wildcard. A
 * specific IPv6 address is never silently replaced by IPv4. */
static int netaudio_open_socket(int type, uint16_t port, int *fdp)
{
    struct sa bind_addr = g_session.listen;
    int af = sa_af(&bind_addr);
    int fd;

    sa_set_port(&bind_addr, port);
    for (;;) {
        fd = socket(af, type, 0);
        if (fd < 0) {
            if (af == AF_INET6 && sa_is_any(&bind_addr)) {
                af = AF_INET;
                (void)sa_set_str(&bind_addr, "0.0.0.0", port);
                continue;
            }
            return -1;
        }

        (void)net_sockopt_reuse_set(fd, true);
        if (af == AF_INET6 && sa_is_any(&bind_addr))
            (void)net_sockopt_v6only(fd, false);

        if (bind(fd, &bind_addr.u.sa, bind_addr.len) == 0)
            break;

        close(fd);
        if (af == AF_INET6 && sa_is_any(&bind_addr)) {
            af = AF_INET;
            (void)sa_set_str(&bind_addr, "0.0.0.0", port);
            continue;
        }
        return -1;
    }

    *fdp = fd;
    return 0;
}

static int netaudio_tcp_ensure_listen(uint16_t port)
{
    int fd;

    if (g_session.tcp_listen >= 0)
        return 0;
    if (netaudio_open_socket(SOCK_STREAM, port, &fd) != 0)
        return -1;
    if (listen(fd, NET_AUDIO_LISTEN_BACKLOG) < 0) {
        close(fd);
        return -1;
    }
    g_session.tcp_listen = fd;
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
    if (netaudio_open_socket(SOCK_DGRAM, netaudio_port(),
                             &g_session.sock) != 0)
        return -1;
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = NET_AUDIO_RECV_TIMEOUT_US; /* 50ms timeout so src_thread exits promptly on stop/Ctrl-C */
    setsockopt(g_session.sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return 0;
}

int netaudio_session_generate(void) {
    uint8_t sid[CF_SESSION_ID_LEN];
    uint8_t tx[CF_KEY_LEN], rx[CF_KEY_LEN];

    if (sodium_init() < 0) return -1;
    randombytes_buf(sid, sizeof(sid));
    randombytes_buf(tx, sizeof(tx));
    randombytes_buf(rx, sizeof(rx));
    session_install(sid, tx, rx, true);
    sodium_memzero(tx, sizeof(tx));
    sodium_memzero(rx, sizeof(rx));
    netaudio_tcp_drop_client();
    return netaudio_ensure_socket();
}

int netaudio_set_session(const uint8_t *session_id, const uint8_t *tx_key,
                         const uint8_t *rx_key, uint16_t port) {
    if (!session_id || !tx_key || !rx_key) return -1;
    session_install(session_id, tx_key, rx_key, true);
    netaudio_tcp_drop_client();
    if (port)
        atomic_store_explicit(&g_session.port, port, memory_order_relaxed);
    return netaudio_ensure_socket();
}

int netaudio_clear_session(void) {
    session_install(NULL, NULL, NULL, false);
    netaudio_tcp_drop_client();
    return 0;
}

int netaudio_session_get(uint8_t *session_id, uint8_t *tx_key, uint8_t *rx_key) {
    int err = -1;

    mtx_lock(&g_session.session_mtx);
    if (g_session.sess.valid) {
        if (session_id)
            memcpy(session_id, g_session.sess.session_id,
                   CF_SESSION_ID_LEN);
        if (tx_key)
            memcpy(tx_key, g_session.sess.tx_key, CF_KEY_LEN);
        if (rx_key)
            memcpy(rx_key, g_session.sess.rx_key, CF_KEY_LEN);
        err = 0;
    }
    mtx_unlock(&g_session.session_mtx);
    return err;
}

uint16_t netaudio_port(void) {
    uint16_t port = atomic_load_explicit(&g_session.port, memory_order_relaxed);
    return port ? port : CF_DEFAULT_PORT;
}

uint16_t netaudio_tcp_port(void) {
    return g_session.tcp_port;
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
    int num_frames = st->prm.srate * st->prm.ptime / NET_AUDIO_MS_PER_SEC;
    if (num_frames <= 0) num_frames = CF_AUDIO_PAYLOAD;
    st->sampc = num_frames * st->prm.ch * 2;
    st->sampv = mem_zalloc(st->sampc, NULL);
    if (!st->sampv)
        return ENOMEM;
    uint64_t frames = 0;
    unsigned char pkt[CF_HEADER_LEN + CF_AUDIO_PAYLOAD + CF_TAG_LEN];
    while (re_atomic_rlx(&st->run)) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        struct tcp_client *tc = tcp_client_acquire();
        bool pending = false;
        bool via_tcp = false;
        ssize_t n = -1;

        if (!tc) {
            tc = tcp_pending_acquire();
            pending = tc != NULL;
        }

        if (tc && !pending) {
            /* Verified TCP transport: one length-prefixed frame per read. */
            via_tcp = true;
            n = netaudio_tcp_read_frame(tc->fd, pkt, sizeof(pkt),
                                        NET_AUDIO_TCP_ACTIVE_TIMEOUT_MS);
        }
        else if (tc) {
            /* An unverified TCP connection must not starve active UDP audio.
               Try UDP first, and only then wait for the pending frame. */
            n = recvfrom(g_session.sock, pkt, sizeof(pkt), MSG_DONTWAIT,
                         (struct sockaddr *)&from, &flen);
            if (n <= 0) {
                via_tcp = true;
                n = netaudio_tcp_read_frame(tc->fd, pkt, sizeof(pkt),
                                            NET_AUDIO_TCP_PENDING_TIMEOUT_MS);
            }
        }
        else {
            n = recvfrom(g_session.sock, pkt, sizeof(pkt), 0,
                         (struct sockaddr *)&from, &flen);
        }

        if (n <= 0) {
            if (tc) {
                /* Connection lost or unauthenticated; only tear down this
                   connection if it is still the current/pending one. */
                if (pending)
                    tcp_pending_fail(tc);
                else
                    tcp_client_fail(tc);
                tcp_client_release(tc);
            }
            usleep(NET_AUDIO_RETRY_US);
            continue;
        }
        unsigned char pt[CF_AUDIO_PAYLOAD];
        size_t ptlen = 0;
        uint64_t seq = 0, ts = 0;
        bool accepted = false;

        /* The whole validation runs under the session lock so a key or peer
         * update cannot interleave with a packet that belongs to the old
         * session. The critical section is fixed-size and allocation-free. */
        mtx_lock(&g_session.session_mtx);
        if (g_session.sess.valid
            && cf_decrypt(g_session.sess.rx_key, g_session.sess.session_id,
                          pkt, (size_t)n, &seq, &ts, pt, sizeof(pt),
                          &ptlen) == 0
            && ptlen == CF_AUDIO_PAYLOAD
            && cf_replay_accept(&g_session.rx_replay, seq)) {
            if (!via_tcp) {
                /* Re-latch on every authenticated packet so a peer address
                 * change (NAT rebinding, client restart) is picked up
                 * automatically. On TCP the connection is the peer. */
                memcpy(&g_session.sess.peer, &from, flen);
                g_session.sess.peer_len = flen;
                g_session.sess.peer_set = true;
            }
            accepted = true;
        }
        mtx_unlock(&g_session.session_mtx);
        if (!accepted) {
            if (tc) {
                /* A pending TCP connection that cannot produce an
                   authenticated frame is not the dialer; drop it instead of
                   letting it occupy the receive path. An invalid UDP packet
                   must not affect the pending connection. */
                if (pending && via_tcp)
                    tcp_pending_fail(tc);
                tcp_client_release(tc);
            }
            continue;
        }
        if (pending && via_tcp && !tcp_client_promote(tc)) {
            tcp_client_release(tc);
            continue;
        }
        if (tc)
            tcp_client_release(tc);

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
    diff_ns = (long long)(next->tv_sec - now.tv_sec) * NET_AUDIO_NS_PER_SEC
        + (long long)next->tv_nsec - (long long)now.tv_nsec;
    if (diff_ns > 0) {
        struct timespec rel = {
            diff_ns / NET_AUDIO_NS_PER_SEC,
            diff_ns % NET_AUDIO_NS_PER_SEC
        };
        nanosleep(&rel, NULL);
    }
    else if (diff_ns < -NET_AUDIO_NS_PER_SEC) {
        /* A long stall: resynchronise instead of bursting frames. */
        *next = now;
    }
    next->tv_nsec += NET_AUDIO_PTIME_NS;
    if (next->tv_nsec >= NET_AUDIO_NS_PER_SEC) {
        next->tv_nsec -= NET_AUDIO_NS_PER_SEC;
        next->tv_sec++;
    }
}

static int play_thread(void *arg) {
    struct auplay_st *st = arg;
    int num_frames = st->prm.srate * st->prm.ptime / NET_AUDIO_MS_PER_SEC;
    if (num_frames <= 0) num_frames = CF_AUDIO_PAYLOAD;
    st->sampc = num_frames * st->prm.ch * 2;
    st->sampv = mem_zalloc(st->sampc, NULL);
    if (!st->sampv)
        return ENOMEM;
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

        /* Snapshot the session under the lock; the copy is on the stack, so
         * no allocation and the audio thread never blocks on a writer. */
        struct audio_session snap;
        mtx_lock(&g_session.session_mtx);
        snap = g_session.sess;
        mtx_unlock(&g_session.session_mtx);

        if (!have_tcp && !(snap.valid && snap.peer_set)) {
            /* No route to the dialer on either transport yet. */
            pace_frame(&next);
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
        uint64_t seq = atomic_fetch_add_explicit(&g_session.tx_seq, 1,
                                                 memory_order_relaxed) + 1;
        if (snap.valid
            && cf_encrypt(snap.tx_key, snap.session_id, seq, 0,
                          payload, CF_AUDIO_PAYLOAD, pkt, sizeof(pkt),
                          &total) == 0) {
            struct tcp_client *tc = tcp_client_acquire();
            if (tc) {
                if (netaudio_tcp_send_frame(tc->fd, pkt, total) != 0)
                    tcp_client_fail(tc);
                tcp_client_release(tc);
            }
            else if (snap.peer_set) {
                sendto(g_session.sock, pkt, total, 0,
                       (struct sockaddr *)&snap.peer, snap.peer_len);
            }
        }
        pace_frame(&next);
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
    g_session.tcp_pending = NULL;
    if (mtx_init(&g_session.session_mtx, mtx_plain) != thrd_success)
        return -1;
    if (mtx_init(&g_session.client_mtx, mtx_plain) != thrd_success)
        return -1;
    atomic_store_explicit(&g_session.tcp_accept_run, false, memory_order_relaxed);
    g_session.tcp_accept_started = false;
    g_session.tcp_port = 0;
    uint32_t p = CF_DEFAULT_PORT;
    conf_get_u32(conf_cur(), "netaudio_port", &p);
    atomic_store_explicit(&g_session.port,
                          (uint16_t)(p > 0 && p <= CF_PORT_MAX ? p : CF_DEFAULT_PORT),
                          memory_order_relaxed);
    if (netaudio_listen_addr(&g_session.listen, netaudio_port()) != 0) {
        warning("netaudio: invalid netaudio_listen, using 0.0.0.0\n");
        (void)sa_set_str(&g_session.listen, "0.0.0.0", netaudio_port());
    }
    (void)conf_get_u32(conf_cur(), "netaudio_tcp_port", &tcp_port);
    if (tcp_port > 0 && tcp_port <= CF_PORT_MAX) {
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
        g_session.tcp_port = 0;
    }
    if (g_session.tcp_accept_started) {
        thrd_join(g_session.tcp_accept_thr, NULL);
        g_session.tcp_accept_started = false;
    }
    netaudio_tcp_drop_client();
    if (g_session.sock >= 0) {
        close(g_session.sock);
        g_session.sock = -1;
    }
    session_install(NULL, NULL, NULL, false);
    return 0;
}

const struct mod_export DECL_EXPORTS(netaudio) = {
    "netaudio",
    "sound",
    netaudio_init,
    netaudio_close
};