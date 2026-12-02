/**
 * @file netaudio.c  Authenticated UDP audio transport for baresip
 */
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <re.h>
#include <rem.h>
#include <baresip.h>
#include <sodium.h>

#include "netaudio.h"

#define NETAUDIO_DEFAULT_PORT 5000
#define NETAUDIO_PAYLOAD 160

static struct {
    uint8_t session_id[16];
    uint8_t tx_key[32];
    uint8_t rx_key[32];
    bool has_session;
    int sock;
    struct sockaddr_storage peer;
    bool peer_set;
    uint16_t port;
    uint64_t tx_seq;
} g_session;

static struct ausrc *ausrc;
static struct auplay *auplay;

/* ---- PCMA helpers (G.711 A-law) ---- */
static unsigned char pcm_to_alaw(int16_t sample) {
    int s = sample >> 3;
    int sign = (s >= 0) ? 0x80 : 0x00;
    if (s < 0) s = -s;
    if (s > 0xFFF) s = 0xFFF;
    /* segment */
    int seg = 0;
    int mask = 0x1F;
    for (int i = 0; i < 8; i++) {
        if (s <= mask) { seg = i; break; }
        mask = (mask << 1) | 1;
        if (i == 7) seg = 7;
    }
    int mantissa;
    if (seg == 0) mantissa = (s >> 1) & 0x0F; /* approx */
    else mantissa = (s >> (seg + 3)) & 0x0F;
    int compressed = (seg << 4) | mantissa;
    unsigned char mask_xor = (sign == 0x80) ? 0xD5 : 0x55;
    return (unsigned char)(compressed ^ mask_xor);
}

static int16_t alaw_to_pcm(unsigned char a) {
    a ^= 0x55;
    int t = a & 0x0F;
    int seg = (a & 0x70) >> 4;
    int val;
    if (seg > 0) val = (t + 0x10) << (seg + 3);
    else val = (t << 4) + 8;
    if (a & 0x80) return (int16_t)val;
    return (int16_t)(-val);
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
    la.sin_port = htons(g_session.port ? g_session.port : NETAUDIO_DEFAULT_PORT);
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
    randombytes_buf(g_session.session_id, 16);
    randombytes_buf(g_session.tx_key, 32);
    randombytes_buf(g_session.rx_key, 32);
    g_session.has_session = true;
    g_session.peer_set = false;
    g_session.tx_seq = 0;
    return netaudio_ensure_socket();
}

int netaudio_set_session(const uint8_t *session_id, const uint8_t *tx_key,
                         const uint8_t *rx_key, uint16_t port) {
    if (!session_id || !tx_key || !rx_key) return -1;
    memcpy(g_session.session_id, session_id, 16);
    memcpy(g_session.tx_key, tx_key, 32);
    memcpy(g_session.rx_key, rx_key, 32);
    g_session.has_session = true;
    g_session.peer_set = false;
    g_session.tx_seq = 0;
    if (port) g_session.port = port;
    return netaudio_ensure_socket();
}

int netaudio_session_get(uint8_t *session_id, uint8_t *tx_key, uint8_t *rx_key) {
    if (!g_session.has_session) return -1;
    if (session_id) memcpy(session_id, g_session.session_id, 16);
    if (tx_key) memcpy(tx_key, g_session.tx_key, 32);
    if (rx_key) memcpy(rx_key, g_session.rx_key, 32);
    return 0;
}

uint16_t netaudio_port(void) {
    return g_session.port ? g_session.port : NETAUDIO_DEFAULT_PORT;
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
    if (re_atomic_rlx(&st->run)) {
        re_atomic_rlx_set(&st->run, false);
        thrd_join(st->thread, NULL);
    }
    mem_deref(st->sampv);
}

static int src_thread(void *arg) {
    struct ausrc_st *st = arg;
    int num_frames = st->prm.srate * st->prm.ptime / 1000;
    if (num_frames <= 0) num_frames = 160;
    st->sampc = num_frames * st->prm.ch * 2;
    st->sampv = mem_zalloc(st->sampc, NULL);
    uint64_t frames = 0;
    unsigned char pkt[512];
    while (re_atomic_rlx(&st->run)) {
        struct sockaddr_storage from;
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(g_session.sock, pkt, sizeof(pkt), 0,
                             (struct sockaddr *)&from, &flen);
        if (n <= 0) {
            usleep(1000);
            continue;
        }
        if (n < 1 + 16 + 8 + 8 + 16) continue;
        /* parse header */
        if (pkt[0] != 1) continue;
        if (memcmp(pkt + 1, g_session.session_id, 16) != 0) continue;
        uint64_t seq = 0;
        for (int i = 0; i < 8; i++) seq = (seq << 8) | pkt[17 + i];
        /* decrypt */
        unsigned char nonce[12];
        memset(nonce, 0, 12);
        for (int i = 0; i < 8; i++) nonce[i] = (seq >> (56 - 8 * i)) & 0xFF;
        /* AAD = header (33 bytes) */
        size_t header_len = 1 + 16 + 8 + 8;
        unsigned char pt[NETAUDIO_PAYLOAD];
        unsigned long long ptlen = 0;
        if (crypto_aead_chacha20poly1305_ietf_decrypt(pt, &ptlen, NULL,
                pkt + header_len, n - header_len, pkt, header_len, nonce,
                g_session.rx_key) != 0) {
            continue;
        }
        if (ptlen != NETAUDIO_PAYLOAD) continue;
        /* learn peer */
        if (!g_session.peer_set) {
            memcpy(&g_session.peer, &from, sizeof(from));
            g_session.peer_set = true;
        }
        static unsigned rxcount = 0;
        if (++rxcount % 50 == 0) fprintf(stderr, "netaudio: rx %u packets\\n", rxcount);
        /* decode PCMA -> PCM */
        int16_t *samp = st->sampv;
        for (int i = 0; i < num_frames && i < NETAUDIO_PAYLOAD; i++) {
            samp[i] = alaw_to_pcm(pt[i]);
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
    if (re_atomic_rlx(&st->run)) {
        re_atomic_rlx_set(&st->run, false);
        thrd_join(st->thread, NULL);
    }
    mem_deref(st->sampv);
}

static int play_thread(void *arg) {
    struct auplay_st *st = arg;
    int num_frames = st->prm.srate * st->prm.ptime / 1000;
    if (num_frames <= 0) num_frames = 160;
    st->sampc = num_frames * st->prm.ch * 2;
    st->sampv = mem_zalloc(st->sampc, NULL);
    struct auframe af;
    auframe_init(&af, st->prm.fmt, st->sampv, num_frames * st->prm.ch,
                 st->prm.srate, st->prm.ch);
    while (re_atomic_rlx(&st->run)) {
        st->wh(&af, st->arg);
        if (!g_session.peer_set) {
            usleep(20000);
            continue;
        }
        /* encode PCM -> PCMA */
        unsigned char payload[NETAUDIO_PAYLOAD];
        int16_t *samp = st->sampv;
        for (int i = 0; i < num_frames && i < NETAUDIO_PAYLOAD; i++) {
            payload[i] = pcm_to_alaw(samp[i]);
        }
        /* encrypt */
        unsigned char pkt[512];
        /* header */
        size_t off = 0;
        pkt[off++] = 1;
        memcpy(pkt + off, g_session.session_id, 16); off += 16;
        uint64_t seq = ++g_session.tx_seq;
        for (int i = 7; i >= 0; i--) { pkt[off + i] = seq & 0xFF; seq >>= 8; }
        off += 8;
        uint64_t ts = 0; /* could use time */
        for (int i = 7; i >= 0; i--) { pkt[off + i] = ts & 0xFF; ts >>= 8; }
        off += 8;
        unsigned char nonce[12];
        memset(nonce, 0, 12);
        uint64_t s = g_session.tx_seq;
        for (int i = 0; i < 8; i++) nonce[i] = (s >> (56 - 8 * i)) & 0xFF;
        unsigned long long ctlen = 0;
        if (crypto_aead_chacha20poly1305_ietf_encrypt(pkt + off, &ctlen,
                payload, NETAUDIO_PAYLOAD, pkt, off, NULL, nonce,
                g_session.tx_key) != 0) {
            continue;
        }
        size_t total = off + (size_t)ctlen;
        sendto(g_session.sock, pkt, total, 0,
               (struct sockaddr *)&g_session.peer, sizeof(g_session.peer));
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
    if (sodium_init() < 0) return -1;
    g_session.sock = -1;
    g_session.port = NETAUDIO_DEFAULT_PORT;
    uint32_t p = g_session.port;
    conf_get_u32(conf_cur(), "netaudio_port", &p);
    g_session.port = (uint16_t)p;
    err = ausrc_register(&ausrc, baresip_ausrcl(), "netaudio", netaudio_src_alloc);
    err |= auplay_register(&auplay, baresip_auplayl(), "netaudio", netaudio_play_alloc);
    /* generate session on init? Keys generated when ctrl requests. But src/play need session; generate now. */
    netaudio_session_generate();
    return err;
}

static int netaudio_close(void) {
    ausrc = mem_deref(ausrc);
    auplay = mem_deref(auplay);
    if (g_session.sock >= 0) close(g_session.sock);
    return 0;
}

const struct mod_export DECL_EXPORTS(netaudio) = {
    "netaudio",
    "sound",
    netaudio_init,
    netaudio_close
};