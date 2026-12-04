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

#include <crypto_frame.h>

#include "netaudio.h"


static struct {
    uint8_t session_id[CF_SESSION_ID_LEN];
    uint8_t tx_key[CF_KEY_LEN];
    uint8_t rx_key[CF_KEY_LEN];
    bool has_session;
    int sock;
    struct sockaddr_storage peer;
    bool peer_set;
    uint16_t port;
    uint64_t tx_seq;
    struct cf_replay rx_replay;
} g_session;

static struct ausrc *ausrc;
static struct auplay *auplay;

/* ---- PCMA helpers (G.711 A-law, standard Sun/ITU-T conversion) ---- */
static int alaw_seg(int val)
{
    static const int seg_end[8] = {
        0x1F, 0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF
    };
    for (int i = 0; i < 8; i++) {
        if (val <= seg_end[i]) return i;
    }
    return 8;
}

static unsigned char pcm_to_alaw(int16_t sample) {
    int pcm = sample >> 3;
    unsigned char mask;
    int seg, aval;

    if (pcm >= 0) {
        mask = 0xD5;
    } else {
        mask = 0x55;
        pcm = -pcm - 1;
    }
    seg = alaw_seg(pcm);
    if (seg >= 8) return (unsigned char)(0x7F ^ mask);
    aval = seg << 4;
    if (seg < 2) aval |= (pcm >> 1) & 0x0F;
    else         aval |= (pcm >> seg) & 0x0F;
    return (unsigned char)(aval ^ mask);
}

static int16_t alaw_to_pcm(unsigned char a) {
    unsigned char av = a ^ 0x55;
    int t = (av & 0x0F) << 4;
    int seg = (av & 0x70) >> 4;

    if (seg == 0) {
        t += 8;
    } else {
        t += 0x108;
        t <<= (seg - 1);
    }
    return (int16_t)((av & 0x80) ? t : -t);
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
        ssize_t n = recvfrom(g_session.sock, pkt, sizeof(pkt), 0,
                             (struct sockaddr *)&from, &flen);
        if (n <= 0) {
            usleep(1000);
            continue;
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
        /* Re-latch on every authenticated packet so a peer address change
           (NAT rebinding, client restart) is picked up automatically. */
        memcpy(&g_session.peer, &from, sizeof(from));
        g_session.peer_set = true;
        static unsigned rxcount = 0;
        if (++rxcount % 50 == 0) fprintf(stderr, "netaudio: rx %u packets\\n", rxcount);
        /* decode PCMA -> PCM */
        int16_t *samp = st->sampv;
        for (int i = 0; i < num_frames && (size_t)i < CF_AUDIO_PAYLOAD; i++) {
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
    if (num_frames <= 0) num_frames = CF_AUDIO_PAYLOAD;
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
        unsigned char payload[CF_AUDIO_PAYLOAD];
        int16_t *samp = st->sampv;
        for (int i = 0; i < num_frames && (size_t)i < CF_AUDIO_PAYLOAD; i++) {
            payload[i] = pcm_to_alaw(samp[i]);
        }
        /* encrypt with the shared frame layout */
        unsigned char pkt[CF_HEADER_LEN + CF_AUDIO_PAYLOAD + CF_TAG_LEN];
        size_t total = 0;
        uint64_t seq = ++g_session.tx_seq;
        if (cf_encrypt(g_session.tx_key, g_session.session_id, seq, 0,
                       payload, CF_AUDIO_PAYLOAD, pkt, sizeof(pkt),
                       &total) != 0)
            continue;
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
    g_session.port = CF_DEFAULT_PORT;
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