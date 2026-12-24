/* slhgrind: a signer of SLH-DSA-SHA2-128s (FIPS 205) that looks for a signature which is cheap to verify.
 *
 * The signatures are standard ones: slh_sign_internal (Algorithm 19) is run as it is written, with the hedged
 * randomizer. What is added is around it: the signer draws many values of `addrnd` from the system's random bit
 * generator, and signs with the one whose signature makes a verifier walk the fewest WOTS+ chain steps. No
 * verifier can tell, and none has to change. The cost of a verifier in gas is a fixed part plus about 234 a step
 * (SLHDSA128s2: 83,744 + 233.863 x steps).
 *
 * How the search is made cheap (research/SLH-SCHEME.md, B):
 *
 *   - The steps of the WOTS+ signature of layer j (1 to 6) depend on the root of one XMSS tree of layer j - 1,
 *     the one of index idx_tree >> 9 (j - 1): on the key and the index, never on the message. A key has 512 trees
 *     at layer 5, 512 under each of them at layer 4, and so on.
 *   - The ladder: once for a key, compute the 512 roots of layer 5 and keep the cheapest tree, then the 512 roots
 *     under it at layer 4, and so on for `levels` layers. This fixes the first 9 x levels bits of idx_tree.
 *   - The filter: draw addrnd until the index it gives has these bits. A draw is PRF_msg and H_msg, about six
 *     compressions of SHA-256 for a short message; one draw in 512^levels passes.
 *   - The candidates: for each draw that passes, compute what is left (the FORS public key, the roots of the
 *     layers below the ladder) and count the steps. Sign with the cheapest of `candidates`.
 *
 * What this costs in security is in the README: the signatures of a key that uses a ladder of k levels all lie
 * in one sub-tree of 2^(63 - 9k) leaves.
 *
 *   slhgrind keygen [SK.seed SK.prf PK.seed]         a key: random, or from three values of 16 bytes (hex)
 *   slhgrind sign --key FILE --msg FILE [--ctx HEX] [--internal] [--levels K] [--candidates T]
 *                 [--threads N] [--ladder FILE] [--addrnd HEX | --deterministic] [--show-addrnd]
 *
 * FILE of --key: the private key of FIPS 205, SK.seed || SK.prf || PK.seed || PK.root, 64 bytes in hex.
 * FILE of --msg: the message, raw bytes; with --internal it is M' itself.
 * --addrnd and --deterministic are for known-answer tests: they sign once, without a search.
 * --show-addrnd, for tests too, adds to the answer the addrnd that the search kept.
 * The answer is one JSON object on the standard output.
 *
 *   cc -O3 -march=native -pthread -o slhgrind slhgrind.c
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

#if defined(__SHA__) && defined(__SSE4_1__)
#include <immintrin.h>
#define SHA_NI 1
#else
#define SHA_NI 0
#endif

enum { N = 16, HP = 9, D = 7, A = 12, K = 14, LEN1 = 32, LEN = 35, MD = 30 };
enum { FORS_BYTES = K * (N + A * N), LAYER_BYTES = LEN * N + HP * N, SIG_BYTES = N + FORS_BYTES + D * LAYER_BYTES };
enum { WOTS_HASH = 0, WOTS_PK = 1, TREE = 2, FORS_TREE = 3, FORS_ROOTS = 4, WOTS_PRF = 5, FORS_PRF = 6 };

/* ------------------------------------------------------------------------------------------------ SHA-256 */

static const uint32_t IV[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
static const uint32_t RC[64] __attribute__((aligned(16))) = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static inline uint32_t ror(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
static inline uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static inline void put32(uint8_t *p, uint32_t x) { p[0] = x >> 24, p[1] = x >> 16, p[2] = x >> 8, p[3] = x; }

/* The compression function as FIPS 180-4 writes it: what the other one is checked against at start. */
static void compress_plain(uint32_t s[8], const uint8_t *p) {
    uint32_t w[64], v[8];
    for (int i = 0; i < 16; i++) w[i] = be32(p + 4 * i);
    for (int i = 16; i < 64; i++)
        w[i] = (ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10)) + w[i - 7] + (ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 16];
    memcpy(v, s, 32);
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = v[7] + (ror(v[4], 6) ^ ror(v[4], 11) ^ ror(v[4], 25)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + RC[i] + w[i];
        uint32_t t2 = (ror(v[0], 2) ^ ror(v[0], 13) ^ ror(v[0], 22)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        memmove(v + 1, v, 28);
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++) s[i] += v[i];
}

#if SHA_NI
static inline void compress(uint32_t s[8], const uint8_t *p) {
    const __m128i swap = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);
    __m128i t = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)s), 0xB1);          /* CDAB */
    __m128i s1 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(s + 4)), 0x1B);   /* EFGH */
    __m128i s0 = _mm_alignr_epi8(t, s1, 8);                                            /* ABEF */
    s1 = _mm_blend_epi16(s1, t, 0xF0);                                                 /* CDGH */
    const __m128i a0 = s0, a1 = s1;
    __m128i m[4];
    for (int i = 0; i < 16; i++) {
        if (i < 4)
            m[i] = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 16 * i)), swap);
        else
            m[i & 3] = _mm_sha256msg2_epu32(
                _mm_add_epi32(_mm_sha256msg1_epu32(m[i & 3], m[(i + 1) & 3]), _mm_alignr_epi8(m[(i + 3) & 3], m[(i + 2) & 3], 4)), m[(i + 3) & 3]);
        t = _mm_add_epi32(m[i & 3], _mm_load_si128((const __m128i *)(RC + 4 * i)));
        s1 = _mm_sha256rnds2_epu32(s1, s0, t);
        s0 = _mm_sha256rnds2_epu32(s0, s1, _mm_shuffle_epi32(t, 0x0E));
    }
    s0 = _mm_add_epi32(s0, a0);
    s1 = _mm_add_epi32(s1, a1);
    t = _mm_shuffle_epi32(s0, 0x1B);                                                   /* FEBA */
    s1 = _mm_shuffle_epi32(s1, 0xB1);                                                  /* DCHG */
    _mm_storeu_si128((__m128i *)s, _mm_blend_epi16(t, s1, 0xF0));                      /* DCBA */
    _mm_storeu_si128((__m128i *)(s + 4), _mm_alignr_epi8(s1, t, 8));                   /* HGFE */
}
#else
#define compress compress_plain
#endif

typedef struct {
    uint32_t s[8];
    uint8_t buf[64];
    size_t n;
    uint64_t total;
} sha_t;

/* Starts from `state` after `done` bytes (a multiple of 64), or from nothing. */
static void sha_start(sha_t *c, const uint32_t *state, uint64_t done) {
    memcpy(c->s, state ? state : IV, 32);
    c->n = 0;
    c->total = done;
}

static void sha_add(sha_t *c, const uint8_t *p, size_t len) {
    c->total += len;
    if (c->n) {
        size_t room = 64 - c->n;
        if (len < room) {
            memcpy(c->buf + c->n, p, len);
            c->n += len;
            return;
        }
        memcpy(c->buf + c->n, p, room);
        compress(c->s, c->buf);
        p += room, len -= room, c->n = 0;
    }
    for (; len >= 64; p += 64, len -= 64) compress(c->s, p);
    memcpy(c->buf, p, len);
    c->n = len;
}

static void sha_end(sha_t *c, uint8_t out[32]) {
    uint64_t bits = c->total * 8;
    c->buf[c->n++] = 0x80;
    if (c->n > 56) {
        memset(c->buf + c->n, 0, 64 - c->n);
        compress(c->s, c->buf);
        c->n = 0;
    }
    memset(c->buf + c->n, 0, 56 - c->n);
    put32(c->buf + 56, bits >> 32);
    put32(c->buf + 60, (uint32_t)bits);
    compress(c->s, c->buf);
    for (int i = 0; i < 8; i++) put32(out + 4 * i, c->s[i]);
}

/* ------------------------------------------------------------------------------- the functions of 11.2.1 */

typedef struct {
    uint8_t sk_seed[N], sk_prf[N], pk_seed[N], pk_root[N];
    uint32_t mid[8];             /* SHA-256 after PK.seed || toByte(0, 48): the first block of F, H, T and PRF */
    uint32_t inner[8], outer[8]; /* HMAC's two first blocks under SK.prf */
} skey_t;

static void key_states(skey_t *k) {
    uint8_t b[64] = {0};
    memcpy(b, k->pk_seed, N);
    memcpy(k->mid, IV, 32);
    compress(k->mid, b);
    for (int pad = 0; pad < 2; pad++) {
        memset(b, pad ? 0x5c : 0x36, 64);
        for (int i = 0; i < N; i++) b[i] ^= k->sk_prf[i];
        uint32_t *s = pad ? k->outer : k->inner;
        memcpy(s, IV, 32);
        compress(s, b);
    }
}

/* The compressed address of 11.2: layer (1), tree (8), type (1), three words. */
static inline void adrs(uint8_t a[22], int layer, uint64_t tree, int type, uint32_t w1, uint32_t w2, uint32_t w3) {
    a[0] = layer;
    put32(a + 1, tree >> 32);
    put32(a + 5, (uint32_t)tree);
    a[9] = type;
    put32(a + 10, w1);
    put32(a + 14, w2);
    put32(a + 18, w3);
}

/* F, H and PRF: Trunc_n(SHA-256(PK.seed || toByte(0, 48) || ADRSc || m)), m of 16 or 32 bytes: one compression. */
static inline void th(const skey_t *k, const uint8_t a[22], const uint8_t *m, size_t len, uint8_t out[N]) {
    uint8_t b[64];
    uint32_t s[8];
    size_t n = 22 + len;
    memcpy(b, a, 22);
    memcpy(b + 22, m, len);
    b[n] = 0x80;
    memset(b + n + 1, 0, 63 - n);
    b[62] = ((64 + n) * 8) >> 8;
    b[63] = (64 + n) * 8;
    memcpy(s, k->mid, 32);
    compress(s, b);
    for (int i = 0; i < 4; i++) put32(out + 4 * i, s[i]);
}

/* T_l: the same of a longer m. */
static void th_long(const skey_t *k, const uint8_t a[22], const uint8_t *m, size_t len, uint8_t out[N]) {
    sha_t c;
    uint8_t full[32];
    sha_start(&c, k->mid, 64);
    sha_add(&c, a, 22);
    sha_add(&c, m, len);
    sha_end(&c, full);
    memcpy(out, full, N);
}

/* What one value of opt_rand gives: R = PRF_msg(SK.prf, opt_rand, M') and digest = H_msg(R, PK.seed, PK.root, M'). */
static void randomize(const skey_t *k, const uint8_t *mp, size_t mplen, const uint8_t opt_rand[N], uint8_t r[N], uint8_t digest[MD]) {
    static const uint8_t zero[4] = {0};
    sha_t c;
    uint8_t x[32], y[32];
    sha_start(&c, k->inner, 64);
    sha_add(&c, opt_rand, N);
    sha_add(&c, mp, mplen);
    sha_end(&c, x);
    sha_start(&c, k->outer, 64);
    sha_add(&c, x, 32);
    sha_end(&c, y);
    memcpy(r, y, N);
    sha_start(&c, NULL, 0);
    sha_add(&c, r, N);
    sha_add(&c, k->pk_seed, N);
    sha_add(&c, k->pk_root, N);
    sha_add(&c, mp, mplen);
    sha_end(&c, x);
    sha_start(&c, NULL, 0); /* MGF1, whose first block of 32 bytes is enough for the 30 of the digest */
    sha_add(&c, r, N);
    sha_add(&c, k->pk_seed, N);
    sha_add(&c, x, 32);
    sha_add(&c, zero, 4);
    sha_end(&c, y);
    memcpy(digest, y, MD);
}

/* Lines 6 to 10 of Algorithm 19: idx_tree of 54 bits and idx_leaf of 9; md is digest[0:21]. */
static inline void indices(const uint8_t digest[MD], uint64_t *tree, uint32_t *leaf) {
    uint64_t t = 0;
    for (int i = 21; i < 28; i++) t = t << 8 | digest[i];
    *tree = t & ((1ULL << 54) - 1);
    *leaf = (digest[28] << 8 | digest[29]) & 511;
}

/* -------------------------------------------------------------------------------------- WOTS+, XMSS, FORS */

static void wots_digits(const uint8_t m[N], int d[LEN]) {
    int c = 0;
    for (int i = 0; i < N; i++) d[2 * i] = m[i] >> 4, d[2 * i + 1] = m[i] & 15;
    for (int i = 0; i < LEN1; i++) c += 15 - d[i];
    d[32] = c >> 8, d[33] = (c >> 4) & 15, d[34] = c & 15;
}

/* The chain steps that a verifier walks for the one-time signature of m: 15 - digit, on the 35 chains. */
static int layer_cost(const uint8_t m[N]) {
    int d[LEN], s = 0;
    wots_digits(m, d);
    for (int i = 0; i < LEN; i++) s += 15 - d[i];
    return s;
}

/* Algorithm 6, and Algorithm 7 with `m`: the chains from their secret values to their ends, or to m's digits. */
static void wots(const skey_t *k, int layer, uint64_t tree, uint32_t leaf, const uint8_t *m, uint8_t *out) {
    uint8_t a[22], ends[LEN * N];
    int d[LEN];
    if (m) wots_digits(m, d);
    for (int i = 0; i < LEN; i++) {
        uint8_t *v = m ? out + N * i : ends + N * i;
        adrs(a, layer, tree, WOTS_PRF, leaf, i, 0);
        th(k, a, k->sk_seed, N, v);
        a[9] = WOTS_HASH;
        for (int j = 0, to = m ? d[i] : 15; j < to; j++) {
            a[21] = j;
            th(k, a, v, N, v);
        }
    }
    if (!m) {
        adrs(a, layer, tree, WOTS_PK, leaf, 0, 0);
        th_long(k, a, ends, sizeof ends, out);
    }
}

/* Algorithm 9 for a whole tree: nodes[z] are its 2^(9-z) nodes of height z. */
typedef struct {
    uint8_t at[HP + 1][1 << HP][N];
} xmss_t;

static void xmss(const skey_t *k, int layer, uint64_t tree, xmss_t *x) {
    uint8_t a[22], pair[2 * N];
    for (uint32_t i = 0; i < 1 << HP; i++) wots(k, layer, tree, i, NULL, x->at[0][i]);
    for (int z = 1; z <= HP; z++)
        for (uint32_t i = 0; i < 1u << (HP - z); i++) {
            adrs(a, layer, tree, TREE, 0, z, i);
            memcpy(pair, x->at[z - 1][2 * i], N);
            memcpy(pair + N, x->at[z - 1][2 * i + 1], N);
            th(k, a, pair, 2 * N, x->at[z][i]);
        }
}

/* Algorithms 14 to 16: the FORS public key of the key pair (tree, leaf); with `md`, its signature of md too. */
static void fors(const skey_t *k, uint64_t tree, uint32_t leaf, const uint8_t *md, uint8_t *sig, uint8_t pk[N]) {
    uint8_t (*row)[N] = malloc((size_t)(1 << A) * N);
    uint8_t a[22], roots[K * N], pair[2 * N], sk[N];
    for (uint32_t t = 0; t < K; t++) {
        uint32_t want = 0, base = t << A;
        if (md) { /* base_2b(md, 12, 14): the t-th group of 12 bits */
            uint32_t bit = 12 * t, v = md[bit / 8] << 16 | md[bit / 8 + 1] << 8 | (bit / 8 + 2 < 21 ? md[bit / 8 + 2] : 0);
            want = (v >> (12 - bit % 8)) & 4095;
        }
        for (uint32_t j = 0; j < 1 << A; j++) {
            adrs(a, 0, tree, FORS_PRF, leaf, 0, base + j);
            th(k, a, k->sk_seed, N, sk);
            if (md && j == want) memcpy(sig, sk, N), sig += N;
            a[9] = FORS_TREE;
            th(k, a, sk, N, row[j]);
        }
        for (int z = 1; z <= A; z++) {
            if (md) memcpy(sig, row[(want >> (z - 1)) ^ 1], N), sig += N;
            for (uint32_t q = 0; q < 1u << (A - z); q++) {
                adrs(a, 0, tree, FORS_TREE, leaf, z, (base >> z) + q);
                memcpy(pair, row[2 * q], N);
                memcpy(pair + N, row[2 * q + 1], N);
                th(k, a, pair, 2 * N, row[q]);
            }
        }
        memcpy(roots + N * t, row[0], N);
    }
    adrs(a, 0, tree, FORS_ROOTS, leaf, 0, 0);
    th_long(k, a, roots, sizeof roots, pk);
    free(row);
}

/* Algorithm 19 from its line 3, for one value of opt_rand. layers[j] are the chain steps of layer j's WOTS+. */
static void sign_internal(const skey_t *k, const uint8_t *mp, size_t mplen, const uint8_t opt_rand[N], uint8_t *sig, int layers[D]) {
    uint8_t digest[MD], node[N];
    uint64_t tree;
    uint32_t leaf;
    xmss_t *x = malloc(sizeof *x);
    randomize(k, mp, mplen, opt_rand, sig, digest);
    indices(digest, &tree, &leaf);
    fors(k, tree, leaf, digest, sig + N, node);
    sig += N + FORS_BYTES;
    for (int layer = 0; layer < D; layer++) {
        layers[layer] = layer_cost(node);
        wots(k, layer, tree, leaf, node, sig);
        xmss(k, layer, tree, x);
        for (int z = 0; z < HP; z++) memcpy(sig + LEN * N + N * z, x->at[z][(leaf >> z) ^ 1], N);
        memcpy(node, x->at[HP][0], N);
        sig += LAYER_BYTES;
        leaf = tree & 511;
        tree >>= HP;
    }
    if (memcmp(node, k->pk_root, N)) {
        fprintf(stderr, "the key's PK.root is not the root of its SK.seed and PK.seed\n");
        exit(1);
    }
    free(x);
}

/* --------------------------------------------------------------------------------------------- the search */

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}

/* Fresh output of the system's random bit generator. */
static void fresh(uint8_t *p, size_t len) {
    while (len) {
        ssize_t got = getrandom(p, len, 0);
        if (got < 0) {
            perror("getrandom");
            exit(1);
        }
        p += got, len -= got;
    }
}

/* Runs job(arg, i) for i < count on `threads` threads. */
typedef struct {
    void (*job)(void *, int);
    void *arg;
    int count;
    atomic_int next;
} work_t;

static void *worker(void *p) {
    work_t *w = p;
    for (int i; (i = atomic_fetch_add(&w->next, 1)) < w->count;) w->job(w->arg, i);
    return NULL;
}

static void parallel(void (*job)(void *, int), void *arg, int count, int threads) {
    work_t w = {job, arg, count, 0};
    pthread_t id[256];
    if (threads > count) threads = count;
    for (int i = 1; i < threads; i++) pthread_create(&id[i], NULL, worker, &w);
    worker(&w);
    for (int i = 1; i < threads; i++) pthread_join(id[i], NULL);
}

/* The ladder: level i fixes the tree of layer 5 - i, the cheapest of the 512 under the tree fixed before it. */
typedef struct {
    const skey_t *k;
    int layer;
    uint64_t parent;
    int cost[1 << HP];
} level_t;

static void level_job(void *p, int j) {
    level_t *l = p;
    xmss_t *x = malloc(sizeof *x);
    xmss(l->k, l->layer, l->parent << HP | (uint64_t)j, x);
    l->cost[j] = layer_cost(x->at[HP][0]);
    free(x);
}

typedef struct {
    int levels;
    uint64_t prefix; /* the first 9 x levels bits of idx_tree */
    int cost[6];     /* cost[i]: the steps of layer 6 - i's WOTS+, which signs the root that level i chose */
} ladder_t;

static void ladder_make(const skey_t *k, int levels, int threads, ladder_t *l) {
    level_t *lv = malloc(sizeof *lv);
    l->levels = levels, l->prefix = 0;
    for (int i = 0; i < levels; i++) {
        int best = 0;
        lv->k = k, lv->layer = 5 - i, lv->parent = l->prefix;
        parallel(level_job, lv, 1 << HP, threads);
        for (int j = 1; j < 1 << HP; j++)
            if (lv->cost[j] < lv->cost[best]) best = j;
        l->prefix = l->prefix << HP | (uint64_t)best;
        l->cost[i] = lv->cost[best];
    }
    free(lv);
}

/* The ladder's file: the public key, then for each level the child chosen and its cost. A ladder of more
 * levels serves for fewer: its first levels are the same. */
static int ladder_read(const char *path, const skey_t *k, int levels, ladder_t *l) {
    FILE *f = fopen(path, "r");
    char pk[80], want[80];
    int have, child, ok;
    if (!f) return 0;
    for (int i = 0; i < 2 * N; i++) sprintf(want + 2 * i, "%02x", i < N ? k->pk_seed[i] : k->pk_root[i - N]);
    ok = fscanf(f, "%79s %d", pk, &have) == 2 && !strcmp(pk, want) && have >= levels && have <= 6;
    l->levels = levels, l->prefix = 0;
    for (int i = 0; ok && i < levels; i++) {
        ok = fscanf(f, "%d %d", &child, &l->cost[i]) == 2 && child >= 0 && child < 1 << HP;
        l->prefix = l->prefix << HP | (uint64_t)child;
    }
    fclose(f);
    return ok;
}

static void ladder_write(const char *path, const skey_t *k, const ladder_t *l) {
    FILE *f = fopen(path, "w");
    if (!f) {
        perror(path);
        exit(1);
    }
    for (int i = 0; i < N; i++) fprintf(f, "%02x", k->pk_seed[i]);
    for (int i = 0; i < N; i++) fprintf(f, "%02x", k->pk_root[i]);
    fprintf(f, " %d\n", l->levels);
    for (int i = 0; i < l->levels; i++) fprintf(f, "%d %d\n", (int)(l->prefix >> (HP * (l->levels - 1 - i))) & 511, l->cost[i]);
    fclose(f);
}

/* The filter and the candidates. */
typedef struct {
    uint8_t addrnd[N];
    uint64_t tree;
    uint32_t leaf;
    int steps;
} cand_t;

typedef struct {
    const skey_t *k;
    const uint8_t *mp;
    size_t mplen;
    const ladder_t *l;
    int want;
    cand_t *found;
    atomic_int hits;
    atomic_ullong draws;
    pthread_mutex_t lock;
} search_t;

static void filter_job(void *p, int thread) {
    search_t *s = p;
    enum { BATCH = 1024 };
    uint8_t *rnd = malloc(BATCH * N), r[N], digest[MD];
    int shift = 54 - HP * s->l->levels, batch = s->l->levels ? BATCH : 1;
    unsigned long long draws = 0;
    uint64_t tree;
    uint32_t leaf;
    (void)thread;
    while (atomic_load(&s->hits) < s->want) {
        fresh(rnd, (size_t)batch * N);
        for (int i = 0; i < batch && atomic_load(&s->hits) < s->want; i++) {
            draws++;
            randomize(s->k, s->mp, s->mplen, rnd + N * i, r, digest);
            indices(digest, &tree, &leaf);
            if (tree >> shift != s->l->prefix) continue;
            pthread_mutex_lock(&s->lock);
            int at = atomic_load(&s->hits);
            if (at < s->want) {
                memcpy(s->found[at].addrnd, rnd + N * i, N);
                s->found[at].tree = tree, s->found[at].leaf = leaf;
                atomic_store(&s->hits, at + 1);
            }
            pthread_mutex_unlock(&s->lock);
        }
    }
    atomic_fetch_add(&s->draws, draws);
    free(rnd);
}

/* The steps of the signature that a candidate gives: the ladder's layers are known, the others are computed. */
static void cand_job(void *p, int i) {
    search_t *s = p;
    cand_t *c = &s->found[i];
    xmss_t *x = malloc(sizeof *x);
    uint8_t pk[N];
    fors(s->k, c->tree, c->leaf, NULL, NULL, pk);
    c->steps = layer_cost(pk);
    for (int layer = 0; layer < 6 - s->l->levels; layer++) {
        xmss(s->k, layer, c->tree >> (HP * layer), x);
        c->steps += layer_cost(x->at[HP][0]);
    }
    for (int j = 0; j < s->l->levels; j++) c->steps += s->l->cost[j];
    free(x);
}

/* --------------------------------------------------------------------------------------------- the program */

static void die(const char *why) {
    fprintf(stderr, "slhgrind: %s\n", why);
    exit(2);
}

static size_t unhex(const char *h, uint8_t *out, size_t max) {
    size_t n = 0;
    unsigned v;
    while (h[0] && h[1] && n < max && sscanf(h, "%2x", &v) == 1) out[n++] = v, h += 2;
    if (*h && *h != '\n' && *h != '\r') die("not hex, or too long");
    return n;
}

static void hex(const uint8_t *p, size_t len) {
    for (size_t i = 0; i < len; i++) printf("%02x", p[i]);
}

static uint8_t *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    size_t cap = 1 << 16, got;
    uint8_t *p = malloc(cap);
    if (!f) {
        perror(path);
        exit(2);
    }
    *len = 0;
    while ((got = fread(p + *len, 1, cap - *len, f)) > 0)
        if ((*len += got) == cap) p = realloc(p, cap *= 2);
    fclose(f);
    return p;
}

static void self_test(void) {
    uint8_t b[64];
    uint32_t s[8], t[8];
    for (int i = 0; i < 64; i++) b[i] = 7 * i + 1;
    memcpy(s, IV, 32), memcpy(t, IV, 32);
    compress(s, b), compress_plain(t, b);
    compress(s, b), compress_plain(t, b);
    if (memcmp(s, t, 32) || t[0] == IV[0]) die("the two compression functions differ");
}

static int keygen(int argc, char **argv) {
    skey_t k;
    xmss_t *x = malloc(sizeof *x);
    if (argc == 5) {
        if (unhex(argv[2], k.sk_seed, N) != N || unhex(argv[3], k.sk_prf, N) != N || unhex(argv[4], k.pk_seed, N) != N) die("three values of 16 bytes");
    } else if (argc == 2) {
        fresh(k.sk_seed, N), fresh(k.sk_prf, N), fresh(k.pk_seed, N);
    } else
        die("keygen [SK.seed SK.prf PK.seed]");
    key_states(&k);
    xmss(&k, D - 1, 0, x); /* Algorithm 18: PK.root is the root of the top tree */
    memcpy(k.pk_root, x->at[HP][0], N);
    printf("{\"sk\": \"");
    hex(k.sk_seed, N), hex(k.sk_prf, N), hex(k.pk_seed, N), hex(k.pk_root, N);
    printf("\", \"pk\": \"");
    hex(k.pk_seed, N), hex(k.pk_root, N);
    printf("\"}\n");
    return 0;
}

static int sign(int argc, char **argv) {
    const char *key_path = NULL, *msg_path = NULL, *ladder_path = NULL;
    uint8_t ctx[255], addrnd[N], skb[4 * N + 1], *msg, *mp, *sig = malloc(SIG_BYTES);
    size_t ctx_len = 0, msg_len, mplen, key_len;
    int internal = 0, levels = 0, candidates = 1, given = 0, deterministic = 0, show = 0, best = 0, layers[D], steps = 0;
    int threads = (int)sysconf(_SC_NPROCESSORS_ONLN);
    skey_t k;
    ladder_t l = {0};
    search_t s = {0};
    double t0 = now(), t1 = t0, t2 = t0, t3 = t0;

    for (int i = 2; i < argc; i++) {
        const char *o = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(o, "--internal")) internal = 1;
        else if (!strcmp(o, "--deterministic")) deterministic = 1;
        else if (!strcmp(o, "--show-addrnd")) show = 1;
        else if (!v) die("an option lacks its value");
        else if (++i, !strcmp(o, "--key")) key_path = v;
        else if (!strcmp(o, "--msg")) msg_path = v;
        else if (!strcmp(o, "--ladder")) ladder_path = v;
        else if (!strcmp(o, "--ctx")) ctx_len = unhex(v, ctx, 255);
        else if (!strcmp(o, "--levels")) levels = atoi(v);
        else if (!strcmp(o, "--candidates")) candidates = atoi(v);
        else if (!strcmp(o, "--threads")) threads = atoi(v);
        else if (!strcmp(o, "--addrnd")) given = unhex(v, addrnd, N) == N ? 1 : (die("--addrnd is 16 bytes"), 0);
        else die("unknown option");
    }
    if (!key_path || !msg_path) die("sign --key FILE --msg FILE [options]");
    if (levels < 0 || levels > 6 || candidates < 1 || candidates > 1 << 20 || threads < 1) die("levels 0 to 6, candidates 1 to 2^20");
    if (threads > 256) threads = 256;
    if ((given || deterministic) && (levels || candidates > 1)) die("a search draws its own addrnd");
    if (internal && ctx_len) die("--internal takes M' as it is: no context");

    uint8_t *text = slurp(key_path, &key_len);
    text = realloc(text, key_len + 1), text[key_len] = 0;
    if (unhex((char *)text, skb, 4 * N + 1) != 4 * N) die("the key is 64 bytes in hex");
    memcpy(k.sk_seed, skb, N), memcpy(k.sk_prf, skb + N, N), memcpy(k.pk_seed, skb + 2 * N, N), memcpy(k.pk_root, skb + 3 * N, N);
    key_states(&k);

    msg = slurp(msg_path, &msg_len);
    if (internal) {
        mp = msg, mplen = msg_len;
    } else { /* Algorithm 22, line 8: M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M */
        mplen = 2 + ctx_len + msg_len;
        mp = malloc(mplen);
        mp[0] = 0, mp[1] = ctx_len;
        memcpy(mp + 2, ctx, ctx_len);
        memcpy(mp + 2 + ctx_len, msg, msg_len);
    }

    if (deterministic) {
        sign_internal(&k, mp, mplen, k.pk_seed, sig, layers);
    } else if (given) {
        sign_internal(&k, mp, mplen, addrnd, sig, layers);
    } else {
        if (levels && !(ladder_path && ladder_read(ladder_path, &k, levels, &l))) {
            ladder_make(&k, levels, threads, &l);
            if (ladder_path) ladder_write(ladder_path, &k, &l);
        }
        t1 = now();
        s.k = &k, s.mp = mp, s.mplen = mplen, s.l = &l, s.want = candidates;
        s.found = calloc(candidates, sizeof *s.found);
        pthread_mutex_init(&s.lock, NULL);
        parallel(filter_job, &s, levels ? threads : 1, threads); /* without a ladder every draw is kept: one thread draws them */
        t2 = now();
        parallel(cand_job, &s, candidates, threads);
        for (int i = 1; i < candidates; i++)
            if (s.found[i].steps < s.found[best].steps) best = i;
        sign_internal(&k, mp, mplen, s.found[best].addrnd, sig, layers);
        for (int j = 0; j < D; j++) steps += layers[j];
        if (steps != s.found[best].steps) die("the signature does not have the steps that were counted for it");
        steps = 0;
        t3 = now();
    }
    for (int j = 0; j < D; j++) steps += layers[j];

    printf("{\"pk\": \"");
    hex(k.pk_seed, N), hex(k.pk_root, N);
    printf("\", \"steps\": %d, \"layers\": [", steps);
    for (int j = 0; j < D; j++) printf("%d%s", layers[j], j < D - 1 ? ", " : "]");
    printf(", \"levels\": %d, \"candidates\": %d, \"prefix\": %llu, \"draws\": %llu, \"threads\": %d", levels, candidates, (unsigned long long)l.prefix,
           (unsigned long long)atomic_load(&s.draws), threads);
    printf(", \"ladder_seconds\": %.3f, \"filter_seconds\": %.3f, \"candidates_seconds\": %.3f, \"seconds\": %.3f, \"sha_ni\": %d", t1 - t0, t2 - t1, t3 - t2,
           now() - t0, SHA_NI);
    if (show && s.found) {
        printf(", \"addrnd\": \"");
        hex(s.found[best].addrnd, N);
        printf("\"");
    }
    printf(", \"sig\": \"");
    hex(sig, SIG_BYTES);
    printf("\"}\n");
    return 0;
}

int main(int argc, char **argv) {
    self_test();
    if (argc >= 2 && !strcmp(argv[1], "keygen")) return keygen(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "sign")) return sign(argc, argv);
    die("keygen | sign: see the head of slhgrind.c");
    return 2;
}
