/*
 * openssl35-kat: an AegisQ out-of-process known-answer-test provider backed
 * by OpenSSL 3.5 (libcrypto). It speaks the provider protocol described in
 * docs/PROVIDER_PROTOCOL.md: one JSON request per line on stdin, one JSON
 * response per line on stdout.
 *
 *   tools/providers/openssl35/build.sh
 *   aegisq bench kat --provider-cmd tools/providers/openssl35/openssl35-kat
 *
 * It only calls OpenSSL's public EVP API, with the parameters OpenSSL 3.5
 * documents for deterministic testing (key generation from seeds, the ML-KEM
 * "ikme" encapsulation entropy, and the "deterministic" and "test-entropy"
 * signature parameters). It implements and composes no cryptography: the
 * only byte handling is hex, JSON, and joining the ACVP seed inputs into the
 * one seed parameter OpenSSL takes (d || z for ML-KEM, SK.seed || SK.prf ||
 * PK.seed for SLH-DSA). Operations OpenSSL 3.5 cannot run are answered
 * "unsupported" with the reason; see README.md next to this file.
 *
 * Inputs are published NIST ACVP test vectors only. The harness reads
 * nothing but stdin, writes nothing but stdout and stderr, and keeps no
 * state between requests.
 */

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>

#include <limits.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "the OpenSSL 3.5 KAT harness needs OpenSSL 3.5 or later headers"
#endif

/* The provider protocol version this harness speaks. */
#define PROTOCOL_VERSION 1
/* Longest request line accepted, in bytes, excluding the newline. AegisQ's
 * largest requests (SLH-DSA signatures, hex-encoded) are far below this. */
#define MAX_REQUEST_LINE ((size_t)16 << 20)
/* Most inputs one request may carry (the largest operation has six). */
#define MAX_INPUTS 16
/* Longest error or reason text written, in bytes. */
#define MAX_TEXT 400

/* ------------------------------------------------------------------------ */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------ */

struct bytes {
    unsigned char *p; /* never NULL once filled, even when len == 0 */
    size_t len;
};

static void bytes_free(struct bytes *b)
{
    OPENSSL_clear_free(b->p, b->len);
    b->p = NULL;
    b->len = 0;
}

static void *xmalloc(size_t n)
{
    void *p = malloc(n == 0 ? 1 : n);
    if (p == NULL) {
        fputs("openssl35-kat: out of memory\n", stderr);
        exit(1);
    }
    return p;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Decode hex (either case) into out; 0 on success, -1 if not hex. */
static int hex_decode(const char *s, size_t len, struct bytes *out)
{
    size_t i;

    if (len % 2 != 0)
        return -1;
    out->len = len / 2;
    out->p = xmalloc(out->len);
    for (i = 0; i < out->len; i++) {
        int hi = hex_value(s[2 * i]), lo = hex_value(s[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            bytes_free(out);
            return -1;
        }
        out->p[i] = (unsigned char)(hi << 4 | lo);
    }
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Responses                                                                 */
/* ------------------------------------------------------------------------ */

/* Write s as a JSON string. Bytes outside printable ASCII become '?' after
 * control characters are escaped, so the output is always valid JSON. */
static void put_json_string(const char *s, size_t len)
{
    size_t i;

    putchar('"');
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '"' || c == '\\') {
            putchar('\\');
            putchar(c);
        } else if (c < 0x20) {
            printf("\\u%04x", (unsigned)c);
        } else if (c >= 0x7f) {
            putchar('?');
        } else {
            putchar(c);
        }
    }
    putchar('"');
}

static void put_text(const char *s)
{
    size_t len = strlen(s);
    put_json_string(s, len > MAX_TEXT ? MAX_TEXT : len);
}

static void put_hex(const unsigned char *p, size_t len)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    putchar('"');
    for (i = 0; i < len; i++) {
        putchar(digits[p[i] >> 4]);
        putchar(digits[p[i] & 0xf]);
    }
    putchar('"');
}

static void end_response(void)
{
    putchar('\n');
    fflush(stdout);
}

enum output_kind { OUT_HEX, OUT_BOOL, OUT_TEXT };

struct output {
    const char *name;
    enum output_kind kind;
    const unsigned char *p; /* OUT_HEX */
    size_t len;             /* OUT_HEX */
    int flag;               /* OUT_BOOL */
    const char *text;       /* OUT_TEXT */
};

static void respond_ok(uint64_t id, const struct output *outs, size_t n)
{
    size_t i;

    printf("{\"id\":%llu,\"ok\":true,\"outputs\":{", (unsigned long long)id);
    for (i = 0; i < n; i++) {
        if (i > 0)
            putchar(',');
        put_text(outs[i].name);
        putchar(':');
        switch (outs[i].kind) {
        case OUT_HEX:
            put_hex(outs[i].p, outs[i].len);
            break;
        case OUT_BOOL:
            fputs(outs[i].flag ? "true" : "false", stdout);
            break;
        case OUT_TEXT:
            put_text(outs[i].text);
            break;
        }
    }
    fputs("}}", stdout);
    end_response();
}

static void respond_unsupported(uint64_t id, const char *reason)
{
    printf("{\"id\":%llu,\"unsupported\":true,\"reason\":", (unsigned long long)id);
    put_text(reason);
    putchar('}');
    end_response();
}

static void respond_error(uint64_t id, const char *fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;

static void respond_error(uint64_t id, const char *fmt, ...)
{
    char msg[MAX_TEXT + 1];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    printf("{\"id\":%llu,\"error\":", (unsigned long long)id);
    put_text(msg);
    putchar('}');
    end_response();
}

/* The reason string of OpenSSL's most recent error, or "" if none. */
static const char *openssl_reason(void)
{
    unsigned long e = ERR_peek_last_error();
    const char *r = e == 0 ? NULL : ERR_reason_error_string(e);
    return r == NULL ? "no detail" : r;
}

/* ------------------------------------------------------------------------ */
/* Requests: a strict parser for exactly the protocol's request shape         */
/* ------------------------------------------------------------------------ */

struct input {
    char *key;
    char *value;
    size_t value_len;
    int used;
};

struct request {
    int has_protocol, has_id, has_op, has_param, has_inputs;
    uint64_t protocol, id;
    char *op;
    char *param;
    struct input inputs[MAX_INPUTS];
    size_t n_inputs;
};

static void request_free(struct request *r)
{
    size_t i;

    free(r->op);
    free(r->param);
    for (i = 0; i < r->n_inputs; i++) {
        free(r->inputs[i].key);
        OPENSSL_clear_free(r->inputs[i].value, r->inputs[i].value_len + 1);
    }
    memset(r, 0, sizeof(*r));
}

struct parser {
    const char *s;
    size_t len, pos;
    const char *err;
};

static void skip_ws(struct parser *p)
{
    while (p->pos < p->len && (p->s[p->pos] == ' ' || p->s[p->pos] == '\t' || p->s[p->pos] == '\r' || p->s[p->pos] == '\n'))
        p->pos++;
}

static int expect(struct parser *p, char c)
{
    skip_ws(p);
    if (p->pos >= p->len || p->s[p->pos] != c) {
        p->err = "malformed request: unexpected character";
        return -1;
    }
    p->pos++;
    return 0;
}

static int peek(struct parser *p, char c)
{
    skip_ws(p);
    return p->pos < p->len && p->s[p->pos] == c;
}

/* A JSON string into a new NUL-terminated buffer. Escapes are decoded;
 * \u escapes must name a character from U+0001 to U+007F, which is all the
 * protocol's ASCII field names and values need. NUL and other raw control
 * characters are refused. */
static int parse_string(struct parser *p, char **out, size_t *out_len)
{
    size_t start, n = 0;
    char *buf;

    *out = NULL;
    if (expect(p, '"') != 0)
        return -1;
    start = p->pos;
    /* The decoded string is never longer than the encoded one. */
    while (p->pos < p->len && p->s[p->pos] != '"') {
        if (p->s[p->pos] == '\\')
            p->pos++;
        p->pos++;
    }
    if (p->pos >= p->len) {
        p->err = "malformed request: unterminated string";
        return -1;
    }
    buf = xmalloc(p->pos - start + 1);
    p->pos = start;
    while (p->s[p->pos] != '"') {
        unsigned char c = (unsigned char)p->s[p->pos++];
        if (c < 0x20) {
            p->err = "malformed request: control character in a string";
            goto bad;
        }
        if (c == '\\') {
            c = (unsigned char)p->s[p->pos++];
            switch (c) {
            case '"': case '\\': case '/': break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'u': {
                int i, v = 0;
                if (p->len - p->pos < 4) {
                    p->err = "malformed request: short \\u escape";
                    goto bad;
                }
                for (i = 0; i < 4; i++) {
                    int h = hex_value(p->s[p->pos++]);
                    if (h < 0) {
                        p->err = "malformed request: bad \\u escape";
                        goto bad;
                    }
                    v = v << 4 | h;
                }
                if (v == 0 || v > 0x7f) {
                    p->err = "malformed request: \\u escape outside U+0001..U+007F";
                    goto bad;
                }
                c = (unsigned char)v;
                break;
            }
            default:
                p->err = "malformed request: bad escape";
                goto bad;
            }
        }
        buf[n++] = (char)c;
    }
    p->pos++; /* closing quote */
    buf[n] = '\0';
    *out = buf;
    if (out_len != NULL)
        *out_len = n;
    return 0;
bad:
    free(buf);
    return -1;
}

/* A non-negative JSON integer that fits in 64 bits. */
static int parse_uint(struct parser *p, uint64_t *out)
{
    uint64_t v = 0;
    size_t start;

    skip_ws(p);
    start = p->pos;
    while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') {
        unsigned d = (unsigned)(p->s[p->pos] - '0');
        if (v > (UINT64_MAX - d) / 10) {
            p->err = "malformed request: number out of range";
            return -1;
        }
        v = v * 10 + d;
        p->pos++;
    }
    if (p->pos == start || (p->s[start] == '0' && p->pos - start > 1)) {
        p->err = "malformed request: expected a non-negative integer";
        return -1;
    }
    if (p->pos < p->len && (p->s[p->pos] == '.' || p->s[p->pos] == 'e' || p->s[p->pos] == 'E')) {
        p->err = "malformed request: expected an integer";
        return -1;
    }
    *out = v;
    return 0;
}

static int parse_inputs(struct parser *p, struct request *r)
{
    size_t i;

    if (expect(p, '{') != 0)
        return -1;
    if (peek(p, '}')) {
        p->pos++;
        return 0;
    }
    for (;;) {
        struct input *in;
        if (r->n_inputs == MAX_INPUTS) {
            p->err = "malformed request: too many inputs";
            return -1;
        }
        in = &r->inputs[r->n_inputs];
        if (parse_string(p, &in->key, NULL) != 0)
            return -1;
        r->n_inputs++; /* owned from here, freed by request_free */
        for (i = 0; i + 1 < r->n_inputs; i++) {
            if (strcmp(r->inputs[i].key, in->key) == 0) {
                p->err = "malformed request: duplicate input";
                return -1;
            }
        }
        if (expect(p, ':') != 0 || parse_string(p, &in->value, &in->value_len) != 0) {
            if (p->err != NULL && strstr(p->err, "unexpected character") != NULL)
                p->err = "malformed request: every input must be a string";
            return -1;
        }
        if (peek(p, ',')) {
            p->pos++;
            continue;
        }
        return expect(p, '}');
    }
}

static int parse_request(const char *line, size_t len, struct request *r, const char **err)
{
    struct parser p = { line, len, 0, NULL };
    char *key = NULL;
    int rc = -1;

    if (expect(&p, '{') != 0)
        goto out;
    if (peek(&p, '}')) {
        p.pos++;
    } else {
        for (;;) {
            int *seen;
            if (parse_string(&p, &key, NULL) != 0 || expect(&p, ':') != 0)
                goto out;
            if (strcmp(key, "protocol") == 0)
                seen = &r->has_protocol;
            else if (strcmp(key, "id") == 0)
                seen = &r->has_id;
            else if (strcmp(key, "op") == 0)
                seen = &r->has_op;
            else if (strcmp(key, "param") == 0)
                seen = &r->has_param;
            else if (strcmp(key, "inputs") == 0)
                seen = &r->has_inputs;
            else {
                p.err = "malformed request: unknown field";
                goto out;
            }
            if (*seen) {
                p.err = "malformed request: duplicate field";
                goto out;
            }
            *seen = 1;
            if (seen == &r->has_protocol) {
                if (parse_uint(&p, &r->protocol) != 0)
                    goto out;
            } else if (seen == &r->has_id) {
                if (parse_uint(&p, &r->id) != 0) {
                    r->has_id = 0;
                    goto out;
                }
            } else if (seen == &r->has_op) {
                if (parse_string(&p, &r->op, NULL) != 0)
                    goto out;
            } else if (seen == &r->has_param) {
                if (parse_string(&p, &r->param, NULL) != 0)
                    goto out;
            } else if (parse_inputs(&p, r) != 0) {
                goto out;
            }
            free(key);
            key = NULL;
            if (peek(&p, ',')) {
                p.pos++;
                continue;
            }
            if (expect(&p, '}') != 0)
                goto out;
            break;
        }
    }
    skip_ws(&p);
    if (p.pos != p.len) {
        p.err = "malformed request: trailing data after the request";
        goto out;
    }
    if (!r->has_protocol || !r->has_id || !r->has_op || !r->has_inputs) {
        p.err = "malformed request: protocol, id, op and inputs are required";
        goto out;
    }
    rc = 0;
out:
    free(key);
    *err = p.err != NULL ? p.err : "malformed request";
    return rc;
}

/* The value of input `name` as text, marking it used; NULL if absent. */
static const struct input *find_input(struct request *r, const char *name)
{
    size_t i;

    for (i = 0; i < r->n_inputs; i++) {
        if (strcmp(r->inputs[i].key, name) == 0) {
            r->inputs[i].used = 1;
            return &r->inputs[i];
        }
    }
    return NULL;
}

/* Decode the required hex input `name`. On failure, answers with an error
 * and returns -1. */
static int need_hex(struct request *r, const char *name, struct bytes *out)
{
    const struct input *in = find_input(r, name);

    if (in == NULL) {
        respond_error(r->id, "missing input \"%s\"", name);
        return -1;
    }
    if (hex_decode(in->value, in->value_len, out) != 0) {
        respond_error(r->id, "input \"%s\" is not hex", name);
        return -1;
    }
    return 0;
}

/* Like need_hex, but absent is fine: then out->p stays NULL. */
static int opt_hex(struct request *r, const char *name, struct bytes *out)
{
    const struct input *in = find_input(r, name);

    out->p = NULL;
    out->len = 0;
    if (in == NULL)
        return 0;
    if (hex_decode(in->value, in->value_len, out) != 0) {
        respond_error(r->id, "input \"%s\" is not hex", name);
        return -1;
    }
    return 0;
}

static int need_len(struct request *r, const char *name, const struct bytes *b, size_t want)
{
    if (b->len != want) {
        respond_error(r->id, "input \"%s\" must be %zu bytes, got %zu", name, want, b->len);
        return -1;
    }
    return 0;
}

/* Every input must have been read by the operation: an input the harness
 * does not know means AegisQ and the harness disagree, which is an error
 * rather than a silently ignored value. */
static int all_inputs_used(struct request *r)
{
    size_t i;

    for (i = 0; i < r->n_inputs; i++) {
        if (!r->inputs[i].used) {
            respond_error(r->id, "unexpected input \"%s\" for %s", r->inputs[i].key, r->op);
            return -1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Parameter sets                                                            */
/* ------------------------------------------------------------------------ */

static const char *const kem_params[] = { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" };
static const char *const dsa_params[] = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };

struct slh_param {
    const char *name;
    size_t n; /* security parameter n, bytes (FIPS 205 Table 2) */
};

static const struct slh_param slh_params[] = {
    { "SLH-DSA-SHA2-128s", 16 },  { "SLH-DSA-SHA2-128f", 16 },  { "SLH-DSA-SHA2-192s", 24 },
    { "SLH-DSA-SHA2-192f", 24 },  { "SLH-DSA-SHA2-256s", 32 },  { "SLH-DSA-SHA2-256f", 32 },
    { "SLH-DSA-SHAKE-128s", 16 }, { "SLH-DSA-SHAKE-128f", 16 }, { "SLH-DSA-SHAKE-192s", 24 },
    { "SLH-DSA-SHAKE-192f", 24 }, { "SLH-DSA-SHAKE-256s", 32 }, { "SLH-DSA-SHAKE-256f", 32 },
};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static int known(const char *const *names, size_t n, const char *param)
{
    size_t i;

    for (i = 0; param != NULL && i < n; i++)
        if (strcmp(names[i], param) == 0)
            return 1;
    return 0;
}

static const struct slh_param *slh_lookup(const char *param)
{
    size_t i;

    for (i = 0; param != NULL && i < COUNT(slh_params); i++)
        if (strcmp(slh_params[i].name, param) == 0)
            return &slh_params[i];
    return NULL;
}

/* OpenSSL's algorithm names are the ACVP parameter set names. */

static const char *const no_hash_ml_dsa =
    "OpenSSL 3.5 does not implement HashML-DSA (pre-hash ML-DSA): its ML-DSA signature has no pre-hash or digest parameter";
static const char *const no_hash_slh_dsa =
    "OpenSSL 3.5 does not implement HashSLH-DSA (pre-hash SLH-DSA): its SLH-DSA signature has no pre-hash or digest parameter";

/* ------------------------------------------------------------------------ */
/* Keys                                                                      */
/* ------------------------------------------------------------------------ */

/* Read the octet-string key parameter `name` of pkey into out. */
static int get_octets(const EVP_PKEY *pkey, const char *name, struct bytes *out)
{
    size_t len = 0;

    if (EVP_PKEY_get_octet_string_param(pkey, name, NULL, 0, &len) != 1)
        return -1;
    out->p = xmalloc(len);
    out->len = len;
    if (EVP_PKEY_get_octet_string_param(pkey, name, out->p, out->len, &out->len) != 1) {
        bytes_free(out);
        return -1;
    }
    return 0;
}

/* Generate a key of algorithm alg from the seed parameter seed_name. */
static EVP_PKEY *keygen_from_seed(const char *alg, const char *seed_name, const struct bytes *seed)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_octet_string(seed_name, seed->p, seed->len);
    params[1] = OSSL_PARAM_construct_end();
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_CTX_set_params(ctx, params) != 1 ||
        EVP_PKEY_generate(ctx, &pkey) != 1) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* Answer a key generation with the public and private key encodings. */
static void respond_keypair(struct request *r, EVP_PKEY *pkey, const char *pub_name, const char *priv_name)
{
    struct bytes pub = { 0 }, priv = { 0 };

    if (pkey == NULL) {
        respond_error(r->id, "%s key generation from the seed failed (OpenSSL: %s)", r->param, openssl_reason());
    } else if (get_octets(pkey, OSSL_PKEY_PARAM_PUB_KEY, &pub) != 0 || get_octets(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &priv) != 0) {
        respond_error(r->id, "could not read the generated %s key (OpenSSL: %s)", r->param, openssl_reason());
    } else {
        struct output outs[2] = {
            { pub_name, OUT_HEX, pub.p, pub.len, 0, NULL },
            { priv_name, OUT_HEX, priv.p, priv.len, 0, NULL },
        };
        respond_ok(r->id, outs, 2);
    }
    bytes_free(&pub);
    bytes_free(&priv);
}

/* Is the algorithm available at all? Checked before a failed key import is
 * reported as a rejected key, so a missing algorithm can never pass a test
 * that expects rejection. */
static int algorithm_available(struct request *r)
{
    EVP_KEYMGMT *km = EVP_KEYMGMT_fetch(NULL, r->param, NULL);

    if (km == NULL) {
        respond_error(r->id, "OpenSSL has no %s key management (OpenSSL: %s)", r->param, openssl_reason());
        return 0;
    }
    EVP_KEYMGMT_free(km);
    return 1;
}

/* ------------------------------------------------------------------------ */
/* ML-KEM (FIPS 203)                                                         */
/* ------------------------------------------------------------------------ */

static void ml_kem_keygen(struct request *r)
{
    struct bytes d = { 0 }, z = { 0 }, seed = { 0 };
    EVP_PKEY *pkey;

    if (need_hex(r, "d", &d) != 0 || need_hex(r, "z", &z) != 0 || all_inputs_used(r) != 0 ||
        need_len(r, "d", &d, 32) != 0 || need_len(r, "z", &z, 32) != 0)
        goto out;
    /* OpenSSL's ML-KEM seed parameter is the 64-byte d || z. */
    seed.len = 64;
    seed.p = xmalloc(seed.len);
    memcpy(seed.p, d.p, 32);
    memcpy(seed.p + 32, z.p, 32);
    pkey = keygen_from_seed(r->param, OSSL_PKEY_PARAM_ML_KEM_SEED, &seed);
    respond_keypair(r, pkey, "ek", "dk");
    EVP_PKEY_free(pkey);
out:
    bytes_free(&d);
    bytes_free(&z);
    bytes_free(&seed);
}

static void ml_kem_encaps(struct request *r)
{
    struct bytes ek = { 0 }, m = { 0 }, c = { 0 }, k = { 0 };
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM params[2];

    if (need_hex(r, "ek", &ek) != 0 || need_hex(r, "m", &m) != 0 || all_inputs_used(r) != 0 ||
        need_len(r, "m", &m, 32) != 0 || !algorithm_available(r))
        goto out;
    pkey = EVP_PKEY_new_raw_public_key_ex(NULL, r->param, NULL, ek.p, ek.len);
    if (pkey == NULL) {
        respond_error(r->id, "OpenSSL rejected the encapsulation key (OpenSSL: %s)", openssl_reason());
        goto out;
    }
    /* "ikme": the encapsulation randomness m, for deterministic testing. */
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, m.p, m.len);
    params[1] = OSSL_PARAM_construct_end();
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (ctx == NULL || EVP_PKEY_encapsulate_init(ctx, params) != 1 ||
        EVP_PKEY_encapsulate(ctx, NULL, &c.len, NULL, &k.len) != 1) {
        respond_error(r->id, "ML-KEM encapsulation failed (OpenSSL: %s)", openssl_reason());
        goto out;
    }
    c.p = xmalloc(c.len);
    k.p = xmalloc(k.len);
    if (EVP_PKEY_encapsulate(ctx, c.p, &c.len, k.p, &k.len) != 1) {
        respond_error(r->id, "ML-KEM encapsulation failed (OpenSSL: %s)", openssl_reason());
        goto out;
    } else {
        struct output outs[2] = {
            { "c", OUT_HEX, c.p, c.len, 0, NULL },
            { "k", OUT_HEX, k.p, k.len, 0, NULL },
        };
        respond_ok(r->id, outs, 2);
    }
out:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    bytes_free(&ek);
    bytes_free(&m);
    bytes_free(&c);
    bytes_free(&k);
}

static void ml_kem_decaps(struct request *r)
{
    struct bytes dk = { 0 }, c = { 0 }, k = { 0 };
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;

    if (need_hex(r, "dk", &dk) != 0 || need_hex(r, "c", &c) != 0 || all_inputs_used(r) != 0 || !algorithm_available(r))
        goto out;
    pkey = EVP_PKEY_new_raw_private_key_ex(NULL, r->param, NULL, dk.p, dk.len);
    if (pkey == NULL) {
        respond_error(r->id, "OpenSSL rejected the decapsulation key (OpenSSL: %s)", openssl_reason());
        goto out;
    }
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (ctx == NULL || EVP_PKEY_decapsulate_init(ctx, NULL) != 1 || EVP_PKEY_decapsulate(ctx, NULL, &k.len, c.p, c.len) != 1) {
        respond_error(r->id, "ML-KEM decapsulation failed (OpenSSL: %s)", openssl_reason());
        goto out;
    }
    k.p = xmalloc(k.len);
    if (EVP_PKEY_decapsulate(ctx, k.p, &k.len, c.p, c.len) != 1) {
        respond_error(r->id, "ML-KEM decapsulation failed (OpenSSL: %s)", openssl_reason());
    } else {
        struct output out = { "k", OUT_HEX, k.p, k.len, 0, NULL };
        respond_ok(r->id, &out, 1);
    }
out:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    bytes_free(&dk);
    bytes_free(&c);
    bytes_free(&k);
}

/* FIPS 203 §7.2 / §7.3 key checks: does OpenSSL import the key? Its import
 * runs the modulus check on ek and the H(ek) check on dk. */
static void ml_kem_check(struct request *r, int private_key)
{
    const char *name = private_key ? "dk" : "ek";
    struct bytes key = { 0 };
    EVP_PKEY *pkey = NULL;

    if (need_hex(r, name, &key) != 0 || all_inputs_used(r) != 0 || !algorithm_available(r))
        goto out;
    pkey = private_key ? EVP_PKEY_new_raw_private_key_ex(NULL, r->param, NULL, key.p, key.len)
                       : EVP_PKEY_new_raw_public_key_ex(NULL, r->param, NULL, key.p, key.len);
    {
        struct output out = { "accepted", OUT_BOOL, NULL, 0, pkey != NULL, NULL };
        respond_ok(r->id, &out, 1);
    }
out:
    EVP_PKEY_free(pkey);
    bytes_free(&key);
}

/* ------------------------------------------------------------------------ */
/* ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) signatures                       */
/* ------------------------------------------------------------------------ */

enum sig_interface { IF_EXTERNAL, IF_INTERNAL, IF_EXTERNAL_MU };

/* The inputs shared by sign and verify. */
struct sig_request {
    struct bytes key, message, context, signature, entropy;
    enum sig_interface interface;
    int has_pre_hash;
};

static void sig_request_free(struct sig_request *s)
{
    bytes_free(&s->key);
    bytes_free(&s->message);
    bytes_free(&s->context);
    bytes_free(&s->signature);
    bytes_free(&s->entropy);
}

/* Read the inputs of a sign (signing != 0) or verify request. entropy_name
 * is "rnd" (ML-DSA) or "addrnd" (SLH-DSA). Answers and returns -1 on error. */
static int read_sig_request(struct request *r, int signing, int ml_dsa, struct sig_request *s)
{
    const struct input *iface, *pre_hash;

    if (need_hex(r, signing ? "sk" : "pk", &s->key) != 0 || need_hex(r, "message", &s->message) != 0 ||
        need_hex(r, "context", &s->context) != 0)
        return -1;
    if (signing ? opt_hex(r, ml_dsa ? "rnd" : "addrnd", &s->entropy) != 0 : need_hex(r, "signature", &s->signature) != 0)
        return -1;
    pre_hash = find_input(r, "pre_hash");
    s->has_pre_hash = pre_hash != NULL;
    iface = find_input(r, "interface");
    if (iface == NULL) {
        respond_error(r->id, "missing input \"interface\"");
        return -1;
    }
    if (strcmp(iface->value, "external") == 0) {
        s->interface = IF_EXTERNAL;
    } else if (strcmp(iface->value, "internal") == 0) {
        s->interface = IF_INTERNAL;
    } else if (ml_dsa && strcmp(iface->value, "external_mu") == 0) {
        s->interface = IF_EXTERNAL_MU;
    } else {
        respond_error(r->id, "unknown interface for %s", r->op);
        return -1;
    }
    if (all_inputs_used(r) != 0)
        return -1;
    if (s->interface != IF_EXTERNAL && s->context.len != 0) {
        respond_error(r->id, "a context string is only defined for the external interface");
        return -1;
    }
    if (s->interface != IF_EXTERNAL && s->has_pre_hash) {
        respond_error(r->id, "pre_hash is only defined for the external interface");
        return -1;
    }
    return 0;
}

/* The operation parameters for a sign or verify context: how the message
 * reaches the algorithm, the context string, and (signing) where the
 * per-signature randomness comes from. */
static void sig_params(OSSL_PARAM *params, struct sig_request *s, int signing, int *one, int *zero)
{
    size_t n = 0;

    switch (s->interface) {
    case IF_EXTERNAL:
        /* message-encoding 1 (the default): pure ML-DSA / SLH-DSA, M' is
         * formed by OpenSSL from the context string and the message. */
        params[n++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, one);
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, s->context.p, s->context.len);
        break;
    case IF_INTERNAL:
        /* message-encoding 0: the message is M' (the _internal functions). */
        params[n++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING, zero);
        break;
    case IF_EXTERNAL_MU:
        /* "mu": the message is μ itself (ML-DSA only). */
        params[n++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU, one);
        break;
    }
    if (signing) {
        if (s->entropy.p == NULL)
            params[n++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, one);
        else
            params[n++] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY, s->entropy.p, s->entropy.len);
    }
    params[n] = OSSL_PARAM_construct_end();
}

static void sign(struct request *r, int ml_dsa)
{
    struct sig_request s = { 0 };
    struct bytes sig = { 0 };
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_SIGNATURE *alg = NULL;
    OSSL_PARAM params[5];
    int one = 1, zero = 0;

    if (read_sig_request(r, 1, ml_dsa, &s) != 0)
        goto out;
    if (s.has_pre_hash) {
        respond_unsupported(r->id, ml_dsa ? no_hash_ml_dsa : no_hash_slh_dsa);
        goto out;
    }
    if (!algorithm_available(r))
        goto out;
    pkey = EVP_PKEY_new_raw_private_key_ex(NULL, r->param, NULL, s.key.p, s.key.len);
    if (pkey == NULL) {
        respond_error(r->id, "OpenSSL rejected the secret key (OpenSSL: %s)", openssl_reason());
        goto out;
    }
    alg = EVP_SIGNATURE_fetch(NULL, r->param, NULL);
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    sig_params(params, &s, 1, &one, &zero);
    if (alg == NULL || ctx == NULL || EVP_PKEY_sign_message_init(ctx, alg, params) != 1 ||
        EVP_PKEY_sign(ctx, NULL, &sig.len, s.message.p, s.message.len) != 1) {
        respond_error(r->id, "%s signing failed (OpenSSL: %s)", r->param, openssl_reason());
        goto out;
    }
    sig.p = xmalloc(sig.len);
    if (EVP_PKEY_sign(ctx, sig.p, &sig.len, s.message.p, s.message.len) != 1) {
        respond_error(r->id, "%s signing failed (OpenSSL: %s)", r->param, openssl_reason());
    } else {
        struct output out = { "signature", OUT_HEX, sig.p, sig.len, 0, NULL };
        respond_ok(r->id, &out, 1);
    }
out:
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_free(pkey);
    sig_request_free(&s);
    bytes_free(&sig);
}

static void verify(struct request *r, int ml_dsa)
{
    struct sig_request s = { 0 };
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_SIGNATURE *alg = NULL;
    OSSL_PARAM params[5];
    int one = 1, zero = 0, valid = 0;

    if (read_sig_request(r, 0, ml_dsa, &s) != 0)
        goto out;
    if (s.has_pre_hash) {
        respond_unsupported(r->id, ml_dsa ? no_hash_ml_dsa : no_hash_slh_dsa);
        goto out;
    }
    if (!algorithm_available(r))
        goto out;
    alg = EVP_SIGNATURE_fetch(NULL, r->param, NULL);
    if (alg == NULL) {
        respond_error(r->id, "OpenSSL has no %s signature (OpenSSL: %s)", r->param, openssl_reason());
        goto out;
    }
    pkey = EVP_PKEY_new_raw_public_key_ex(NULL, r->param, NULL, s.key.p, s.key.len);
    if (pkey == NULL) {
        /* A public key OpenSSL will not import verifies nothing. */
        valid = 0;
    } else {
        ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
        sig_params(params, &s, 0, &one, &zero);
        if (ctx == NULL || EVP_PKEY_verify_message_init(ctx, alg, params) != 1) {
            respond_error(r->id, "%s verification could not start (OpenSSL: %s)", r->param, openssl_reason());
            goto out;
        }
        valid = EVP_PKEY_verify(ctx, s.signature.p, s.signature.len, s.message.p, s.message.len) == 1;
    }
    {
        struct output out = { "valid", OUT_BOOL, NULL, 0, valid, NULL };
        respond_ok(r->id, &out, 1);
    }
out:
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_free(pkey);
    sig_request_free(&s);
}

static void ml_dsa_keygen(struct request *r)
{
    struct bytes seed = { 0 };
    EVP_PKEY *pkey;

    if (need_hex(r, "seed", &seed) != 0 || all_inputs_used(r) != 0 || need_len(r, "seed", &seed, 32) != 0)
        goto out;
    pkey = keygen_from_seed(r->param, OSSL_PKEY_PARAM_ML_DSA_SEED, &seed);
    respond_keypair(r, pkey, "pk", "sk");
    EVP_PKEY_free(pkey);
out:
    bytes_free(&seed);
}

static void slh_dsa_keygen(struct request *r, size_t n)
{
    struct bytes sk_seed = { 0 }, sk_prf = { 0 }, pk_seed = { 0 }, seed = { 0 };
    EVP_PKEY *pkey;

    if (need_hex(r, "sk_seed", &sk_seed) != 0 || need_hex(r, "sk_prf", &sk_prf) != 0 || need_hex(r, "pk_seed", &pk_seed) != 0 ||
        all_inputs_used(r) != 0 || need_len(r, "sk_seed", &sk_seed, n) != 0 || need_len(r, "sk_prf", &sk_prf, n) != 0 ||
        need_len(r, "pk_seed", &pk_seed, n) != 0)
        goto out;
    /* OpenSSL's SLH-DSA seed parameter is SK.seed || SK.prf || PK.seed. */
    seed.len = 3 * n;
    seed.p = xmalloc(seed.len);
    memcpy(seed.p, sk_seed.p, n);
    memcpy(seed.p + n, sk_prf.p, n);
    memcpy(seed.p + 2 * n, pk_seed.p, n);
    pkey = keygen_from_seed(r->param, OSSL_PKEY_PARAM_SLH_DSA_SEED, &seed);
    respond_keypair(r, pkey, "pk", "sk");
    EVP_PKEY_free(pkey);
out:
    bytes_free(&sk_seed);
    bytes_free(&sk_prf);
    bytes_free(&pk_seed);
    bytes_free(&seed);
}

/* ------------------------------------------------------------------------ */
/* Dispatch                                                                  */
/* ------------------------------------------------------------------------ */

static void unknown_param(struct request *r)
{
    char reason[MAX_TEXT + 1];

    snprintf(reason, sizeof(reason), "parameter set \"%.100s\" is not known to this harness", r->param == NULL ? "" : r->param);
    respond_unsupported(r->id, reason);
}

static void answer(struct request *r)
{
    const char *op = r->op;
    const struct slh_param *slh;

    if (r->protocol != PROTOCOL_VERSION) {
        respond_error(r->id, "unsupported protocol version %llu (this harness speaks %d)", (unsigned long long)r->protocol,
                      PROTOCOL_VERSION);
        return;
    }
    if (strcmp(op, "hello") == 0) {
        char about[MAX_TEXT + 1];
        struct output outs[2] = {
            { "name", OUT_TEXT, NULL, 0, 0, "openssl35" },
            { "about", OUT_TEXT, NULL, 0, 0, about },
        };
        if (all_inputs_used(r) != 0)
            return;
        snprintf(about, sizeof(about), "%s libcrypto, EVP API (tools/providers/openssl35)", OpenSSL_version(OPENSSL_VERSION));
        respond_ok(r->id, outs, 2);
        return;
    }
    if (strncmp(op, "ml_kem_", 7) == 0) {
        if (strcmp(op, "ml_kem_keygen_ek") == 0) {
            respond_unsupported(r->id, "not needed: ml_kem_keygen returns the expanded dk");
            return;
        }
        if (strcmp(op, "ml_kem_keygen") != 0 && strcmp(op, "ml_kem_encaps") != 0 && strcmp(op, "ml_kem_decaps") != 0 &&
            strcmp(op, "ml_kem_check_ek") != 0 && strcmp(op, "ml_kem_check_dk") != 0)
            goto unknown_op;
        if (!known(kem_params, COUNT(kem_params), r->param)) {
            unknown_param(r);
            return;
        }
        if (strcmp(op, "ml_kem_keygen") == 0)
            ml_kem_keygen(r);
        else if (strcmp(op, "ml_kem_encaps") == 0)
            ml_kem_encaps(r);
        else if (strcmp(op, "ml_kem_decaps") == 0)
            ml_kem_decaps(r);
        else
            ml_kem_check(r, strcmp(op, "ml_kem_check_dk") == 0);
        return;
    }
    if (strncmp(op, "ml_dsa_", 7) == 0) {
        if (strcmp(op, "ml_dsa_keygen") != 0 && strcmp(op, "ml_dsa_sign") != 0 && strcmp(op, "ml_dsa_verify") != 0)
            goto unknown_op;
        if (!known(dsa_params, COUNT(dsa_params), r->param)) {
            unknown_param(r);
            return;
        }
        if (strcmp(op, "ml_dsa_keygen") == 0)
            ml_dsa_keygen(r);
        else if (strcmp(op, "ml_dsa_sign") == 0)
            sign(r, 1);
        else
            verify(r, 1);
        return;
    }
    if (strncmp(op, "slh_dsa_", 8) == 0) {
        if (strcmp(op, "slh_dsa_keygen") != 0 && strcmp(op, "slh_dsa_sign") != 0 && strcmp(op, "slh_dsa_verify") != 0)
            goto unknown_op;
        slh = slh_lookup(r->param);
        if (slh == NULL) {
            unknown_param(r);
            return;
        }
        if (strcmp(op, "slh_dsa_keygen") == 0)
            slh_dsa_keygen(r, slh->n);
        else if (strcmp(op, "slh_dsa_sign") == 0)
            sign(r, 0);
        else
            verify(r, 0);
        return;
    }
unknown_op: {
    char reason[MAX_TEXT + 1];
    snprintf(reason, sizeof(reason), "operation \"%.100s\" is not known to this harness", op);
    respond_unsupported(r->id, reason);
}
}

/* ------------------------------------------------------------------------ */
/* The request loop                                                          */
/* ------------------------------------------------------------------------ */

enum line_status { LINE_OK, LINE_EOF, LINE_TOO_LONG };

/* Read one line (without its newline) into *buf, growing it as needed up to
 * MAX_REQUEST_LINE bytes. A longer line is read to its end and discarded. */
static enum line_status read_line(char **buf, size_t *cap, size_t *len)
{
    int c;
    int too_long = 0;

    *len = 0;
    while ((c = getchar()) != EOF && c != '\n') {
        if (too_long)
            continue;
        if (*len == MAX_REQUEST_LINE) {
            too_long = 1;
            continue;
        }
        if (*len == *cap) {
            size_t ncap = *cap == 0 ? 4096 : *cap * 2;
            char *nbuf;
            if (ncap > MAX_REQUEST_LINE)
                ncap = MAX_REQUEST_LINE;
            nbuf = realloc(*buf, ncap);
            if (nbuf == NULL) {
                fputs("openssl35-kat: out of memory\n", stderr);
                exit(1);
            }
            *buf = nbuf;
            *cap = ncap;
        }
        (*buf)[(*len)++] = (char)c;
    }
    if (too_long)
        return LINE_TOO_LONG;
    if (c == EOF && *len == 0)
        return LINE_EOF;
    /* A last line without a newline is still a request. */
    if (*len > 0 && (*buf)[*len - 1] == '\r')
        (*len)--;
    return LINE_OK;
}

int main(int argc, char **argv)
{
    char *line = NULL;
    size_t cap = 0, len = 0;
    enum line_status st;

    (void)argv;
    if (argc > 1) {
        fputs("usage: openssl35-kat (speaks the AegisQ provider protocol on stdin and stdout; see docs/PROVIDER_PROTOCOL.md)\n",
              stderr);
        return 2;
    }
    /* The headers are 3.5 or later (checked at compile time); so must be
     * the libcrypto actually loaded. */
    if (OPENSSL_version_major() != 3 || OPENSSL_version_minor() < 5) {
        fprintf(stderr, "openssl35-kat: needs libcrypto 3.5 or later, loaded %s\n", OpenSSL_version(OPENSSL_VERSION));
        return 1;
    }

    while ((st = read_line(&line, &cap, &len)) != LINE_EOF) {
        struct request r;
        const char *err;

        memset(&r, 0, sizeof(r));
        if (st == LINE_TOO_LONG) {
            respond_error(0, "malformed request: line longer than 16 MiB");
            continue;
        }
        if (parse_request(line, len, &r, &err) != 0) {
            /* The id is echoed when it was read; otherwise 0, which AegisQ
             * treats as a response to the wrong request: a failure. */
            respond_error(r.has_id ? r.id : 0, "%s", err);
        } else {
            answer(&r);
        }
        request_free(&r);
        ERR_clear_error();
        if (ferror(stdout)) {
            fputs("openssl35-kat: cannot write to stdout\n", stderr);
            free(line);
            return 1;
        }
    }
    free(line);
    return ferror(stdin) ? 1 : 0;
}
