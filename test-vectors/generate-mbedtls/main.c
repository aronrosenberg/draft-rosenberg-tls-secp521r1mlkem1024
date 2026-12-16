/*
 * generate-mbedtls: SecP521r1MLKEM1024 test vector generator and checker
 * written against Mbed TLS 4 / TF-PSA-Crypto, using only the PSA Crypto API.
 *
 * It mirrors test-vectors/generate/main.go (the reference Go generator) step
 * for step, so that its output can be compared byte for byte with the
 * committed test-vectors.json and secp521r1mlkem1024.md.
 *
 * TF-PSA-Crypto 1.3.0 (Mbed TLS 4.3.0) has no ML-KEM. This program therefore
 * computes everything else with Mbed TLS and takes the three ML-KEM-1024
 * outputs (encapsulation key, ciphertext, shared secret) as given from a JSON
 * file. What Mbed TLS recomputes:
 *
 *   - every SHAKE256-derived input (psa_xof_*), including the ML-KEM seed and
 *     encapsulation randomness, the P-521 scalar rejection sampling and the
 *     server-scalar search;
 *   - P-521 private-key import and range check, public keys
 *     (psa_import_key, psa_export_public_key);
 *   - ECDH in both directions (psa_raw_key_agreement);
 *   - the shared-secret concatenation and the TLS 1.3 key schedule up to the
 *     Handshake Secret (psa_hash_compute, PSA HKDF-Extract / HKDF-Expand),
 *     with both the TLS 1.3 ("tls13 ") and the DTLS 1.3 ("dtls13") label
 *     prefix;
 *   - rejection of the ECDHE negative vectors by PSA point validation.
 *
 * What is NOT done by Mbed TLS: ML-KEM-1024 key generation, encapsulation and
 * decapsulation. The FIPS 203 Section 7.2 modulus check on the encapsulation
 * key is done by a few lines of arithmetic in this file (mlkem_modulus_ok),
 * not by Mbed TLS, and is labelled as such in the output.
 *
 * Usage:
 *   generate-mbedtls generate -mlkem-from FILE [-json OUT] [-md OUT] [-q]
 *   generate-mbedtls check [-q] [FILE]
 *
 * References: RFC 9846 is TLS 1.3 (rfc8446bis); RFC 10024 is the hybrid
 * ECDHE-MLKEM design this draft follows; FIPS 203 is ML-KEM.
 */

#include <psa/crypto.h>
#include <mbedtls/platform_util.h> /* mbedtls_platform_zeroize */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Constants (draft Section 4, "Negotiated Groups"; RFC 10024 Section 4) */

#define GROUP_NAME "SecP521r1MLKEM1024"
#define CODEPOINT "TBD" /* Not yet assigned by IANA. */
#define P521_BITS 521
#define FIELD_LEN 66                       /* ceil(521 / 8) */
#define ECDHE_LEN (1 + 2 * FIELD_LEN)      /* 0x04 || X || Y = 133 */
#define ECDHE_SS_LEN FIELD_LEN             /* X coordinate, fixed length */
#define MLKEM_SEED_LEN 64                  /* FIPS 203: d || z */
#define MLKEM_M_LEN 32                     /* FIPS 203: encapsulation m */
#define MLKEM_EK_LEN 1568                  /* ML-KEM-1024 ek */
#define MLKEM_CT_LEN 1568                  /* ML-KEM-1024 ciphertext */
#define MLKEM_SS_LEN 32                    /* ML-KEM shared secret */
#define MLKEM_K 4                          /* ML-KEM-1024 module rank */
#define MLKEM_Q 3329
#define CLIENT_LEN (ECDHE_LEN + MLKEM_EK_LEN) /* 1701 */
#define SERVER_LEN (ECDHE_LEN + MLKEM_CT_LEN) /* 1701 */
#define SECRET_LEN (ECDHE_SS_LEN + MLKEM_SS_LEN) /* 98 */
#define SHA384_LEN 48
#define HEX_PER_LINE 64

#define NOTE "IANA has not yet assigned a code point. " \
    "Inputs are derived with SHAKE256 from fixed labels; see test-vectors/generate."

/* Order n of the P-521 base point, big-endian, 66 octets (SP 800-186). */
static const uint8_t P521_N[FIELD_LEN] = {
    0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfa, 0x51, 0x86,
    0x87, 0x83, 0xbf, 0x2f, 0x96, 0x6b, 0x7f, 0xcc, 0x01, 0x48, 0xf7, 0x09,
    0xa5, 0xd0, 0x3b, 0xb5, 0xc9, 0xb8, 0x89, 0x9c, 0x47, 0xae, 0xbb, 0x6f,
    0xb7, 0x1e, 0x91, 0x38, 0x64, 0x09,
};

/*
 * X + p for a 66-octet big-endian X, with p = 2^521 - 1 = 0x01 || 0xff^65,
 * the P-521 field prime. Returns 0 on success, or -1 if the sum does not fit
 * in 66 octets (it always does for X < p, since p < 2^521 leaves 7 spare
 * bits). This program's own byte-wise addition; PSA has no big-number API.
 */
static int p521_x_plus_p(const uint8_t x[FIELD_LEN], uint8_t out[FIELD_LEN])
{
    unsigned carry = 0;
    for (int i = FIELD_LEN - 1; i >= 0; i--) {
        unsigned pb = (i == 0) ? 0x01 : 0xff;
        unsigned s = x[i] + pb + carry;
        out[i] = (uint8_t) s;
        carry = s >> 8;
    }
    return carry == 0 ? 0 : -1;
}

/* ---- Small utilities ---------------------------------------------------- */

typedef struct {
    uint8_t *p;
    size_t n;
} bytes;

static int g_verbose = 1;

static void errf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    fputs("FAIL ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
}

static void *xmalloc(size_t n)
{
    void *p = malloc(n == 0 ? 1 : n);
    if (p == NULL) {
        fputs("out of memory\n", stderr);
        exit(2);
    }
    return p;
}

static void *xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n == 0 ? 1 : n);
    if (q == NULL) {
        fputs("out of memory\n", stderr);
        exit(2);
    }
    return q;
}

static char *xstrdup(const char *s)
{
    size_t n = strlen(s);
    char *d = xmalloc(n + 1);
    memcpy(d, s, n + 1);
    return d;
}

static bytes bytes_copy(const uint8_t *p, size_t n)
{
    bytes b;
    b.p = xmalloc(n);
    if (n > 0) {
        memcpy(b.p, p, n);
    }
    b.n = n;
    return b;
}

static bytes bytes_concat(const bytes a, const bytes b)
{
    bytes c;
    c.n = a.n + b.n;
    c.p = xmalloc(c.n);
    memcpy(c.p, a.p, a.n);
    memcpy(c.p + a.n, b.p, b.n);
    return c;
}

static void bytes_free(bytes *b)
{
    free(b->p);
    b->p = NULL;
    b->n = 0;
}

static int bytes_eq(const bytes a, const uint8_t *p, size_t n)
{
    return a.n == n && (n == 0 || memcmp(a.p, p, n) == 0);
}

static int hex_decode(const char *s, size_t len, bytes *out)
{
    if (len % 2 != 0) {
        return -1;
    }
    out->n = len / 2;
    out->p = xmalloc(out->n);
    for (size_t i = 0; i < out->n; i++) {
        int v = 0;
        for (int j = 0; j < 2; j++) {
            char c = s[2 * i + j];
            v <<= 4;
            if (c >= '0' && c <= '9') {
                v |= c - '0';
            } else if (c >= 'a' && c <= 'f') {
                v |= c - 'a' + 10;
            } else if (c >= 'A' && c <= 'F') {
                v |= c - 'A' + 10;
            } else {
                bytes_free(out);
                return -1;
            }
        }
        out->p[i] = (uint8_t) v;
    }
    return 0;
}

static const char *psa_status_name(psa_status_t st)
{
    switch (st) {
        case PSA_SUCCESS: return "PSA_SUCCESS";
        case PSA_ERROR_GENERIC_ERROR: return "PSA_ERROR_GENERIC_ERROR";
        case PSA_ERROR_NOT_SUPPORTED: return "PSA_ERROR_NOT_SUPPORTED";
        case PSA_ERROR_NOT_PERMITTED: return "PSA_ERROR_NOT_PERMITTED";
        case PSA_ERROR_BUFFER_TOO_SMALL: return "PSA_ERROR_BUFFER_TOO_SMALL";
        case PSA_ERROR_INVALID_ARGUMENT: return "PSA_ERROR_INVALID_ARGUMENT";
        case PSA_ERROR_INSUFFICIENT_MEMORY: return "PSA_ERROR_INSUFFICIENT_MEMORY";
        case PSA_ERROR_BAD_STATE: return "PSA_ERROR_BAD_STATE";
        case PSA_ERROR_INVALID_HANDLE: return "PSA_ERROR_INVALID_HANDLE";
        case PSA_ERROR_CORRUPTION_DETECTED: return "PSA_ERROR_CORRUPTION_DETECTED";
        default: return "PSA_ERROR_(other)";
    }
}

/* Run a PSA call; on failure report it and jump to the local "out" label. */
#define PSA_TRY(call)                                                   \
    do {                                                                \
        psa_status_t st_ = (call);                                      \
        if (st_ != PSA_SUCCESS) {                                       \
            errf("%s: %s (%d)", #call, psa_status_name(st_), (int) st_); \
            goto out;                                                   \
        }                                                               \
    } while (0)

/* ---- SHAKE256 input derivation (main.go: derive) ------------------------- */

/*
 * out = SHAKE256("SecP521r1MLKEM1024 test vector <name> <field>" ||
 *                uint32_be(counter))[0:n]
 * using the PSA XOF API (PSA_ALG_SHAKE256, FIPS 202).
 */
static int derive(const char *vector_name, const char *field, uint32_t counter,
                  uint8_t *out, size_t n)
{
    int rc = -1;
    psa_xof_operation_t op = PSA_XOF_OPERATION_INIT;
    char label[256];
    uint8_t c[4];
    int len = snprintf(label, sizeof(label), "%s test vector %s %s",
                       GROUP_NAME, vector_name, field);
    if (len < 0 || (size_t) len >= sizeof(label)) {
        errf("derive: label too long");
        return -1;
    }
    c[0] = (uint8_t) (counter >> 24);
    c[1] = (uint8_t) (counter >> 16);
    c[2] = (uint8_t) (counter >> 8);
    c[3] = (uint8_t) counter;

    PSA_TRY(psa_xof_setup(&op, PSA_ALG_SHAKE256));
    PSA_TRY(psa_xof_update(&op, (const uint8_t *) label, (size_t) len));
    PSA_TRY(psa_xof_update(&op, c, sizeof(c)));
    PSA_TRY(psa_xof_output(&op, out, n));
    rc = 0;
out:
    if (psa_xof_abort(&op) != PSA_SUCCESS) {
        errf("psa_xof_abort failed");
        rc = -1;
    }
    return rc;
}

/* ---- P-521 (RFC 9846 Section 4.3.8.2 and 7.4.2) -------------------------- */

/* 1 <= d < n, computed here bytewise, to cross-check Mbed TLS. */
static int scalar_in_range(const uint8_t d[FIELD_LEN])
{
    int nonzero = 0;
    for (size_t i = 0; i < FIELD_LEN; i++) {
        nonzero |= d[i];
    }
    return nonzero && memcmp(d, P521_N, FIELD_LEN) < 0;
}

/*
 * Import a P-521 private scalar (66-octet big-endian, the PSA format for a
 * Weierstrass private key). Returns the PSA status; *key is valid only on
 * success. bits = 0 lets PSA infer the size from the length.
 */
static psa_status_t import_p521_private(const uint8_t *d, size_t d_len, size_t bits,
                                        mbedtls_svc_key_id_t *key)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t st;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, bits);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    st = psa_import_key(&attr, d, d_len, key);
    psa_reset_key_attributes(&attr);
    return st;
}

/*
 * Validate an ECDHE share the way a TLS 1.3 peer must (RFC 9846 Section
 * 4.3.8.2: uncompressed form, coordinates in range, on the curve) by
 * importing it as a P-521 public key. Returns the PSA status.
 */
static psa_status_t validate_p521_public(const uint8_t *pt, size_t len)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    psa_status_t st;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, P521_BITS);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
    st = psa_import_key(&attr, pt, len, &key);
    psa_reset_key_attributes(&attr);
    if (st == PSA_SUCCESS && psa_destroy_key(key) != PSA_SUCCESS) {
        return PSA_ERROR_CORRUPTION_DETECTED;
    }
    return st;
}

/* Export the uncompressed public point 0x04 || X || Y (133 octets). */
static int export_public(mbedtls_svc_key_id_t key, uint8_t out[ECDHE_LEN])
{
    int rc = -1;
    uint8_t buf[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
    size_t len = 0;
    PSA_TRY(psa_export_public_key(key, buf, sizeof(buf), &len));
    if (len != ECDHE_LEN || buf[0] != 0x04) {
        errf("psa_export_public_key returned %zu octets starting 0x%02x", len, buf[0]);
        goto out;
    }
    memcpy(out, buf, ECDHE_LEN);
    rc = 0;
out:
    return rc;
}

/*
 * ECDH (RFC 9846 Section 7.4.2): the shared secret is the X coordinate of
 * d * Q, encoded as a fixed-length 66-octet big-endian string. The output
 * buffer is larger than needed so that the length PSA reports is observed,
 * not imposed.
 */
static int ecdh(mbedtls_svc_key_id_t priv, const uint8_t *peer, size_t peer_len,
                uint8_t out[ECDHE_SS_LEN])
{
    int rc = -1;
    uint8_t buf[PSA_RAW_KEY_AGREEMENT_OUTPUT_MAX_SIZE + 16];
    size_t len = 0;
    PSA_TRY(psa_raw_key_agreement(PSA_ALG_ECDH, priv, peer, peer_len,
                                  buf, sizeof(buf), &len));
    if (len != ECDHE_SS_LEN) {
        errf("psa_raw_key_agreement returned %zu octets, want %d", len, ECDHE_SS_LEN);
        goto out;
    }
    memcpy(out, buf, ECDHE_SS_LEN);
    rc = 0;
out:
    mbedtls_platform_zeroize(buf, sizeof(buf));
    return rc;
}

/* Statistics about the rejection sampling, reported on stderr. */
static unsigned long g_scalar_draws = 0;
static unsigned long g_scalar_rejects = 0;

/*
 * main.go: p521Scalar. Draw 66 octets, keep only the low bit of the top octet
 * (n < 2^521), and accept iff 1 <= d < n. Acceptance is decided by
 * psa_import_key; the bytewise range check above must agree with it on every
 * draw, otherwise the program stops.
 */
static int p521_scalar(const char *vector_name, const char *field, uint32_t counter,
                       uint8_t d[FIELD_LEN], uint32_t *next, mbedtls_svc_key_id_t *key)
{
    for (;; counter++) {
        psa_status_t st;
        int expect;
        if (derive(vector_name, field, counter, d, FIELD_LEN) != 0) {
            return -1;
        }
        d[0] &= 0x01;
        expect = scalar_in_range(d);
        st = import_p521_private(d, FIELD_LEN, P521_BITS, key);
        g_scalar_draws++;
        if ((st == PSA_SUCCESS) != expect) {
            errf("%s %s counter %u: psa_import_key returned %s but 1 <= d < n is %s",
                 vector_name, field, (unsigned) counter, psa_status_name(st),
                 expect ? "true" : "false");
            if (st == PSA_SUCCESS) {
                (void) psa_destroy_key(*key);
            }
            return -1;
        }
        if (st == PSA_SUCCESS) {
            *next = counter + 1;
            return 0;
        }
        if (st != PSA_ERROR_INVALID_ARGUMENT) {
            errf("psa_import_key: unexpected %s", psa_status_name(st));
            return -1;
        }
        g_scalar_rejects++;
    }
}

/* ---- TLS 1.3 key schedule (RFC 9846 Section 7.1), SHA-384, no PSK ------- */

/* HKDF-Extract(salt, IKM) with PSA_ALG_HKDF_EXTRACT(SHA-384). The IKM is
 * given either as bytes or as a PSA DERIVE key (ikm_key != 0). */
static int hkdf_extract(const uint8_t *salt, size_t salt_len,
                        const uint8_t *ikm, size_t ikm_len, mbedtls_svc_key_id_t ikm_key,
                        uint8_t out[SHA384_LEN])
{
    int rc = -1;
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    PSA_TRY(psa_key_derivation_setup(&op, PSA_ALG_HKDF_EXTRACT(PSA_ALG_SHA_384)));
    PSA_TRY(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT,
                                           salt, salt_len));
    if (!mbedtls_svc_key_id_is_null(ikm_key)) {
        PSA_TRY(psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET,
                                             ikm_key));
    } else {
        PSA_TRY(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET,
                                               ikm, ikm_len));
    }
    PSA_TRY(psa_key_derivation_output_bytes(&op, out, SHA384_LEN));
    rc = 0;
out:
    if (psa_key_derivation_abort(&op) != PSA_SUCCESS) {
        rc = -1;
    }
    return rc;
}

/*
 * HKDF-Expand-Label label prefixes: "tls13 " for TLS 1.3 (RFC 9846 Section
 * 7.1) and "dtls13" for DTLS 1.3 (RFC 9147 Section 5.9). Both are 6 octets;
 * the DTLS one has no trailing space.
 */
#define TLS13_PREFIX "tls13 "
#define DTLS13_PREFIX "dtls13"

/* HKDF-Expand-Label(Secret, Label, Context, Length) with
 * PSA_ALG_HKDF_EXPAND(SHA-384). HkdfLabel is built here: uint16 length,
 * opaque label<7..255> = prefix + Label, opaque context<0..255>. */
static int hkdf_expand_label(const char *prefix, const uint8_t secret[SHA384_LEN],
                             const char *label, const uint8_t *context, size_t context_len,
                             uint8_t *out, size_t length)
{
    int rc = -1;
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    uint8_t info[2 + 1 + 255 + 1 + 255];
    size_t prefix_len = strlen(prefix), full_len = prefix_len + strlen(label), pos = 0;
    if (full_len > 255 || context_len > 255 || length > 0xffff) {
        errf("hkdf_expand_label: argument too long");
        return -1;
    }
    info[pos++] = (uint8_t) (length >> 8);
    info[pos++] = (uint8_t) length;
    info[pos++] = (uint8_t) full_len;
    memcpy(info + pos, prefix, prefix_len);
    memcpy(info + pos + prefix_len, label, full_len - prefix_len);
    pos += full_len;
    info[pos++] = (uint8_t) context_len;
    if (context_len > 0) {
        memcpy(info + pos, context, context_len);
    }
    pos += context_len;

    PSA_TRY(psa_key_derivation_setup(&op, PSA_ALG_HKDF_EXPAND(PSA_ALG_SHA_384)));
    PSA_TRY(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SECRET,
                                           secret, SHA384_LEN));
    PSA_TRY(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, info, pos));
    PSA_TRY(psa_key_derivation_output_bytes(&op, out, length));
    rc = 0;
out:
    if (psa_key_derivation_abort(&op) != PSA_SUCCESS) {
        rc = -1;
    }
    return rc;
}

/*
 * RFC 9846 Section 7.1, up to the Handshake Secret:
 *   Early Secret     = HKDF-Extract(salt = 0^48, IKM = 0^48)       (no PSK)
 *   derived          = Derive-Secret(Early Secret, "derived", "")
 *                    = HKDF-Expand-Label(ES, "derived", SHA-384(""), 48)
 *   Handshake Secret = HKDF-Extract(salt = derived, IKM = (EC)DHE)
 * where (EC)DHE is the 98-octet hybrid shared secret (draft, "Shared
 * secret"). HKDF-Expand-Label uses the given label prefix: TLS13_PREFIX, or
 * DTLS13_PREFIX for DTLS 1.3 (whose full label is then "dtls13derived").
 * The shared secret is imported as a PSA DERIVE key, as a TLS stack holding
 * it in a key slot would.
 */
static int handshake_secret(const char *prefix, const bytes shared, uint8_t out[SHA384_LEN])
{
    int rc = -1;
    uint8_t zeros[SHA384_LEN] = { 0 };
    uint8_t early[SHA384_LEN], derived[SHA384_LEN], empty_hash[SHA384_LEN];
    size_t hlen = 0;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;

    PSA_TRY(psa_hash_compute(PSA_ALG_SHA_384, NULL, 0, empty_hash, sizeof(empty_hash),
                             &hlen));
    if (hlen != SHA384_LEN) {
        errf("SHA-384 output is %zu octets", hlen);
        goto out;
    }
    if (hkdf_extract(zeros, sizeof(zeros), zeros, sizeof(zeros),
                     MBEDTLS_SVC_KEY_ID_INIT, early) != 0) {
        goto out;
    }
    if (hkdf_expand_label(prefix, early, "derived", empty_hash, sizeof(empty_hash),
                          derived, SHA384_LEN) != 0) {
        goto out;
    }
    psa_set_key_type(&attr, PSA_KEY_TYPE_DERIVE);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
    psa_set_key_algorithm(&attr, PSA_ALG_HKDF_EXTRACT(PSA_ALG_SHA_384));
    PSA_TRY(psa_import_key(&attr, shared.p, shared.n, &key));
    if (hkdf_extract(derived, sizeof(derived), NULL, 0, key, out) != 0) {
        goto out;
    }
    rc = 0;
out:
    psa_reset_key_attributes(&attr);
    if (!mbedtls_svc_key_id_is_null(key) && psa_destroy_key(key) != PSA_SUCCESS) {
        rc = -1;
    }
    mbedtls_platform_zeroize(early, sizeof(early));
    mbedtls_platform_zeroize(derived, sizeof(derived));
    return rc;
}

/* ---- ML-KEM (not in Mbed TLS) ------------------------------------------- */

/*
 * FIPS 203 Section 7.2, "Encapsulation key check", step 2 (modulus check):
 * ByteEncode12(ByteDecode12(ek[0:384k])) == ek[0:384k], i.e. every 12-bit
 * coefficient of t-hat is < q. This is this program's own arithmetic, NOT
 * Mbed TLS: TF-PSA-Crypto 1.3.0 has no ML-KEM.
 */
static int mlkem_modulus_ok(const uint8_t *ek, size_t len)
{
    if (len != MLKEM_EK_LEN) {
        return 0;
    }
    for (size_t i = 0; i < 384 * MLKEM_K; i += 3) {
        unsigned c0 = ek[i] | ((unsigned) (ek[i + 1] & 0x0f) << 8);
        unsigned c1 = (ek[i + 1] >> 4) | ((unsigned) ek[i + 2] << 4);
        if (c0 >= MLKEM_Q || c1 >= MLKEM_Q) {
            return 0;
        }
    }
    return 1;
}

/* ---- Document model (main.go: vector, negativeVector, document) -------- */

typedef struct {
    char *name, *description;
    bytes client_mlkem_seed, client_ecdhe_private, server_ecdhe_private;
    bytes server_mlkem_encaps_randomness;
    bytes client_ecdhe_public, client_mlkem_encapsulation_key, client_key_exchange;
    bytes server_ecdhe_public, server_mlkem_ciphertext, server_key_exchange;
    bytes ecdhe_shared_secret, mlkem_shared_secret, shared_secret;
    bytes handshake_secret_sha384;
    bytes handshake_secret_sha384_dtls13; /* "dtls13" prefix, RFC 9147 Section 5.9 */
} vector;

typedef struct {
    long offset;
    unsigned old_val, new_val;
} modification;

/* X + p (client_ecdhe_coordinate_out_of_range) may change every X octet. */
#define MAX_MODS FIELD_LEN

typedef struct {
    char *name, *description, *base, *field, *checked_by, *expected_alert;
    modification mods[MAX_MODS];
    size_t nmods;
    long truncate_to;
    bytes value;
} negative_vector;

#define NUM_VECTORS 3
#define MAX_NEGATIVES 16

typedef struct {
    char *group, *codepoint, *note;
    vector vectors[NUM_VECTORS];
    size_t nvectors;
    negative_vector negs[MAX_NEGATIVES];
    size_t nnegs;
} document;

static void vector_free(vector *v)
{
    free(v->name);
    free(v->description);
    bytes_free(&v->client_mlkem_seed);
    bytes_free(&v->client_ecdhe_private);
    bytes_free(&v->server_ecdhe_private);
    bytes_free(&v->server_mlkem_encaps_randomness);
    bytes_free(&v->client_ecdhe_public);
    bytes_free(&v->client_mlkem_encapsulation_key);
    bytes_free(&v->client_key_exchange);
    bytes_free(&v->server_ecdhe_public);
    bytes_free(&v->server_mlkem_ciphertext);
    bytes_free(&v->server_key_exchange);
    bytes_free(&v->ecdhe_shared_secret);
    bytes_free(&v->mlkem_shared_secret);
    bytes_free(&v->shared_secret);
    bytes_free(&v->handshake_secret_sha384);
    bytes_free(&v->handshake_secret_sha384_dtls13);
}

static void document_free(document *d)
{
    free(d->group);
    free(d->codepoint);
    free(d->note);
    for (size_t i = 0; i < d->nvectors; i++) {
        vector_free(&d->vectors[i]);
    }
    for (size_t i = 0; i < d->nnegs; i++) {
        negative_vector *n = &d->negs[i];
        free(n->name);
        free(n->description);
        free(n->base);
        free(n->field);
        free(n->checked_by);
        free(n->expected_alert);
        bytes_free(&n->value);
    }
    memset(d, 0, sizeof(*d));
}

/* The three accept predicates of main.go, keyed by vector name. */
typedef int (*accept_fn)(const uint8_t ss[ECDHE_SS_LEN]);
static int accept_1(const uint8_t *ss) { return ss[0] == 0x01; }
static int accept_2(const uint8_t *ss) { return ss[0] == 0x00 && ss[1] != 0x00; }
static int accept_3(const uint8_t *ss) { return ss[0] == 0x00 && ss[1] == 0x00; }

static const struct {
    const char *name, *description;
    accept_fn accept;
} VECTOR_SPECS[NUM_VECTORS] = {
    { "1", "ECDHE Shared Secret with No Leading Zero Byte", accept_1 },
    { "2", "ECDHE Shared Secret with One Leading Zero Byte", accept_2 },
    { "3", "ECDHE Shared Secret with Two Leading Zero Bytes", accept_3 },
};

/* ---- Minimal JSON reader (enough for test-vectors.json) ---------------- */

enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ };

typedef struct jval {
    int type;
    char *str;        /* J_STR (NUL-terminated, may not contain NUL) */
    long long num;    /* J_NUM (integers only), J_BOOL */
    size_t count;     /* J_ARR, J_OBJ */
    char **keys;      /* J_OBJ */
    struct jval *items;
} jval;

typedef struct {
    const char *s;
    size_t pos, len;
    int depth;
} jparser;

static void jfree(jval *v)
{
    if (v == NULL) {
        return;
    }
    free(v->str);
    for (size_t i = 0; i < v->count; i++) {
        if (v->keys != NULL) {
            free(v->keys[i]);
        }
        jfree(&v->items[i]);
    }
    free(v->keys);
    free(v->items);
    memset(v, 0, sizeof(*v));
}

static void jskip(jparser *p)
{
    while (p->pos < p->len && (p->s[p->pos] == ' ' || p->s[p->pos] == '\n' ||
                               p->s[p->pos] == '\r' || p->s[p->pos] == '\t')) {
        p->pos++;
    }
}

static int jparse_value(jparser *p, jval *out);

static void sb_putc(char **buf, size_t *len, size_t *cap, char c)
{
    if (*len + 1 >= *cap) {
        *cap = *cap ? *cap * 2 : 64;
        *buf = xrealloc(*buf, *cap);
    }
    (*buf)[(*len)++] = c;
    (*buf)[*len] = '\0';
}

static int jparse_string(jparser *p, char **out)
{
    char *buf;
    size_t len = 0, cap = 64;
    if (p->pos >= p->len || p->s[p->pos] != '"') {
        return -1;
    }
    p->pos++;
    buf = xmalloc(cap);
    buf[0] = '\0';
    while (p->pos < p->len) {
        unsigned char c = (unsigned char) p->s[p->pos++];
        if (c == '"') {
            *out = buf;
            return 0;
        }
        if (c < 0x20) {
            break;
        }
        if (c != '\\') {
            sb_putc(&buf, &len, &cap, (char) c);
            continue;
        }
        if (p->pos >= p->len) {
            break;
        }
        c = (unsigned char) p->s[p->pos++];
        switch (c) {
            case '"': case '\\': case '/': sb_putc(&buf, &len, &cap, (char) c); break;
            case 'b': sb_putc(&buf, &len, &cap, '\b'); break;
            case 'f': sb_putc(&buf, &len, &cap, '\f'); break;
            case 'n': sb_putc(&buf, &len, &cap, '\n'); break;
            case 'r': sb_putc(&buf, &len, &cap, '\r'); break;
            case 't': sb_putc(&buf, &len, &cap, '\t'); break;
            case 'u': {
                unsigned cp = 0;
                if (p->pos + 4 > p->len) {
                    goto bad;
                }
                for (int i = 0; i < 4; i++) {
                    char h = p->s[p->pos++];
                    cp <<= 4;
                    if (h >= '0' && h <= '9') {
                        cp |= (unsigned) (h - '0');
                    } else if (h >= 'a' && h <= 'f') {
                        cp |= (unsigned) (h - 'a' + 10);
                    } else if (h >= 'A' && h <= 'F') {
                        cp |= (unsigned) (h - 'A' + 10);
                    } else {
                        goto bad;
                    }
                }
                /* Surrogates are not needed for this file; reject them. */
                if (cp == 0 || (cp >= 0xd800 && cp <= 0xdfff)) {
                    goto bad;
                }
                if (cp < 0x80) {
                    sb_putc(&buf, &len, &cap, (char) cp);
                } else if (cp < 0x800) {
                    sb_putc(&buf, &len, &cap, (char) (0xc0 | (cp >> 6)));
                    sb_putc(&buf, &len, &cap, (char) (0x80 | (cp & 0x3f)));
                } else {
                    sb_putc(&buf, &len, &cap, (char) (0xe0 | (cp >> 12)));
                    sb_putc(&buf, &len, &cap, (char) (0x80 | ((cp >> 6) & 0x3f)));
                    sb_putc(&buf, &len, &cap, (char) (0x80 | (cp & 0x3f)));
                }
                break;
            }
            default:
                goto bad;
        }
    }
bad:
    free(buf);
    return -1;
}

static int jparse_value(jparser *p, jval *out)
{
    memset(out, 0, sizeof(*out));
    jskip(p);
    if (p->pos >= p->len || ++p->depth > 32) {
        return -1;
    }
    char c = p->s[p->pos];
    int rc = -1;
    if (c == '{' || c == '[') {
        int obj = (c == '{');
        size_t cap = 0;
        out->type = obj ? J_OBJ : J_ARR;
        p->pos++;
        jskip(p);
        if (p->pos < p->len && p->s[p->pos] == (obj ? '}' : ']')) {
            p->pos++;
            rc = 0;
            goto done;
        }
        for (;;) {
            char *key = NULL;
            if (obj) {
                jskip(p);
                if (jparse_string(p, &key) != 0) {
                    goto done;
                }
                jskip(p);
                if (p->pos >= p->len || p->s[p->pos] != ':') {
                    free(key);
                    goto done;
                }
                p->pos++;
            }
            if (out->count == cap) {
                cap = cap ? cap * 2 : 8;
                out->items = xrealloc(out->items, cap * sizeof(jval));
                if (obj) {
                    out->keys = xrealloc(out->keys, cap * sizeof(char *));
                }
            }
            if (obj) {
                out->keys[out->count] = key;
            }
            if (jparse_value(p, &out->items[out->count]) != 0) {
                out->count++;
                goto done;
            }
            out->count++;
            jskip(p);
            if (p->pos < p->len && p->s[p->pos] == ',') {
                p->pos++;
                continue;
            }
            if (p->pos < p->len && p->s[p->pos] == (obj ? '}' : ']')) {
                p->pos++;
                rc = 0;
            }
            goto done;
        }
    } else if (c == '"') {
        out->type = J_STR;
        rc = jparse_string(p, &out->str);
    } else if (c == '-' || (c >= '0' && c <= '9')) {
        /* Integers only: the schema has no fractional numbers. */
        long long v = 0;
        int neg = 0, digits = 0;
        out->type = J_NUM;
        if (c == '-') {
            neg = 1;
            p->pos++;
        }
        while (p->pos < p->len && p->s[p->pos] >= '0' && p->s[p->pos] <= '9') {
            if (v > 100000000000LL) {
                goto done;
            }
            v = v * 10 + (p->s[p->pos++] - '0');
            digits++;
        }
        if (digits == 0 || (p->pos < p->len && (p->s[p->pos] == '.' ||
                                                p->s[p->pos] == 'e' ||
                                                p->s[p->pos] == 'E'))) {
            goto done;
        }
        out->num = neg ? -v : v;
        rc = 0;
    } else if (p->len - p->pos >= 4 && memcmp(p->s + p->pos, "true", 4) == 0) {
        out->type = J_BOOL;
        out->num = 1;
        p->pos += 4;
        rc = 0;
    } else if (p->len - p->pos >= 5 && memcmp(p->s + p->pos, "false", 5) == 0) {
        out->type = J_BOOL;
        p->pos += 5;
        rc = 0;
    } else if (p->len - p->pos >= 4 && memcmp(p->s + p->pos, "null", 4) == 0) {
        out->type = J_NULL;
        p->pos += 4;
        rc = 0;
    }
done:
    p->depth--;
    return rc;
}

static const jval *jget(const jval *obj, const char *key)
{
    if (obj == NULL || obj->type != J_OBJ) {
        return NULL;
    }
    for (size_t i = 0; i < obj->count; i++) {
        if (strcmp(obj->keys[i], key) == 0) {
            return &obj->items[i];
        }
    }
    return NULL;
}

static int jstr(const jval *obj, const char *key, char **out)
{
    const jval *v = jget(obj, key);
    if (v == NULL || v->type != J_STR) {
        errf("JSON: missing string field \"%s\"", key);
        return -1;
    }
    *out = xstrdup(v->str);
    return 0;
}

static int jhex(const jval *obj, const char *key, bytes *out)
{
    const jval *v = jget(obj, key);
    if (v == NULL || v->type != J_STR || hex_decode(v->str, strlen(v->str), out) != 0) {
        errf("JSON: missing or malformed hex field \"%s\"", key);
        return -1;
    }
    return 0;
}

static int jint(const jval *obj, const char *key, long *out, int required)
{
    const jval *v = jget(obj, key);
    if (v == NULL && !required) {
        *out = 0;
        return 0;
    }
    if (v == NULL || v->type != J_NUM) {
        errf("JSON: missing integer field \"%s\"", key);
        return -1;
    }
    *out = (long) v->num;
    return 0;
}

static int read_file(const char *path, char **data, size_t *len)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    size_t n = 0, cap = 0;
    if (f == NULL) {
        errf("cannot open %s", path);
        return -1;
    }
    for (;;) {
        size_t r;
        if (cap - n < 4096) {
            cap = cap ? cap * 2 : 65536;
            buf = xrealloc(buf, cap);
        }
        r = fread(buf + n, 1, cap - n, f);
        n += r;
        if (r == 0) {
            break;
        }
    }
    if (ferror(f)) {
        errf("error reading %s", path);
        fclose(f);
        free(buf);
        return -1;
    }
    fclose(f);
    *data = buf;
    *len = n;
    return 0;
}

/* Load test-vectors.json into a document. */
static int load_document(const char *path, document *doc)
{
    char *text = NULL;
    size_t len = 0;
    jval root;
    jparser p;
    int rc = -1;
    const jval *arr;

    memset(doc, 0, sizeof(*doc));
    memset(&root, 0, sizeof(root));
    if (read_file(path, &text, &len) != 0) {
        return -1;
    }
    p.s = text;
    p.pos = 0;
    p.len = len;
    p.depth = 0;
    if (jparse_value(&p, &root) != 0 || root.type != J_OBJ) {
        errf("%s: JSON parse error near offset %zu", path, p.pos);
        goto out;
    }
    jskip(&p);
    if (p.pos != p.len) {
        errf("%s: trailing data after JSON", path);
        goto out;
    }
    if (jstr(&root, "group", &doc->group) || jstr(&root, "codepoint", &doc->codepoint) ||
        jstr(&root, "note", &doc->note)) {
        goto out;
    }
    arr = jget(&root, "vectors");
    if (arr == NULL || arr->type != J_ARR || arr->count != NUM_VECTORS) {
        errf("JSON: expected %d vectors", NUM_VECTORS);
        goto out;
    }
    for (size_t i = 0; i < arr->count; i++) {
        const jval *o = &arr->items[i];
        vector *v = &doc->vectors[i];
        doc->nvectors++;
        if (jstr(o, "name", &v->name) || jstr(o, "description", &v->description) ||
            jhex(o, "client_mlkem_seed", &v->client_mlkem_seed) ||
            jhex(o, "client_ecdhe_private", &v->client_ecdhe_private) ||
            jhex(o, "server_ecdhe_private", &v->server_ecdhe_private) ||
            jhex(o, "server_mlkem_encaps_randomness", &v->server_mlkem_encaps_randomness) ||
            jhex(o, "client_ecdhe_public", &v->client_ecdhe_public) ||
            jhex(o, "client_mlkem_encapsulation_key", &v->client_mlkem_encapsulation_key) ||
            jhex(o, "client_key_exchange", &v->client_key_exchange) ||
            jhex(o, "server_ecdhe_public", &v->server_ecdhe_public) ||
            jhex(o, "server_mlkem_ciphertext", &v->server_mlkem_ciphertext) ||
            jhex(o, "server_key_exchange", &v->server_key_exchange) ||
            jhex(o, "ecdhe_shared_secret", &v->ecdhe_shared_secret) ||
            jhex(o, "mlkem_shared_secret", &v->mlkem_shared_secret) ||
            jhex(o, "shared_secret", &v->shared_secret) ||
            jhex(o, "handshake_secret_sha384", &v->handshake_secret_sha384) ||
            jhex(o, "handshake_secret_sha384_dtls13", &v->handshake_secret_sha384_dtls13)) {
            goto out;
        }
    }
    arr = jget(&root, "negative_vectors");
    if (arr == NULL || arr->type != J_ARR || arr->count > MAX_NEGATIVES) {
        errf("JSON: bad negative_vectors");
        goto out;
    }
    for (size_t i = 0; i < arr->count; i++) {
        const jval *o = &arr->items[i];
        const jval *mods = jget(o, "modifications");
        negative_vector *n = &doc->negs[i];
        doc->nnegs++;
        if (jstr(o, "name", &n->name) || jstr(o, "description", &n->description) ||
            jstr(o, "base", &n->base) || jstr(o, "field", &n->field) ||
            jstr(o, "checked_by", &n->checked_by) ||
            jstr(o, "expected_alert", &n->expected_alert) ||
            jint(o, "truncate_to", &n->truncate_to, 0) || jhex(o, "value", &n->value)) {
            goto out;
        }
        if (mods != NULL) {
            if (mods->type != J_ARR || mods->count > MAX_MODS) {
                errf("JSON: bad modifications in %s", n->name);
                goto out;
            }
            for (size_t j = 0; j < mods->count; j++) {
                bytes ob = { 0 }, nb = { 0 };
                int bad;
                if (jint(&mods->items[j], "offset", &n->mods[j].offset, 1) ||
                    jhex(&mods->items[j], "old", &ob) || jhex(&mods->items[j], "new", &nb)) {
                    bytes_free(&ob);
                    bytes_free(&nb);
                    goto out;
                }
                bad = ob.n != 1 || nb.n != 1;
                if (!bad) {
                    n->mods[j].old_val = ob.p[0];
                    n->mods[j].new_val = nb.p[0];
                }
                bytes_free(&ob);
                bytes_free(&nb);
                if (bad) {
                    errf("JSON: modification octet is not one byte in %s", n->name);
                    goto out;
                }
                n->nmods++;
            }
        }
    }
    rc = 0;
out:
    jfree(&root);
    free(text);
    if (rc != 0) {
        document_free(doc);
    }
    return rc;
}

/* ---- Output writers (match Go's json.MarshalIndent and main.go markdown) */

typedef struct {
    char *p;
    size_t len, cap;
} sbuf;

static void sb_append(sbuf *b, const char *s, size_t n)
{
    if (b->len + n + 1 > b->cap) {
        while (b->len + n + 1 > b->cap) {
            b->cap = b->cap ? b->cap * 2 : 65536;
        }
        b->p = xrealloc(b->p, b->cap);
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

static void sb_printf(sbuf *b, const char *fmt, ...)
{
    char tmp[512];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t) n >= sizeof(tmp)) {
        fputs("sb_printf overflow\n", stderr);
        exit(2);
    }
    sb_append(b, tmp, (size_t) n);
}

static void sb_hex(sbuf *b, const bytes v)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < v.n; i++) {
        char h[2] = { digits[v.p[i] >> 4], digits[v.p[i] & 15] };
        sb_append(b, h, 2);
    }
}

/* A JSON string with encoding/json's escaping (including its HTML-safe
 * escaping of <, > and &). */
static void sb_json_string(sbuf *b, const char *s)
{
    sb_append(b, "\"", 1);
    for (; *s; s++) {
        unsigned char c = (unsigned char) *s;
        if (c == '"' || c == '\\') {
            char e[2] = { '\\', (char) c };
            sb_append(b, e, 2);
        } else if (c == '\n') {
            sb_append(b, "\\n", 2);
        } else if (c == '\r') {
            sb_append(b, "\\r", 2);
        } else if (c == '\t') {
            sb_append(b, "\\t", 2);
        } else if (c < 0x20 || c == '<' || c == '>' || c == '&') {
            sb_printf(b, "\\u%04x", c);
        } else if (c == 0xe2 && (unsigned char) s[1] == 0x80 &&
                   ((unsigned char) s[2] == 0xa8 || (unsigned char) s[2] == 0xa9)) {
            sb_printf(b, "\\u20%s", (unsigned char) s[2] == 0xa8 ? "28" : "29");
            s += 2;
        } else {
            sb_append(b, (const char *) &c, 1);
        }
    }
    sb_append(b, "\"", 1);
}

static void j_kv_str(sbuf *b, const char *ind, const char *k, const char *v, int comma)
{
    sb_printf(b, "%s\"%s\": ", ind, k);
    sb_json_string(b, v);
    sb_append(b, comma ? ",\n" : "\n", comma ? 2 : 1);
}

static void j_kv_hex(sbuf *b, const char *ind, const char *k, const bytes v, int comma)
{
    sb_printf(b, "%s\"%s\": \"", ind, k);
    sb_hex(b, v);
    sb_append(b, comma ? "\",\n" : "\"\n", comma ? 3 : 2);
}

static void write_json(sbuf *b, const document *d)
{
    const char *i2 = "  ", *i6 = "      ";
    sb_append(b, "{\n", 2);
    j_kv_str(b, i2, "group", d->group, 1);
    j_kv_str(b, i2, "codepoint", d->codepoint, 1);
    j_kv_str(b, i2, "note", d->note, 1);
    sb_append(b, "  \"vectors\": [\n", 15);
    for (size_t i = 0; i < d->nvectors; i++) {
        const vector *v = &d->vectors[i];
        sb_append(b, "    {\n", 6);
        j_kv_str(b, i6, "name", v->name, 1);
        j_kv_str(b, i6, "description", v->description, 1);
        j_kv_hex(b, i6, "client_mlkem_seed", v->client_mlkem_seed, 1);
        j_kv_hex(b, i6, "client_ecdhe_private", v->client_ecdhe_private, 1);
        j_kv_hex(b, i6, "server_ecdhe_private", v->server_ecdhe_private, 1);
        j_kv_hex(b, i6, "server_mlkem_encaps_randomness", v->server_mlkem_encaps_randomness, 1);
        j_kv_hex(b, i6, "client_ecdhe_public", v->client_ecdhe_public, 1);
        j_kv_hex(b, i6, "client_mlkem_encapsulation_key", v->client_mlkem_encapsulation_key, 1);
        j_kv_hex(b, i6, "client_key_exchange", v->client_key_exchange, 1);
        j_kv_hex(b, i6, "server_ecdhe_public", v->server_ecdhe_public, 1);
        j_kv_hex(b, i6, "server_mlkem_ciphertext", v->server_mlkem_ciphertext, 1);
        j_kv_hex(b, i6, "server_key_exchange", v->server_key_exchange, 1);
        j_kv_hex(b, i6, "ecdhe_shared_secret", v->ecdhe_shared_secret, 1);
        j_kv_hex(b, i6, "mlkem_shared_secret", v->mlkem_shared_secret, 1);
        j_kv_hex(b, i6, "shared_secret", v->shared_secret, 1);
        j_kv_hex(b, i6, "handshake_secret_sha384", v->handshake_secret_sha384, 1);
        j_kv_hex(b, i6, "handshake_secret_sha384_dtls13", v->handshake_secret_sha384_dtls13, 0);
        sb_append(b, i + 1 < d->nvectors ? "    },\n" : "    }\n",
                  i + 1 < d->nvectors ? 7 : 6);
    }
    sb_append(b, "  ],\n", 5);
    sb_append(b, "  \"negative_vectors\": [\n", 24);
    for (size_t i = 0; i < d->nnegs; i++) {
        const negative_vector *n = &d->negs[i];
        sb_append(b, "    {\n", 6);
        j_kv_str(b, i6, "name", n->name, 1);
        j_kv_str(b, i6, "description", n->description, 1);
        j_kv_str(b, i6, "base", n->base, 1);
        j_kv_str(b, i6, "field", n->field, 1);
        j_kv_str(b, i6, "checked_by", n->checked_by, 1);
        j_kv_str(b, i6, "expected_alert", n->expected_alert, 1);
        /* omitempty: Modifications and Truncation are left out when empty. */
        if (n->nmods > 0) {
            sb_append(b, "      \"modifications\": [\n", 25);
            for (size_t j = 0; j < n->nmods; j++) {
                sb_printf(b, "        {\n"
                             "          \"offset\": %ld,\n"
                             "          \"old\": \"%02x\",\n"
                             "          \"new\": \"%02x\"\n"
                             "        }%s\n",
                          n->mods[j].offset, n->mods[j].old_val, n->mods[j].new_val,
                          j + 1 < n->nmods ? "," : "");
            }
            sb_append(b, "      ],\n", 9);
        }
        if (n->truncate_to != 0) {
            sb_printf(b, "      \"truncate_to\": %ld,\n", n->truncate_to);
        }
        j_kv_hex(b, i6, "value", n->value, 0);
        sb_append(b, i + 1 < d->nnegs ? "    },\n" : "    }\n",
                  i + 1 < d->nnegs ? 7 : 6);
    }
    sb_append(b, "  ]\n}\n", 6);
}

static void md_hex(sbuf *b, const char *label, const bytes v)
{
    static const char digits[] = "0123456789abcdef";
    size_t total = v.n * 2, pos = 0;
    sb_printf(b, "%s (%zu bytes):\n", label, v.n);
    do {
        size_t take = total - pos > HEX_PER_LINE ? HEX_PER_LINE : total - pos;
        sb_append(b, "  ", 2);
        for (size_t k = pos; k < pos + take; k++) {
            uint8_t byte = v.p[k / 2];
            char c = digits[(k % 2) ? (byte & 15) : (byte >> 4)];
            sb_append(b, &c, 1);
        }
        sb_append(b, "\n", 1);
        pos += take;
    } while (pos < total);
}

static void write_markdown(sbuf *b, const document *d)
{
    sb_printf(b, "<!-- Generated by test-vectors/generate. Do not edit by hand. -->\n\n");
    for (size_t i = 0; i < d->nvectors; i++) {
        const vector *v = &d->vectors[i];
        char anchor[64];
        size_t k;
        for (k = 0; v->name[k] && k + 1 < sizeof(anchor); k++) {
            anchor[k] = v->name[k] == '_' ? '-' : v->name[k];
        }
        anchor[k] = '\0';
        sb_printf(b, "## Vector %zu: ", i + 1);
        sb_append(b, v->description, strlen(v->description));
        sb_printf(b, " {#vector-%s}\n\n", anchor);
        sb_append(b, "~~~ test-vectors\n", 17);
        md_hex(b, "client_mlkem_seed", v->client_mlkem_seed);
        md_hex(b, "client_ecdhe_private", v->client_ecdhe_private);
        md_hex(b, "server_ecdhe_private", v->server_ecdhe_private);
        md_hex(b, "server_mlkem_encaps_randomness", v->server_mlkem_encaps_randomness);
        md_hex(b, "client_key_exchange", v->client_key_exchange);
        md_hex(b, "server_key_exchange", v->server_key_exchange);
        md_hex(b, "ecdhe_shared_secret", v->ecdhe_shared_secret);
        md_hex(b, "mlkem_shared_secret", v->mlkem_shared_secret);
        md_hex(b, "shared_secret", v->shared_secret);
        md_hex(b, "handshake_secret_sha384", v->handshake_secret_sha384);
        md_hex(b, "handshake_secret_sha384_dtls13", v->handshake_secret_sha384_dtls13);
        sb_append(b, "~~~\n\n", 5);
    }
    sb_printf(b, "## Invalid Key Shares {#vector-invalid}\n\n");
    sb_printf(b, "Each entry below is derived from Vector 1 by the listed changes. ");
    sb_printf(b, "Offsets are zero-based byte positions within the key_exchange value. ");
    sb_printf(b, "The full modified values are in {{TestVectors}}.\n\n");
    sb_append(b, "~~~ test-vectors\n", 17);
    for (size_t i = 0; i < d->nnegs; i++) {
        const negative_vector *n = &d->negs[i];
        if (i > 0) {
            sb_append(b, "\n", 1);
        }
        sb_printf(b, "name: %s\n", n->name);
        sb_printf(b, "field: %s\n", n->field);
        for (size_t j = 0; j < n->nmods; j++) {
            sb_printf(b, "change: offset %ld, 0x%02x -> 0x%02x\n", n->mods[j].offset,
                      n->mods[j].old_val, n->mods[j].new_val);
        }
        if (n->truncate_to != 0) {
            sb_printf(b, "change: last byte removed (%ld bytes)\n", n->truncate_to);
        }
        sb_printf(b, "checked_by: %s\n", n->checked_by);
        sb_printf(b, "expected_alert: %s\n", n->expected_alert);
    }
    sb_append(b, "~~~\n", 4);
}

static int write_file(const char *path, const sbuf *b)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        errf("cannot create %s", path);
        return -1;
    }
    if (fwrite(b->p, 1, b->len, f) != b->len) {
        errf("short write to %s", path);
        fclose(f);
        return -1;
    }
    if (fclose(f) != 0) {
        errf("error closing %s", path);
        return -1;
    }
    return 0;
}

/* ---- Rejection of invalid shares ----------------------------------------- */

/*
 * Why a peer must reject this key_exchange value, or NULL if it is valid.
 * The ECDHE share is validated by Mbed TLS twice: as a public-key import and
 * as the peer key of psa_raw_key_agreement (with a throwaway private key);
 * both must agree. The ML-KEM encapsulation-key modulus check is this
 * program's own code (no ML-KEM in Mbed TLS). The length check is a
 * protocol-level check (draft: key_exchange is exactly 1701 octets), which
 * Mbed TLS cannot do because it has no code for this group.
 * *st_import and *st_agree receive the PSA statuses of the two point
 * validations of the first 133 octets (PSA_SUCCESS if the value is shorter).
 */
static const char *rejection_reason(const char *field, const bytes value,
                                    mbedtls_svc_key_id_t probe_key,
                                    psa_status_t *st_import, psa_status_t *st_agree)
{
    int client = strcmp(field, "client_key_exchange") == 0;
    size_t want = client ? CLIENT_LEN : SERVER_LEN;
    uint8_t ss[PSA_RAW_KEY_AGREEMENT_OUTPUT_MAX_SIZE];
    size_t ss_len = 0;

    *st_import = PSA_SUCCESS;
    *st_agree = PSA_SUCCESS;
    if (value.n >= ECDHE_LEN) {
        *st_import = validate_p521_public(value.p, ECDHE_LEN);
        *st_agree = psa_raw_key_agreement(PSA_ALG_ECDH, probe_key, value.p, ECDHE_LEN,
                                          ss, sizeof(ss), &ss_len);
        mbedtls_platform_zeroize(ss, sizeof(ss));
    }
    if (value.n != want) {
        return "length (protocol check in this program)";
    }
    if ((*st_import == PSA_SUCCESS) != (*st_agree == PSA_SUCCESS)) {
        return "INCONSISTENT";
    }
    if (*st_import != PSA_SUCCESS) {
        return "ECDHE share rejected by Mbed TLS";
    }
    if (client && !mlkem_modulus_ok(value.p + ECDHE_LEN, value.n - ECDHE_LEN)) {
        return "ML-KEM modulus check (this program's code, not Mbed TLS)";
    }
    return NULL;
}

/* ---- Building one positive vector (main.go: makeVector) ---------------- */

/*
 * Build vector `spec_index`. ML-KEM outputs come from `mlkem_src` (a vector
 * of the same name from a JSON file), whose seed and encapsulation
 * randomness must equal the ones re-derived here.
 */
static int make_vector(size_t spec_index, const vector *mlkem_src, vector *v)
{
    int rc = -1;
    const char *name = VECTOR_SPECS[spec_index].name;
    uint8_t seed[MLKEM_SEED_LEN], m[MLKEM_M_LEN];
    uint8_t c_priv[FIELD_LEN], s_priv[FIELD_LEN], c_pub[ECDHE_LEN], s_pub[ECDHE_LEN];
    uint8_t ss[ECDHE_SS_LEN], s_ss[ECDHE_SS_LEN], c_ss[ECDHE_SS_LEN];
    uint8_t exported[FIELD_LEN];
    uint8_t hs[SHA384_LEN], hs_dtls[SHA384_LEN];
    size_t exported_len = 0;
    uint32_t counter = 0, unused = 0;
    unsigned long draws = 0;
    mbedtls_svc_key_id_t c_key = MBEDTLS_SVC_KEY_ID_INIT, s_key = MBEDTLS_SVC_KEY_ID_INIT;
    bytes client_share = { 0 }, server_share = { 0 }, server_secret = { 0 };
    bytes client_secret = { 0 }, ecdhe_b = { 0 }, ek = { 0 }, ct = { 0 }, k = { 0 };
    psa_status_t st;

    memset(v, 0, sizeof(*v));

    /* Inputs (SHAKE256, recomputed by Mbed TLS). */
    if (derive(name, "client_mlkem_seed", 0, seed, sizeof(seed)) != 0 ||
        derive(name, "server_mlkem_encaps_randomness", 0, m, sizeof(m)) != 0) {
        goto out;
    }
    if (p521_scalar(name, "client_ecdhe_private", 0, c_priv, &unused, &c_key) != 0 ||
        export_public(c_key, c_pub) != 0) {
        goto out;
    }

    /* Server scalar search: redraw until accept(Z) holds (main.go loop;
     * counter continues from one past the last scalar used). */
    for (counter = 0;;) {
        if (p521_scalar(name, "server_ecdhe_private", counter, s_priv, &counter,
                        &s_key) != 0) {
            goto out;
        }
        draws++;
        if (ecdh(s_key, c_pub, ECDHE_LEN, ss) != 0) {
            goto out;
        }
        if (VECTOR_SPECS[spec_index].accept(ss)) {
            break;
        }
        PSA_TRY(psa_destroy_key(s_key));
        s_key = MBEDTLS_SVC_KEY_ID_INIT;
    }
    if (g_verbose) {
        fprintf(stderr, "vector %s: server scalar accepted at counter %u after %lu draws\n",
                name, (unsigned) (counter - 1), draws);
    }
    if (export_public(s_key, s_pub) != 0) {
        goto out;
    }

    /* Private-key export must round-trip the 66-octet input exactly. */
    PSA_TRY(psa_export_key(s_key, exported, sizeof(exported), &exported_len));
    if (exported_len != FIELD_LEN || memcmp(exported, s_priv, FIELD_LEN) != 0) {
        errf("vector %s: exported server private key differs from the input", name);
        goto out;
    }

    /* ML-KEM-1024: taken as given (no ML-KEM in Mbed TLS). */
    if (!bytes_eq(mlkem_src->client_mlkem_seed, seed, sizeof(seed)) ||
        !bytes_eq(mlkem_src->server_mlkem_encaps_randomness, m, sizeof(m))) {
        errf("vector %s: the ML-KEM source has different seed/randomness, so its "
             "ML-KEM values do not belong to these inputs", name);
        goto out;
    }
    ek = bytes_copy(mlkem_src->client_mlkem_encapsulation_key.p,
                    mlkem_src->client_mlkem_encapsulation_key.n);
    ct = bytes_copy(mlkem_src->server_mlkem_ciphertext.p, mlkem_src->server_mlkem_ciphertext.n);
    k = bytes_copy(mlkem_src->mlkem_shared_secret.p, mlkem_src->mlkem_shared_secret.n);
    if (ek.n != MLKEM_EK_LEN || ct.n != MLKEM_CT_LEN || k.n != MLKEM_SS_LEN) {
        errf("vector %s: ML-KEM value lengths are wrong", name);
        goto out;
    }

    /* Client: key_exchange = ECDHE share || ML-KEM encapsulation key. */
    {
        bytes a = { c_pub, ECDHE_LEN };
        client_share = bytes_concat(a, ek);
    }

    /* Server: parse the client share (exact length; ECDHE point validated by
     * Mbed TLS; ek modulus check by this program), "encapsulate" (taken
     * as given), ECDH, server share = ECDHE share || ciphertext. */
    if (client_share.n != CLIENT_LEN) {
        errf("vector %s: client share length", name);
        goto out;
    }
    st = validate_p521_public(client_share.p, ECDHE_LEN);
    if (st != PSA_SUCCESS) {
        errf("vector %s: Mbed TLS rejected the client ECDHE share: %s", name,
             psa_status_name(st));
        goto out;
    }
    if (!mlkem_modulus_ok(client_share.p + ECDHE_LEN, MLKEM_EK_LEN)) {
        errf("vector %s: encapsulation key fails the modulus check", name);
        goto out;
    }
    if (ecdh(s_key, client_share.p, ECDHE_LEN, s_ss) != 0) {
        goto out;
    }
    {
        bytes a = { s_pub, ECDHE_LEN }, z = { s_ss, ECDHE_SS_LEN };
        server_share = bytes_concat(a, ct);
        server_secret = bytes_concat(z, k);   /* draft: ECDHE ss || ML-KEM ss */
    }

    /* Client: process the server share; both sides must agree. */
    st = validate_p521_public(server_share.p, ECDHE_LEN);
    if (st != PSA_SUCCESS) {
        errf("vector %s: Mbed TLS rejected the server ECDHE share: %s", name,
             psa_status_name(st));
        goto out;
    }
    if (ecdh(c_key, server_share.p, ECDHE_LEN, c_ss) != 0) {
        goto out;
    }
    {
        bytes z = { c_ss, ECDHE_SS_LEN };
        client_secret = bytes_concat(z, k);
    }
    if (client_secret.n != server_secret.n ||
        memcmp(client_secret.p, server_secret.p, server_secret.n) != 0 ||
        memcmp(c_ss, ss, ECDHE_SS_LEN) != 0) {
        errf("vector %s: client and server shared secrets differ", name);
        goto out;
    }
    if (handshake_secret(TLS13_PREFIX, server_secret, hs) != 0 ||
        handshake_secret(DTLS13_PREFIX, server_secret, hs_dtls) != 0) {
        goto out;
    }
    if (memcmp(hs, hs_dtls, SHA384_LEN) == 0) {
        errf("vector %s: TLS 1.3 and DTLS 1.3 Handshake Secrets are equal", name);
        goto out;
    }

    v->name = xstrdup(name);
    v->description = xstrdup(VECTOR_SPECS[spec_index].description);
    v->client_mlkem_seed = bytes_copy(seed, sizeof(seed));
    v->client_ecdhe_private = bytes_copy(c_priv, FIELD_LEN);
    v->server_ecdhe_private = bytes_copy(s_priv, FIELD_LEN);
    v->server_mlkem_encaps_randomness = bytes_copy(m, sizeof(m));
    v->client_ecdhe_public = bytes_copy(c_pub, ECDHE_LEN);
    v->client_mlkem_encapsulation_key = ek;
    v->client_key_exchange = client_share;
    v->server_ecdhe_public = bytes_copy(s_pub, ECDHE_LEN);
    v->server_mlkem_ciphertext = ct;
    v->server_key_exchange = server_share;
    ecdhe_b = bytes_copy(ss, ECDHE_SS_LEN);
    v->ecdhe_shared_secret = ecdhe_b;
    v->mlkem_shared_secret = k;
    v->shared_secret = server_secret;
    v->handshake_secret_sha384 = bytes_copy(hs, SHA384_LEN);
    v->handshake_secret_sha384_dtls13 = bytes_copy(hs_dtls, SHA384_LEN);
    /* Ownership moved into v. */
    ek = ct = k = client_share = server_share = server_secret = ecdhe_b = (bytes) { 0 };

    if (v->client_key_exchange.n != CLIENT_LEN || v->server_key_exchange.n != SERVER_LEN ||
        v->ecdhe_shared_secret.n != ECDHE_SS_LEN || v->mlkem_shared_secret.n != MLKEM_SS_LEN ||
        v->shared_secret.n != SECRET_LEN) {
        errf("vector %s: length check failed", name);
        goto out;
    }
    rc = 0;
out:
    if (!mbedtls_svc_key_id_is_null(c_key) && psa_destroy_key(c_key) != PSA_SUCCESS) {
        rc = -1;
    }
    if (!mbedtls_svc_key_id_is_null(s_key) && psa_destroy_key(s_key) != PSA_SUCCESS) {
        rc = -1;
    }
    bytes_free(&ek);
    bytes_free(&ct);
    bytes_free(&k);
    bytes_free(&client_share);
    bytes_free(&server_share);
    bytes_free(&server_secret);
    bytes_free(&client_secret);
    bytes_free(&ecdhe_b);
    if (rc != 0) {
        vector_free(v);
    }
    return rc;
}

/* ---- Negative vectors (main.go: negatives) ------------------------------ */

static int add_negative(document *d, const char *name, const char *description,
                        const vector *base, const char *field, const char *checked_by,
                        const bytes src, const long *offsets, const unsigned *values,
                        size_t nmods, long truncate_to)
{
    negative_vector *n;
    if (d->nnegs >= MAX_NEGATIVES || nmods > MAX_MODS) {
        errf("%s: too many negative vectors or modifications", name);
        return -1;
    }
    for (size_t i = 0; i < nmods; i++) {
        if (offsets[i] < 0 || (size_t) offsets[i] >= src.n) {
            errf("%s: modification offset %ld out of range", name, offsets[i]);
            return -1;
        }
    }
    n = &d->negs[d->nnegs++];
    memset(n, 0, sizeof(*n));
    n->name = xstrdup(name);
    n->description = xstrdup(description);
    n->base = xstrdup(base->name);
    n->field = xstrdup(field);
    n->checked_by = xstrdup(checked_by);
    n->expected_alert = xstrdup("illegal_parameter");
    n->value = bytes_copy(src.p, truncate_to ? (size_t) truncate_to : src.n);
    for (size_t i = 0; i < nmods; i++) {
        n->mods[i].offset = offsets[i];
        n->mods[i].old_val = n->value.p[offsets[i]];
        n->mods[i].new_val = values[i];
        n->value.p[offsets[i]] = (uint8_t) values[i];
    }
    n->nmods = nmods;
    n->truncate_to = truncate_to;
    return 0;
}

static int build_negatives(document *d)
{
    const vector *b = &d->vectors[0];
    const bytes cke = b->client_key_exchange, ske = b->server_key_exchange;
    long last = ECDHE_LEN - 1;
    long off;
    unsigned val;
    long offs2[2] = { ECDHE_LEN, ECDHE_LEN + 1 };
    unsigned vals2[2];
    uint8_t x_plus_p[FIELD_LEN];
    long offs_x[FIELD_LEN];
    unsigned vals_x[FIELD_LEN];
    size_t nx = 0;

    if (cke.n != CLIENT_LEN || ske.n != SERVER_LEN) {
        errf("build_negatives: base vector share lengths");
        return -1;
    }

    /* Last octet of the client's Y coordinate flipped: not on the curve. */
    val = cke.p[last] ^ 0x01;
    if (add_negative(d, "client_ecdhe_point_not_on_curve",
                     "The client's P-521 point does not satisfy the curve equation.",
                     b, "client_key_exchange", "server", cke, &last, &val, 1, 0) != 0) {
        return -1;
    }

    /* legacy_form 4 -> 2 with the length unchanged. */
    off = 0;
    val = 0x02;
    if (add_negative(d, "client_ecdhe_point_bad_format",
                     "The client's P-521 share has legacy_form 2 instead of 4.",
                     b, "client_key_exchange", "server", cke, &off, &val, 1, 0) != 0) {
        return -1;
    }

    /* X coordinate (octets 1..66) replaced by X + p: congruent to X mod p but
     * not in [0, p - 1] (RFC 9846 Section 4.3.8.2). Every changed octet is
     * recorded, in increasing offset order. */
    if (p521_x_plus_p(cke.p + 1, x_plus_p) != 0) {
        errf("build_negatives: X + p does not fit in 66 octets");
        return -1;
    }
    for (size_t i = 0; i < FIELD_LEN; i++) {
        if (x_plus_p[i] != cke.p[1 + i]) {
            offs_x[nx] = (long) (1 + i);
            vals_x[nx] = x_plus_p[i];
            nx++;
        }
    }
    if (nx == 0 ||
        add_negative(d, "client_ecdhe_coordinate_out_of_range",
                     "The x-coordinate X of the client's P-521 point is replaced by X + p, "
                     "which is congruent to X modulo p but not less than p.",
                     b, "client_key_exchange", "server", cke, offs_x, vals_x, nx, 0) != 0) {
        return -1;
    }

    /* First 12-bit coefficient of ek set to 4095 (>= q). */
    vals2[0] = 0xff;
    vals2[1] = cke.p[ECDHE_LEN + 1] | 0x0f;
    if (add_negative(d, "client_mlkem_encapsulation_key_modulus",
                     "The first coefficient of the client's ML-KEM-1024 encapsulation "
                     "key is 4095, which fails the modulus check of FIPS 203, Section 7.2.",
                     b, "client_key_exchange", "server", cke, offs2, vals2, 2, 0) != 0) {
        return -1;
    }

    if (add_negative(d, "client_key_exchange_truncated",
                     "The client's key_exchange value is 1700 bytes instead of 1701, so the ML-KEM-1024 encapsulation key is 1567 bytes.",
                     b, "client_key_exchange", "server", cke, NULL, NULL, 0,
                     CLIENT_LEN - 1) != 0) {
        return -1;
    }

    val = ske.p[last] ^ 0x01;
    if (add_negative(d, "server_ecdhe_point_not_on_curve",
                     "The server's P-521 point does not satisfy the curve equation.",
                     b, "server_key_exchange", "client", ske, &last, &val, 1, 0) != 0) {
        return -1;
    }

    if (add_negative(d, "server_key_exchange_truncated",
                     "The server's key_exchange value is 1700 bytes instead of 1701, so the "
                     "ML-KEM-1024 ciphertext is 1567 bytes.",
                     b, "server_key_exchange", "client", ske, NULL, NULL, 0,
                     SERVER_LEN - 1) != 0) {
        return -1;
    }
    return 0;
}

/*
 * Check one negative vector: value matches the described change to the base,
 * and the share is rejected for the expected reason. Changes inside the
 * first 133 octets must be caught by Mbed TLS point validation; changes
 * past it by the modulus check; truncations by the length check (and then
 * the ECDHE part must still be accepted by Mbed TLS, showing that it is the
 * length that is wrong).
 */
static int check_negative(const negative_vector *n, const document *d,
                          mbedtls_svc_key_id_t probe_key)
{
    const vector *base = NULL;
    bytes src, expect = { 0 };
    const char *reason, *want;
    psa_status_t si, sa;
    int rc = -1, touches_ecdhe = 0;

    for (size_t i = 0; i < d->nvectors; i++) {
        if (strcmp(d->vectors[i].name, n->base) == 0) {
            base = &d->vectors[i];
        }
    }
    if (base == NULL) {
        errf("%s: unknown base vector %s", n->name, n->base);
        return -1;
    }
    if (strcmp(n->field, "client_key_exchange") == 0) {
        src = base->client_key_exchange;
    } else if (strcmp(n->field, "server_key_exchange") == 0) {
        src = base->server_key_exchange;
    } else {
        errf("%s: unknown field %s", n->name, n->field);
        return -1;
    }
    if (strcmp(n->expected_alert, "illegal_parameter") != 0) {
        errf("%s: unexpected alert %s", n->name, n->expected_alert);
        return -1;
    }
    expect = bytes_copy(src.p, src.n);
    for (size_t j = 0; j < n->nmods; j++) {
        const modification *m = &n->mods[j];
        if (m->offset < 0 || (size_t) m->offset >= expect.n ||
            expect.p[m->offset] != m->old_val) {
            errf("%s: old octet mismatch at offset %ld", n->name, m->offset);
            goto out;
        }
        expect.p[m->offset] = (uint8_t) m->new_val;
        touches_ecdhe |= m->offset < ECDHE_LEN;
    }
    if (n->truncate_to != 0) {
        if (n->truncate_to < 0 || (size_t) n->truncate_to > expect.n) {
            errf("%s: bad truncate_to", n->name);
            goto out;
        }
        expect.n = (size_t) n->truncate_to;
    }
    if (expect.n != n->value.n || memcmp(expect.p, n->value.p, expect.n) != 0) {
        errf("%s: value does not match the described change", n->name);
        goto out;
    }
    if (strcmp(n->name, "client_ecdhe_coordinate_out_of_range") == 0) {
        /* The changes must turn X into exactly X + p and leave the rest. */
        uint8_t x_plus_p[FIELD_LEN];
        if (src.n < ECDHE_LEN || n->value.n != src.n ||
            p521_x_plus_p(src.p + 1, x_plus_p) != 0 ||
            memcmp(n->value.p + 1, x_plus_p, FIELD_LEN) != 0 ||
            n->value.p[0] != src.p[0] ||
            memcmp(n->value.p + 1 + FIELD_LEN, src.p + 1 + FIELD_LEN,
                   src.n - 1 - FIELD_LEN) != 0) {
            errf("%s: value is not the base share with X replaced by X + p", n->name);
            goto out;
        }
    }
    reason = rejection_reason(n->field, n->value, probe_key, &si, &sa);
    if (n->truncate_to != 0) {
        want = "length (protocol check in this program)";
    } else if (touches_ecdhe) {
        want = "ECDHE share rejected by Mbed TLS";
    } else {
        want = "ML-KEM modulus check (this program's code, not Mbed TLS)";
    }
    if (reason == NULL || strcmp(reason, want) != 0) {
        errf("%s: rejected for \"%s\", expected \"%s\"", n->name,
             reason ? reason : "(not rejected)", want);
        goto out;
    }
    if (n->truncate_to != 0 && (si != PSA_SUCCESS || sa != PSA_SUCCESS)) {
        errf("%s: truncated share's ECDHE part was unexpectedly rejected", n->name);
        goto out;
    }
    printf("ok   %s: rejected by %s; %s [import: %s, raw_key_agreement: %s]\n", n->name,
           n->checked_by, reason, psa_status_name(si), psa_status_name(sa));
    rc = 0;
out:
    bytes_free(&expect);
    return rc;
}

/* A throwaway P-521 key, used as our side of psa_raw_key_agreement when
 * feeding it a candidate peer share. Derived from a fixed label. */
static int make_probe_key(mbedtls_svc_key_id_t *key)
{
    uint8_t d[FIELD_LEN];
    uint32_t next = 0;
    int rc = p521_scalar("probe", "private", 0, d, &next, key);
    mbedtls_platform_zeroize(d, sizeof(d));
    return rc;
}

/* ---- generate ------------------------------------------------------------ */

static int cmd_generate(const char *mlkem_from, const char *json_path, const char *md_path)
{
    document src, doc;
    sbuf js = { 0 }, md = { 0 };
    mbedtls_svc_key_id_t probe = MBEDTLS_SVC_KEY_ID_INIT;
    int rc = -1;

    memset(&doc, 0, sizeof(doc));
    if (load_document(mlkem_from, &src) != 0) {
        return -1;
    }
    doc.group = xstrdup(GROUP_NAME);
    doc.codepoint = xstrdup(CODEPOINT);
    doc.note = xstrdup(NOTE);
    for (size_t i = 0; i < NUM_VECTORS; i++) {
        const vector *ml = NULL;
        for (size_t j = 0; j < src.nvectors; j++) {
            if (strcmp(src.vectors[j].name, VECTOR_SPECS[i].name) == 0) {
                ml = &src.vectors[j];
            }
        }
        if (ml == NULL) {
            errf("%s has no vector %s for the ML-KEM values", mlkem_from,
                 VECTOR_SPECS[i].name);
            goto out;
        }
        if (make_vector(i, ml, &doc.vectors[i]) != 0) {
            goto out;
        }
        doc.nvectors++;
    }
    if (build_negatives(&doc) != 0) {
        goto out;
    }

    /* Confirm each negative vector is rejected (main.go: mustRejectECDHE and
     * the modulus check), with Mbed TLS where it can. */
    if (make_probe_key(&probe) != 0) {
        goto out;
    }
    for (size_t i = 0; i < doc.nnegs; i++) {
        if (check_negative(&doc.negs[i], &doc, probe) != 0) {
            goto out;
        }
    }

    write_json(&js, &doc);
    write_markdown(&md, &doc);
    if (write_file(json_path, &js) != 0 || write_file(md_path, &md) != 0) {
        goto out;
    }
    printf("wrote %s and %s (ML-KEM ek, ciphertext and shared secret taken from %s)\n",
           json_path, md_path, mlkem_from);
    rc = 0;
out:
    if (!mbedtls_svc_key_id_is_null(probe) && psa_destroy_key(probe) != PSA_SUCCESS) {
        rc = -1;
    }
    free(js.p);
    free(md.p);
    document_free(&doc);
    document_free(&src);
    return rc;
}

/* ---- check --------------------------------------------------------------- */

#define CHECK(cond, ...)          \
    do {                          \
        if (!(cond)) {            \
            errf(__VA_ARGS__);    \
            goto out;             \
        }                         \
    } while (0)

/* Recompute and verify one vector from the JSON. */
static int check_vector(const vector *v, const vector *regen)
{
    int rc = -1;
    const char *name = v->name;
    mbedtls_svc_key_id_t c_key = MBEDTLS_SVC_KEY_ID_INIT, s_key = MBEDTLS_SVC_KEY_ID_INIT;
    uint8_t c_pub[ECDHE_LEN], s_pub[ECDHE_LEN], z_c[ECDHE_SS_LEN], z_s[ECDHE_SS_LEN];
    uint8_t hs[SHA384_LEN], hs_dtls[SHA384_LEN];
    bytes shared = { 0 };
    psa_status_t st;

    /* Inputs re-derived with SHAKE256 by Mbed TLS (via the regenerated
     * vector) must equal the JSON. */
    CHECK(bytes_eq(v->client_mlkem_seed, regen->client_mlkem_seed.p, regen->client_mlkem_seed.n),
          "%s: client_mlkem_seed differs from SHAKE256 derivation", name);
    CHECK(bytes_eq(v->server_mlkem_encaps_randomness, regen->server_mlkem_encaps_randomness.p,
                   regen->server_mlkem_encaps_randomness.n),
          "%s: server_mlkem_encaps_randomness differs from SHAKE256 derivation", name);
    CHECK(bytes_eq(v->client_ecdhe_private, regen->client_ecdhe_private.p, FIELD_LEN),
          "%s: client_ecdhe_private differs from the rejection-sampling derivation", name);
    CHECK(bytes_eq(v->server_ecdhe_private, regen->server_ecdhe_private.p, FIELD_LEN),
          "%s: server_ecdhe_private differs from the server-scalar search", name);
    CHECK(strcmp(v->description, regen->description) == 0, "%s: description", name);

    /* P-521: import the JSON scalars (PSA enforces 1 <= d < n), export the
     * public points, compare. */
    CHECK(v->client_ecdhe_private.n == FIELD_LEN && v->server_ecdhe_private.n == FIELD_LEN,
          "%s: private scalars must be 66 octets", name);
    PSA_TRY(import_p521_private(v->client_ecdhe_private.p, FIELD_LEN, P521_BITS, &c_key));
    PSA_TRY(import_p521_private(v->server_ecdhe_private.p, FIELD_LEN, P521_BITS, &s_key));
    if (export_public(c_key, c_pub) != 0 || export_public(s_key, s_pub) != 0) {
        goto out;
    }
    CHECK(bytes_eq(v->client_ecdhe_public, c_pub, ECDHE_LEN), "%s: client_ecdhe_public", name);
    CHECK(bytes_eq(v->server_ecdhe_public, s_pub, ECDHE_LEN), "%s: server_ecdhe_public", name);

    /* Shares: exact lengths and layout (draft: ECDHE first, then ML-KEM). */
    CHECK(v->client_key_exchange.n == CLIENT_LEN, "%s: client_key_exchange length", name);
    CHECK(v->server_key_exchange.n == SERVER_LEN, "%s: server_key_exchange length", name);
    CHECK(memcmp(v->client_key_exchange.p, c_pub, ECDHE_LEN) == 0 &&
          bytes_eq(v->client_mlkem_encapsulation_key, v->client_key_exchange.p + ECDHE_LEN,
                   MLKEM_EK_LEN),
          "%s: client_key_exchange != client_ecdhe_public || encapsulation key", name);
    CHECK(memcmp(v->server_key_exchange.p, s_pub, ECDHE_LEN) == 0 &&
          bytes_eq(v->server_mlkem_ciphertext, v->server_key_exchange.p + ECDHE_LEN,
                   MLKEM_CT_LEN),
          "%s: server_key_exchange != server_ecdhe_public || ciphertext", name);

    /* Peer validation of each share's ECDHE part, then ECDH both ways. */
    st = validate_p521_public(v->client_key_exchange.p, ECDHE_LEN);
    CHECK(st == PSA_SUCCESS, "%s: Mbed TLS rejects the client ECDHE share (%s)", name,
          psa_status_name(st));
    st = validate_p521_public(v->server_key_exchange.p, ECDHE_LEN);
    CHECK(st == PSA_SUCCESS, "%s: Mbed TLS rejects the server ECDHE share (%s)", name,
          psa_status_name(st));
    if (ecdh(c_key, v->server_key_exchange.p, ECDHE_LEN, z_c) != 0 ||
        ecdh(s_key, v->client_key_exchange.p, ECDHE_LEN, z_s) != 0) {
        goto out;
    }
    CHECK(memcmp(z_c, z_s, ECDHE_SS_LEN) == 0 &&
          bytes_eq(v->ecdhe_shared_secret, z_c, ECDHE_SS_LEN),
          "%s: ecdhe_shared_secret", name);

    /* ML-KEM: taken as given. Only lengths and the (own-code) modulus check. */
    CHECK(v->client_mlkem_encapsulation_key.n == MLKEM_EK_LEN &&
          v->server_mlkem_ciphertext.n == MLKEM_CT_LEN &&
          v->mlkem_shared_secret.n == MLKEM_SS_LEN && v->client_mlkem_seed.n == MLKEM_SEED_LEN &&
          v->server_mlkem_encaps_randomness.n == MLKEM_M_LEN,
          "%s: ML-KEM field lengths", name);
    CHECK(mlkem_modulus_ok(v->client_mlkem_encapsulation_key.p, MLKEM_EK_LEN),
          "%s: encapsulation key fails the modulus check", name);

    /* Hybrid shared secret and key schedule. */
    {
        bytes z = { z_c, ECDHE_SS_LEN };
        shared = bytes_concat(z, v->mlkem_shared_secret);
    }
    CHECK(shared.n == SECRET_LEN && bytes_eq(v->shared_secret, shared.p, shared.n),
          "%s: shared_secret != ecdhe_shared_secret || mlkem_shared_secret", name);
    if (handshake_secret(TLS13_PREFIX, shared, hs) != 0 ||
        handshake_secret(DTLS13_PREFIX, shared, hs_dtls) != 0) {
        goto out;
    }
    CHECK(bytes_eq(v->handshake_secret_sha384, hs, SHA384_LEN),
          "%s: handshake_secret_sha384", name);
    CHECK(bytes_eq(v->handshake_secret_sha384_dtls13, hs_dtls, SHA384_LEN),
          "%s: handshake_secret_sha384_dtls13", name);

    printf("ok   vector %s: %s (ECDHE secret %zu octets, starts %02x%02x)\n", name,
           v->description, (size_t) ECDHE_SS_LEN, z_c[0], z_c[1]);
    rc = 0;
out:
    if (!mbedtls_svc_key_id_is_null(c_key) && psa_destroy_key(c_key) != PSA_SUCCESS) {
        rc = -1;
    }
    if (!mbedtls_svc_key_id_is_null(s_key) && psa_destroy_key(s_key) != PSA_SUCCESS) {
        rc = -1;
    }
    bytes_free(&shared);
    return rc;
}

/* Record how Mbed TLS treats edge-case P-521 inputs. Each line states the
 * expectation; any mismatch fails the check. */
static int probe_case(const char *what, psa_status_t got, int want_ok)
{
    int ok = (got == PSA_SUCCESS) == want_ok;
    printf("%s  %-58s -> %s\n", ok ? "ok  " : "FAIL", what, psa_status_name(got));
    return ok ? 0 : -1;
}

static psa_status_t probe_import(const uint8_t *d, size_t len, size_t bits)
{
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    psa_status_t st = import_p521_private(d, len, bits, &key);
    if (st == PSA_SUCCESS && psa_destroy_key(key) != PSA_SUCCESS) {
        return PSA_ERROR_CORRUPTION_DETECTED;
    }
    return st;
}

static psa_status_t probe_agree(mbedtls_svc_key_id_t key, const uint8_t *peer, size_t len)
{
    uint8_t out[PSA_RAW_KEY_AGREEMENT_OUTPUT_MAX_SIZE];
    size_t out_len = 0;
    psa_status_t st = psa_raw_key_agreement(PSA_ALG_ECDH, key, peer, len, out, sizeof(out),
                                            &out_len);
    mbedtls_platform_zeroize(out, sizeof(out));
    return st;
}

static int run_probes(const vector *v1, mbedtls_svc_key_id_t probe)
{
    int fails = 0;
    uint8_t d[FIELD_LEN + 1], pt[ECDHE_LEN + 1];

    printf("Mbed TLS behaviour (P-521 private scalar import, bits = 521):\n");
    memset(d, 0, sizeof(d));
    fails += probe_case("d = 0", probe_import(d, FIELD_LEN, P521_BITS), 0) != 0;
    d[FIELD_LEN - 1] = 1;
    fails += probe_case("d = 1", probe_import(d, FIELD_LEN, P521_BITS), 1) != 0;
    memcpy(d, P521_N, FIELD_LEN);
    d[FIELD_LEN - 1] -= 1;
    fails += probe_case("d = n - 1", probe_import(d, FIELD_LEN, P521_BITS), 1) != 0;
    memcpy(d, P521_N, FIELD_LEN);
    fails += probe_case("d = n", probe_import(d, FIELD_LEN, P521_BITS), 0) != 0;
    d[FIELD_LEN - 1] += 1;
    fails += probe_case("d = n + 1", probe_import(d, FIELD_LEN, P521_BITS), 0) != 0;
    memset(d, 0xff, FIELD_LEN);
    d[0] = 0x01;
    fails += probe_case("d = 2^521 - 1 (top octet 0x01, rest 0xff)",
                        probe_import(d, FIELD_LEN, P521_BITS), 0) != 0;
    memset(d, 0, FIELD_LEN);
    d[0] = 0x02;
    fails += probe_case("d = 2^521 (top octet 0x02)", probe_import(d, FIELD_LEN, P521_BITS),
                        0) != 0;
    fails += probe_case("vector 1 client scalar as 65 octets (leading 0x01 dropped)",
                        probe_import(v1->client_ecdhe_private.p + 1, FIELD_LEN - 1, P521_BITS),
                        0) != 0;
    memset(d, 0, sizeof(d));
    memcpy(d + 1, v1->server_ecdhe_private.p, FIELD_LEN);
    fails += probe_case("vector 1 server scalar as 67 octets (extra 0x00 prefix)",
                        probe_import(d, FIELD_LEN + 1, P521_BITS), 0) != 0;
    fails += probe_case("vector 1 server scalar (starts 0x00), bits = 0 (inferred)",
                        probe_import(v1->server_ecdhe_private.p, FIELD_LEN, 0), 1) != 0;

    printf("Mbed TLS behaviour (P-521 peer share, import and raw key agreement):\n");
    fails += probe_case("vector 1 client share, import",
                        validate_p521_public(v1->client_ecdhe_public.p, ECDHE_LEN), 1) != 0;
    /* X + p: same residue, non-canonical encoding (RFC 9846 requires
     * 0 <= X < p). p = 2^521 - 1 = 0x01ff..ff; X + p still fits 66 octets. */
    memcpy(pt, v1->client_ecdhe_public.p, ECDHE_LEN);
    if (p521_x_plus_p(v1->client_ecdhe_public.p + 1, pt + 1) == 0) {
        fails += probe_case("X replaced by X + p (non-canonical), import",
                            validate_p521_public(pt, ECDHE_LEN), 0) != 0;
        fails += probe_case("X replaced by X + p (non-canonical), key agreement",
                            probe_agree(probe, pt, ECDHE_LEN), 0) != 0;
    }
    /* Compressed form 0x02/0x03 || X (67 bytes): not allowed in TLS 1.3. */
    memcpy(pt, v1->client_ecdhe_public.p, 1 + FIELD_LEN);
    pt[0] = (uint8_t) (0x02 | (v1->client_ecdhe_public.p[ECDHE_LEN - 1] & 1));
    fails += probe_case("compressed form, 67 octets, import",
                        validate_p521_public(pt, 1 + FIELD_LEN), 0) != 0;
    fails += probe_case("compressed form, 67 octets, key agreement",
                        probe_agree(probe, pt, 1 + FIELD_LEN), 0) != 0;
    pt[0] = 0x00;
    fails += probe_case("point at infinity (single 0x00 octet), key agreement",
                        probe_agree(probe, pt, 1), 0) != 0;
    fails += probe_case("full 1701-octet key_exchange passed as the peer key",
                        probe_agree(probe, v1->client_key_exchange.p, CLIENT_LEN), 0) != 0;
    return fails ? -1 : 0;
}

static int cmd_check(const char *path)
{
    document doc;
    vector regen[NUM_VECTORS];
    size_t nregen = 0;
    mbedtls_svc_key_id_t probe = MBEDTLS_SVC_KEY_ID_INIT;
    int rc = -1;

    memset(regen, 0, sizeof(regen));
    if (load_document(path, &doc) != 0) {
        return -1;
    }
    CHECK(strcmp(doc.group, GROUP_NAME) == 0, "unexpected group %s", doc.group);
    CHECK(strcmp(doc.codepoint, CODEPOINT) == 0, "unexpected codepoint %s", doc.codepoint);
    for (size_t i = 0; i < doc.nvectors; i++) {
        size_t s;
        for (s = 0; s < NUM_VECTORS; s++) {
            if (strcmp(doc.vectors[i].name, VECTOR_SPECS[s].name) == 0) {
                break;
            }
        }
        CHECK(s < NUM_VECTORS, "unknown vector name %s", doc.vectors[i].name);
        /* Re-derive the inputs the way main.go does (ML-KEM values from the
         * same JSON vector), then check every field against the JSON. */
        if (make_vector(s, &doc.vectors[i], &regen[nregen]) != 0) {
            goto out;
        }
        nregen++;
        if (check_vector(&doc.vectors[i], &regen[nregen - 1]) != 0) {
            goto out;
        }
    }
    if (make_probe_key(&probe) != 0) {
        goto out;
    }
    for (size_t i = 0; i < doc.nnegs; i++) {
        if (check_negative(&doc.negs[i], &doc, probe) != 0) {
            goto out;
        }
    }
    if (run_probes(&doc.vectors[0], probe) != 0) {
        goto out;
    }
    printf("Recomputed by Mbed TLS: SHAKE256 inputs (ML-KEM seed, encaps randomness,\n"
           "  P-521 scalars incl. rejection sampling and server search), P-521 public\n"
           "  keys, ECDH both directions, share layout and lengths, shared secret\n"
           "  concatenation, SHA-384 handshake secrets (\"tls13 \" and \"dtls13\"\n"
           "  label prefixes), ECDHE negative-vector rejection.\n"
           "Taken as given (no ML-KEM in TF-PSA-Crypto 1.3.0): ML-KEM-1024\n"
           "  encapsulation key, ciphertext and shared secret; modulus check done by\n"
           "  this program's own code.\n");
    printf("All %zu vectors and %zu invalid shares verified (with the caveat above).\n",
           doc.nvectors, doc.nnegs);
    rc = 0;
out:
    if (!mbedtls_svc_key_id_is_null(probe) && psa_destroy_key(probe) != PSA_SUCCESS) {
        rc = -1;
    }
    for (size_t i = 0; i < nregen; i++) {
        vector_free(&regen[i]);
    }
    document_free(&doc);
    return rc;
}

/* ---- main ---------------------------------------------------------------- */

static void usage(void)
{
    fputs("usage: generate-mbedtls generate -mlkem-from FILE [-json OUT] [-md OUT] [-q]\n"
          "       generate-mbedtls check [-q] [FILE]\n", stderr);
}

int main(int argc, char **argv)
{
    int rc;
    psa_status_t st;

    if (argc < 2) {
        usage();
        return 2;
    }
    st = psa_crypto_init();
    if (st != PSA_SUCCESS) {
        errf("psa_crypto_init: %s", psa_status_name(st));
        return 1;
    }
    if (strcmp(argv[1], "generate") == 0) {
        const char *json = "test-vectors.json", *md = "secp521r1mlkem1024.md";
        const char *from = NULL;
        for (int i = 2; i < argc; i++) {
            if (i + 1 < argc && strcmp(argv[i], "-json") == 0) {
                json = argv[++i];
            } else if (i + 1 < argc && strcmp(argv[i], "-md") == 0) {
                md = argv[++i];
            } else if (i + 1 < argc && strcmp(argv[i], "-mlkem-from") == 0) {
                from = argv[++i];
            } else if (strcmp(argv[i], "-q") == 0) {
                g_verbose = 0;
            } else {
                usage();
                mbedtls_psa_crypto_free();
                return 2;
            }
        }
        if (from == NULL) {
            fputs("generate: -mlkem-from is required: Mbed TLS has no ML-KEM, so the\n"
                  "ML-KEM-1024 outputs are taken from that JSON file.\n", stderr);
            mbedtls_psa_crypto_free();
            return 2;
        }
        rc = cmd_generate(from, json, md);
    } else if (strcmp(argv[1], "check") == 0) {
        const char *path = "test-vectors.json";
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "-q") == 0) {
                g_verbose = 0;
            } else {
                path = argv[i];
            }
        }
        rc = cmd_check(path);
    } else {
        usage();
        mbedtls_psa_crypto_free();
        return 2;
    }
    mbedtls_psa_crypto_free();
    return rc == 0 ? 0 : 1;
}
