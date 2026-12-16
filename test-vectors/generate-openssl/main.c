/*
 * generate-openssl: a second, independent generator for the
 * SecP521r1MLKEM1024 test vectors in draft-rosenberg-tls-secp521r1mlkem1024.
 *
 * It uses OpenSSL libcrypto (3.5 or later) for every primitive and shares no
 * code with the Go generator in ../generate. It reproduces that generator's
 * input derivation exactly, so the two must write byte-identical files:
 *
 *   - a JSON file in the same schema and layout as Go's json.MarshalIndent;
 *   - the kramdown fragment that the draft pulls in with {::include}.
 *
 * Primitives:
 *
 *   input derivation  EVP_MD "SHAKE256", EVP_DigestFinalXOF
 *   P-521 keys        EVP_PKEY_fromdata ("EC", group P-521, private scalar
 *                     and the public point d*G from EC_POINT_mul),
 *                     EVP_PKEY_pairwise_check
 *   P-521 scalar      EVP_PKEY_private_check (1 <= d < n)
 *   P-521 peer share  EVP_PKEY_fromdata (encoded point), EVP_PKEY_public_check
 *   ECDH              EVP_PKEY_derive
 *   ML-KEM-1024       EVP_PKEY_fromdata (64-octet seed), EVP_PKEY_encapsulate
 *                     with OSSL_KEM_PARAM_IKME, EVP_PKEY_decapsulate
 *   key schedule      EVP_KDF "TLS13-KDF" (EXTRACT_ONLY, EXPAND_ONLY) with
 *                     OSSL_KDF_PARAM_PREFIX "tls13 " (TLS 1.3) or "dtls13"
 *                     (DTLS 1.3), cross-checked against EVP_KDF "HKDF"
 *                     (EXTRACT_ONLY)
 *   X + p             BIGNUM (BN_add of EC_GROUP_get0_field)
 *
 * Usage:  generate-openssl [-json test-vectors.json] [-md secp521r1mlkem1024.md]
 */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/obj_mac.h>
#include <openssl/opensslv.h>
#include <openssl/param_build.h>
#include <openssl/params.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL 3.5 or later is required (ML-KEM and TLS13-KDF)"
#endif

#define GROUP_NAME "SecP521r1MLKEM1024"
#define CODEPOINT "TBD" /* Not yet assigned by IANA. */

/* Sizes from the draft, FIPS 203 (ML-KEM-1024) and SEC 1 (P-521). */
#define ECDHE_LEN 133    /* Uncompressed P-521 point: 0x04 || X || Y. */
#define ECDHE_SS_LEN 66  /* P-521 field element / scalar length. */
#define MLKEM_SEED_LEN 64 /* d || z, FIPS 203 Algorithm 16. */
#define MLKEM_M_LEN 32   /* Encapsulation randomness m, Algorithm 17. */
#define MLKEM_EK_LEN 1568
#define MLKEM_CT_LEN 1568
#define MLKEM_SS_LEN 32
#define CLIENT_LEN (ECDHE_LEN + MLKEM_EK_LEN)
#define SERVER_LEN (ECDHE_LEN + MLKEM_CT_LEN)
#define SECRET_LEN (ECDHE_SS_LEN + MLKEM_SS_LEN)
#define SHA384_LEN 48
#define HEX_PER_LINE 64

/* Bound on rejection sampling so a systematic failure cannot loop forever. */
#define MAX_COUNTER 100000u

/* --- Error handling ------------------------------------------------------ */

/*
 * Every failure is fatal, as in the Go generator (log.Fatal): print the
 * message and the OpenSSL error queue and exit before any file is written.
 */
static void fatal(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    fputs("generate-openssl: ", stderr);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
    va_end(ap);
    ERR_print_errors_fp(stderr);
    exit(1);
}

#define CHECK(cond, what)                                                  \
    do {                                                                   \
        if (!(cond))                                                       \
            fatal("%s:%d: %s failed", __FILE__, __LINE__, (what));         \
    } while (0)

/* Returns the reason for the most recent OpenSSL error and clears the queue. */
static const char *take_error_reason(char *buf, size_t len)
{
    unsigned long e = ERR_peek_last_error();

    if (e == 0)
        snprintf(buf, len, "no error queued");
    else
        ERR_error_string_n(e, buf, len);
    ERR_clear_error();
    return buf;
}

/* --- Algorithms fetched once --------------------------------------------- */

static EVP_MD *md_shake256;
static EVP_MD *md_sha384;
static EVP_KDF *kdf_tls13;
static EVP_KDF *kdf_hkdf;
static EC_GROUP *p521_group;

static void fetch_algorithms(void)
{
    CHECK((p521_group = EC_GROUP_new_by_curve_name_ex(NULL, NULL, NID_secp521r1)) != NULL,
          "EC_GROUP_new_by_curve_name_ex(P-521)");
    CHECK((md_shake256 = EVP_MD_fetch(NULL, "SHAKE256", NULL)) != NULL, "fetch SHAKE256");
    CHECK((md_sha384 = EVP_MD_fetch(NULL, "SHA384", NULL)) != NULL, "fetch SHA384");
    CHECK((kdf_tls13 = EVP_KDF_fetch(NULL, "TLS13-KDF", NULL)) != NULL, "fetch TLS13-KDF");
    CHECK((kdf_hkdf = EVP_KDF_fetch(NULL, "HKDF", NULL)) != NULL, "fetch HKDF");
}

static void free_algorithms(void)
{
    EVP_MD_free(md_shake256);
    EVP_MD_free(md_sha384);
    EVP_KDF_free(kdf_tls13);
    EVP_KDF_free(kdf_hkdf);
    EC_GROUP_free(p521_group);
}

/* --- Input derivation ----------------------------------------------------- */

/*
 * Every input is n octets of
 *
 *   SHAKE256("SecP521r1MLKEM1024 test vector <name> <field>" || uint32be(counter))
 *
 * exactly as derive() in ../generate/main.go.
 */
static void derive(const char *vector_name, const char *field, uint32_t counter,
                   unsigned char *out, size_t n)
{
    char label[256];
    unsigned char c[4];
    int len;
    EVP_MD_CTX *ctx;

    len = snprintf(label, sizeof(label), "%s test vector %s %s", GROUP_NAME, vector_name, field);
    CHECK(len > 0 && (size_t)len < sizeof(label), "label formatting");
    c[0] = (unsigned char)(counter >> 24);
    c[1] = (unsigned char)(counter >> 16);
    c[2] = (unsigned char)(counter >> 8);
    c[3] = (unsigned char)counter;

    CHECK((ctx = EVP_MD_CTX_new()) != NULL, "EVP_MD_CTX_new");
    CHECK(EVP_DigestInit_ex2(ctx, md_shake256, NULL) == 1, "EVP_DigestInit_ex2(SHAKE256)");
    CHECK(EVP_DigestUpdate(ctx, label, (size_t)len) == 1, "EVP_DigestUpdate(label)");
    CHECK(EVP_DigestUpdate(ctx, c, sizeof(c)) == 1, "EVP_DigestUpdate(counter)");
    CHECK(EVP_DigestFinalXOF(ctx, out, n) == 1, "EVP_DigestFinalXOF");
    EVP_MD_CTX_free(ctx);
}

/* --- P-521 ---------------------------------------------------------------- */

/*
 * Imports a raw 66-octet big-endian scalar d as a P-521 private key. Returns
 * NULL if libcrypto rejects the scalar.
 *
 * Two libcrypto behaviours shape this function:
 *
 *   - OpenSSL 3.5 does not compute the public point when EVP_PKEY_fromdata
 *     is given only the private scalar (4.x does), and the key then has no
 *     public key to export. So the public point d*G is computed with
 *     libcrypto's EC_POINT_mul and supplied alongside the scalar, and
 *     EVP_PKEY_pairwise_check confirms the two belong together.
 *
 *   - EVP_PKEY_fromdata accepts d = 0 and d >= n, so the range check
 *     1 <= d < n (what Go's ecdh.P521().NewPrivateKey enforces) is
 *     EVP_PKEY_private_check.
 */
static EVP_PKEY *p521_private_import(const unsigned char d[ECDHE_SS_LEN])
{
    BIGNUM *bn = NULL;
    EC_POINT *point = NULL;
    unsigned char pub[ECDHE_LEN];
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *check = NULL;
    int ok;

    CHECK((bn = BN_bin2bn(d, ECDHE_SS_LEN, NULL)) != NULL, "BN_bin2bn");

    /* Public point d*G in uncompressed SEC 1 form (RFC 9846, Section 4.3.8.2). */
    CHECK((point = EC_POINT_new(p521_group)) != NULL, "EC_POINT_new");
    CHECK(EC_POINT_mul(p521_group, point, bn, NULL, NULL, NULL) == 1, "EC_POINT_mul");
    if (EC_POINT_is_at_infinity(p521_group, point)) {
        /* d is a multiple of n (for example 0): not a valid scalar. */
        EC_POINT_free(point);
        BN_clear_free(bn);
        return NULL;
    }
    CHECK(EC_POINT_point2oct(p521_group, point, POINT_CONVERSION_UNCOMPRESSED, pub, sizeof(pub),
                             NULL) == ECDHE_LEN,
          "EC_POINT_point2oct");

    CHECK((bld = OSSL_PARAM_BLD_new()) != NULL, "OSSL_PARAM_BLD_new");
    CHECK(OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, "P-521", 0) == 1,
          "push group name");
    CHECK(OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, bn) == 1, "push private key");
    CHECK(OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub)) == 1,
          "push public key");
    CHECK((params = OSSL_PARAM_BLD_to_param(bld)) != NULL, "OSSL_PARAM_BLD_to_param");
    CHECK((ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL)) != NULL, "EVP_PKEY_CTX_new_from_name(EC)");
    CHECK(EVP_PKEY_fromdata_init(ctx) == 1, "EVP_PKEY_fromdata_init(EC)");

    ok = EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) == 1;
    if (ok) {
        CHECK((check = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL)) != NULL,
              "EVP_PKEY_CTX_new_from_pkey");
        ok = EVP_PKEY_private_check(check) == 1;
        if (ok)
            CHECK(EVP_PKEY_pairwise_check(check) == 1, "EVP_PKEY_pairwise_check(P-521)");
        EVP_PKEY_CTX_free(check);
    }
    if (!ok) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
        ERR_clear_error();
    }

    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    EC_POINT_free(point);
    BN_clear_free(bn);
    return pkey;
}

/*
 * Rejection-samples a P-521 private key starting at *counter, exactly as
 * p521Scalar() in ../generate/main.go: 66 octets of SHAKE256 output with the
 * top octet masked to its low bit (n < 2^521), accepted iff 1 <= d < n. On
 * return *counter is one past the counter that was used.
 */
static EVP_PKEY *p521_scalar(const char *vector_name, const char *field, uint32_t *counter,
                             unsigned char d[ECDHE_SS_LEN])
{
    for (;; (*counter)++) {
        EVP_PKEY *pkey;

        CHECK(*counter < MAX_COUNTER, "P-521 scalar rejection sampling bound");
        derive(vector_name, field, *counter, d, ECDHE_SS_LEN);
        d[0] &= 0x01;
        if ((pkey = p521_private_import(d)) != NULL) {
            (*counter)++;
            return pkey;
        }
    }
}

/*
 * Exports a P-521 key's public point. TLS 1.3 (RFC 9846, Section 4.3.8.2)
 * uses the uncompressed SEC 1 form, which is libcrypto's default.
 */
static void p521_public_bytes(const EVP_PKEY *pkey, unsigned char out[ECDHE_LEN])
{
    size_t len = 0;

    CHECK(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, out,
                                          ECDHE_LEN, &len) == 1,
          "get P-521 encoded public key");
    CHECK(len == ECDHE_LEN && out[0] == 0x04, "P-521 public key is not a 133-octet uncompressed point");
}

/* Reads back the private scalar as a fixed-length 66-octet string. */
static void p521_private_bytes(const EVP_PKEY *pkey, unsigned char out[ECDHE_SS_LEN])
{
    BIGNUM *bn = NULL;

    CHECK(EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &bn) == 1, "get P-521 private key");
    CHECK(BN_bn2binpad(bn, out, ECDHE_SS_LEN) == ECDHE_SS_LEN, "BN_bn2binpad(private key)");
    BN_clear_free(bn);
}

/*
 * Imports a peer's P-521 key share and validates it (RFC 9846, Section
 * 4.3.8.2: the point must be on the curve). Returns NULL, with the libcrypto
 * reason in reason[], if libcrypto rejects it.
 */
static EVP_PKEY *p521_public_import(const unsigned char *point, size_t len, char *reason,
                                    size_t reason_len)
{
    OSSL_PARAM params[3];
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY_CTX *check = NULL;
    EVP_PKEY *pkey = NULL;

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "P-521", 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)point, len);
    params[2] = OSSL_PARAM_construct_end();

    CHECK((ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL)) != NULL, "EVP_PKEY_CTX_new_from_name(EC)");
    CHECK(EVP_PKEY_fromdata_init(ctx) == 1, "EVP_PKEY_fromdata_init(EC)");
    if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        snprintf(reason, reason_len, "EVP_PKEY_fromdata: ");
        take_error_reason(reason + strlen(reason), reason_len - strlen(reason));
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    CHECK((check = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL)) != NULL, "EVP_PKEY_CTX_new_from_pkey");
    if (EVP_PKEY_public_check(check) != 1) {
        snprintf(reason, reason_len, "EVP_PKEY_public_check: ");
        take_error_reason(reason + strlen(reason), reason_len - strlen(reason));
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(check);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/*
 * ECDH (RFC 9846, Section 7.4.2): the shared secret is the x-coordinate of
 * the shared point as a fixed-length 66-octet string, leading zeros kept.
 */
static void p521_ecdh(EVP_PKEY *priv, EVP_PKEY *peer, unsigned char out[ECDHE_SS_LEN])
{
    EVP_PKEY_CTX *ctx;
    size_t len = 0;

    CHECK((ctx = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL)) != NULL, "EVP_PKEY_CTX_new_from_pkey");
    CHECK(EVP_PKEY_derive_init(ctx) == 1, "EVP_PKEY_derive_init");
    CHECK(EVP_PKEY_derive_set_peer_ex(ctx, peer, 1) == 1, "EVP_PKEY_derive_set_peer_ex");
    CHECK(EVP_PKEY_derive(ctx, NULL, &len) == 1, "EVP_PKEY_derive (size)");
    CHECK(len == ECDHE_SS_LEN, "ECDH output size is not 66 octets");
    CHECK(EVP_PKEY_derive(ctx, out, &len) == 1, "EVP_PKEY_derive");
    CHECK(len == ECDHE_SS_LEN, "ECDH secret is not 66 octets");
    EVP_PKEY_CTX_free(ctx);
}

/* --- ML-KEM-1024 ---------------------------------------------------------- */

/*
 * ML-KEM.KeyGen_internal(d, z) from the 64-octet seed d || z (FIPS 203,
 * Algorithm 16), via EVP_PKEY_fromdata with OSSL_PKEY_PARAM_ML_KEM_SEED.
 */
static EVP_PKEY *mlkem_from_seed(const unsigned char seed[MLKEM_SEED_LEN])
{
    OSSL_PARAM params[2];
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, (void *)seed,
                                                  MLKEM_SEED_LEN);
    params[1] = OSSL_PARAM_construct_end();
    CHECK((ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL)) != NULL,
          "EVP_PKEY_CTX_new_from_name(ML-KEM-1024)");
    CHECK(EVP_PKEY_fromdata_init(ctx) == 1, "EVP_PKEY_fromdata_init(ML-KEM-1024)");
    CHECK(EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) == 1,
          "EVP_PKEY_fromdata(ML-KEM-1024 seed)");
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static void mlkem_public_bytes(const EVP_PKEY *pkey, unsigned char out[MLKEM_EK_LEN])
{
    size_t len = 0;

    CHECK(EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, out, MLKEM_EK_LEN, &len) == 1,
          "get ML-KEM-1024 encapsulation key");
    CHECK(len == MLKEM_EK_LEN, "ML-KEM-1024 encapsulation key is not 1568 octets");
}

/*
 * Imports a peer's encapsulation key. libcrypto applies the FIPS 203,
 * Section 7.2 input checks (length and modulus). Returns NULL, with the
 * libcrypto reason in reason[], if it rejects the key.
 */
static EVP_PKEY *mlkem_public_import(const unsigned char *ek, size_t len, char *reason,
                                     size_t reason_len)
{
    OSSL_PARAM params[2];
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)ek, len);
    params[1] = OSSL_PARAM_construct_end();
    CHECK((ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL)) != NULL,
          "EVP_PKEY_CTX_new_from_name(ML-KEM-1024)");
    CHECK(EVP_PKEY_fromdata_init(ctx) == 1, "EVP_PKEY_fromdata_init(ML-KEM-1024)");
    if (EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        snprintf(reason, reason_len, "EVP_PKEY_fromdata: ");
        take_error_reason(reason + strlen(reason), reason_len - strlen(reason));
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/*
 * ML-KEM.Encaps_internal(ek, m) (FIPS 203, Algorithm 17) with the fixed
 * randomness m supplied as OSSL_KEM_PARAM_IKME. libcrypto uses the IKME for
 * one encapsulation only (a second EVP_PKEY_encapsulate on the same context
 * draws fresh randomness), so each context does exactly one. The size query
 * with NULL buffers does not consume it.
 */
static void mlkem_encapsulate(EVP_PKEY *ek, const unsigned char m[MLKEM_M_LEN],
                              unsigned char ct[MLKEM_CT_LEN], unsigned char ss[MLKEM_SS_LEN])
{
    OSSL_PARAM params[2];
    EVP_PKEY_CTX *ctx;
    size_t ct_len = 0, ss_len = 0;

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, (void *)m, MLKEM_M_LEN);
    params[1] = OSSL_PARAM_construct_end();
    CHECK((ctx = EVP_PKEY_CTX_new_from_pkey(NULL, ek, NULL)) != NULL, "EVP_PKEY_CTX_new_from_pkey");
    CHECK(EVP_PKEY_encapsulate_init(ctx, params) == 1, "EVP_PKEY_encapsulate_init(ikme)");
    CHECK(EVP_PKEY_encapsulate(ctx, NULL, &ct_len, NULL, &ss_len) == 1, "EVP_PKEY_encapsulate (sizes)");
    CHECK(ct_len == MLKEM_CT_LEN && ss_len == MLKEM_SS_LEN, "ML-KEM-1024 encapsulation sizes");
    CHECK(EVP_PKEY_encapsulate(ctx, ct, &ct_len, ss, &ss_len) == 1, "EVP_PKEY_encapsulate");
    CHECK(ct_len == MLKEM_CT_LEN && ss_len == MLKEM_SS_LEN, "ML-KEM-1024 encapsulation output sizes");
    EVP_PKEY_CTX_free(ctx);
}

/*
 * ML-KEM.Decaps (FIPS 203, Algorithm 21). Returns 0, with the libcrypto
 * reason in reason[], if libcrypto rejects the ciphertext.
 */
static int mlkem_decapsulate(EVP_PKEY *dk, const unsigned char *ct, size_t ct_len,
                             unsigned char ss[MLKEM_SS_LEN], char *reason, size_t reason_len)
{
    EVP_PKEY_CTX *ctx;
    size_t ss_len = MLKEM_SS_LEN;
    int ok;

    CHECK((ctx = EVP_PKEY_CTX_new_from_pkey(NULL, dk, NULL)) != NULL, "EVP_PKEY_CTX_new_from_pkey");
    CHECK(EVP_PKEY_decapsulate_init(ctx, NULL) == 1, "EVP_PKEY_decapsulate_init");
    /*
     * A ciphertext of the wrong length makes this return 0 without queueing
     * an OpenSSL error (OpenSSL 4.1.1), so the reason records the length.
     */
    ok = EVP_PKEY_decapsulate(ctx, ss, &ss_len, ct, ct_len) == 1;
    if (!ok) {
        snprintf(reason, reason_len, "EVP_PKEY_decapsulate of a %zu-octet ciphertext: ", ct_len);
        take_error_reason(reason + strlen(reason), reason_len - strlen(reason));
    } else {
        CHECK(ss_len == MLKEM_SS_LEN, "ML-KEM-1024 shared secret is not 32 octets");
    }
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

/* --- TLS 1.3 key schedule (RFC 9846, Section 7.1) -------------------------- */

/*
 * HKDF-Expand-Label label prefixes: "tls13 " for TLS 1.3 (RFC 9846, Section
 * 7.1) and "dtls13" for DTLS 1.3 (RFC 9147, Section 5.9). Both are 6 octets;
 * the DTLS one has no trailing space.
 */
static const char tls13_prefix[] = "tls13 ";
static const char dtls13_prefix[] = "dtls13";

/*
 * TLS13-KDF in EXTRACT_ONLY mode. With salt == NULL it is plain
 * HKDF-Extract(0, ikm). With a salt it first computes
 * Derive-Secret(salt, "derived", "") itself, with the given label prefix,
 * and extracts with that.
 */
static void tls13_extract(const char *prefix, const unsigned char *salt, const unsigned char *ikm,
                          size_t ikm_len, unsigned char out[SHA384_LEN])
{
    OSSL_PARAM params[7], *p = params;
    EVP_KDF_CTX *kctx;

    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, "EXTRACT_ONLY", 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA384", 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len);
    if (salt != NULL) {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, SHA384_LEN);
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PREFIX, (void *)prefix,
                                                 strlen(prefix));
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_LABEL, (void *)"derived", 7);
    }
    *p = OSSL_PARAM_construct_end();

    CHECK((kctx = EVP_KDF_CTX_new(kdf_tls13)) != NULL, "EVP_KDF_CTX_new(TLS13-KDF)");
    CHECK(EVP_KDF_derive(kctx, out, SHA384_LEN, params) == 1, "EVP_KDF_derive(TLS13-KDF extract)");
    EVP_KDF_CTX_free(kctx);
}

/*
 * HKDF-Expand-Label(secret, label, context, length) via TLS13-KDF EXPAND_ONLY,
 * with the given label prefix.
 */
static void tls13_expand_label(const char *prefix, const unsigned char secret[SHA384_LEN],
                               const char *label, const unsigned char *context,
                               size_t context_len, unsigned char *out, size_t out_len)
{
    OSSL_PARAM params[7], *p = params;
    EVP_KDF_CTX *kctx;

    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, "EXPAND_ONLY", 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA384", 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)secret, SHA384_LEN);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PREFIX, (void *)prefix, strlen(prefix));
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_LABEL, (void *)label, strlen(label));
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_DATA, (void *)context, context_len);
    *p = OSSL_PARAM_construct_end();

    CHECK((kctx = EVP_KDF_CTX_new(kdf_tls13)) != NULL, "EVP_KDF_CTX_new(TLS13-KDF)");
    CHECK(EVP_KDF_derive(kctx, out, out_len, params) == 1, "EVP_KDF_derive(TLS13-KDF expand)");
    EVP_KDF_CTX_free(kctx);
}

/* Plain RFC 5869 HKDF-Extract(salt, ikm) with SHA-384 via the "HKDF" KDF. */
static void hkdf_extract(const unsigned char salt[SHA384_LEN], const unsigned char *ikm,
                         size_t ikm_len, unsigned char out[SHA384_LEN])
{
    OSSL_PARAM params[5], *p = params;
    EVP_KDF_CTX *kctx;

    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, "EXTRACT_ONLY", 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA384", 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, SHA384_LEN);
    *p = OSSL_PARAM_construct_end();

    CHECK((kctx = EVP_KDF_CTX_new(kdf_hkdf)) != NULL, "EVP_KDF_CTX_new(HKDF)");
    CHECK(EVP_KDF_derive(kctx, out, SHA384_LEN, params) == 1, "EVP_KDF_derive(HKDF extract)");
    EVP_KDF_CTX_free(kctx);
}

/*
 * The TLS 1.3 key schedule with SHA-384 and no PSK, up to the Handshake
 * Secret, with the hybrid shared secret as the (EC)DHE input:
 *
 *   Early Secret     = HKDF-Extract(0, 0)
 *   derived          = Derive-Secret(Early Secret, "derived", "")
 *                    = HKDF-Expand-Label(Early, "derived", SHA-384(""), 48)
 *   Handshake Secret = HKDF-Extract(derived, shared_secret)
 *
 * HKDF-Expand-Label uses the given label prefix: "tls13 " for TLS 1.3, or
 * "dtls13" for DTLS 1.3 (RFC 9147, Section 5.9), whose full "derived" label
 * is then "dtls13derived".
 *
 * The last step is computed twice: with the explicit "derived" value and
 * plain HKDF, and with TLS13-KDF doing the "derived" step internally.
 */
static void handshake_secret(const char *prefix, const unsigned char shared[SECRET_LEN],
                             unsigned char out[SHA384_LEN])
{
    static const unsigned char zeros[SHA384_LEN];
    unsigned char early[SHA384_LEN], empty_hash[SHA384_LEN], derived[SHA384_LEN];
    unsigned char hs_internal[SHA384_LEN];
    unsigned int hash_len = 0;

    tls13_extract(prefix, NULL, zeros, sizeof(zeros), early);

    CHECK(EVP_Digest("", 0, empty_hash, &hash_len, md_sha384, NULL) == 1, "EVP_Digest(SHA384)");
    CHECK(hash_len == SHA384_LEN, "SHA-384 output length");
    tls13_expand_label(prefix, early, "derived", empty_hash, sizeof(empty_hash), derived,
                       sizeof(derived));

    hkdf_extract(derived, shared, SECRET_LEN, out);

    tls13_extract(prefix, early, shared, SECRET_LEN, hs_internal);
    CHECK(memcmp(out, hs_internal, SHA384_LEN) == 0,
          "HKDF and TLS13-KDF disagree on the Handshake Secret");

    OPENSSL_cleanse(early, sizeof(early));
    OPENSSL_cleanse(derived, sizeof(derived));
    OPENSSL_cleanse(hs_internal, sizeof(hs_internal));
}

/* --- Vectors -------------------------------------------------------------- */

struct vector {
    const char *name;
    const char *description;

    /* Inputs. */
    unsigned char client_mlkem_seed[MLKEM_SEED_LEN];
    unsigned char client_ecdhe_private[ECDHE_SS_LEN];
    unsigned char server_ecdhe_private[ECDHE_SS_LEN];
    unsigned char server_mlkem_encaps_randomness[MLKEM_M_LEN];

    /* Outputs. */
    unsigned char client_ecdhe_public[ECDHE_LEN];
    unsigned char client_mlkem_encapsulation_key[MLKEM_EK_LEN];
    unsigned char client_key_exchange[CLIENT_LEN];
    unsigned char server_ecdhe_public[ECDHE_LEN];
    unsigned char server_mlkem_ciphertext[MLKEM_CT_LEN];
    unsigned char server_key_exchange[SERVER_LEN];
    unsigned char ecdhe_shared_secret[ECDHE_SS_LEN];
    unsigned char mlkem_shared_secret[MLKEM_SS_LEN];
    unsigned char shared_secret[SECRET_LEN];
    unsigned char handshake_secret_sha384[SHA384_LEN];
    /* The same with the DTLS 1.3 label prefix "dtls13" (RFC 9147, Section 5.9). */
    unsigned char handshake_secret_sha384_dtls13[SHA384_LEN];
};

/* Predicates on the ECDHE shared secret that select each positive vector. */
static int accept_leading_01(const unsigned char *ss) { return ss[0] == 0x01; }
static int accept_leading_00(const unsigned char *ss) { return ss[0] == 0x00 && ss[1] != 0x00; }
static int accept_leading_0000(const unsigned char *ss) { return ss[0] == 0x00 && ss[1] == 0x00; }

/*
 * Builds one positive vector, mirroring makeVector() in ../generate/main.go.
 * The server ECDHE scalar is re-drawn, continuing the counter, until
 * accept() holds for the ECDHE shared secret.
 */
static void make_vector(struct vector *v, const char *name, const char *description,
                        int (*accept)(const unsigned char *ss))
{
    EVP_PKEY *client_ecdhe, *server_ecdhe = NULL, *client_mlkem;
    EVP_PKEY *peer_ecdhe, *peer_mlkem, *peer_server_ecdhe;
    unsigned char d[ECDHE_SS_LEN], ss[ECDHE_SS_LEN];
    unsigned char server_ecdhe_ss[ECDHE_SS_LEN], client_ecdhe_ss[ECDHE_SS_LEN];
    unsigned char server_mlkem_ss[MLKEM_SS_LEN], client_mlkem_ss[MLKEM_SS_LEN];
    unsigned char client_secret[SECRET_LEN];
    unsigned char client_pub[ECDHE_LEN];
    char reason[256];
    uint32_t counter;

    memset(v, 0, sizeof(*v));
    v->name = name;
    v->description = description;

    derive(name, "client_mlkem_seed", 0, v->client_mlkem_seed, MLKEM_SEED_LEN);
    derive(name, "server_mlkem_encaps_randomness", 0, v->server_mlkem_encaps_randomness, MLKEM_M_LEN);

    counter = 0;
    client_ecdhe = p521_scalar(name, "client_ecdhe_private", &counter, d);
    p521_private_bytes(client_ecdhe, v->client_ecdhe_private);
    CHECK(memcmp(d, v->client_ecdhe_private, ECDHE_SS_LEN) == 0, "client scalar round trip");
    p521_public_bytes(client_ecdhe, client_pub);
    CHECK((peer_ecdhe = p521_public_import(client_pub, ECDHE_LEN, reason, sizeof(reason))) != NULL,
          "import of the client's own public key");

    /* Search for a server scalar whose ECDHE secret has the wanted form. */
    for (counter = 0;;) {
        EVP_PKEY_free(server_ecdhe);
        server_ecdhe = p521_scalar(name, "server_ecdhe_private", &counter, d);
        p521_ecdh(server_ecdhe, peer_ecdhe, ss);
        if (accept(ss))
            break;
    }
    memcpy(v->ecdhe_shared_secret, ss, ECDHE_SS_LEN);
    p521_private_bytes(server_ecdhe, v->server_ecdhe_private);
    CHECK(memcmp(d, v->server_ecdhe_private, ECDHE_SS_LEN) == 0, "server scalar round trip");

    /* Client: build the key share (draft: ECDHE share || ML-KEM ek). */
    client_mlkem = mlkem_from_seed(v->client_mlkem_seed);
    memcpy(v->client_ecdhe_public, client_pub, ECDHE_LEN);
    mlkem_public_bytes(client_mlkem, v->client_mlkem_encapsulation_key);
    memcpy(v->client_key_exchange, v->client_ecdhe_public, ECDHE_LEN);
    memcpy(v->client_key_exchange + ECDHE_LEN, v->client_mlkem_encapsulation_key, MLKEM_EK_LEN);

    /* Server: parse the client share, encapsulate, build the server share. */
    EVP_PKEY_free(peer_ecdhe);
    CHECK((peer_ecdhe = p521_public_import(v->client_key_exchange, ECDHE_LEN, reason,
                                           sizeof(reason))) != NULL,
          "server import of the client ECDHE share");
    CHECK((peer_mlkem = mlkem_public_import(v->client_key_exchange + ECDHE_LEN, MLKEM_EK_LEN, reason,
                                            sizeof(reason))) != NULL,
          "server import of the client ML-KEM encapsulation key");
    mlkem_encapsulate(peer_mlkem, v->server_mlkem_encaps_randomness, v->server_mlkem_ciphertext,
                      server_mlkem_ss);
    p521_ecdh(server_ecdhe, peer_ecdhe, server_ecdhe_ss);
    p521_public_bytes(server_ecdhe, v->server_ecdhe_public);
    memcpy(v->server_key_exchange, v->server_ecdhe_public, ECDHE_LEN);
    memcpy(v->server_key_exchange + ECDHE_LEN, v->server_mlkem_ciphertext, MLKEM_CT_LEN);
    /* Draft: shared secret = ECDHE secret (66) || ML-KEM shared secret (32). */
    memcpy(v->shared_secret, server_ecdhe_ss, ECDHE_SS_LEN);
    memcpy(v->shared_secret + ECDHE_SS_LEN, server_mlkem_ss, MLKEM_SS_LEN);
    memcpy(v->mlkem_shared_secret, server_mlkem_ss, MLKEM_SS_LEN);

    /* Client: process the server share and check both sides agree. */
    CHECK((peer_server_ecdhe = p521_public_import(v->server_key_exchange, ECDHE_LEN, reason,
                                                  sizeof(reason))) != NULL,
          "client import of the server ECDHE share");
    p521_ecdh(client_ecdhe, peer_server_ecdhe, client_ecdhe_ss);
    CHECK(mlkem_decapsulate(client_mlkem, v->server_key_exchange + ECDHE_LEN, MLKEM_CT_LEN,
                            client_mlkem_ss, reason, sizeof(reason)),
          "client decapsulation");
    memcpy(client_secret, client_ecdhe_ss, ECDHE_SS_LEN);
    memcpy(client_secret + ECDHE_SS_LEN, client_mlkem_ss, MLKEM_SS_LEN);
    if (memcmp(client_secret, v->shared_secret, SECRET_LEN) != 0
        || memcmp(client_ecdhe_ss, v->ecdhe_shared_secret, ECDHE_SS_LEN) != 0)
        fatal("%s: client and server shared secrets differ", name);

    handshake_secret(tls13_prefix, v->shared_secret, v->handshake_secret_sha384);
    handshake_secret(dtls13_prefix, v->shared_secret, v->handshake_secret_sha384_dtls13);
    CHECK(memcmp(v->handshake_secret_sha384, v->handshake_secret_sha384_dtls13, SHA384_LEN) != 0,
          "TLS 1.3 and DTLS 1.3 Handshake Secrets are distinct");

    EVP_PKEY_free(client_ecdhe);
    EVP_PKEY_free(server_ecdhe);
    EVP_PKEY_free(client_mlkem);
    EVP_PKEY_free(peer_ecdhe);
    EVP_PKEY_free(peer_mlkem);
    EVP_PKEY_free(peer_server_ecdhe);
    OPENSSL_cleanse(d, sizeof(d));
}

/* --- Negative vectors ----------------------------------------------------- */

struct modification {
    int offset;
    unsigned char old_value;
    unsigned char new_value;
};

struct negative_vector {
    const char *name;
    const char *description;
    const char *base;
    const char *field;
    const char *checked_by;
    const char *expected_alert;
    struct modification mods[ECDHE_SS_LEN]; /* X + p may change every X octet. */
    int n_mods;
    int truncate_to; /* 0: not truncated (omitted from the JSON). */
    unsigned char value[CLIENT_LEN > SERVER_LEN ? CLIENT_LEN : SERVER_LEN];
    size_t value_len;
};

static void negative_init(struct negative_vector *n, const struct vector *base, const char *name,
                          const char *description, const char *field, const char *checked_by)
{
    int client = strcmp(field, "client_key_exchange") == 0;
    const unsigned char *src = client ? base->client_key_exchange : base->server_key_exchange;
    size_t len = client ? CLIENT_LEN : SERVER_LEN;

    memset(n, 0, sizeof(*n));
    n->name = name;
    n->description = description;
    n->base = base->name;
    n->field = field;
    n->checked_by = checked_by;
    n->expected_alert = "illegal_parameter";
    memcpy(n->value, src, len);
    n->value_len = len;
}

static void negative_modify(struct negative_vector *n, int offset, unsigned char value)
{
    CHECK((size_t)n->n_mods < sizeof(n->mods) / sizeof(n->mods[0]) && offset >= 0 && (size_t)offset < n->value_len, "modification bounds");
    n->mods[n->n_mods].offset = offset;
    n->mods[n->n_mods].old_value = n->value[offset];
    n->mods[n->n_mods].new_value = value;
    n->n_mods++;
    n->value[offset] = value;
}

static void negative_truncate(struct negative_vector *n, int len)
{
    n->truncate_to = len;
    n->value_len = (size_t)len;
}

/* Requires that libcrypto rejects a P-521 share. */
static void must_reject_ecdhe(const struct negative_vector *n)
{
    char reason[256];
    EVP_PKEY *pkey = p521_public_import(n->value, ECDHE_LEN, reason, sizeof(reason));

    if (pkey != NULL)
        fatal("%s: libcrypto accepted the invalid P-521 point", n->name);
    printf("ok   %s: rejected by libcrypto (%s)\n", n->name, reason);
}

/* Requires that libcrypto accepts a P-521 share (the unmodified half). */
static void must_accept_ecdhe(const struct negative_vector *n)
{
    char reason[256];
    EVP_PKEY *pkey = p521_public_import(n->value, ECDHE_LEN, reason, sizeof(reason));

    if (pkey == NULL)
        fatal("%s: libcrypto rejected the unmodified P-521 point: %s", n->name, reason);
    EVP_PKEY_free(pkey);
}

/* Requires that libcrypto rejects an ML-KEM-1024 encapsulation key. */
static void must_reject_mlkem_ek(const struct negative_vector *n)
{
    char reason[256];
    EVP_PKEY *pkey = mlkem_public_import(n->value + ECDHE_LEN, n->value_len - ECDHE_LEN, reason,
                                         sizeof(reason));

    if (pkey != NULL)
        fatal("%s: libcrypto accepted the invalid ML-KEM-1024 encapsulation key", n->name);
    printf("ok   %s: rejected by libcrypto (%s)\n", n->name, reason);
}

/* Requires that libcrypto accepts an ML-KEM-1024 encapsulation key. */
static void must_accept_mlkem_ek(const struct negative_vector *n)
{
    char reason[256];
    EVP_PKEY *pkey = mlkem_public_import(n->value + ECDHE_LEN, n->value_len - ECDHE_LEN, reason,
                                         sizeof(reason));

    if (pkey == NULL)
        fatal("%s: libcrypto rejected the unmodified encapsulation key: %s", n->name, reason);
    EVP_PKEY_free(pkey);
}

/*
 * Derives the malformed key shares from vector 1, mirroring negatives() in
 * ../generate/main.go, and confirms that libcrypto itself rejects each one.
 * n[] must have room for 7 entries.
 */
static int make_negatives(const struct vector *base, struct negative_vector *n)
{
    const int last = ECDHE_LEN - 1;
    EVP_PKEY *client_mlkem;
    BIGNUM *x, *x_plus_p;
    unsigned char ss[MLKEM_SS_LEN], x_plus_p_bytes[ECDHE_SS_LEN];
    char reason[256];
    int i = 0, k;

    /* Last octet of the client's Y coordinate flipped: not on the curve. */
    negative_init(&n[i], base, "client_ecdhe_point_not_on_curve",
                  "The client's P-521 point does not satisfy the curve equation.",
                  "client_key_exchange", "server");
    negative_modify(&n[i], last, base->client_key_exchange[last] ^ 0x01);
    must_reject_ecdhe(&n[i]);
    must_accept_mlkem_ek(&n[i]);
    i++;

    /* legacy_form 4 (uncompressed) changed to 2 (compressed), same length. */
    negative_init(&n[i], base, "client_ecdhe_point_bad_format",
                  "The client's P-521 share has legacy_form 2 instead of 4.",
                  "client_key_exchange", "server");
    negative_modify(&n[i], 0, 0x02);
    must_reject_ecdhe(&n[i]);
    must_accept_mlkem_ek(&n[i]);
    i++;

    /*
     * X coordinate (octets 1..66) replaced by X + p, p = 2^521 - 1. It is
     * congruent to X modulo p but not in [0, p - 1], which RFC 9846, Section
     * 4.3.8.2 requires. The 66-octet field has 7 unused high bits, so X + p
     * still fits. Every changed octet is recorded, in increasing offset order.
     */
    negative_init(&n[i], base, "client_ecdhe_coordinate_out_of_range",
                  "The x-coordinate X of the client's P-521 point is replaced by X + p, which "
                  "is congruent to X modulo p but not less than p.",
                  "client_key_exchange", "server");
    CHECK((x = BN_bin2bn(base->client_key_exchange + 1, ECDHE_SS_LEN, NULL)) != NULL, "BN_bin2bn(X)");
    CHECK((x_plus_p = BN_new()) != NULL, "BN_new");
    CHECK(BN_add(x_plus_p, x, EC_GROUP_get0_field(p521_group)) == 1, "BN_add(X, p)");
    CHECK(BN_cmp(x_plus_p, EC_GROUP_get0_field(p521_group)) >= 0, "X + p >= p");
    CHECK(BN_bn2binpad(x_plus_p, x_plus_p_bytes, ECDHE_SS_LEN) == ECDHE_SS_LEN,
          "BN_bn2binpad(X + p)");
    for (k = 0; k < ECDHE_SS_LEN; k++)
        if (x_plus_p_bytes[k] != base->client_key_exchange[1 + k])
            negative_modify(&n[i], 1 + k, x_plus_p_bytes[k]);
    CHECK(n[i].n_mods > 0, "X + p changes the encoding");
    BN_free(x_plus_p);
    BN_free(x);
    must_reject_ecdhe(&n[i]);
    must_accept_mlkem_ek(&n[i]);
    i++;

    /*
     * First 12-bit coefficient of the encapsulation key set to 4095 (>= q =
     * 3329): ByteDecode12 takes octet 0 and the low nibble of octet 1, so
     * the FIPS 203, Section 7.2 modulus check fails.
     */
    negative_init(&n[i], base, "client_mlkem_encapsulation_key_modulus",
                  "The first coefficient of the client's ML-KEM-1024 encapsulation "
                  "key is 4095, which fails the modulus check of FIPS 203, Section 7.2.",
                  "client_key_exchange", "server");
    negative_modify(&n[i], ECDHE_LEN, 0xff);
    negative_modify(&n[i], ECDHE_LEN + 1, base->client_key_exchange[ECDHE_LEN + 1] | 0x0f);
    must_accept_ecdhe(&n[i]);
    must_reject_mlkem_ek(&n[i]);
    i++;

    /* Client share one octet short: the encapsulation key is 1567 octets. */
    negative_init(&n[i], base, "client_key_exchange_truncated",
                  "The client's key_exchange value is 1700 bytes instead of 1701, so the ML-KEM-1024 encapsulation key is 1567 bytes.",
                  "client_key_exchange", "server");
    negative_truncate(&n[i], CLIENT_LEN - 1);
    must_accept_ecdhe(&n[i]);
    must_reject_mlkem_ek(&n[i]);
    i++;

    /* Server's P-521 point not on the curve. */
    negative_init(&n[i], base, "server_ecdhe_point_not_on_curve",
                  "The server's P-521 point does not satisfy the curve equation.",
                  "server_key_exchange", "client");
    negative_modify(&n[i], last, base->server_key_exchange[last] ^ 0x01);
    must_reject_ecdhe(&n[i]);
    i++;

    /* Server share one octet short: the ciphertext is 1567 octets. */
    negative_init(&n[i], base, "server_key_exchange_truncated",
                  "The server's key_exchange value is 1700 bytes instead of 1701, so the "
                  "ML-KEM-1024 ciphertext is 1567 bytes.",
                  "server_key_exchange", "client");
    negative_truncate(&n[i], SERVER_LEN - 1);
    must_accept_ecdhe(&n[i]);
    client_mlkem = mlkem_from_seed(base->client_mlkem_seed);
    if (mlkem_decapsulate(client_mlkem, n[i].value + ECDHE_LEN, n[i].value_len - ECDHE_LEN, ss,
                          reason, sizeof(reason)))
        fatal("%s: libcrypto decapsulated a 1567-octet ciphertext", n[i].name);
    printf("ok   %s: rejected by libcrypto (%s)\n", n[i].name, reason);
    EVP_PKEY_free(client_mlkem);
    i++;

    return i;
}

/* --- Output --------------------------------------------------------------- */

static void put_hex(FILE *f, const unsigned char *b, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < n; i++) {
        fputc(digits[b[i] >> 4], f);
        fputc(digits[b[i] & 0x0f], f);
    }
}

/*
 * A JSON string with the escaping of Go's encoding/json: '"', '\\' and
 * control characters, and also '<', '>', '&', U+2028 and U+2029 (Go's
 * HTML-safe default).
 */
static void json_string(FILE *f, const char *s)
{
    const unsigned char *p = (const unsigned char *)s;

    fputc('"', f);
    for (; *p != '\0'; p++) {
        if (*p == '"' || *p == '\\') {
            fputc('\\', f);
            fputc(*p, f);
        } else if (*p == '\n') {
            fputs("\\n", f);
        } else if (*p == '\r') {
            fputs("\\r", f);
        } else if (*p == '\t') {
            fputs("\\t", f);
        } else if (*p < 0x20 || *p == '<' || *p == '>' || *p == '&') {
            fprintf(f, "\\u%04x", *p);
        } else if (p[0] == 0xe2 && p[1] == 0x80 && (p[2] == 0xa8 || p[2] == 0xa9)) {
            fprintf(f, "\\u202%c", p[2] == 0xa8 ? '8' : '9');
            p += 2;
        } else {
            fputc(*p, f);
        }
    }
    fputc('"', f);
}

static void json_indent(FILE *f, int depth)
{
    int i;

    for (i = 0; i < depth; i++)
        fputs("  ", f);
}

static void json_key(FILE *f, int depth, const char *key)
{
    json_indent(f, depth);
    json_string(f, key);
    fputs(": ", f);
}

static void json_end_member(FILE *f, int last)
{
    fputs(last ? "\n" : ",\n", f);
}

static void json_str_member(FILE *f, int depth, const char *key, const char *value, int last)
{
    json_key(f, depth, key);
    json_string(f, value);
    json_end_member(f, last);
}

static void json_hex_member(FILE *f, int depth, const char *key, const unsigned char *b, size_t n,
                            int last)
{
    json_key(f, depth, key);
    fputc('"', f);
    put_hex(f, b, n);
    fputc('"', f);
    json_end_member(f, last);
}

static void json_int_member(FILE *f, int depth, const char *key, int value, int last)
{
    json_key(f, depth, key);
    fprintf(f, "%d", value);
    json_end_member(f, last);
}

/* The layout of json.MarshalIndent(doc, "", "  ") followed by a newline. */
static void write_json(FILE *f, const struct vector *v, int nv, const struct negative_vector *n, int nn)
{
    int i, j;

    fputs("{\n", f);
    json_str_member(f, 1, "group", GROUP_NAME, 0);
    json_str_member(f, 1, "codepoint", CODEPOINT, 0);
    json_str_member(f, 1, "note",
                    "IANA has not yet assigned a code point. "
                    "Inputs are derived with SHAKE256 from fixed labels; see test-vectors/generate.",
                    0);

    json_key(f, 1, "vectors");
    fputs("[\n", f);
    for (i = 0; i < nv; i++) {
        json_indent(f, 2);
        fputs("{\n", f);
        json_str_member(f, 3, "name", v[i].name, 0);
        json_str_member(f, 3, "description", v[i].description, 0);
        json_hex_member(f, 3, "client_mlkem_seed", v[i].client_mlkem_seed, MLKEM_SEED_LEN, 0);
        json_hex_member(f, 3, "client_ecdhe_private", v[i].client_ecdhe_private, ECDHE_SS_LEN, 0);
        json_hex_member(f, 3, "server_ecdhe_private", v[i].server_ecdhe_private, ECDHE_SS_LEN, 0);
        json_hex_member(f, 3, "server_mlkem_encaps_randomness", v[i].server_mlkem_encaps_randomness,
                        MLKEM_M_LEN, 0);
        json_hex_member(f, 3, "client_ecdhe_public", v[i].client_ecdhe_public, ECDHE_LEN, 0);
        json_hex_member(f, 3, "client_mlkem_encapsulation_key", v[i].client_mlkem_encapsulation_key,
                        MLKEM_EK_LEN, 0);
        json_hex_member(f, 3, "client_key_exchange", v[i].client_key_exchange, CLIENT_LEN, 0);
        json_hex_member(f, 3, "server_ecdhe_public", v[i].server_ecdhe_public, ECDHE_LEN, 0);
        json_hex_member(f, 3, "server_mlkem_ciphertext", v[i].server_mlkem_ciphertext, MLKEM_CT_LEN, 0);
        json_hex_member(f, 3, "server_key_exchange", v[i].server_key_exchange, SERVER_LEN, 0);
        json_hex_member(f, 3, "ecdhe_shared_secret", v[i].ecdhe_shared_secret, ECDHE_SS_LEN, 0);
        json_hex_member(f, 3, "mlkem_shared_secret", v[i].mlkem_shared_secret, MLKEM_SS_LEN, 0);
        json_hex_member(f, 3, "shared_secret", v[i].shared_secret, SECRET_LEN, 0);
        json_hex_member(f, 3, "handshake_secret_sha384", v[i].handshake_secret_sha384, SHA384_LEN, 0);
        json_hex_member(f, 3, "handshake_secret_sha384_dtls13", v[i].handshake_secret_sha384_dtls13,
                        SHA384_LEN, 1);
        json_indent(f, 2);
        fputs(i + 1 < nv ? "},\n" : "}\n", f);
    }
    json_indent(f, 1);
    fputs("],\n", f);

    json_key(f, 1, "negative_vectors");
    fputs("[\n", f);
    for (i = 0; i < nn; i++) {
        json_indent(f, 2);
        fputs("{\n", f);
        json_str_member(f, 3, "name", n[i].name, 0);
        json_str_member(f, 3, "description", n[i].description, 0);
        json_str_member(f, 3, "base", n[i].base, 0);
        json_str_member(f, 3, "field", n[i].field, 0);
        json_str_member(f, 3, "checked_by", n[i].checked_by, 0);
        json_str_member(f, 3, "expected_alert", n[i].expected_alert, 0);
        /* Go's omitempty: no "modifications" when empty, no "truncate_to" when 0. */
        if (n[i].n_mods > 0) {
            json_key(f, 3, "modifications");
            fputs("[\n", f);
            for (j = 0; j < n[i].n_mods; j++) {
                char hex[3];

                json_indent(f, 4);
                fputs("{\n", f);
                json_int_member(f, 5, "offset", n[i].mods[j].offset, 0);
                snprintf(hex, sizeof(hex), "%02x", n[i].mods[j].old_value);
                json_str_member(f, 5, "old", hex, 0);
                snprintf(hex, sizeof(hex), "%02x", n[i].mods[j].new_value);
                json_str_member(f, 5, "new", hex, 1);
                json_indent(f, 4);
                fputs(j + 1 < n[i].n_mods ? "},\n" : "}\n", f);
            }
            json_indent(f, 3);
            fputs("],\n", f);
        }
        if (n[i].truncate_to != 0)
            json_int_member(f, 3, "truncate_to", n[i].truncate_to, 0);
        json_hex_member(f, 3, "value", n[i].value, n[i].value_len, 1);
        json_indent(f, 2);
        fputs(i + 1 < nn ? "},\n" : "}\n", f);
    }
    json_indent(f, 1);
    fputs("]\n", f);
    fputs("}\n", f);
}

/* A labelled value wrapped so that every line fits in an RFC artwork block. */
static void md_hex(FILE *f, const char *label, const unsigned char *b, size_t n)
{
    size_t off = 0, chunk = HEX_PER_LINE / 2;

    fprintf(f, "%s (%zu bytes):\n", label, n);
    do {
        size_t len = n - off < chunk ? n - off : chunk;

        fputs("  ", f);
        put_hex(f, b + off, len);
        fputc('\n', f);
        off += len;
    } while (off < n);
}

static void write_markdown(FILE *f, const struct vector *v, int nv, const struct negative_vector *n,
                           int nn)
{
    int i, j;

    fputs("<!-- Generated by test-vectors/generate. Do not edit by hand. -->\n\n", f);
    for (i = 0; i < nv; i++) {
        char anchor[64];
        size_t k;

        snprintf(anchor, sizeof(anchor), "%s", v[i].name);
        for (k = 0; anchor[k] != '\0'; k++)
            if (anchor[k] == '_')
                anchor[k] = '-';
        fprintf(f, "## Vector %d: %s {#vector-%s}\n\n", i + 1, v[i].description, anchor);
        fputs("~~~ test-vectors\n", f);
        md_hex(f, "client_mlkem_seed", v[i].client_mlkem_seed, MLKEM_SEED_LEN);
        md_hex(f, "client_ecdhe_private", v[i].client_ecdhe_private, ECDHE_SS_LEN);
        md_hex(f, "server_ecdhe_private", v[i].server_ecdhe_private, ECDHE_SS_LEN);
        md_hex(f, "server_mlkem_encaps_randomness", v[i].server_mlkem_encaps_randomness, MLKEM_M_LEN);
        md_hex(f, "client_key_exchange", v[i].client_key_exchange, CLIENT_LEN);
        md_hex(f, "server_key_exchange", v[i].server_key_exchange, SERVER_LEN);
        md_hex(f, "ecdhe_shared_secret", v[i].ecdhe_shared_secret, ECDHE_SS_LEN);
        md_hex(f, "mlkem_shared_secret", v[i].mlkem_shared_secret, MLKEM_SS_LEN);
        md_hex(f, "shared_secret", v[i].shared_secret, SECRET_LEN);
        md_hex(f, "handshake_secret_sha384", v[i].handshake_secret_sha384, SHA384_LEN);
        md_hex(f, "handshake_secret_sha384_dtls13", v[i].handshake_secret_sha384_dtls13, SHA384_LEN);
        fputs("~~~\n\n", f);
    }

    fputs("## Invalid Key Shares {#vector-invalid}\n\n", f);
    fputs("Each entry below is derived from Vector 1 by the listed changes. ", f);
    fputs("Offsets are zero-based byte positions within the key_exchange value. ", f);
    fputs("The full modified values are in {{TestVectors}}.\n\n", f);
    fputs("~~~ test-vectors\n", f);
    for (i = 0; i < nn; i++) {
        if (i > 0)
            fputc('\n', f);
        fprintf(f, "name: %s\n", n[i].name);
        fprintf(f, "field: %s\n", n[i].field);
        for (j = 0; j < n[i].n_mods; j++)
            fprintf(f, "change: offset %d, 0x%02x -> 0x%02x\n", n[i].mods[j].offset,
                    n[i].mods[j].old_value, n[i].mods[j].new_value);
        if (n[i].truncate_to != 0)
            fprintf(f, "change: last byte removed (%d bytes)\n", n[i].truncate_to);
        fprintf(f, "checked_by: %s\n", n[i].checked_by);
        fprintf(f, "expected_alert: %s\n", n[i].expected_alert);
    }
    fputs("~~~\n", f);
}

static FILE *open_output(const char *path)
{
    FILE *f = fopen(path, "w");

    if (f == NULL)
        fatal("cannot open %s for writing", path);
    return f;
}

static void close_output(FILE *f, const char *path)
{
    int write_error = ferror(f);

    if (fclose(f) != 0 || write_error)
        fatal("error writing %s", path);
}

static void usage(void)
{
    fputs("usage: generate-openssl [-json test-vectors.json] [-md secp521r1mlkem1024.md]\n", stderr);
    exit(2);
}

int main(int argc, char **argv)
{
    const char *json_path = "test-vectors.json";
    const char *md_path = "secp521r1mlkem1024.md";
    static struct vector vectors[3];
    static struct negative_vector negatives[7];
    int i, n_neg;
    FILE *f;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-json") == 0 && i + 1 < argc)
            json_path = argv[++i];
        else if (strcmp(argv[i], "-md") == 0 && i + 1 < argc)
            md_path = argv[++i];
        else
            usage();
    }

    if (OpenSSL_version_num() < 0x30500000L)
        fatal("libcrypto is %s; 3.5 or later is required", OpenSSL_version(OPENSSL_VERSION));
    printf("using %s\n", OpenSSL_version(OPENSSL_VERSION));
    fetch_algorithms();

    make_vector(&vectors[0], "1", "ECDHE Shared Secret with No Leading Zero Byte", accept_leading_01);
    make_vector(&vectors[1], "2", "ECDHE Shared Secret with One Leading Zero Byte", accept_leading_00);
    make_vector(&vectors[2], "3", "ECDHE Shared Secret with Two Leading Zero Bytes", accept_leading_0000);
    for (i = 0; i < 3; i++)
        printf("ok   vector %s: %s (ECDHE secret starts %02x%02x)\n", vectors[i].name,
               vectors[i].description, vectors[i].ecdhe_shared_secret[0],
               vectors[i].ecdhe_shared_secret[1]);
    n_neg = make_negatives(&vectors[0], negatives);

    f = open_output(json_path);
    write_json(f, vectors, 3, negatives, n_neg);
    close_output(f, json_path);
    f = open_output(md_path);
    write_markdown(f, vectors, 3, negatives, n_neg);
    close_output(f, md_path);

    free_algorithms();
    return 0;
}
