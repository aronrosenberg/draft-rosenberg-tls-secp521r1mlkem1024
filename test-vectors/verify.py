#!/usr/bin/env python3
"""Independently verify the SecP521r1MLKEM1024 test vectors.

The vectors in test-vectors.json are produced by the Go generator in
./generate. This script recomputes every value with code that shares nothing
with that generator:

  * P-521 arithmetic is implemented here from the curve parameters in
    SP 800-186.
  * ML-KEM-1024 key generation, encapsulation, and decapsulation are done by
    the OpenSSL command line tool (3.5 or later), using the seed and the
    encapsulation randomness from the vectors.
  * HKDF and the TLS 1.3 key schedule use Python's hmac and hashlib.

It also confirms that every invalid key share is rejected and reports which
check rejects it.

Usage:  python3 -I verify.py [test-vectors.json]
        OPENSSL=/path/to/openssl python3 -I verify.py
"""

import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile

# P-521 domain parameters (SP 800-186, Section 3.2.1.5).
P = 2**521 - 1
A = P - 3
B = int(
    "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef1"
    "09e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b50"
    "3f00", 16)
N = int(
    "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "fffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91"
    "386409", 16)
GX = int(
    "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d"
    "3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5"
    "bd66", 16)
GY = int(
    "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e"
    "662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd1"
    "6650", 16)
FIELD_LEN = 66
POINT_LEN = 1 + 2 * FIELD_LEN

MLKEM_EK_LEN = 1568
MLKEM_CT_LEN = 1568
MLKEM_SS_LEN = 32
MLKEM_Q = 3329
CLIENT_LEN = POINT_LEN + MLKEM_EK_LEN
SERVER_LEN = POINT_LEN + MLKEM_CT_LEN

# DER prefix of a SubjectPublicKeyInfo for ML-KEM-1024
# (id-alg-ml-kem-1024, 2.16.840.1.101.3.4.4.3), followed by the 1568-octet
# encapsulation key.
MLKEM1024_SPKI_PREFIX = bytes.fromhex(
    "30820632300b060960864801650304040303820621" "00")

OPENSSL = os.environ.get("OPENSSL", "openssl")


class Failure(Exception):
    pass


def check(cond, msg):
    if not cond:
        raise Failure(msg)


# --- P-521 -----------------------------------------------------------------

def on_curve(x, y):
    return (y * y - (x * x * x + A * x + B)) % P == 0


def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 + A) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def scalar_mult(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def encode_point(point):
    x, y = point
    return b"\x04" + x.to_bytes(FIELD_LEN, "big") + y.to_bytes(FIELD_LEN, "big")


def decode_point(data):
    """Validate an ECDHE share as Section 4.3.8.2 of RFC 9846 requires."""
    if len(data) != POINT_LEN:
        raise ValueError("wrong length")
    if data[0] != 4:
        raise ValueError("legacy_form is not 4 (uncompressed)")
    x = int.from_bytes(data[1:1 + FIELD_LEN], "big")
    y = int.from_bytes(data[1 + FIELD_LEN:], "big")
    if x >= P or y >= P:
        raise ValueError("coordinate out of range")
    if not on_curve(x, y):
        raise ValueError("point is not on the curve")
    return x, y


def private_scalar(data):
    check(len(data) == FIELD_LEN, "private scalar is not 66 octets")
    d = int.from_bytes(data, "big")
    check(1 <= d < N, "private scalar out of range")
    return d


def ecdh(private, peer_share):
    shared = scalar_mult(private, decode_point(peer_share))
    check(shared is not None, "ECDH produced the point at infinity")
    # Section 7.4.2 of RFC 9846: the x-coordinate, as a fixed-length octet
    # string the size of the field element, leading zeros preserved.
    return shared[0].to_bytes(FIELD_LEN, "big")


# --- ML-KEM-1024 via OpenSSL -----------------------------------------------

def run_openssl(*args):
    proc = subprocess.run([OPENSSL, *args], capture_output=True)
    return proc.returncode, proc.stdout, proc.stderr


def openssl_ok(*args):
    rc, out, err = run_openssl(*args)
    if rc != 0:
        raise Failure(f"openssl {' '.join(args)} failed: {err.decode(errors='replace')}")
    return out


def mlkem_from_seed(tmp, seed):
    dk = os.path.join(tmp, "dk.pem")
    openssl_ok("genpkey", "-algorithm", "ML-KEM-1024",
               "-pkeyopt", "hexseed:" + seed.hex(), "-out", dk)
    der = openssl_ok("pkey", "-in", dk, "-pubout", "-outform", "DER")
    check(der.startswith(MLKEM1024_SPKI_PREFIX), "unexpected ML-KEM-1024 SPKI prefix")
    ek = der[len(MLKEM1024_SPKI_PREFIX):]
    check(len(ek) == MLKEM_EK_LEN, "OpenSSL encapsulation key has the wrong length")
    return dk, ek


def write_spki(tmp, ek, name="ek.der"):
    path = os.path.join(tmp, name)
    with open(path, "wb") as f:
        f.write(MLKEM1024_SPKI_PREFIX + ek)
    return path


def mlkem_encaps(tmp, ek, randomness):
    ek_path = write_spki(tmp, ek)
    ct_path = os.path.join(tmp, "ct.bin")
    ss_path = os.path.join(tmp, "ss.bin")
    openssl_ok("pkeyutl", "-encap", "-pubin", "-keyform", "DER", "-inkey", ek_path,
               "-pkeyopt", "hexikme:" + randomness.hex(),
               "-out", ct_path, "-secret", ss_path)
    with open(ct_path, "rb") as f:
        ct = f.read()
    with open(ss_path, "rb") as f:
        ss = f.read()
    return ct, ss


def mlkem_decaps(tmp, dk_path, ct):
    ct_path = os.path.join(tmp, "ct-in.bin")
    ss_path = os.path.join(tmp, "ss-out.bin")
    with open(ct_path, "wb") as f:
        f.write(ct)
    openssl_ok("pkeyutl", "-decap", "-inkey", dk_path, "-in", ct_path, "-secret", ss_path)
    with open(ss_path, "rb") as f:
        return f.read()


def mlkem_modulus_check(ek):
    """FIPS 203, Section 7.2: ByteEncode12(ByteDecode12(ek[0:1536])) == ek[0:1536]."""
    if len(ek) != MLKEM_EK_LEN:
        return False
    t = ek[:384 * 4]
    for i in range(0, len(t), 3):
        c0 = t[i] | ((t[i + 1] & 0x0F) << 8)
        c1 = (t[i + 1] >> 4) | (t[i + 2] << 4)
        if c0 >= MLKEM_Q or c1 >= MLKEM_Q:
            return False
    return True


# --- TLS 1.3 key schedule ---------------------------------------------------

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha384).digest()


# HKDF-Expand-Label prefixes: "tls13 " (RFC 9846, Section 7.1) and "dtls13",
# with no trailing space (RFC 9147, Section 5.9).
TLS13_PREFIX = b"tls13 "
DTLS13_PREFIX = b"dtls13"


def hkdf_expand_label(prefix, secret, label, context, length):
    full = prefix + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(context)]) + context
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(secret, block + info + bytes([i]), hashlib.sha384).digest()
        out += block
        i += 1
    return out[:length]


def handshake_secret(prefix, shared_secret):
    hash_len = hashlib.sha384().digest_size
    early = hkdf_extract(b"\x00" * hash_len, b"\x00" * hash_len)
    derived = hkdf_expand_label(prefix, early, b"derived", hashlib.sha384(b"").digest(), hash_len)
    return hkdf_extract(derived, shared_secret)


# --- Checks ----------------------------------------------------------------

def h(v, field):
    return bytes.fromhex(v[field])


def verify_vector(tmp, v):
    name = v["name"]
    client_share = h(v, "client_key_exchange")
    server_share = h(v, "server_key_exchange")
    check(len(client_share) == CLIENT_LEN, f"{name}: client share length")
    check(len(server_share) == SERVER_LEN, f"{name}: server share length")

    # ECDHE.
    gen = (GX, GY)
    c_priv = private_scalar(h(v, "client_ecdhe_private"))
    s_priv = private_scalar(h(v, "server_ecdhe_private"))
    c_pub = encode_point(scalar_mult(c_priv, gen))
    s_pub = encode_point(scalar_mult(s_priv, gen))
    check(c_pub == h(v, "client_ecdhe_public"), f"{name}: client ECDHE public key")
    check(s_pub == h(v, "server_ecdhe_public"), f"{name}: server ECDHE public key")
    check(client_share[:POINT_LEN] == c_pub, f"{name}: client share does not start with the ECDHE share")
    check(server_share[:POINT_LEN] == s_pub, f"{name}: server share does not start with the ECDHE share")
    z_client = ecdh(c_priv, server_share[:POINT_LEN])
    z_server = ecdh(s_priv, client_share[:POINT_LEN])
    check(z_client == z_server == h(v, "ecdhe_shared_secret"), f"{name}: ECDHE shared secret")

    # ML-KEM-1024.
    dk_path, ek = mlkem_from_seed(tmp, h(v, "client_mlkem_seed"))
    check(ek == h(v, "client_mlkem_encapsulation_key"), f"{name}: ML-KEM encapsulation key")
    check(client_share[POINT_LEN:] == ek, f"{name}: client share does not end with the encapsulation key")
    check(mlkem_modulus_check(ek), f"{name}: encapsulation key fails the modulus check")
    ct, k_server = mlkem_encaps(tmp, client_share[POINT_LEN:], h(v, "server_mlkem_encaps_randomness"))
    check(ct == h(v, "server_mlkem_ciphertext"), f"{name}: ML-KEM ciphertext")
    check(server_share[POINT_LEN:] == ct, f"{name}: server share does not end with the ciphertext")
    k_client = mlkem_decaps(tmp, dk_path, server_share[POINT_LEN:])
    check(k_client == k_server == h(v, "mlkem_shared_secret"), f"{name}: ML-KEM shared secret")
    check(len(k_client) == MLKEM_SS_LEN, f"{name}: ML-KEM shared secret length")

    # Combined secret and key schedule.
    shared = z_client + k_client
    check(shared == h(v, "shared_secret"), f"{name}: shared secret is not ECDHE || ML-KEM")
    check(len(shared) == FIELD_LEN + MLKEM_SS_LEN, f"{name}: shared secret length")
    check(handshake_secret(TLS13_PREFIX, shared) == h(v, "handshake_secret_sha384"),
          f"{name}: handshake secret")
    check(handshake_secret(DTLS13_PREFIX, shared) == h(v, "handshake_secret_sha384_dtls13"),
          f"{name}: DTLS 1.3 handshake secret")


def rejection_reason(tmp, field, value):
    """Return why a peer would reject this key share, or None if it is valid."""
    if field == "client_key_exchange":
        if len(value) != CLIENT_LEN:
            return "length"
        try:
            decode_point(value[:POINT_LEN])
        except ValueError as e:
            return f"ECDHE share: {e}"
        if not mlkem_modulus_check(value[POINT_LEN:]):
            # Cross-check that OpenSSL also refuses this encapsulation key.
            rc, _, _ = run_openssl("pkey", "-pubin", "-inform", "DER", "-noout",
                                   "-in", write_spki(tmp, value[POINT_LEN:], "bad-ek.der"))
            check(rc != 0, "OpenSSL accepted an encapsulation key that fails the modulus check")
            return "ML-KEM encapsulation key modulus check"
        return None
    if field == "server_key_exchange":
        if len(value) != SERVER_LEN:
            return "length"
        try:
            decode_point(value[:POINT_LEN])
        except ValueError as e:
            return f"ECDHE share: {e}"
        return None
    raise Failure(f"unknown field {field}")


def verify_negative(tmp, n, vectors):
    name = n["name"]
    base = bytes.fromhex(vectors[n["base"]][n["field"]])
    expected = bytearray(base)
    for m in n.get("modifications", []):
        check(expected[m["offset"]] == int(m["old"], 16), f"{name}: old octet mismatch")
        expected[m["offset"]] = int(m["new"], 16)
    if "truncate_to" in n:
        expected = expected[:n["truncate_to"]]
    value = h(n, "value")
    check(bytes(expected) == value, f"{name}: value does not match the described change")
    check(n["expected_alert"] == "illegal_parameter", f"{name}: unexpected alert")
    reason = rejection_reason(tmp, n["field"], value)
    check(reason is not None, f"{name}: invalid share was not rejected")
    return reason


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "test-vectors.json")
    with open(path) as f:
        doc = json.load(f)
    check(doc["group"] == "SecP521r1MLKEM1024", "unexpected group name")
    vectors = {v["name"]: v for v in doc["vectors"]}

    with tempfile.TemporaryDirectory() as tmp:
        for v in doc["vectors"]:
            verify_vector(tmp, v)
            z = h(v, "ecdhe_shared_secret")
            print(f"ok   vector {v['name']}: {v['description']} (ECDHE secret starts {z[:2].hex()})")
        for n in doc["negative_vectors"]:
            reason = verify_negative(tmp, n, vectors)
            print(f"ok   {n['name']}: rejected by {n['checked_by']} ({reason})")
    print(f"All {len(doc['vectors'])} vectors and {len(doc['negative_vectors'])} invalid shares verified.")


if __name__ == "__main__":
    try:
        main()
    except Failure as e:
        print(f"FAIL {e}", file=sys.stderr)
        sys.exit(1)
