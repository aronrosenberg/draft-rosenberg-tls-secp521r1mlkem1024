//! `generate-rust`: a third `SecP521r1MLKEM1024` test vector generator, written
//! in Rust against the `RustCrypto` crates only (`p521`, `ml-kem`, `shake`,
//! `hkdf`, `sha2`). It shares no code with the Go reference generator
//! (`test-vectors/generate`), OpenSSL or Mbed TLS.
//!
//! It mirrors `test-vectors/generate/main.go` step for step, so that its output
//! can be compared byte for byte with the committed `test-vectors.json` and
//! `secp521r1mlkem1024.md`. Unlike `generate-mbedtls`, it computes the
//! ML-KEM-1024 values itself.
//!
//! Usage (from the test-vectors directory):
//!
//!     cargo run --release --locked --manifest-path generate-rust/Cargo.toml -- \
//!         -json test-vectors.json -md secp521r1mlkem1024.md

use std::fmt::Write as _;
use std::process::exit;

use hkdf::Hkdf;
use ml_kem::array::Array;
use ml_kem::{
    Ciphertext, Decapsulate, DecapsulationKey1024, EncapsulationKey1024, Key, KeyExport, MlKem1024,
    Seed,
};
use p521::{PublicKey, SecretKey, elliptic_curve::sec1::ToSec1Point};
use serde::Serialize;
use sha2::{Digest, Sha384};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

const GROUP_NAME: &str = "SecP521r1MLKEM1024";
const ECDHE_LEN: usize = 133; // Uncompressed P-521 point: 0x04 || X (66) || Y (66).
const ECDHE_SS_LEN: usize = 66; // P-521 shared secret: X coordinate, fixed length.
const MLKEM_EK_LEN: usize = 1568;
const MLKEM_CT_LEN: usize = 1568;
const MLKEM_SS_LEN: usize = 32;
const MLKEM_SEED_LEN: usize = 64;
const MLKEM_M_LEN: usize = 32;
const CLIENT_LEN: usize = ECDHE_LEN + MLKEM_EK_LEN;
const SERVER_LEN: usize = ECDHE_LEN + MLKEM_CT_LEN;
const SECRET_LEN: usize = ECDHE_SS_LEN + MLKEM_SS_LEN;
const SHA384_LEN: usize = 48;
const HEX_PER_LINE: usize = 64;

// Label prefixes for HKDF-Expand-Label: "tls13 " for TLS 1.3 (Section 7.1 of
// RFC 9846) and "dtls13" for DTLS 1.3 (Section 5.9 of RFC 9147).
const TLS13_PREFIX: &str = "tls13 ";
const DTLS13_PREFIX: &str = "dtls13";

macro_rules! fatal {
    ($($arg:tt)*) => {{
        eprintln!("generate-rust: {}", format!($($arg)*));
        exit(1)
    }};
}

// Field order and names match the Go generator's JSON exactly. Byte strings
// are serialized as lowercase hex.
#[derive(Serialize)]
struct Vector {
    name: String,
    description: String,

    // Inputs.
    #[serde(with = "hex::serde")]
    client_mlkem_seed: Vec<u8>,
    #[serde(with = "hex::serde")]
    client_ecdhe_private: Vec<u8>,
    #[serde(with = "hex::serde")]
    server_ecdhe_private: Vec<u8>,
    #[serde(with = "hex::serde")]
    server_mlkem_encaps_randomness: Vec<u8>,

    // Outputs.
    #[serde(with = "hex::serde")]
    client_ecdhe_public: Vec<u8>,
    #[serde(with = "hex::serde")]
    client_mlkem_encapsulation_key: Vec<u8>,
    #[serde(with = "hex::serde")]
    client_key_exchange: Vec<u8>,
    #[serde(with = "hex::serde")]
    server_ecdhe_public: Vec<u8>,
    #[serde(with = "hex::serde")]
    server_mlkem_ciphertext: Vec<u8>,
    #[serde(with = "hex::serde")]
    server_key_exchange: Vec<u8>,
    #[serde(with = "hex::serde")]
    ecdhe_shared_secret: Vec<u8>,
    #[serde(with = "hex::serde")]
    mlkem_shared_secret: Vec<u8>,
    #[serde(with = "hex::serde")]
    shared_secret: Vec<u8>,
    #[serde(with = "hex::serde")]
    handshake_secret_sha384: Vec<u8>,
    // The same computation with the DTLS 1.3 label prefix "dtls13"
    // (Section 5.9 of RFC 9147) in place of "tls13 ".
    #[serde(with = "hex::serde")]
    handshake_secret_sha384_dtls13: Vec<u8>,
}

#[derive(Serialize)]
struct Modification {
    offset: usize,
    old: String,
    new: String,
}

#[derive(Serialize)]
struct NegativeVector {
    name: String,
    description: String,
    base: String,
    field: String,
    checked_by: String,
    expected_alert: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    modifications: Vec<Modification>,
    #[serde(skip_serializing_if = "is_zero")]
    truncate_to: usize,
    #[serde(with = "hex::serde")]
    value: Vec<u8>,
}

// serde's skip_serializing_if passes the field by reference.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Serialize)]
struct Document {
    group: String,
    codepoint: String,
    note: String,
    vectors: Vec<Vector>,
    negative_vectors: Vec<NegativeVector>,
}

/// Returns n bytes of SHAKE256 output over a domain-separated label:
/// `SHAKE256("SecP521r1MLKEM1024 test vector <name> <field>" || uint32_be(counter))`.
fn derive(vector_name: &str, field: &str, counter: u32, n: usize) -> Vec<u8> {
    let mut h = Shake256::default();
    h.update(format!("{GROUP_NAME} test vector {vector_name} {field}").as_bytes());
    h.update(&counter.to_be_bytes());
    let mut out = vec![0u8; n];
    h.finalize_xof().read(&mut out);
    out
}

/// Derives a valid P-521 private scalar (1 <= d < n) by rejection sampling,
/// starting at the given counter. Returns the key and the counter one past the
/// one that was used.
fn p521_scalar(vector_name: &str, field: &str, mut counter: u32) -> (SecretKey, u32) {
    loop {
        let mut b = derive(vector_name, field, counter, ECDHE_SS_LEN);
        b[0] &= 0x01; // n < 2^521, so keep only the low bit of the top byte.
        if let Ok(k) = SecretKey::from_slice(&b) {
            if k.to_bytes().as_slice() != b.as_slice() {
                fatal!("P-521 scalar round trip changed the encoding");
            }
            return (k, counter + 1);
        }
        counter += 1;
    }
}

/// The uncompressed SEC1 encoding of a P-521 public key (133 bytes).
fn encode_point(pk: &PublicKey) -> Vec<u8> {
    let enc = pk.as_affine().to_sec1_point(false).as_bytes().to_vec();
    if enc.len() != ECDHE_LEN || enc[0] != 0x04 {
        fatal!("unexpected P-521 public key encoding");
    }
    enc
}

/// Parses a peer's ECDHE share as Section 4.3.8.2 of RFC 9846 requires: exactly
/// 133 bytes in the uncompressed form, with the coordinate range and curve
/// checks done by p521.
fn parse_point(share: &[u8]) -> Option<PublicKey> {
    if share.len() != ECDHE_LEN || share[0] != 0x04 {
        return None;
    }
    PublicKey::from_sec1_bytes(share).ok()
}

/// ECDH (Section 7.4.2 of RFC 9846): the x-coordinate of the shared point as a
/// fixed-length 66-byte string, leading zeros kept.
fn ecdh(sk: &SecretKey, peer: &PublicKey) -> Vec<u8> {
    let ss = sk.diffie_hellman(peer).raw_secret_bytes().to_vec();
    if ss.len() != ECDHE_SS_LEN {
        fatal!(
            "P-521 ECDH secret is {} bytes, want {ECDHE_SS_LEN}",
            ss.len()
        );
    }
    ss
}

/// HKDF-Expand-Label from Section 7.1 of RFC 9846, with the label prefix as a
/// parameter.
fn hkdf_expand_label(
    prefix: &str,
    secret: &[u8],
    label: &str,
    context: &[u8],
    length: usize,
) -> Vec<u8> {
    let full = format!("{prefix}{label}");
    let mut info = Vec::new();
    info.extend_from_slice(
        &u16::try_from(length)
            .expect("HKDF length fits in u16")
            .to_be_bytes(),
    );
    info.push(u8::try_from(full.len()).expect("label fits in 255 bytes"));
    info.extend_from_slice(full.as_bytes());
    info.push(u8::try_from(context.len()).expect("context fits in 255 bytes"));
    info.extend_from_slice(context);
    let hk = Hkdf::<Sha384>::from_prk(secret).unwrap_or_else(|_| fatal!("bad PRK length"));
    let mut out = vec![0u8; length];
    hk.expand(&info, &mut out)
        .unwrap_or_else(|_| fatal!("HKDF-Expand failed"));
    out
}

/// Runs the TLS 1.3 key schedule (Section 7.1 of RFC 9846) with SHA-384 and no
/// PSK up to the Handshake Secret, using the given HKDF-Expand-Label prefix.
fn handshake_secret(prefix: &str, shared_secret: &[u8]) -> Vec<u8> {
    let zeros = [0u8; SHA384_LEN];
    let (early, _) = Hkdf::<Sha384>::extract(Some(&zeros), &zeros);
    let empty_hash = Sha384::digest(b"");
    let derived = hkdf_expand_label(prefix, &early, "derived", &empty_hash, SHA384_LEN);
    let (hs, _) = Hkdf::<Sha384>::extract(Some(&derived), shared_secret);
    hs.to_vec()
}

fn mlkem_ek(bytes: &[u8]) -> Option<EncapsulationKey1024> {
    let key = Key::<EncapsulationKey1024>::try_from(bytes).ok()?;
    EncapsulationKey1024::new(&key).ok()
}

/// Builds one positive vector. The server ECDHE scalar is re-drawn until
/// `accept()` returns true for the ECDHE shared secret, which lets the vectors
/// exercise specific encodings (for example, leading zero octets).
fn make_vector(name: &str, description: &str, accept: fn(&[u8]) -> bool) -> Vector {
    let seed = derive(name, "client_mlkem_seed", 0, MLKEM_SEED_LEN);
    let m = derive(name, "server_mlkem_encaps_randomness", 0, MLKEM_M_LEN);
    let (client_ecdhe, _) = p521_scalar(name, "client_ecdhe_private", 0);

    let mut counter = 0u32;
    let (server_ecdhe, ecdhe_ss) = loop {
        let (k, next) = p521_scalar(name, "server_ecdhe_private", counter);
        counter = next;
        let ss = ecdh(&k, &client_ecdhe.public_key());
        if accept(&ss) {
            break (k, ss);
        }
    };

    // Client: build the key share.
    let dk = DecapsulationKey1024::from_seed(
        Seed::try_from(seed.as_slice()).unwrap_or_else(|_| fatal!("bad ML-KEM seed length")),
    );
    let client_ek = dk.encapsulation_key().to_bytes().to_vec();
    let client_pub = encode_point(&client_ecdhe.public_key());
    let client_share = [client_pub.as_slice(), client_ek.as_slice()].concat();

    // Server: parse the client share, encapsulate, build the server share.
    let peer_ecdhe = parse_point(&client_share[..ECDHE_LEN])
        .unwrap_or_else(|| fatal!("{name}: server rejected the client ECDHE share"));
    let ek = mlkem_ek(&client_share[ECDHE_LEN..])
        .unwrap_or_else(|| fatal!("{name}: server rejected the client encapsulation key"));
    let m_arr: Array<u8, _> =
        Array::try_from(m.as_slice()).unwrap_or_else(|_| fatal!("bad m length"));
    let (ct, mlkem_ss) = ek.encapsulate_deterministic(&m_arr);
    let ct = ct.to_vec();
    let mlkem_ss = mlkem_ss.to_vec();
    let server_ecdhe_ss = ecdh(&server_ecdhe, &peer_ecdhe);
    let server_pub = encode_point(&server_ecdhe.public_key());
    let server_share = [server_pub.as_slice(), ct.as_slice()].concat();
    let server_secret = [server_ecdhe_ss.as_slice(), mlkem_ss.as_slice()].concat();

    // Client: process the server share and check both sides agree.
    let peer_server_ecdhe = parse_point(&server_share[..ECDHE_LEN])
        .unwrap_or_else(|| fatal!("{name}: client rejected the server ECDHE share"));
    let client_ecdhe_ss = ecdh(&client_ecdhe, &peer_server_ecdhe);
    let ct_arr = Ciphertext::<MlKem1024>::try_from(&server_share[ECDHE_LEN..])
        .unwrap_or_else(|_| fatal!("{name}: ML-KEM ciphertext has the wrong length"));
    let client_mlkem_ss = dk.decapsulate(&ct_arr).to_vec();
    let client_secret = [client_ecdhe_ss.as_slice(), client_mlkem_ss.as_slice()].concat();
    if client_secret != server_secret || client_ecdhe_ss != ecdhe_ss {
        fatal!("{name}: client and server shared secrets differ");
    }

    let v = Vector {
        name: name.to_string(),
        description: description.to_string(),
        client_mlkem_seed: seed,
        client_ecdhe_private: client_ecdhe.to_bytes().to_vec(),
        server_ecdhe_private: server_ecdhe.to_bytes().to_vec(),
        server_mlkem_encaps_randomness: m,
        client_ecdhe_public: client_pub,
        client_mlkem_encapsulation_key: client_ek,
        client_key_exchange: client_share,
        server_ecdhe_public: server_pub,
        server_mlkem_ciphertext: ct,
        server_key_exchange: server_share,
        ecdhe_shared_secret: ecdhe_ss,
        mlkem_shared_secret: mlkem_ss,
        handshake_secret_sha384: handshake_secret(TLS13_PREFIX, &server_secret),
        handshake_secret_sha384_dtls13: handshake_secret(DTLS13_PREFIX, &server_secret),
        shared_secret: server_secret,
    };
    check_lengths(&v);
    v
}

fn check_lengths(v: &Vector) {
    let check = |field: &str, b: &[u8], n: usize| {
        if b.len() != n {
            fatal!("{}: {field} is {} bytes, want {n}", v.name, b.len());
        }
    };
    check("client_key_exchange", &v.client_key_exchange, CLIENT_LEN);
    check("server_key_exchange", &v.server_key_exchange, SERVER_LEN);
    check("ecdhe_shared_secret", &v.ecdhe_shared_secret, ECDHE_SS_LEN);
    check("mlkem_shared_secret", &v.mlkem_shared_secret, MLKEM_SS_LEN);
    check("shared_secret", &v.shared_secret, SECRET_LEN);
}

/// Applies (offset, new byte) edits to a copy of src and records them.
fn modify(src: &[u8], edits: &[(usize, u8)]) -> (Vec<u8>, Vec<Modification>) {
    let mut out = src.to_vec();
    let mut mods = Vec::new();
    for &(off, val) in edits {
        mods.push(Modification {
            offset: off,
            old: format!("{:02x}", out[off]),
            new: format!("{val:02x}"),
        });
        out[off] = val;
    }
    (out, mods)
}

/// Requires that p521 itself rejects the point, with no length or form check
/// in front of it, as the Go generator requires of crypto/ecdh.
fn must_reject_ecdhe(point: &[u8]) {
    if PublicKey::from_sec1_bytes(point).is_ok() {
        fatal!("invalid P-521 point was accepted: {}", hex::encode(point));
    }
}

/// Returns X + p for a 66-byte big-endian X, where p = 2^521 - 1. Each
/// coordinate has 7 unused high bits in its 66-byte encoding, so X + p fits.
fn x_plus_p(x: &[u8]) -> Vec<u8> {
    let mut p = [0xffu8; ECDHE_SS_LEN];
    p[0] = 0x01;
    let mut out = vec![0u8; ECDHE_SS_LEN];
    let mut carry = 0u16;
    for i in (0..ECDHE_SS_LEN).rev() {
        let s = u16::from(x[i]) + u16::from(p[i]) + carry;
        out[i] = s.to_be_bytes()[1];
        carry = s >> 8;
    }
    if carry != 0 {
        fatal!("X + p does not fit in 66 bytes");
    }
    out
}

/// Derives malformed key shares from a positive vector. For each modified
/// share it confirms that the `RustCrypto` crates reject it; the truncated
/// shares are rejected on length and are not passed to them.
fn negatives(base: &Vector) -> Vec<NegativeVector> {
    let client = &base.client_key_exchange;
    let server = &base.server_key_exchange;
    let neg = |name: &str,
               description: &str,
               field: &str,
               checked_by: &str,
               mods: Vec<Modification>,
               truncate_to: usize,
               value: Vec<u8>| NegativeVector {
        name: name.to_string(),
        description: description.to_string(),
        base: base.name.clone(),
        field: field.to_string(),
        checked_by: checked_by.to_string(),
        expected_alert: "illegal_parameter".to_string(),
        modifications: mods,
        truncate_to,
        value,
    };
    let mut out = Vec::new();

    // Low bit of the last octet of the client's P-521 Y coordinate flipped: the
    // point is not on the curve.
    let last = ECDHE_LEN - 1;
    let (v, mods) = modify(client, &[(last, client[last] ^ 0x01)]);
    must_reject_ecdhe(&v[..ECDHE_LEN]);
    out.push(neg(
        "client_ecdhe_point_not_on_curve",
        "The client's P-521 point does not satisfy the curve equation.",
        "client_key_exchange",
        "server",
        mods,
        0,
        v,
    ));

    // legacy_form changed from 4 (uncompressed) to 2 (compressed) while
    // keeping the length: TLS 1.3 only permits the uncompressed form.
    let (v, mods) = modify(client, &[(0, 0x02)]);
    must_reject_ecdhe(&v[..ECDHE_LEN]);
    out.push(neg(
        "client_ecdhe_point_bad_format",
        "The client's P-521 share has legacy_form 2 instead of 4.",
        "client_key_exchange",
        "server",
        mods,
        0,
        v,
    ));

    // X coordinate replaced by X + p. It is congruent to X modulo p, so the
    // point would pass the curve equation if reduced, but X + p is not in
    // [0, p - 1]; Section 4.3.8.2 of RFC 9846 requires the range check.
    let xp = x_plus_p(&client[1..1 + ECDHE_SS_LEN]);
    let edits: Vec<(usize, u8)> = xp
        .iter()
        .enumerate()
        .filter(|&(i, &b)| b != client[1 + i])
        .map(|(i, &b)| (1 + i, b))
        .collect();
    let (v, mods) = modify(client, &edits);
    must_reject_ecdhe(&v[..ECDHE_LEN]);
    out.push(neg("client_ecdhe_coordinate_out_of_range",
                 "The x-coordinate X of the client's P-521 point is replaced by X + p, which is congruent to X modulo p but not less than p.",
                 "client_key_exchange", "server", mods, 0, v));

    // First 12-bit coefficient of the ML-KEM-1024 encapsulation key set to
    // 4095 (>= q = 3329), so the FIPS 203 modulus check fails.
    let (b0, b1) = (ECDHE_LEN, ECDHE_LEN + 1);
    let (v, mods) = modify(client, &[(b0, 0xff), (b1, client[b1] | 0x0f)]);
    if mlkem_ek(&v[ECDHE_LEN..]).is_some() {
        fatal!("modulus-check vector was accepted");
    }
    out.push(neg("client_mlkem_encapsulation_key_modulus",
                 "The first coefficient of the client's ML-KEM-1024 encapsulation key is 4095, which fails the modulus check of FIPS 203, Section 7.2.",
                 "client_key_exchange", "server", mods, 0, v));

    // Client share one octet short.
    out.push(neg("client_key_exchange_truncated",
                 "The client's key_exchange value is 1700 bytes instead of 1701, so the ML-KEM-1024 encapsulation key is 1567 bytes.",
                 "client_key_exchange", "server", Vec::new(), CLIENT_LEN - 1,
                 client[..CLIENT_LEN - 1].to_vec()));

    // Server's P-521 point not on the curve.
    let (v, mods) = modify(server, &[(last, server[last] ^ 0x01)]);
    must_reject_ecdhe(&v[..ECDHE_LEN]);
    out.push(neg(
        "server_ecdhe_point_not_on_curve",
        "The server's P-521 point does not satisfy the curve equation.",
        "server_key_exchange",
        "client",
        mods,
        0,
        v,
    ));

    // Server share one octet short: the ML-KEM ciphertext length is wrong.
    out.push(neg("server_key_exchange_truncated",
                 "The server's key_exchange value is 1700 bytes instead of 1701, so the ML-KEM-1024 ciphertext is 1567 bytes.",
                 "server_key_exchange", "client", Vec::new(), SERVER_LEN - 1,
                 server[..SERVER_LEN - 1].to_vec()));

    out
}

/// Writes a labelled value, wrapped so that every line fits in an RFC artwork
/// block.
fn write_hex(w: &mut String, label: &str, b: &[u8]) {
    writeln!(w, "{label} ({} bytes):", b.len()).unwrap();
    let s = hex::encode(b);
    let mut rest = s.as_str();
    while rest.len() > HEX_PER_LINE {
        writeln!(w, "  {}", &rest[..HEX_PER_LINE]).unwrap();
        rest = &rest[HEX_PER_LINE..];
    }
    writeln!(w, "  {rest}").unwrap();
}

fn markdown(doc: &Document) -> String {
    let mut w = String::new();
    w.push_str("<!-- Generated by test-vectors/generate. Do not edit by hand. -->\n\n");
    for (i, v) in doc.vectors.iter().enumerate() {
        writeln!(
            w,
            "## Vector {}: {} {{#vector-{}}}\n",
            i + 1,
            v.description,
            v.name.replace('_', "-")
        )
        .unwrap();
        w.push_str("~~~ test-vectors\n");
        write_hex(&mut w, "client_mlkem_seed", &v.client_mlkem_seed);
        write_hex(&mut w, "client_ecdhe_private", &v.client_ecdhe_private);
        write_hex(&mut w, "server_ecdhe_private", &v.server_ecdhe_private);
        write_hex(
            &mut w,
            "server_mlkem_encaps_randomness",
            &v.server_mlkem_encaps_randomness,
        );
        write_hex(&mut w, "client_key_exchange", &v.client_key_exchange);
        write_hex(&mut w, "server_key_exchange", &v.server_key_exchange);
        write_hex(&mut w, "ecdhe_shared_secret", &v.ecdhe_shared_secret);
        write_hex(&mut w, "mlkem_shared_secret", &v.mlkem_shared_secret);
        write_hex(&mut w, "shared_secret", &v.shared_secret);
        write_hex(
            &mut w,
            "handshake_secret_sha384",
            &v.handshake_secret_sha384,
        );
        write_hex(
            &mut w,
            "handshake_secret_sha384_dtls13",
            &v.handshake_secret_sha384_dtls13,
        );
        w.push_str("~~~\n\n");
    }

    w.push_str("## Invalid Key Shares {#vector-invalid}\n\n");
    w.push_str("Each entry below is derived from Vector 1 by the listed changes. ");
    w.push_str("Offsets are zero-based byte positions within the key_exchange value. ");
    w.push_str("The full modified values are in {{TestVectors}}.\n\n");
    w.push_str("~~~ test-vectors\n");
    for (i, n) in doc.negative_vectors.iter().enumerate() {
        if i > 0 {
            w.push('\n');
        }
        writeln!(w, "name: {}", n.name).unwrap();
        writeln!(w, "field: {}", n.field).unwrap();
        for m in &n.modifications {
            writeln!(w, "change: offset {}, 0x{} -> 0x{}", m.offset, m.old, m.new).unwrap();
        }
        if n.truncate_to != 0 {
            writeln!(w, "change: last byte removed ({} bytes)", n.truncate_to).unwrap();
        }
        writeln!(w, "checked_by: {}", n.checked_by).unwrap();
        writeln!(w, "expected_alert: {}", n.expected_alert).unwrap();
    }
    w.push_str("~~~\n");
    w
}

fn main() {
    let mut json_path = String::from("test-vectors.json");
    let mut md_path = String::from("secp521r1mlkem1024.md");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match (args[i].as_str(), args.get(i + 1)) {
            ("-json", Some(p)) => json_path.clone_from(p),
            ("-md", Some(p)) => md_path.clone_from(p),
            _ => fatal!("usage: generate-rust [-json FILE] [-md FILE]"),
        }
        i += 2;
    }

    let mut doc = Document {
        group: GROUP_NAME.to_string(),
        codepoint: "TBD".to_string(),
        note: "IANA has not yet assigned a code point. \
               Inputs are derived with SHAKE256 from fixed labels; see test-vectors/generate."
            .to_string(),
        vectors: vec![
            make_vector("1", "ECDHE Shared Secret with No Leading Zero Byte", |ss| {
                ss[0] == 0x01
            }),
            make_vector(
                "2",
                "ECDHE Shared Secret with One Leading Zero Byte",
                |ss| ss[0] == 0x00 && ss[1] != 0x00,
            ),
            make_vector(
                "3",
                "ECDHE Shared Secret with Two Leading Zero Bytes",
                |ss| ss[0] == 0x00 && ss[1] == 0x00,
            ),
        ],
        negative_vectors: Vec::new(),
    };
    doc.negative_vectors = negatives(&doc.vectors[0]);

    let mut js = serde_json::to_string_pretty(&doc).unwrap_or_else(|e| fatal!("{e}"));
    js.push('\n');
    std::fs::write(&json_path, js).unwrap_or_else(|e| fatal!("{json_path}: {e}"));
    std::fs::write(&md_path, markdown(&doc)).unwrap_or_else(|e| fatal!("{md_path}: {e}"));
}

/// Library behaviours recorded in the README's "Library notes". Run with
/// `cargo test --locked --manifest-path generate-rust/Cargo.toml`.
#[cfg(test)]
mod tests {
    use super::*;

    fn vector1_client_point() -> Vec<u8> {
        let (k, _) = p521_scalar("1", "client_ecdhe_private", 0);
        encode_point(&k.public_key())
    }

    #[test]
    fn p521_accepts_compressed_form_so_tls_must_check_it() {
        let point = vector1_client_point();
        let mut compressed = vec![0x02 | (point[ECDHE_LEN - 1] & 1)];
        compressed.extend_from_slice(&point[1..1 + ECDHE_SS_LEN]);
        assert_eq!(compressed.len(), 67);
        assert!(PublicKey::from_sec1_bytes(&compressed).is_ok());
        assert!(parse_point(&compressed).is_none());
        assert!(parse_point(&point).is_some());
    }

    #[test]
    fn p521_rejects_x_plus_p() {
        let mut point = vector1_client_point();
        let xp = x_plus_p(&point[1..1 + ECDHE_SS_LEN]);
        point[1..1 + ECDHE_SS_LEN].copy_from_slice(&xp);
        assert!(PublicKey::from_sec1_bytes(&point).is_err());
    }

    #[test]
    fn p521_secret_key_from_slice_zero_pads_short_scalars() {
        let (k, _) = p521_scalar("1", "client_ecdhe_private", 0);
        let full = k.to_bytes().to_vec();
        assert_eq!(full[0], 0x01); // vector 1's client scalar is a full 66 bytes
        let mut short = full.clone();
        short[0] = 0x00;
        let padded = SecretKey::from_slice(&short[1..]).expect("65-byte scalar accepted");
        assert_eq!(padded.to_bytes().as_slice(), short.as_slice());
    }
}
