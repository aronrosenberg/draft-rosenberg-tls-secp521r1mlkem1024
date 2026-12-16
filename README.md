# Post-Quantum Traditional (PQ/T) Hybrid Key Agreement with SecP521r1MLKEM1024 for (D)TLS 1.3

This is the working area for the individual Internet-Draft,
"Post-Quantum Traditional (PQ/T) Hybrid Key Agreement with SecP521r1MLKEM1024
for (D)TLS 1.3".

* [Editor's Copy](https://aronrosenberg.github.io/draft-rosenberg-tls-secp521r1mlkem1024/#go.draft-rosenberg-tls-secp521r1mlkem1024.html)
* [Datatracker Page](https://datatracker.ietf.org/doc/draft-rosenberg-tls-secp521r1mlkem1024)
* [Individual Draft](https://datatracker.ietf.org/doc/html/draft-rosenberg-tls-secp521r1mlkem1024)
* [Compare Editor's Copy to Individual Draft](https://aronrosenberg.github.io/draft-rosenberg-tls-secp521r1mlkem1024/#go.draft-rosenberg-tls-secp521r1mlkem1024.diff)

The draft defines the `SecP521r1MLKEM1024` supported group for TLS 1.3 and
DTLS 1.3: ECDHE over secp521r1 combined with ML-KEM-1024, using the
construction of `SecP384r1MLKEM1024` in
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024).

| | Size (bytes) |
|---|---|
| Client `key_exchange` (P-521 point &#124;&#124; ML-KEM-1024 encapsulation key) | 1701 (133 + 1568) |
| Server `key_exchange` (P-521 point &#124;&#124; ML-KEM-1024 ciphertext) | 1701 (133 + 1568) |
| Shared secret (ECDHE x-coordinate &#124;&#124; ML-KEM shared secret) | 98 (66 + 32) |

IANA has not assigned a code point; the draft lists it as TBD. For testing, use
a value from the registry's Private Use range (0xFE00-0xFEFF). oqs-provider
`main` uses 0xFE3D for this construction; no release has it yet. wolfSSL uses
12109 (0x2F4D), which is outside the Private Use range. See
[Implementations](#implementations).


## Contributing

See the
[guidelines for contributions](https://github.com/aronrosenberg/draft-rosenberg-tls-secp521r1mlkem1024/blob/main/CONTRIBUTING.md).

Contributions can be made by creating pull requests.
The GitHub interface supports creating pull requests using the Edit (pencil)
button.


## Command Line Usage

Formatted text and HTML versions of the draft can be built using `make`.

```sh
$ make
```

To keep the intermediate XML:

```sh
$ make draft-rosenberg-tls-secp521r1mlkem1024.xml
```

Command line usage requires that you have the necessary software installed. See
[the instructions](https://github.com/martinthomson/i-d-template/blob/main/doc/SETUP.md).


## Submitting a New Version

1. In the `TestVectors` reference, change `blob/main` to
   `blob/draft-rosenberg-tls-secp521r1mlkem1024-NN`, then commit.
2. Preview: `make next && make idnits`.
3. Tag and push (the tag must be annotated):

   ```sh
   $ git tag -a draft-rosenberg-tls-secp521r1mlkem1024-NN
   $ git push origin draft-rosenberg-tls-secp521r1mlkem1024-NN
   ```

   CI uploads it to the Datatracker; `make upload` does the same locally.
4. Confirm the submission from the Datatracker email.

After `-00`, request the code point from iana@iana.org.


## Test Vectors

The vectors in Appendix A of the draft are generated, not written by hand.

| File | Purpose |
|---|---|
| `test-vectors/generate/main.go` | Reference generator, Go standard library only. |
| `test-vectors/test-vectors.json` | Every input and output, including the ECDHE shares, the ML-KEM encapsulation key and ciphertext, and the full invalid key shares. |
| `test-vectors/secp521r1mlkem1024.md` | The appendix fragment, pulled into the draft with `{::include}`. |
| `test-vectors/verify.py` | Independent check: a pure-Python P-521 implementation and the OpenSSL CLI for ML-KEM-1024. Shares no code with the generator. |
| `test-vectors/generate-openssl/main.c` | Second generator in C, OpenSSL 3.5+ libcrypto only, including its TLS 1.3 KDF. `make test-vectors-compare-openssl` checks that its output matches the Go output byte for byte. |
| `test-vectors/generate-rust/src/main.rs` | Third generator in Rust, RustCrypto crates only (`p521`, `ml-kem`, `shake`, `hkdf`, `sha2`), including ML-KEM-1024. Crate versions are pinned in `Cargo.lock`. `make test-vectors-compare-rust` checks that its output matches the Go output byte for byte. |
| `test-vectors/generate-mbedtls/main.c` | Fourth generator and checker in C, Mbed TLS 4 PSA Crypto API only. TF-PSA-Crypto has no ML-KEM, so it takes the ML-KEM-1024 values from the JSON and recomputes everything else. |

The generated files are committed, so `make` builds the draft without any of
these tools. Everything platform-specific is in `test-vectors/Makefile`, which
the top-level Makefile reaches through these targets:

```sh
$ make test-vectors                      # generate and run every check below
$ make test-vectors-generate             # regenerate both files (Go 1.26+)
$ make test-vectors-verify               # verify.py (Python 3.8+, OpenSSL 3.5+ CLI)
$ make test-vectors-compare-openssl      # OpenSSL generator vs committed files (C11, libcrypto via pkg-config)
$ make test-vectors-compare-rust         # Rust generator vs committed files (Rust 1.89+, Cargo)
$ make test-vectors-test-rust            # unit tests for the RustCrypto library notes below
$ make test-vectors-compare-mbedtls MBEDTLS_PREFIX=/path/to/mbedtls-4-install
$ make test-vectors-check-mbedtls   MBEDTLS_PREFIX=/path/to/mbedtls-4-install
$ make test-vectors-clean                # remove the compiled generators
```

`make test-vectors` runs the Mbed TLS checks only when `MBEDTLS_PREFIX` is set.
`MBEDTLS_PREFIX` is the directory `cmake --install` wrote Mbed TLS 4.x into;
building Mbed TLS 4 from a git checkout needs Python with `jinja2` and
`jsonschema`. On macOS, Homebrew's OpenSSL is used if it is installed, because
the system `openssl` is LibreSSL; elsewhere the `openssl` on `PATH` and the
`libcrypto` that `pkg-config` finds are used. Set `OPENSSL` or
`OPENSSL_PKG_CONFIG_PATH` to choose another OpenSSL, `CC` to choose the
compiler, and `CARGO` to choose another Cargo. The first Rust build downloads
the crates from crates.io; `--locked` keeps them at the `Cargo.lock` versions.

All inputs are derived from fixed labels with SHAKE256, so regenerating
produces identical files. To change the generated output, make the same change
in all four generators, run `make test-vectors` with `MBEDTLS_PREFIX` set, and
commit both generated files together.


## Implementations

RFC 10024 has no Implementation Status section, so this draft doesn't either.
Interoperability results are recorded here instead. All checks were run on
2026-12-16.

### Existing implementations of P-521 + ML-KEM-1024

Two implementations ship this combination under code points that IANA has not
assigned. Both match the draft's wire format: P-521 first in both key shares
and in the shared secret, no length prefixes, and the 66-byte ECDHE secret
kept at full length.

| | oqs-provider | wolfSSL |
|---|---|---|
| Version tested | `main` @ `9b60faa` (after 0.12.0) | `master` @ `f1bb58b` (after 5.9.4) |
| Group name | `p521_mlkem1024` | `WOLFSSL_SECP521R1MLKEM1024` |
| Code point | 65085 (0xFE3D), Private Use. Releases 0.7.0 to 0.12.0 use 12109 (0x2F4D). | 12109 (0x2F4D), unassigned space, copied from older oqs-provider |
| Enabled by default | Yes | No: needs `--enable-experimental --enable-extra-pqc-hybrids` |
| Test vectors | All 3 match; all 7 invalid shares rejected | All 3 match; all 7 invalid shares rejected |
| Handshake | TLS 1.3 and DTLS 1.3 on OpenSSL 4.1.1 at the default code point 65085 (0xFE3D); both key shares 1701 bytes | TLS 1.3 negotiating 12109; key shares on the wire match the vectors byte for byte |
| Alerts for invalid shares | Server: `illegal_parameter`. Client: `internal_error` instead of `illegal_parameter` for a bad server point or ciphertext length. This comes from OpenSSL's TLS code, not from oqs-provider. | `illegal_parameter` on both sides |

Both handshakes ran with client and server in one process, connected by
in-memory buffers. wolfSSL was not tested with DTLS 1.3, and wolfSSL and
oqs-provider were not tested against each other.

The 12109 history: oqs-provider made 0x2F4D its P-521 + ML-KEM-1024 default in
September 2024 (commit `8abfecd7`, PR #511). wolfSSL adopted it in February
2025 (PR #8393) and first shipped it in 5.8.0. oqs-provider `main` moved to the
Private Use value 0xFE3D on 2026-11-13 (commit `69a6746c`, PR #852); no
oqs-provider release has that change yet.

### Test vector generators and checkers

| Tool | Library | Result |
|---|---|---|
| `test-vectors/generate` | Go 1.27 standard library | Reference; produces the committed files |
| `test-vectors/verify.py` | Pure-Python P-521, OpenSSL CLI for ML-KEM-1024 | All values verified |
| `test-vectors/generate-openssl` | OpenSSL libcrypto | Byte-identical on OpenSSL 4.1.1 (macOS) and 3.5.5 (Linux, gcc and clang) |
| `test-vectors/generate-rust` | Rust 1.100.1; `p521` 0.14.1, `ml-kem` 0.3.8, `shake` 0.1.0, `hkdf` 0.13.0, `sha2` 0.11.3 | Byte-identical on macOS, including the ML-KEM-1024 values (run 2026-12-23) |
| `test-vectors/generate-mbedtls` | Mbed TLS 4.3.0 / TF-PSA-Crypto 1.3.0, PSA Crypto API | Byte-identical, with ML-KEM-1024 values taken from the JSON |

### Library notes

- OpenSSL's `EVP_PKEY_fromdata` accepts a P-521 scalar that is 0 or not less
  than the group order; only `EVP_PKEY_private_check` rejects it. Mbed TLS's
  `psa_import_key` rejects it on import.
- OpenSSL's fixed encapsulation randomness (`OSSL_KEM_PARAM_IKME`) applies to
  one encapsulation only; a second call on the same context uses fresh random
  bytes.
- OpenSSL 3.5 does not derive a P-521 public point from the scalar alone in
  `EVP_PKEY_fromdata`; 4.1.1 does.
- RustCrypto `p521`'s `PublicKey::from_sec1_bytes` also accepts the
  compressed SEC1 form (67 bytes), which TLS 1.3 forbids, so a TLS stack has
  to check for exactly 133 bytes and a leading 0x04 itself. It does reject
  coordinates not less than p and points off the curve. `SecretKey::from_slice`
  zero-pads scalars shorter than 66 bytes instead of rejecting them, unlike
  Mbed TLS.
- RustCrypto `sha3` 0.12 no longer provides SHAKE256; it moved to the `shake`
  crate. `ml-kem`'s derandomized `encapsulate_deterministic` is hidden from its
  documentation unless the `hazmat` feature is enabled.
- All of OpenSSL, Mbed TLS, RustCrypto `p521`, oqs-provider and wolfSSL
  output the P-521 ECDH secret at its fixed 66-byte length, including when it
  begins with zero bytes.
