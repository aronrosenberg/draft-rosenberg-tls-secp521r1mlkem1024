---
title: "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement with SecP521r1MLKEM1024 for (D)TLS 1.3"
abbrev: "SecP521r1MLKEM1024 for TLS"
category: info

docname: draft-rosenberg-tls-secp521r1mlkem1024-latest
submissiontype: IETF
number:
date:
consensus: true
v: 3
area: "Security"
keyword:
 - post-quantum
 - hybrid key exchange
 - ML-KEM
 - P-521
 - TLS
 - DTLS
venue:
  group: "Transport Layer Security"
  type: "Working Group"
  mail: "tls@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/tls/"
  github: "aronrosenberg/draft-rosenberg-tls-secp521r1mlkem1024"
  latest: "https://aronrosenberg.github.io/draft-rosenberg-tls-secp521r1mlkem1024/draft-rosenberg-tls-secp521r1mlkem1024.html"

author:
 -
    ins: A. Rosenberg
    fullname: Aron Rosenberg
    organization: Apple
    email: aron.rosenberg@apple.com

normative:
  RFC9147:
  RFC9846:
  RFC9954:
  RFC10024:
  NIST-SP-800-186:
    title: "Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters"
    author:
      - name: Lily Chen
      - name: Dustin Moody
      - name: Karen Randall
      - name: Andrew Regenscheid
      - name: Angela Robinson
    date: 2023-02
    seriesinfo:
      NIST SP: 800-186
      DOI: 10.6028/NIST.SP.800-186
    target: https://doi.org/10.6028/NIST.SP.800-186
  NIST-FIPS-203:
    title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard"
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      NIST FIPS: "203"
      DOI: 10.6028/NIST.FIPS.203
    target: https://doi.org/10.6028/NIST.FIPS.203
  NIST-SP-800-56C:
    title: "Recommendation for Key-Derivation Methods in Key-Establishment Schemes"
    author:
      - name: Elaine Barker
      - name: Lily Chen
      - name: Richard Davis
    date: 2020-08
    seriesinfo:
      NIST SP: 800-56Cr2
      DOI: 10.6028/NIST.SP.800-56Cr2
    target: https://doi.org/10.6028/NIST.SP.800-56Cr2
  NIST-SP-800-227:
    title: "Recommendations for Key-Encapsulation Mechanisms"
    author:
      - name: Gorjan Alagic
      - name: Elaine Barker
      - name: Lily Chen
      - name: Dustin Moody
      - name: Angela Robinson
      - name: Hamilton Silberg
      - name: Noah Waller
    date: 2025-09
    seriesinfo:
      NIST SP: 800-227
      DOI: 10.6028/NIST.SP.800-227
    target: https://doi.org/10.6028/NIST.SP.800-227

informative:
  I-D.ietf-lamps-pq-composite-kem:
  I-D.ietf-openpgp-nist-bp-comp:
  RFC5869:
  RFC8937:
  RFC9794:
  RFC9847:
  DUALECTLS:
    title: "On the Practical Exploitability of Dual EC in TLS Implementations"
    author:
      - name: Stephen Checkoway
      - name: Matthew Fredrikson
      - name: Ruben Niederhagen
      - name: Adam Everspaugh
      - name: Matthew Green
      - name: Tanja Lange
      - name: Thomas Ristenpart
      - name: Daniel J. Bernstein
      - name: Jake Maskiewicz
      - name: Hovav Shacham
    date: 2014
    seriesinfo:
      "23rd USENIX Security Symposium": "(USENIX Security 14)"
    target: https://www.usenix.org/system/files/conference/usenixsecurity14/sec14-paper-checkoway.pdf
  NIST-SP-800-56A:
    title: "Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography"
    author:
      - name: Elaine Barker
      - name: Lily Chen
      - name: Allen Roginsky
      - name: Apostol Vassilev
      - name: Richard Davis
    date: 2018-04
    seriesinfo:
      NIST SP: 800-56Ar3
      DOI: 10.6028/NIST.SP.800-56Ar3
    target: https://doi.org/10.6028/NIST.SP.800-56Ar3
  NIST-SP-800-57:
    title: "Recommendation for Key Management: Part 1 - General"
    author:
      - name: Elaine Barker
    date: 2020-05
    seriesinfo:
      NIST SP: 800-57 Part 1 Rev. 5
      DOI: 10.6028/NIST.SP.800-57pt1r5
    target: https://doi.org/10.6028/NIST.SP.800-57pt1r5
  TestVectors:
    title: "SecP521r1MLKEM1024 Test Vectors"
    author:
      - name: Aron Rosenberg
    target: https://github.com/aronrosenberg/draft-rosenberg-tls-secp521r1mlkem1024/blob/main/test-vectors/test-vectors.json
    date: 2026-12

--- abstract

This document defines SecP521r1MLKEM1024, a hybrid key agreement
mechanism for TLS 1.3 and Datagram Transport Layer Security (DTLS) 1.3 that
combines ML-KEM-1024, a parameter set of the post-quantum
Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM), with an
Ephemeral Elliptic Curve Diffie-Hellman (ECDHE) exchange using secp521r1
(NIST P-521). It complements the hybrid groups defined in RFC 10024.

--- middle

# Introduction {#intro}

The Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)
{{NIST-FIPS-203}} is designed to withstand cryptanalytic attacks from
quantum computers.

{{RFC9954}} defines a framework for combining traditional key exchanges
with next-generation key exchange in TLS 1.3. The goal of this approach is
to provide security against both classical and quantum adversaries while
maintaining compatibility with existing infrastructure and protocols.

{{RFC10024}} applies that framework to ML-KEM and specifies code points for
three hybrid groups: X25519MLKEM768, SecP256r1MLKEM768, and
SecP384r1MLKEM1024. This document applies the same framework to ML-KEM-1024
combined with secp521r1 and requests a code point for the resulting
hybrid group, SecP521r1MLKEM1024. The construction is identical to that of
SecP384r1MLKEM1024 in {{RFC10024}}, with secp521r1 in place of secp384r1.

The group is defined for TLS 1.3 {{RFC9846}} and for Datagram Transport
Layer Security (DTLS) 1.3 {{RFC9147}}.


# Motivation {#motivation}

This document introduces SecP521r1MLKEM1024, a new supported group for
Post-Quantum Traditional (PQ/T) hybrid key agreement {{RFC9794}} in TLS 1.3
and DTLS 1.3 that combines ML-KEM-1024 with Ephemeral Elliptic Curve
Diffie-Hellman (ECDHE) using secp521r1 (NIST P-521) {{NIST-SP-800-186}} in
the manner described in {{RFC9954}}. As with the groups specified in
{{RFC10024}}, it can be implemented in a FIPS-approved way as discussed in
{{regulatory}}. Key establishment using NIST curves is outlined in
Section 6.1.2.2 of {{NIST-SP-800-56A}}.

Like SecP384r1MLKEM1024 {{RFC10024}}, this group is intended for
high-security environments that require FIPS-approved mechanisms with an
increased security margin. Hybrid key exchange addresses the possibility
that either component algorithm is broken ({{Section 1.2 of RFC9954}}). A
cryptographically
relevant quantum computer (CRQC) would break Elliptic Curve Diffie-Hellman
(ECDH), and other cryptanalytic advances could weaken it. ML-KEM has not
been subject to the same depth of study as ECDH, so there is less
confidence in its concrete security level.

ML-KEM-1024 is in NIST security category 5 {{NIST-FIPS-203}}. The
secp521r1 curve provides a classical security strength of 256 bits
{{NIST-SP-800-57}}, comparable to category 5; the secp384r1 curve provides
192 bits. If ML-KEM-1024 is broken, SecP384r1MLKEM1024
falls back to 192-bit classical security, whereas SecP521r1MLKEM1024
retains 256-bit classical security. The group is also suitable for
environments in which secp521r1 is already the mandated curve for key
establishment.

The same pairing of ML-KEM-1024 with P-521 is defined for X.509
{{I-D.ietf-lamps-pq-composite-kem}} and for OpenPGP
{{I-D.ietf-openpgp-nist-bp-comp}}, each with its own construction. This
document uses the construction of {{RFC10024}}.


# Terminology {#terminology}

{{RFC9954}} defines "traditional" algorithms as those that are already
widely adopted and "next-generation" algorithms as those that are not yet
widely adopted, such as post-quantum algorithms. In this document, ECDHE
using P-521 is considered traditional, while ML-KEM is considered
next-generation.

{{RFC9954}} also defines a "hybrid" key exchange as the simultaneous use
of multiple key exchange algorithms, with their outputs combined to
provide security as long as at least one of the component algorithms
remains secure, even if the others are compromised. This document uses the
term "hybrid" with the same meaning.

{::boilerplate bcp14-tagged}


# Negotiated Groups {#groups}

Following Sections 3.2 and 3.3 of {{RFC9954}}, the parts are concatenated in
the order of the algorithms in the group name: the secp521r1 part precedes
the ML-KEM-1024 part in both key shares and in the shared secret.

## Client Share {#client-share}

When the SecP521r1MLKEM1024 group is negotiated, the client's key_exchange
value is the concatenation of the secp521r1 ephemeral share and the
ML-KEM-1024 encapsulation key. The ECDHE share is the serialized value of
the uncompressed ECDHE point representation as defined in
{{Section 4.3.8.2 of RFC9846}}. The size of the client share is 1701 bytes
(133 bytes for the secp521r1 part and 1568 bytes for the ML-KEM part).

## Server Share {#server-share}

When the SecP521r1MLKEM1024 group is negotiated, the server's key_exchange
value is the concatenation of the server's ephemeral secp521r1 share
encoded in the same way as the client share and an ML-KEM ciphertext
returned from encapsulation to the client's encapsulation key. The size of
the server share is 1701 bytes (133 bytes for the secp521r1 part and 1568
bytes for the ML-KEM part).

The server MUST perform the encapsulation key check described in
Section 7.2 of {{NIST-FIPS-203}} on the client's encapsulation key and
abort the handshake with an "illegal_parameter" alert if the check fails.

The client MUST check whether the ciphertext length matches the selected
group and abort the handshake with an "illegal_parameter" alert if it does
not. If ML-KEM decapsulation fails for any other reason, the client MUST
abort the handshake with an "internal_error" alert.

Both client and server MUST process the ECDHE part as described in
{{Section 4.3.8.2 of RFC9846}}, including all validity checks, and abort
the handshake with an "illegal_parameter" alert if any check fails.

## Shared Secret {#shared-secret}

For SecP521r1MLKEM1024, the shared secret is the concatenation of the
ECDHE and ML-KEM shared secrets. The ECDHE shared secret is the
x-coordinate of the ECDHE shared secret elliptic curve point represented
as an octet string as defined in {{Section 7.4.2 of RFC9846}}. The size of
the shared secret is 98 bytes (66 bytes for the ECDHE part and 32 bytes
for the ML-KEM part).

Both client and server MUST calculate the ECDHE part of the shared secret
as described in {{Section 7.4.2 of RFC9846}} and abort the handshake with
an "illegal_parameter" alert if the calculation fails.

The ECDHE shared secret is always 66 bytes long; {{Section 7.4.2 of RFC9846}}
forbids truncating its leading zero bytes. Because every P-521 field element is
less than 2<sup>521</sup>, the first byte of the encoding is always 0x00 or
0x01, and roughly half of all ECDHE shared secrets begin with a zero byte.
An implementation that truncates leading zero bytes (for example, by
converting the x-coordinate to an integer and back) derives a different
shared secret from its peer whenever the x-coordinate begins with a zero
byte, and the handshake fails. The vectors in {{vector-2}} and {{vector-3}}
exercise this case.


# Regulatory Context {#regulatory}

This section provides informal notes on how the hybrid key agreement
mechanism defined in this document relates to existing NIST guidance on
key derivation and hybrid key establishment.

* **FIPS compliance**. SecP521r1MLKEM1024 permits FIPS-approved key
  derivation as per {{NIST-SP-800-56C}} and {{NIST-SP-800-227}}. NIST
  Special Publication 800-56Cr2 {{NIST-SP-800-56C}} approves the usage of
  the HMAC-based Key Derivation Function (HKDF) {{RFC5869}} with two
  distinct shared secrets, with the condition that the first one is
  computed by a FIPS-approved key-establishment scheme. FIPS also requires
  a certified implementation of the scheme. P-521 is an approved curve for
  ECDH key establishment in {{NIST-SP-800-56A}}. As in SecP256r1MLKEM768 and
  SecP384r1MLKEM1024 {{RFC10024}}, the ECDHE shared secret is placed first
  in SecP521r1MLKEM1024, so that the first shared secret is computed by a
  FIPS-approved key-establishment scheme. Under {{NIST-SP-800-56C}}
  alone, this means that the ECDHE implementation needs to be certified,
  whereas the ML-KEM implementation does not require certification.
  Section 4.6.2 of {{NIST-SP-800-227}} additionally approves this form of
  key combination when at least one of the shared secrets, in any position,
  is generated by a key-establishment scheme from {{NIST-SP-800-56A}} or by
  an approved key encapsulation mechanism (KEM), provided that extraction is
  applied to all of the shared
  secrets, as the TLS 1.3 key schedule does. Under {{NIST-SP-800-227}},
  certification of either the ECDHE or the ML-KEM implementation is
  therefore sufficient for the key derivation to be approved.

* **SP 800-227 compliance**. NIST Special Publication 800-227
  {{NIST-SP-800-227}} provides general guidance on the design and use of
  KEMs, including hybrid constructions. The key agreement defined in this
  document follows the principles described in
  Section 4.6 of {{NIST-SP-800-227}}, which discusses the combination of
  post-quantum and classical key-establishment schemes and the use of
  approved key combiners. In particular, the shared-secret concatenation
  and HKDF-based derivation used by TLS 1.3 are consistent with the
  composite-KEM constructions and key-combiner recommendations outlined in
  Sections 4.6.1 and 4.6.2 of {{NIST-SP-800-227}}. Section 4.6.3 of
  {{NIST-SP-800-227}} notes that, when only one of the component KEMs is
  secure against active attacks (indistinguishability under adaptive
  chosen-ciphertext attack, IND-CCA), a key combiner that takes only the
  shared secrets does not generically preserve IND-CCA security. NIST
  therefore encourages combiners that do preserve it, such as one that also
  takes the ciphertexts. The TLS 1.3 key schedule takes only the concatenated shared
  secret as keying material, but the traffic secrets also depend on the
  handshake transcript, which includes both key shares; the security
  analysis therefore relies on the transcript (see {{security}}).


# Security Considerations {#security}

The same security considerations as those described in {{RFC9954}} and
{{RFC10024}} apply to the approach used by this document. The security
analysis relies crucially on the TLS 1.3 message transcript, and one
cannot assume a similar hybridization is secure in other protocols.

{{NIST-SP-800-227}} includes guidelines and requirements for
implementations on using KEMs securely. Implementers are encouraged to use
implementations resistant to side-channel attacks, especially those that
can be applied by remote attackers.

SecP521r1MLKEM1024 uses and generates fixed-length public keys,
ciphertexts, and shared secrets, which complies with the requirements
described in {{Section 6 of RFC9954}}. Implementations need to preserve
the fixed length of the ECDHE shared secret, as described in
{{shared-secret}}.

Under the assumption in {{Section 6 of RFC9954}} that the hash function is
a dual pseudorandom function (dual-PRF), the secrets that the TLS 1.3 key
schedule derives from the shared secret remain secure as long as at least
one component is unbroken. Against an adversary with a
CRQC, the ECDHE component provides no security, and the confidentiality of
the key exchange rests on ML-KEM-1024 alone. Compared with
SecP384r1MLKEM1024, using secp521r1 raises the classical security strength
of the traditional component from 192 to 256 bits but does not change the
post-quantum security of the group.

During ML-KEM encapsulation, encapsulation randomness m is drawn from a
random bit generator (RBG) and encrypted (see {{NIST-FIPS-203}},
Algorithms 17 and 20); the client, which holds the decapsulation key, then recovers m
exactly during decapsulation (see {{NIST-FIPS-203}}, Algorithm 18).
Consequently, any information m carries about the generator's other
outputs is also exposed to the client.

The disclosure of the output(s) of an insecure random number generator
(RNG) when used in TLS can be used in an attack to compromise the state of
the insecure RNG itself as described in {{DUALECTLS}}. The encapsulation
randomness m in ML-KEM is an additional place where RNG output is
disclosed to an active attacker. Implementers are encouraged to follow the
RBG guidance in {{NIST-FIPS-203}} and the random number generation guidance in
{{Appendix C.1 of RFC9846}}. Implementers can choose to implement
mechanisms from {{RFC8937}} for additional protection across sessions.

In contrast, the ECDH ephemeral scalars taken from the RNG are never
directly disclosed to the peer. However, any passive observer with access
to a CRQC can recover the scalar, which is derived directly from RNG
output. Regardless, ephemeral scalars need to be generated using a
cryptographically secure RNG, as specified in {{NIST-SP-800-56A}} for
secp521r1; the guidance in {{Appendix C.1 of RFC9846}} applies here as
well.

If the same insecure RNG is used by both algorithms, then a disclosure of
state by one of the algorithms will also affect the security of the other
algorithm.


# IANA Considerations {#iana}

This document requests that IANA register one new entry in the "TLS
Supported Groups" registry (https://www.iana.org/assignments/tls-parameters),
according to the procedures in Sections 6 and 16 of {{RFC9847}}. The new
identifier is to be used with ML-KEM as specified in {{NIST-FIPS-203}}.

> **Editor's note:** IANA has not yet assigned a value. Until it does,
> interoperability testing can use a value from the Private Use range of
> the "TLS Supported Groups" registry (65024-65279, 0xFE00-0xFEFF). None of
> the test vectors in {{test-vectors}} depends on the value. The RFC Editor
> is asked to remove this note before publication.

## SecP521r1MLKEM1024 {#iana-secp521r1mlkem1024}

Value:
: TBD

Description:
: SecP521r1MLKEM1024

DTLS-OK:
: Y

Recommended:
: N

Reference:
: This document

Comment:
: Combining secp521r1 ECDH with ML-KEM-1024
{: spacing="compact"}


--- back

# Test Vectors {#test-vectors}

This appendix gives test vectors for SecP521r1MLKEM1024. The same values,
together with the ECDHE shares, the ML-KEM encapsulation key, and the
ML-KEM ciphertext, are available in machine-readable form in
{{TestVectors}}. The repository that holds that file also contains the
program that generated the vectors and independent programs that verify
them.

All byte strings are in hexadecimal. The inputs to each vector are:

client_mlkem_seed:
: The 64-byte seed d \|\| z from which the client's ML-KEM-1024 key pair
  is derived with ML-KEM.KeyGen_internal (Algorithm 16 of
  {{NIST-FIPS-203}}).

client_ecdhe_private, server_ecdhe_private:
: The client's and server's P-521 private scalars, each a 66-byte
  big-endian integer.

server_mlkem_encaps_randomness:
: The 32-byte randomness m passed to ML-KEM.Encaps_internal (Algorithm 17
  of {{NIST-FIPS-203}}).

The outputs are:

client_key_exchange, server_key_exchange:
: The key_exchange values of the client's and server's KeyShareEntry, as
  specified in Sections {{<client-share}} and {{<server-share}}.

ecdhe_shared_secret, mlkem_shared_secret, shared_secret:
: The ECDHE and ML-KEM shared secrets and their concatenation, as
  specified in {{shared-secret}}.

handshake_secret_sha384:
: The Handshake Secret of the TLS 1.3 key schedule
  ({{Section 7.1 of RFC9846}}) for a SHA-384 cipher suite such as
  TLS_AES_256_GCM_SHA384, with no pre-shared key, with shared_secret as the
  (EC)DHE input, and with the TLS 1.3 label prefix "tls13 ".

handshake_secret_sha384_dtls13:
: The Handshake Secret computed as for handshake_secret_sha384, but with
  the DTLS 1.3 label prefix "dtls13" ({{Section 5.9 of RFC9147}}) in place
  of "tls13 ".

In Vector 1, the ECDHE shared secret begins with 0x01. Vectors 2 and 3 have
ECDHE shared secrets that begin with one and two zero bytes, respectively,
and so detect implementations that truncate leading zero bytes
({{shared-secret}}). {{vector-invalid}} lists key shares that fail the
checks in {{server-share}}, with the alert that each check specifies.

{::include test-vectors/secp521r1mlkem1024.md}


# Acknowledgments
{:numbered="false"}

The text of this document is adapted from {{RFC10024}}, and the author
thanks the authors of that document: Krzysztof Kwiatkowski, Panos
Kampanakis, Bas Westerbaan, and Douglas Stebila.
