// Command generate produces the SecP521r1MLKEM1024 test vectors that appear in
// the appendix of draft-rosenberg-tls-secp521r1mlkem1024.
//
// It writes two files:
//
//   - a JSON file with every input and output value, for use by implementers;
//   - a kramdown fragment that the draft pulls in with {::include}.
//
// Every input is derived deterministically from a fixed label with SHAKE256,
// so running this command again produces byte-identical output. The values
// are computed with the Go standard library (crypto/ecdh, crypto/mlkem,
// crypto/mlkem/mlkemtest, crypto/hkdf, crypto/sha3, crypto/sha512).
// verify.py, generate-openssl, generate-rust and generate-mbedtls check them
// independently (generate-mbedtls for all but the ML-KEM-1024 values).
//
// Usage (from the test-vectors directory):
//
//	go run ./generate -json test-vectors.json -md secp521r1mlkem1024.md
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"strings"
)

const (
	groupName  = "SecP521r1MLKEM1024"
	ecdheLen   = 133 // Uncompressed P-521 point: 0x04 || X (66) || Y (66).
	ecdheSSLen = 66  // P-521 shared secret: X coordinate, fixed length.
	mlkemEKLen = mlkem.EncapsulationKeySize1024
	mlkemCTLen = mlkem.CiphertextSize1024
	mlkemSSLen = mlkem.SharedKeySize
	clientLen  = ecdheLen + mlkemEKLen
	serverLen  = ecdheLen + mlkemCTLen
	secretLen  = ecdheSSLen + mlkemSSLen
	hexPerLine = 64
)

// hexBytes marshals as a lowercase hex string in JSON.
type hexBytes []byte

func (h hexBytes) MarshalJSON() ([]byte, error) {
	return json.Marshal(hex.EncodeToString(h))
}

type vector struct {
	Name        string `json:"name"`
	Description string `json:"description"`

	// Inputs.
	ClientMLKEMSeed         hexBytes `json:"client_mlkem_seed"`
	ClientECDHEPrivate      hexBytes `json:"client_ecdhe_private"`
	ServerECDHEPrivate      hexBytes `json:"server_ecdhe_private"`
	ServerMLKEMEncapsRandom hexBytes `json:"server_mlkem_encaps_randomness"`

	// Outputs.
	ClientECDHEPublic     hexBytes `json:"client_ecdhe_public"`
	ClientMLKEMEncapsKey  hexBytes `json:"client_mlkem_encapsulation_key"`
	ClientKeyExchange     hexBytes `json:"client_key_exchange"`
	ServerECDHEPublic     hexBytes `json:"server_ecdhe_public"`
	ServerMLKEMCiphertext hexBytes `json:"server_mlkem_ciphertext"`
	ServerKeyExchange     hexBytes `json:"server_key_exchange"`
	ECDHESharedSecret     hexBytes `json:"ecdhe_shared_secret"`
	MLKEMSharedSecret     hexBytes `json:"mlkem_shared_secret"`
	SharedSecret          hexBytes `json:"shared_secret"`
	HandshakeSecretSHA384 hexBytes `json:"handshake_secret_sha384"`
	// The same computation with the DTLS 1.3 label prefix "dtls13"
	// (Section 5.9 of RFC 9147) in place of "tls13 ".
	HandshakeSecretDTLS13SHA384 hexBytes `json:"handshake_secret_sha384_dtls13"`
}

type modification struct {
	Offset int    `json:"offset"`
	Old    string `json:"old"`
	New    string `json:"new"`
}

type negativeVector struct {
	Name          string         `json:"name"`
	Description   string         `json:"description"`
	Base          string         `json:"base"`
	Field         string         `json:"field"`
	CheckedBy     string         `json:"checked_by"`
	ExpectedAlert string         `json:"expected_alert"`
	Modifications []modification `json:"modifications,omitempty"`
	Truncation    int            `json:"truncate_to,omitempty"`
	Value         hexBytes       `json:"value"`
}

type document struct {
	Group           string           `json:"group"`
	Codepoint       string           `json:"codepoint"`
	Note            string           `json:"note"`
	Vectors         []vector         `json:"vectors"`
	NegativeVectors []negativeVector `json:"negative_vectors"`
}

// derive returns n bytes of SHAKE256 output over a domain-separated label.
func derive(vectorName, field string, counter uint32, n int) []byte {
	h := sha3.NewSHAKE256()
	fmt.Fprintf(h, "%s test vector %s %s", groupName, vectorName, field)
	var c [4]byte
	binary.BigEndian.PutUint32(c[:], counter)
	h.Write(c[:])
	out := make([]byte, n)
	h.Read(out)
	return out
}

// p521Scalar derives a valid P-521 private scalar (1 <= d < n) by rejection
// sampling, starting at the given counter. It returns the key and the counter
// one past the one that was used.
func p521Scalar(vectorName, field string, counter uint32) (*ecdh.PrivateKey, uint32) {
	for ; ; counter++ {
		b := derive(vectorName, field, counter, ecdheSSLen)
		b[0] &= 0x01 // n < 2^521, so keep only the low bit of the top byte.
		if k, err := ecdh.P521().NewPrivateKey(b); err == nil {
			return k, counter + 1
		}
	}
}

// Label prefixes for HKDF-Expand-Label: "tls13 " for TLS 1.3 (Section 7.1 of
// RFC 9846) and "dtls13" for DTLS 1.3 (Section 5.9 of RFC 9147).
const (
	tls13Prefix  = "tls13 "
	dtls13Prefix = "dtls13"
)

// hkdfExpandLabel is HKDF-Expand-Label from Section 7.1 of RFC 9846, with the
// label prefix as a parameter.
func hkdfExpandLabel(prefix string, secret []byte, label string, context []byte, length int) []byte {
	full := prefix + label
	var info bytes.Buffer
	binary.Write(&info, binary.BigEndian, uint16(length))
	info.WriteByte(byte(len(full)))
	info.WriteString(full)
	info.WriteByte(byte(len(context)))
	info.Write(context)
	out, err := hkdf.Expand(sha512.New384, secret, info.String(), length)
	if err != nil {
		log.Fatal(err)
	}
	return out
}

// handshakeSecret runs the TLS 1.3 key schedule (Section 7.1 of RFC 9846)
// with SHA-384 and no PSK up to the Handshake Secret, using the given
// HKDF-Expand-Label prefix ("tls13 " for TLS 1.3, "dtls13" for DTLS 1.3).
func handshakeSecret(prefix string, sharedSecret []byte) []byte {
	zeros := make([]byte, sha512.Size384)
	early, err := hkdf.Extract(sha512.New384, zeros, nil)
	if err != nil {
		log.Fatal(err)
	}
	emptyHash := sha512.Sum384(nil)
	derived := hkdfExpandLabel(prefix, early, "derived", emptyHash[:], sha512.Size384)
	hs, err := hkdf.Extract(sha512.New384, sharedSecret, derived)
	if err != nil {
		log.Fatal(err)
	}
	return hs
}

func concat(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}

// makeVector builds one positive vector. The server ECDHE scalar is re-drawn
// until accept() returns true for the ECDHE shared secret, which lets the
// vectors exercise specific encodings (for example, leading zero octets).
func makeVector(name, description string, accept func(ss []byte) bool) vector {
	seed := derive(name, "client_mlkem_seed", 0, mlkem.SeedSize)
	m := derive(name, "server_mlkem_encaps_randomness", 0, 32)
	clientECDHE, _ := p521Scalar(name, "client_ecdhe_private", 0)

	var serverECDHE *ecdh.PrivateKey
	var ecdheSS []byte
	for counter := uint32(0); ; {
		serverECDHE, counter = p521Scalar(name, "server_ecdhe_private", counter)
		ss, err := serverECDHE.ECDH(clientECDHE.PublicKey())
		if err != nil {
			log.Fatal(err)
		}
		if accept(ss) {
			ecdheSS = ss
			break
		}
	}

	// Client: build the key share.
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		log.Fatal(err)
	}
	clientShare := concat(clientECDHE.PublicKey().Bytes(), dk.EncapsulationKey().Bytes())

	// Server: parse the client share, encapsulate, build the server share.
	peerECDHE, err := ecdh.P521().NewPublicKey(clientShare[:ecdheLen])
	if err != nil {
		log.Fatal(err)
	}
	ek, err := mlkem.NewEncapsulationKey1024(clientShare[ecdheLen:])
	if err != nil {
		log.Fatal(err)
	}
	mlkemSS, ct, err := mlkemtest.Encapsulate1024(ek, m)
	if err != nil {
		log.Fatal(err)
	}
	serverECDHESS, err := serverECDHE.ECDH(peerECDHE)
	if err != nil {
		log.Fatal(err)
	}
	serverShare := concat(serverECDHE.PublicKey().Bytes(), ct)
	serverSecret := concat(serverECDHESS, mlkemSS)

	// Client: process the server share and check both sides agree.
	peerServerECDHE, err := ecdh.P521().NewPublicKey(serverShare[:ecdheLen])
	if err != nil {
		log.Fatal(err)
	}
	clientECDHESS, err := clientECDHE.ECDH(peerServerECDHE)
	if err != nil {
		log.Fatal(err)
	}
	clientMLKEMSS, err := dk.Decapsulate(serverShare[ecdheLen:])
	if err != nil {
		log.Fatal(err)
	}
	clientSecret := concat(clientECDHESS, clientMLKEMSS)
	if !bytes.Equal(clientSecret, serverSecret) || !bytes.Equal(clientECDHESS, ecdheSS) {
		log.Fatalf("%s: client and server shared secrets differ", name)
	}

	v := vector{
		Name:                        name,
		Description:                 description,
		ClientMLKEMSeed:             seed,
		ClientECDHEPrivate:          clientECDHE.Bytes(),
		ServerECDHEPrivate:          serverECDHE.Bytes(),
		ServerMLKEMEncapsRandom:     m,
		ClientECDHEPublic:           clientECDHE.PublicKey().Bytes(),
		ClientMLKEMEncapsKey:        dk.EncapsulationKey().Bytes(),
		ClientKeyExchange:           clientShare,
		ServerECDHEPublic:           serverECDHE.PublicKey().Bytes(),
		ServerMLKEMCiphertext:       ct,
		ServerKeyExchange:           serverShare,
		ECDHESharedSecret:           ecdheSS,
		MLKEMSharedSecret:           mlkemSS,
		SharedSecret:                serverSecret,
		HandshakeSecretSHA384:       handshakeSecret(tls13Prefix, serverSecret),
		HandshakeSecretDTLS13SHA384: handshakeSecret(dtls13Prefix, serverSecret),
	}
	checkLengths(v)
	return v
}

func checkLengths(v vector) {
	check := func(field string, b []byte, n int) {
		if len(b) != n {
			log.Fatalf("%s: %s is %d bytes, want %d", v.Name, field, len(b), n)
		}
	}
	check("client_key_exchange", v.ClientKeyExchange, clientLen)
	check("server_key_exchange", v.ServerKeyExchange, serverLen)
	check("ecdhe_shared_secret", v.ECDHESharedSecret, ecdheSSLen)
	check("mlkem_shared_secret", v.MLKEMSharedSecret, mlkemSSLen)
	check("shared_secret", v.SharedSecret, secretLen)
}

// negatives derives malformed key shares from a positive vector. For each
// modified share it confirms that the Go standard library rejects it; the
// truncated shares are rejected on length and are not passed to it.
func negatives(base vector) []negativeVector {
	modify := func(src []byte, edits ...[2]int) ([]byte, []modification) {
		out := bytes.Clone(src)
		var mods []modification
		for _, e := range edits {
			off, val := e[0], byte(e[1])
			mods = append(mods, modification{
				Offset: off,
				Old:    fmt.Sprintf("%02x", out[off]),
				New:    fmt.Sprintf("%02x", val),
			})
			out[off] = val
		}
		return out, mods
	}

	var out []negativeVector

	// Low bit of the last octet of the client's P-521 Y coordinate flipped: the
	// point is not on the curve.
	last := ecdheLen - 1
	v, mods := modify(base.ClientKeyExchange, [2]int{last, int(base.ClientKeyExchange[last] ^ 0x01)})
	mustRejectECDHE(v[:ecdheLen])
	out = append(out, negativeVector{
		Name:          "client_ecdhe_point_not_on_curve",
		Description:   "The client's P-521 point does not satisfy the curve equation.",
		Base:          base.Name,
		Field:         "client_key_exchange",
		CheckedBy:     "server",
		ExpectedAlert: "illegal_parameter",
		Modifications: mods,
		Value:         v,
	})

	// legacy_form changed from 4 (uncompressed) to 2 (compressed) while
	// keeping the length: TLS 1.3 only permits the uncompressed form.
	v, mods = modify(base.ClientKeyExchange, [2]int{0, 0x02})
	mustRejectECDHE(v[:ecdheLen])
	out = append(out, negativeVector{
		Name:          "client_ecdhe_point_bad_format",
		Description:   "The client's P-521 share has legacy_form 2 instead of 4.",
		Base:          base.Name,
		Field:         "client_key_exchange",
		CheckedBy:     "server",
		ExpectedAlert: "illegal_parameter",
		Modifications: mods,
		Value:         v,
	})

	// X coordinate replaced by X + p. It is congruent to X modulo p, so the
	// point would pass the curve equation if reduced, but X + p is not in
	// [0, p - 1]; Section 4.3.8.2 of RFC 9846 requires the range check. Each
	// coordinate has 7 unused high bits in its 66-byte encoding, so X + p
	// still fits.
	p521P := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 521), big.NewInt(1))
	x := new(big.Int).SetBytes(base.ClientKeyExchange[1 : 1+ecdheSSLen])
	xPlusP := new(big.Int).Add(x, p521P).FillBytes(make([]byte, ecdheSSLen))
	var edits [][2]int
	for i, b := range xPlusP {
		if b != base.ClientKeyExchange[1+i] {
			edits = append(edits, [2]int{1 + i, int(b)})
		}
	}
	v, mods = modify(base.ClientKeyExchange, edits...)
	mustRejectECDHE(v[:ecdheLen])
	out = append(out, negativeVector{
		Name:          "client_ecdhe_coordinate_out_of_range",
		Description:   "The x-coordinate X of the client's P-521 point is replaced by X + p, which is congruent to X modulo p but not less than p.",
		Base:          base.Name,
		Field:         "client_key_exchange",
		CheckedBy:     "server",
		ExpectedAlert: "illegal_parameter",
		Modifications: mods,
		Value:         v,
	})

	// First 12-bit coefficient of the ML-KEM-1024 encapsulation key set to
	// 4095 (>= q = 3329), so the FIPS 203 modulus check fails.
	b0 := ecdheLen
	b1 := ecdheLen + 1
	v, mods = modify(base.ClientKeyExchange,
		[2]int{b0, 0xff},
		[2]int{b1, int(base.ClientKeyExchange[b1] | 0x0f)})
	if _, err := mlkem.NewEncapsulationKey1024(v[ecdheLen:]); err == nil {
		log.Fatal("modulus-check vector was accepted")
	}
	out = append(out, negativeVector{
		Name: "client_mlkem_encapsulation_key_modulus",
		Description: "The first coefficient of the client's ML-KEM-1024 encapsulation " +
			"key is 4095, which fails the modulus check of FIPS 203, Section 7.2.",
		Base:          base.Name,
		Field:         "client_key_exchange",
		CheckedBy:     "server",
		ExpectedAlert: "illegal_parameter",
		Modifications: mods,
		Value:         v,
	})

	// Client share one octet short.
	v = bytes.Clone(base.ClientKeyExchange[:clientLen-1])
	out = append(out, negativeVector{
		Name:          "client_key_exchange_truncated",
		Description:   "The client's key_exchange value is 1700 bytes instead of 1701, so the ML-KEM-1024 encapsulation key is 1567 bytes.",
		Base:          base.Name,
		Field:         "client_key_exchange",
		CheckedBy:     "server",
		ExpectedAlert: "illegal_parameter",
		Truncation:    clientLen - 1,
		Value:         v,
	})

	// Server's P-521 point not on the curve.
	v, mods = modify(base.ServerKeyExchange, [2]int{last, int(base.ServerKeyExchange[last] ^ 0x01)})
	mustRejectECDHE(v[:ecdheLen])
	out = append(out, negativeVector{
		Name:          "server_ecdhe_point_not_on_curve",
		Description:   "The server's P-521 point does not satisfy the curve equation.",
		Base:          base.Name,
		Field:         "server_key_exchange",
		CheckedBy:     "client",
		ExpectedAlert: "illegal_parameter",
		Modifications: mods,
		Value:         v,
	})

	// Server share one octet short: the ML-KEM ciphertext length is wrong.
	v = bytes.Clone(base.ServerKeyExchange[:serverLen-1])
	out = append(out, negativeVector{
		Name:          "server_key_exchange_truncated",
		Description:   "The server's key_exchange value is 1700 bytes instead of 1701, so the ML-KEM-1024 ciphertext is 1567 bytes.",
		Base:          base.Name,
		Field:         "server_key_exchange",
		CheckedBy:     "client",
		ExpectedAlert: "illegal_parameter",
		Truncation:    serverLen - 1,
		Value:         v,
	})

	return out
}

func mustRejectECDHE(point []byte) {
	if _, err := ecdh.P521().NewPublicKey(point); err == nil {
		log.Fatalf("invalid P-521 point was accepted: %x", point)
	}
}

// writeHex writes a labelled value, wrapped so that every line fits in an
// RFC artwork block.
func writeHex(w *strings.Builder, label string, b []byte) {
	fmt.Fprintf(w, "%s (%d bytes):\n", label, len(b))
	s := hex.EncodeToString(b)
	for len(s) > hexPerLine {
		fmt.Fprintf(w, "  %s\n", s[:hexPerLine])
		s = s[hexPerLine:]
	}
	fmt.Fprintf(w, "  %s\n", s)
}

func markdown(doc document) string {
	var w strings.Builder
	w.WriteString("<!-- Generated by test-vectors/generate. Do not edit by hand. -->\n\n")
	for i, v := range doc.Vectors {
		fmt.Fprintf(&w, "## Vector %d: %s {#vector-%s}\n\n", i+1, v.Description, strings.ReplaceAll(v.Name, "_", "-"))
		w.WriteString("~~~ test-vectors\n")
		writeHex(&w, "client_mlkem_seed", v.ClientMLKEMSeed)
		writeHex(&w, "client_ecdhe_private", v.ClientECDHEPrivate)
		writeHex(&w, "server_ecdhe_private", v.ServerECDHEPrivate)
		writeHex(&w, "server_mlkem_encaps_randomness", v.ServerMLKEMEncapsRandom)
		writeHex(&w, "client_key_exchange", v.ClientKeyExchange)
		writeHex(&w, "server_key_exchange", v.ServerKeyExchange)
		writeHex(&w, "ecdhe_shared_secret", v.ECDHESharedSecret)
		writeHex(&w, "mlkem_shared_secret", v.MLKEMSharedSecret)
		writeHex(&w, "shared_secret", v.SharedSecret)
		writeHex(&w, "handshake_secret_sha384", v.HandshakeSecretSHA384)
		writeHex(&w, "handshake_secret_sha384_dtls13", v.HandshakeSecretDTLS13SHA384)
		w.WriteString("~~~\n\n")
	}

	w.WriteString("## Invalid Key Shares {#vector-invalid}\n\n")
	w.WriteString("Each entry below is derived from Vector 1 by the listed changes. ")
	w.WriteString("Offsets are zero-based byte positions within the key_exchange value. ")
	w.WriteString("The full modified values are in {{TestVectors}}.\n\n")
	w.WriteString("~~~ test-vectors\n")
	for i, n := range doc.NegativeVectors {
		if i > 0 {
			w.WriteString("\n")
		}
		fmt.Fprintf(&w, "name: %s\n", n.Name)
		fmt.Fprintf(&w, "field: %s\n", n.Field)
		for _, m := range n.Modifications {
			fmt.Fprintf(&w, "change: offset %d, 0x%s -> 0x%s\n", m.Offset, m.Old, m.New)
		}
		if n.Truncation != 0 {
			fmt.Fprintf(&w, "change: last byte removed (%d bytes)\n", n.Truncation)
		}
		fmt.Fprintf(&w, "checked_by: %s\n", n.CheckedBy)
		fmt.Fprintf(&w, "expected_alert: %s\n", n.ExpectedAlert)
	}
	w.WriteString("~~~\n")
	return w.String()
}

func main() {
	jsonPath := flag.String("json", "test-vectors.json", "path of the JSON output")
	mdPath := flag.String("md", "secp521r1mlkem1024.md", "path of the kramdown output")
	flag.Parse()

	doc := document{
		Group:     groupName,
		Codepoint: "TBD",
		Note: "IANA has not yet assigned a code point. " +
			"Inputs are derived with SHAKE256 from fixed labels; see test-vectors/generate.",
		Vectors: []vector{
			makeVector("1", "ECDHE Shared Secret with No Leading Zero Byte",
				func(ss []byte) bool { return ss[0] == 0x01 }),
			makeVector("2", "ECDHE Shared Secret with One Leading Zero Byte",
				func(ss []byte) bool { return ss[0] == 0x00 && ss[1] != 0x00 }),
			makeVector("3", "ECDHE Shared Secret with Two Leading Zero Bytes",
				func(ss []byte) bool { return ss[0] == 0x00 && ss[1] == 0x00 }),
		},
	}
	doc.NegativeVectors = negatives(doc.Vectors[0])

	js, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*jsonPath, append(js, '\n'), 0o644); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*mdPath, []byte(markdown(doc)), 0o644); err != nil {
		log.Fatal(err)
	}
}
