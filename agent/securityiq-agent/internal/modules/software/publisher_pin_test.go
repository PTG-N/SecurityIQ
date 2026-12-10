package software

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestParsePublisher(t *testing.T) {
	h := strings.Repeat("ab", 32)
	good := map[string]pinKind{
		"Igor Pavlov":                  pinCN,
		"cn:Igor Pavlov":               pinCN,
		"cn:sha256:looks like a hash":  pinCN,
		"sha256:" + h:                  pinLeaf,
		"sha256:" + strings.ToUpper(h): pinLeaf,
		"ca-sha256:" + h:               pinCA,
		"Éditeur SA":                   pinCN,
		"株式会社ソニー":                      pinCN, // Han + Katakana: one writing system
	}
	for s, k := range good {
		p, err := parsePublisher(s)
		if err != nil || p.kind != k {
			t.Errorf("%q: %+v %v", s, p, err)
		}
	}
	if p, _ := parsePublisher("cn:Igor Pavlov"); p.cn != "Igor Pavlov" {
		t.Errorf("cn = %q", p.cn)
	}
	bad := []string{
		"", "cn:", " Igor Pavlov", "Igor Pavlov ", "Igor\tPavlov", "Igor\x00Pavlov",
		"sha256:" + h[:62], "sha256:" + h + "00", "sha256:" + strings.Repeat("zz", 32), "ca-sha256:",
		"Мicrosoft",    // Cyrillic EM + Latin
		"Igor​Pavlov",  // zero-width space
		"Igor ‮Pavlov", // bidi override
		"Éditeur",     // combining acute: not comparable without NFC
		"Igor Pavlov",  // no-break space
		"Payрal",       // Cyrillic er inside Latin
		strings.Repeat("a", 257),
		"\xff\xfe",
	}
	for _, s := range bad {
		if _, err := parsePublisher(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestPolicyRejectsBadPublisherEntries(t *testing.T) {
	m := &Module{}
	for _, p := range []string{
		`{"allowed_publishers":["sha256:1234"]}`,
		`{"allowed_publishers":["Мicrosoft Corporation"]}`,
		`{"allowed_publishers":["ca-sha256:not-hex"]}`,
	} {
		if err := m.ApplyPolicy([]byte(p)); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
	ok := `{"allowed_publishers":["cn:Igor Pavlov","sha256:` + strings.Repeat("0", 64) + `","ca-sha256:` + strings.Repeat("F", 64) + `"]}`
	if err := m.ApplyPolicy([]byte(ok)); err != nil {
		t.Fatal(err)
	}
}

// testCert issues a certificate for subject, signed by parent (self-signed
// when parent is nil), and returns its DER, certificate and key.
func testCert(t *testing.T, subject pkix.Name, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) ([]byte, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: subject,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: parent == nil, BasicConstraintsValid: true}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, c, key
}

func TestSignerFromChain(t *testing.T) {
	caDER, ca, caKey := testCert(t, pkix.Name{CommonName: "Test Issuing CA"}, nil, nil)
	leafDER, _, _ := testCert(t, pkix.Name{CommonName: "Test Publisher"}, ca, caKey)
	cn, n, chain, err := signerFromChain([][]byte{leafDER, caDER})
	if err != nil || cn != "Test Publisher" || n != 1 || len(chain) != 2 ||
		chain[0].SHA256 != sha256.Sum256(leafDER) || chain[1].SHA256 != sha256.Sum256(caDER) {
		t.Fatalf("cn=%q n=%d chain=%v err=%v", cn, n, chain, err)
	}
	// The decision pins the CA from the real chain.
	sig := PackageSignature{Status: SigValid, Signer: cn, SignerCNCount: n, Chain: chain}
	pin := "ca-sha256:" + hex.EncodeToString(chain[1].SHA256[:])
	if got, err := decidePublisher(sig, "", publisherPolicy{RequireSigned: true, Allowed: []string{pin}}); err != nil || got != pin {
		t.Fatalf("CA pin: %q %v", got, err)
	}

	// Two CN attributes in the subject.
	two := pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
		{Type: oidCommonName, Value: "Igor Pavlov"}, {Type: oidCommonName, Value: "Evil Ltd"}}}
	twoDER, _, _ := testCert(t, two, ca, caKey)
	cn, n, chain, err = signerFromChain([][]byte{twoDER, caDER})
	if err != nil || n != 2 {
		t.Fatalf("two CNs: cn=%q n=%d err=%v", cn, n, err)
	}
	sig = PackageSignature{Status: SigValid, Signer: cn, SignerCNCount: n, Chain: chain}
	if _, err := decidePublisher(sig, "", publisherPolicy{Allowed: []string{pin, "Igor Pavlov", "Evil Ltd"}}); err == nil {
		t.Fatal("ambiguous signer accepted")
	}

	// No CN.
	noDER, _, _ := testCert(t, pkix.Name{Organization: []string{"Org"}}, ca, caKey)
	if cn, n, _, err := signerFromChain([][]byte{noDER}); err != nil || cn != "" || n != 0 {
		t.Fatalf("no CN: %q %d %v", cn, n, err)
	}

	// Malformed input fails closed.
	for name, in := range map[string][][]byte{
		"empty":     nil,
		"empty DER": {{}},
		"garbage":   {[]byte("not a certificate")},
		"too long":  make([][]byte, maxChainCerts+1),
		"huge":      {make([]byte, maxCertDERSize+1)},
	} {
		if _, _, _, err := signerFromChain(in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
