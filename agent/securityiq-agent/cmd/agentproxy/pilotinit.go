package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// pilot-init: every local secret, key and CA of the LOCAL PILOT stack,
// generated on the machine that runs it into the git-ignored state folder
// (deploy/local-pilot/.state, mounted at -state). Nothing is ever taken
// from the network or the repository. Existing material is kept, so
// enrolled agents keep working across restarts; the server certificate is
// reissued when the host list changes. -wipe deletes it all ("reset").
//
// Layout (owner, mode):
//
//	ca/agent-tls-ca.pem, ca/agent-tls-ca-key.pem   root 0644 / 0600  CA of the proxy's server certificate
//	proxy/server.pem, proxy/server-key.pem          proxy 0644 / 0600
//	proxy/device-ca.pem                             0644             verifies agents' client certificates
//	proxy/agent-tls-ca.pem                          0644             health check (= ca/agent-tls-ca.pem)
//	api/command-key.pem                             api 0600         dev file command-key provider (P-256, ES256)
//	api/device-ca.pem, api/device-ca-key.pem        api 0644 / 0600  dev file device-CA provider (P-256)
//	api/secrets.json                                api 0600         database passwords, dev token secret, v1 secret
//	db/postgres-password                            db 0600          POSTGRES_PASSWORD_FILE
//	agent/ca.pem                                    host 0644        the CA agents pin (= ca/agent-tls-ca.pem)
//	agent/securityiq-agent-*                        host 0755        agent binaries copied from -agents
//	agent/rules/baseline.json                       host 0644        posture rule bundle (serve --rules)
const (
	stateCA    = "ca"
	stateProxy = "proxy"
	stateAPI   = "api"
	stateDB    = "db"
	stateAgent = "agent"
)

type pilotSecrets struct {
	PostgresPassword     string `json:"postgres_password"`
	AppDBPassword        string `json:"app_db_password"`
	JWTDevSecret         string `json:"jwt_dev_secret"`
	AgentEnrolmentSecret string `json:"agent_enrolment_secret"`
}

type pilotInit struct {
	dir                         string
	hosts                       []string
	apiUID, proxyUID, dbUID, hu int
	agents                      string
	out                         io.Writer
	warnedChown                 bool
}

func cmdPilotInit(args []string, out io.Writer) error {
	fs := newFlags("pilot-init")
	dir := fs.String("state", "/state", "state directory (bind mount of deploy/local-pilot/.state)")
	hosts := fs.String("hosts", "", "extra names/addresses for the proxy certificate, comma-separated")
	apiUID := fs.Int("api-uid", 1000, "uid of the API container user")
	proxyUID := fs.Int("proxy-uid", 10001, "uid of the proxy container user")
	dbUID := fs.Int("db-uid", 70, "uid of the postgres container user")
	hostUID := fs.Int("host-uid", -1, "uid of the person running the scripts (owner of agent/)")
	agents := fs.String("agents", "", "directory of agent binaries to copy into agent/")
	wipe := fs.Bool("wipe", false, "delete everything in -state")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *wipe {
		return wipeState(*dir, out)
	}
	p := &pilotInit{dir: *dir, apiUID: *apiUID, proxyUID: *proxyUID, dbUID: *dbUID, hu: *hostUID, agents: *agents, out: out}
	for _, h := range strings.Split(*hosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			p.hosts = append(p.hosts, h)
		}
	}
	return p.run()
}

func wipeState(dir string, out io.Writer) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "local pilot state in %s deleted\n", dir)
	return nil
}

func (p *pilotInit) path(parts ...string) string {
	return filepath.Join(append([]string{p.dir}, parts...)...)
}

func (p *pilotInit) run() error {
	for _, d := range []struct {
		name string
		uid  int
		mode os.FileMode
	}{{stateCA, 0, 0o700}, {stateProxy, p.proxyUID, 0o700}, {stateAPI, p.apiUID, 0o700}, {stateDB, p.dbUID, 0o700}, {stateAgent, p.hu, 0o755}} {
		if err := os.MkdirAll(p.path(d.name), d.mode); err != nil {
			return err
		}
		p.own(p.path(d.name), d.uid, d.mode)
	}

	// 1. Secrets.
	sec, err := p.secrets()
	if err != nil {
		return err
	}
	if err := p.write(p.path(stateDB, "postgres-password"), []byte(sec.PostgresPassword), p.dbUID, 0o600); err != nil {
		return err
	}

	// 2. Command key (dev file provider; P-256 like the production ES256 key).
	if _, err := p.keyOrNew(p.path(stateAPI, "command-key.pem"), p.apiUID, "command key"); err != nil {
		return err
	}

	// 3. Device CA (dev file provider): issues the agents' client certificates.
	caCert, err := p.caOrNew(p.path(stateAPI, "device-ca.pem"), p.path(stateAPI, "device-ca-key.pem"), p.apiUID,
		"SecurityIQ LOCAL PILOT device CA - not for production")
	if err != nil {
		return err
	}
	if err := p.write(p.path(stateProxy, "device-ca.pem"), pemCert(caCert.Raw), p.proxyUID, 0o644); err != nil {
		return err
	}

	// 4. TLS CA and the proxy's server certificate.
	tlsCA, err := p.caOrNew(p.path(stateCA, "agent-tls-ca.pem"), p.path(stateCA, "agent-tls-ca-key.pem"), 0,
		"SecurityIQ LOCAL PILOT agent TLS CA - not for production")
	if err != nil {
		return err
	}
	tlsKey, err := readKey(p.path(stateCA, "agent-tls-ca-key.pem"))
	if err != nil {
		return err
	}
	names := append([]string{"localhost", "127.0.0.1", "::1", "agentproxy"}, p.hosts...)
	if err := p.serverCert(tlsCA, tlsKey.(*ecdsa.PrivateKey), names); err != nil {
		return err
	}
	if err := p.write(p.path(stateAgent, "ca.pem"), pemCert(tlsCA.Raw), p.hu, 0o644); err != nil {
		return err
	}
	// For the proxy container's own health check.
	if err := p.write(p.path(stateProxy, "agent-tls-ca.pem"), pemCert(tlsCA.Raw), p.proxyUID, 0o644); err != nil {
		return err
	}

	// 5. Agent binaries for the owner's machines.
	if p.agents != "" {
		if err := p.copyAgents(); err != nil {
			return err
		}
	}
	fmt.Fprintf(p.out, "local pilot state ready in %s (server certificate for %s)\n", p.dir, strings.Join(names, ", "))
	return nil
}

func (p *pilotInit) secrets() (*pilotSecrets, error) {
	f := p.path(stateAPI, "secrets.json")
	if raw, err := os.ReadFile(f); err == nil {
		var s pilotSecrets
		if err := json.Unmarshal(raw, &s); err != nil || s.PostgresPassword == "" || s.AppDBPassword == "" || s.JWTDevSecret == "" || s.AgentEnrolmentSecret == "" {
			return nil, fmt.Errorf("%s is damaged; run reset", f)
		}
		p.own(f, p.apiUID, 0o600)
		return &s, nil
	}
	s := &pilotSecrets{PostgresPassword: randHex(24), AppDBPassword: randHex(24), JWTDevSecret: randHex(32), AgentEnrolmentSecret: randHex(32)}
	raw, _ := json.MarshalIndent(s, "", "  ")
	if err := p.write(f, raw, p.apiUID, 0o600); err != nil {
		return nil, err
	}
	fmt.Fprintln(p.out, "generated database passwords and development token secret")
	return s, nil
}

func (p *pilotInit) keyOrNew(file string, uid int, what string) (crypto.Signer, error) {
	if k, err := readKey(file); err == nil {
		p.own(file, uid, 0o600)
		return k, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := p.write(file, pemKey(k), uid, 0o600); err != nil {
		return nil, err
	}
	fmt.Fprintf(p.out, "generated %s %s\n", what, file)
	return k, nil
}

func (p *pilotInit) caOrNew(certFile, keyFile string, uid int, cn string) (*x509.Certificate, error) {
	if c, err := readCert(certFile); err == nil {
		k, kerr := readKey(keyFile)
		if kerr != nil {
			return nil, fmt.Errorf("%s: %w", keyFile, kerr)
		}
		if !publicEqual(k.Public(), c.PublicKey) {
			return nil, fmt.Errorf("%s does not match %s; run reset", keyFile, certFile)
		}
		p.own(certFile, uid, 0o644)
		p.own(keyFile, uid, 0o600)
		return c, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"SecurityIQ local pilot"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		IsCA:         true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	if err := p.write(keyFile, pemKey(key), uid, 0o600); err != nil {
		return nil, err
	}
	if err := p.write(certFile, pemCert(der), uid, 0o644); err != nil {
		return nil, err
	}
	fmt.Fprintf(p.out, "generated %s\n", cn)
	return x509.ParseCertificate(der)
}

func (p *pilotInit) serverCert(ca *x509.Certificate, caKey *ecdsa.PrivateKey, names []string) error {
	certFile, keyFile := p.path(stateProxy, "server.pem"), p.path(stateProxy, "server-key.pem")
	if c, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil && serverCertCovers(c, ca, names) {
		p.own(certFile, p.proxyUID, 0o644)
		p.own(keyFile, p.proxyUID, 0o600)
		return nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: randSerial(),
		Subject:      pkix.Name{CommonName: "SecurityIQ local pilot agent proxy"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range dedupe(names) {
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	if err := p.write(keyFile, pemKey(key), p.proxyUID, 0o600); err != nil {
		return err
	}
	if err := p.write(certFile, pemCert(der), p.proxyUID, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(p.out, "generated proxy server certificate for %s\n", strings.Join(dedupe(names), ", "))
	return nil
}

// serverCertCovers: chains to ca, names every host, > 30 days left.
func serverCertCovers(c tls.Certificate, ca *x509.Certificate, names []string) bool {
	if len(c.Certificate) == 0 {
		return false
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil || leaf.CheckSignatureFrom(ca) != nil || time.Until(leaf.NotAfter) < 30*24*time.Hour {
		return false
	}
	for _, n := range names {
		if leaf.VerifyHostname(n) != nil {
			return false
		}
	}
	return true
}

func (p *pilotInit) copyAgents() error {
	ents, err := os.ReadDir(p.agents)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || !strings.HasPrefix(e.Name(), "securityiq-agent") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(p.agents, e.Name()))
		if err != nil {
			return err
		}
		if err := p.write(p.path(stateAgent, e.Name()), raw, p.hu, 0o755); err != nil {
			return err
		}
	}
	// The posture rule bundle the agent evaluates (serve --rules).
	if raw, err := os.ReadFile(filepath.Join(p.agents, "rules", "baseline.json")); err == nil {
		if err := os.MkdirAll(p.path(stateAgent, "rules"), 0o755); err != nil {
			return err
		}
		p.own(p.path(stateAgent, "rules"), p.hu, 0o755)
		if err := p.write(p.path(stateAgent, "rules", "baseline.json"), raw, p.hu, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// write replaces file atomically, then sets owner and mode.
func (p *pilotInit) write(file string, data []byte, uid int, mode os.FileMode) error {
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, file); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	p.own(file, uid, mode)
	return nil
}

// own sets mode and, when uid >= 0, the owner. Docker Desktop bind mounts
// on Windows and macOS may ignore both; that is reported once, not fatal
// (those file systems let every container user read the files).
func (p *pilotInit) own(file string, uid int, mode os.FileMode) {
	_ = os.Chmod(file, mode)
	if uid < 0 {
		return
	}
	if err := os.Lchown(file, uid, uid); err != nil && !p.warnedChown {
		p.warnedChown = true
		fmt.Fprintf(p.out, "note: cannot set file owners in %s (%v); continuing\n", p.dir, err)
	}
}

func readKey(file string) (crypto.Signer, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s holds no PKCS#8 private key", file)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: unsupported key", file)
	}
	return s, nil
}

func readCert(file string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s holds no certificate", file)
	}
	return x509.ParseCertificate(blk.Bytes)
}

func publicEqual(a, b crypto.PublicKey) bool {
	e, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && e.Equal(b)
}

func pemKey(k crypto.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func randSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		panic(err)
	}
	return n
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
