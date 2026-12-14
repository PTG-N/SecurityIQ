package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/securityiq/agent/internal/accesstest"
)

func TestServerCertificateIsSelfSignedForTheNamesAndKept(t *testing.T) {
	dir := t.TempDir()
	pemBytes, err := ensureServerCert(dir, []string{"gw.corp.test", "10.200.1.1"})
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(pemBytes)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if c.VerifyHostname("gw.corp.test") != nil || c.VerifyHostname("10.200.1.1") != nil || c.VerifyHostname("other.test") == nil {
		t.Fatalf("names: %v %v", c.DNSNames, c.IPAddresses)
	}
	if _, err := tls.LoadX509KeyPair(certPath(dir), keyPath(dir)); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(keyPath(dir)); runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("key mode %v", fi.Mode())
	}
	again, _ := ensureServerCert(dir, []string{"other.test"})
	if !bytes.Equal(again, pemBytes) {
		t.Fatal("a second register replaced the certificate devices pin")
	}
	if _, err := ensureServerCert(t.TempDir(), []string{"bad name"}); err == nil {
		t.Fatal("accepted a bad name")
	}
}

func TestDeviceCAFromEnrolmentChain(t *testing.T) {
	ca := accesstest.NewCA()
	dev := ca.Device("DEV-GATEWAY000000000")
	pool, err := deviceCAPool(dev.ChainPEM)
	if err != nil {
		t.Fatal(err)
	}
	other := accesstest.NewCA().Device("DEV-0123456789ABCDEF")
	if _, err := other.Leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("a device of another CA verified")
	}
	mine := ca.Device("DEV-0123456789ABCDEF")
	if _, err := mine.Leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("a device of the tenant CA: %v", err)
	}
	leafOnly, _ := pem.Decode(dev.ChainPEM)
	if _, err := deviceCAPool(pem.EncodeToMemory(leafOnly)); err == nil {
		t.Fatal("a chain without the CA was accepted")
	}
}

func TestUsageAndRegisterRefusals(t *testing.T) {
	var buf bytes.Buffer
	if code := run(context.Background(), nil, &buf); code != 2 || !strings.Contains(buf.String(), "accessgw register") {
		t.Fatalf("usage: %d %s", code, buf.String())
	}
	l := log.New(&buf, "", 0)
	if err := register(context.Background(), &common{gatewayID: "gw-1", names: "gw.test"}, l); err == nil ||
		!strings.Contains(err.Error(), "SECURITYIQ_GATEWAY_CODE") {
		t.Fatalf("no code: %v", err)
	}
	if err := register(context.Background(), &common{gatewayID: "GW 1"}, l); err == nil {
		t.Fatal("bad gateway id accepted")
	}
}
