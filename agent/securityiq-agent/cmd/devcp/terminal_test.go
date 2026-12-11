package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestIsTerminalFalseForFilesAndBuffers(t *testing.T) {
	if isTerminal(&bytes.Buffer{}) {
		t.Fatal("a buffer is not a terminal")
	}
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isTerminal(f) {
		t.Fatal("a regular file is not a terminal")
	}
}

func TestHiddenTokensNeverReachOutput(t *testing.T) {
	var out bytes.Buffer
	s, err := newServer(serveOptions{Dir: t.TempDir(), Addr: "127.0.0.1:0", AdminAddr: "127.0.0.1:0",
		Token: "tok-must-not-appear", HideTokens: true, Out: &out})
	if err != nil {
		t.Fatal(err)
	}
	defer s.close() // open logs would fail TempDir cleanup on Windows
	s.printInstructions()
	if bytes.Contains(out.Bytes(), []byte("tok-must-not-appear")) {
		t.Fatalf("token printed with HideTokens:\n%s", out.String())
	}
	if !bytes.Contains(out.Bytes(), []byte("devcp token")) {
		t.Fatalf("no pointer to 'devcp token':\n%s", out.String())
	}
}
