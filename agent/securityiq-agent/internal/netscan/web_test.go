package netscan

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// webServer: an old nginx with a directory index, Jenkins headers and an
// open Jenkins script console. It records every request so the test can
// prove the web checks only GET and never send a body.
func webServer(t *testing.T) (int, func() []string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Method != http.MethodGet || r.ContentLength > 0 || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("web check sent %s %s with a body or credentials", r.Method, r.URL.Path)
		}
		w.Header().Set("Server", "nginx/1.14.0")
		w.Header().Set("X-Jenkins", "2.100")
		switch r.URL.Path {
		case "/":
			io.WriteString(w, "<html><head><title>Index of /</title></head><body><a href=\"a/\">a/</a></body></html>")
		case "/script":
			io.WriteString(w, "<title>Script Console [Jenkins]</title> Script Console")
		default:
			http.NotFound(w, r)
		}
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().(*net.TCPAddr).Port, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), seen...) }
}

func TestWebChecks(t *testing.T) {
	port, seen := webServer(t)
	var pr PortResult
	fs := checkHTTP(context.Background(), testProber(t), HostAddr{Addr: loopback}, port, nil, &pr)
	requireFindings(t, fs, "http.directory_listing", "http.jenkins", "http.jenkins_script_console", "http.outdated_server", "http.security_headers")
	got := findingIDs(fs)
	for _, id := range []string{"http.jupyter_open", "http.grafana", "http.solr_admin", "http.wordpress_login", "http.actuator_heapdump", "http.kibana", "http.webmin"} {
		if _, ok := got[id]; ok {
			t.Errorf("404 reported as %s", id)
		}
	}
	if pr.CPE != "cpe:2.3:a:f5:nginx:1.14.0:*:*:*:*:*:*:*" {
		t.Errorf("CPE %q", pr.CPE)
	}
	if !strings.Contains(got["http.outdated_server"].Evidence, "nginx 1.14.0") {
		t.Errorf("evidence %q", got["http.outdated_server"].Evidence)
	}
	// Only the fixed paths.
	allowed := map[string]bool{"/": true}
	for _, a := range adminPaths {
		allowed[a.path] = true
	}
	for _, s := range seen() {
		if !allowed[strings.TrimPrefix(s, "GET ")] {
			t.Errorf("unexpected request %s", s)
		}
	}
}

func TestOutdatedServerFloors(t *testing.T) {
	cases := []struct {
		product, version string
		old              bool
	}{
		{"nginx", "1.14.0", true}, {"nginx", "1.26.2", false}, {"nginx", "2.0", false},
		{"Apache HTTP Server", "2.2.34", true}, {"Apache HTTP Server", "2.4.62", false},
		{"Microsoft IIS", "8.5", true}, {"Microsoft IIS", "10.0", false},
		{"Eclipse Jetty", "9.4.51", true}, {"Unknown", "0.1", false}, {"nginx", "", false},
	}
	for _, c := range cases {
		_, old := outdatedServer("10.0.0.1", 80, &PortResult{Product: c.product, Version: c.version})
		if old != c.old {
			t.Errorf("%s %s: outdated=%v, want %v", c.product, c.version, old, c.old)
		}
	}
}

func TestWebProfilePortsAndVerify(t *testing.T) {
	ports := portsFor(ProfileWeb, 100)
	for _, p := range ports {
		if !plainHTTPPorts[p] && !httpsPorts[p] && !tlsPorts[p] {
			t.Errorf("web profile probes non-HTTP port %d", p)
		}
	}
	for _, want := range []int{80, 443, 8080, 8443} {
		found := false
		for _, p := range ports {
			found = found || p == want
		}
		if !found {
			t.Errorf("web profile misses port %d", want)
		}
	}
	if !validProfile(ProfileWeb) {
		t.Error("web is not a valid profile")
	}
}
