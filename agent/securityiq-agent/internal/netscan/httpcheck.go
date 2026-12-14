package netscan

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The HTTP checks send GET requests only, without credentials or cookies,
// to "/" and to a short built-in list of well-known paths, and read at most
// 64 KiB of each answer. Redirects are not followed. Bodies are matched
// against fixed markers and never stored: evidence names the path and the
// status, not the content.

type httpAnswer struct {
	status int
	header http.Header
	body   string
}

// httpGet sends one GET through the prober. tlsCfg nil means plain HTTP.
func httpGet(ctx context.Context, p *Prober, host netip.Addr, port int, hostHeader, path string, tlsCfg *tls.Config, check string) (*httpAnswer, error) {
	tr := &http.Transport{
		DisableKeepAlives:      true,
		DisableCompression:     true,
		ResponseHeaderTimeout:  5 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		Proxy:                  nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return p.DialTCP(ctx, host, port, check)
		},
	}
	scheme := "http"
	if tlsCfg != nil {
		scheme = "https"
		tr.TLSClientConfig = tlsCfg
		tr.DialTLSContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := p.DialTCP(ctx, host, port, check)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(c, tlsCfg)
			if err := tc.HandshakeContext(ctx); err != nil {
				c.Close()
				return nil, err
			}
			return tc, nil
		}
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	u := scheme + "://" + net.JoinHostPort(host.String(), strconv.Itoa(port)) + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if hostHeader != "" {
		req.Host = hostHeader
	}
	req.Header.Set("User-Agent", "SecurityIQ-NetworkScanner/1 (+authorised internal scan)")
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxRead))
	return &httpAnswer{status: resp.StatusCode, header: resp.Header, body: string(b)}, nil
}

var defaultPages = []struct {
	re   *regexp.Regexp
	name string
}{
	{regexp.MustCompile(`(?i)<title>Welcome to nginx!</title>`), "nginx default page"},
	{regexp.MustCompile(`(?i)Apache2 (Ubuntu|Debian) Default Page`), "Apache default page"},
	{regexp.MustCompile(`(?i)<title>Test Page for the (Apache|HTTP) Server`), "Apache test page"},
	{regexp.MustCompile(`(?i)<title>IIS Windows Server</title>|<title>IIS\d* Welcome`), "IIS default page"},
	{regexp.MustCompile(`(?i)<html><body><h1>It works!</h1>`), "Apache 'It works!' page"},
	{regexp.MustCompile(`(?i)<title>Apache Tomcat/[0-9.]+</title>`), "Tomcat default page"},
}

// adminPaths is the built-in list of well-known exposed paths. Each entry
// has a marker that must match before anything is reported, so a server
// that answers 200 to every path produces nothing.
var adminPaths = []struct {
	path, id, title, severity, fix string
	match                          func(a *httpAnswer) bool
}{
	{"/.git/HEAD", "http.exposed_git", "Git repository metadata is served over HTTP", SevHigh,
		"Remove the .git directory from the web root or deny access to it.",
		func(a *httpAnswer) bool { return a.status == 200 && strings.HasPrefix(a.body, "ref: refs/") }},
	{"/.env", "http.exposed_dotenv", "An environment (.env) file is served over HTTP", SevHigh,
		"Remove the .env file from the web root and rotate any secrets it held.",
		func(a *httpAnswer) bool {
			return a.status == 200 && !strings.Contains(strings.ToLower(a.header.Get("Content-Type")), "html") &&
				regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=`).MatchString(a.body)
		}},
	{"/server-status", "http.server_status", "Apache server-status page is exposed", SevMedium,
		"Restrict mod_status to administrators' addresses.",
		func(a *httpAnswer) bool { return a.status == 200 && strings.Contains(a.body, "Apache Server Status") }},
	{"/manager/html", "http.tomcat_manager", "Tomcat Manager is exposed", SevMedium,
		"Remove the manager application or restrict it to administrators' addresses.",
		func(a *httpAnswer) bool {
			return (a.status == 401 || a.status == 200) && strings.Contains(a.header.Get("WWW-Authenticate")+a.body, "Tomcat Manager")
		}},
	{"/phpmyadmin/", "http.phpmyadmin", "phpMyAdmin is exposed", SevMedium,
		"Restrict phpMyAdmin to administrators' addresses or remove it.",
		func(a *httpAnswer) bool { return a.status == 200 && strings.Contains(a.body, "phpMyAdmin") }},
	{"/actuator/env", "http.actuator_env", "Spring Boot actuator /env is exposed", SevHigh,
		"Do not expose actuator endpoints beyond health; secure them with authentication.",
		func(a *httpAnswer) bool {
			return a.status == 200 && (strings.Contains(a.body, "\"propertySources\"") || strings.Contains(a.body, "\"activeProfiles\""))
		}},
}

// securityHeaders returns the missing ones.
func missingSecurityHeaders(h http.Header, https bool) []string {
	var missing []string
	if h.Get("X-Content-Type-Options") == "" {
		missing = append(missing, "X-Content-Type-Options")
	}
	csp := h.Get("Content-Security-Policy")
	if h.Get("X-Frame-Options") == "" && !strings.Contains(csp, "frame-ancestors") {
		missing = append(missing, "X-Frame-Options (or CSP frame-ancestors)")
	}
	if csp == "" {
		missing = append(missing, "Content-Security-Policy")
	}
	if https && h.Get("Strict-Transport-Security") == "" {
		missing = append(missing, "Strict-Transport-Security")
	}
	return missing
}

// checkHTTP runs the HTTP checks on one port. tlsCfg nil means plain HTTP.
// It fills the port's fingerprint from the Server header.
func checkHTTP(ctx context.Context, p *Prober, h HostAddr, port int, tlsCfg *tls.Config, pr *PortResult) []Finding {
	host := h.Addr.String()
	root, err := httpGet(ctx, p, h.Addr, port, h.Name, "/", tlsCfg, "http.root")
	if err != nil {
		return nil
	}
	pr.Service = "http"
	if tlsCfg != nil {
		pr.Service, pr.TLS = "https", true
	}
	fingerprintHTTPServer(root.header.Get("Server"), pr)
	var out []Finding
	if root.status < 400 || root.status == 401 || root.status == 403 {
		if miss := missingSecurityHeaders(root.header, tlsCfg != nil); len(miss) > 0 {
			out = append(out, Finding{Host: host, Port: port, Type: TypeMisconfiguration, CheckID: "http.security_headers",
				Title: "HTTP security headers are missing", Severity: SevLow, Service: pr.Service, CPE: pr.CPE,
				Evidence:    "GET / " + strconv.Itoa(root.status) + " without: " + strings.Join(miss, ", "),
				Remediation: "Send X-Content-Type-Options: nosniff, a Content-Security-Policy with frame-ancestors" + map[bool]string{true: ", and Strict-Transport-Security.", false: "."}[tlsCfg != nil]})
		}
	}
	for _, d := range defaultPages {
		if d.re.MatchString(root.body) {
			out = append(out, Finding{Host: host, Port: port, Type: TypeExposure, CheckID: "http.default_page",
				Title: "Web server shows its default page", Severity: SevLow, Service: pr.Service, CPE: pr.CPE,
				Evidence:    "GET / " + strconv.Itoa(root.status) + ": " + d.name,
				Remediation: "Remove the default site or replace it with the intended content; it suggests an unmanaged server."})
			break
		}
	}
	for _, a := range adminPaths {
		ans, err := httpGet(ctx, p, h.Addr, port, h.Name, a.path, tlsCfg, "http.path")
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if a.match(ans) {
			out = append(out, Finding{Host: host, Port: port, Type: TypeExposure, CheckID: a.id, Title: a.title,
				Severity: a.severity, Service: pr.Service, Evidence: "GET " + a.path + " " + strconv.Itoa(ans.status), Remediation: a.fix})
		}
	}
	return out
}
