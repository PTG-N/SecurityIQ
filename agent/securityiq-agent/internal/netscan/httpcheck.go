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
	// Decision 15 (web scans): more consoles that should not be reachable.
	// Each is a plain GET of a page or a status document; nothing is
	// submitted and no credential is tried.
	{"/script", "http.jenkins_script_console", "Jenkins script console is reachable without signing in", SevCritical,
		"Require authentication for Jenkins and restrict it to administrators' addresses.",
		func(a *httpAnswer) bool {
			return a.status == 200 && strings.Contains(a.body, "Script Console") && strings.Contains(a.body, "Jenkins")
		}},
	{"/tree", "http.jupyter_open", "Jupyter is reachable without a token or password", SevCritical,
		"Set a Jupyter token or password and do not expose it beyond the user's own machine.",
		func(a *httpAnswer) bool {
			return a.status == 200 && strings.Contains(a.body, "Jupyter") && !strings.Contains(a.body, "password") && !strings.Contains(a.body, "token")
		}},
	{"/api/health", "http.grafana", "Grafana is exposed", SevLow,
		"Restrict Grafana to the networks that need it and keep it behind single sign-on.",
		func(a *httpAnswer) bool {
			return a.status == 200 && strings.Contains(a.body, "\"database\"") && strings.Contains(a.body, "\"version\"")
		}},
	{"/solr/", "http.solr_admin", "Solr admin console is exposed", SevMedium,
		"Enable Solr authentication and restrict the admin UI to administrators' addresses.",
		func(a *httpAnswer) bool { return a.status == 200 && strings.Contains(a.body, "Solr Admin") }},
	{"/wp-login.php", "http.wordpress_login", "WordPress login page is exposed", SevLow,
		"Restrict /wp-login.php to the networks that administer the site.",
		func(a *httpAnswer) bool { return a.status == 200 && strings.Contains(a.body, "wp-submit") }},
	{"/actuator", "http.actuator_heapdump", "Spring Boot actuator offers a heap dump", SevHigh,
		"Do not expose actuator endpoints beyond health; a heap dump holds secrets from memory.",
		func(a *httpAnswer) bool {
			return a.status == 200 && strings.Contains(a.body, "\"_links\"") && strings.Contains(a.body, "/actuator/heapdump")
		}},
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
	if dirListingRe.MatchString(root.body) && root.status == 200 {
		out = append(out, Finding{Host: host, Port: port, Type: TypeMisconfiguration, CheckID: "http.directory_listing",
			Title: "Web server lists directory contents", Severity: SevMedium, Service: pr.Service, CPE: pr.CPE,
			Evidence:    "GET / 200: directory index",
			Remediation: "Turn off automatic directory indexes (autoindex off, Options -Indexes, directoryBrowse disabled)."})
	}
	out = append(out, headerConsoles(host, port, root, pr)...)
	if f, ok := outdatedServer(host, port, pr); ok {
		out = append(out, f)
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

var dirListingRe = regexp.MustCompile(`(?i)<title>\s*(Index of /|Directory listing for /)`)

// headerConsoles recognises admin consoles by the headers their root page
// sends (no extra request).
func headerConsoles(host string, port int, root *httpAnswer, pr *PortResult) []Finding {
	var out []Finding
	add := func(id, title, sev, fix, ev string) {
		out = append(out, Finding{Host: host, Port: port, Type: TypeExposure, CheckID: id, Title: title, Severity: sev,
			Service: pr.Service, CPE: pr.CPE, Evidence: "GET / " + strconv.Itoa(root.status) + ": " + ev, Remediation: fix})
	}
	if v := root.header.Get("X-Jenkins"); v != "" {
		add("http.jenkins", "Jenkins is exposed", SevMedium, "Restrict Jenkins to the networks that administer it.", "X-Jenkins "+clip(v, 32))
	}
	if root.header.Get("Kbn-Name") != "" || root.header.Get("Kbn-Version") != "" {
		add("http.kibana", "Kibana is exposed", SevMedium, "Enable Kibana security and restrict it to the networks that need it.", "kbn-* headers")
	}
	if strings.HasPrefix(root.header.Get("Server"), "MiniServ") {
		add("http.webmin", "Webmin is exposed", SevMedium, "Restrict Webmin to administrators' addresses or remove it.", "Server: MiniServ")
	}
	return out
}

// eolFloors: the oldest release line still maintained upstream for each
// fingerprinted server product. A version below it is end of life; its
// CVEs come from the CPE match on the server.
var eolFloors = map[string][]int{
	"nginx":              {1, 24},
	"Apache HTTP Server": {2, 4},
	"Microsoft IIS":      {10, 0},
	"lighttpd":           {1, 4},
	"Eclipse Jetty":      {10, 0},
}

// outdatedServer reports a server banner whose version is below the
// maintained floor for its product.
func outdatedServer(host string, port int, pr *PortResult) (Finding, bool) {
	floor, ok := eolFloors[pr.Product]
	if !ok || pr.Version == "" {
		return Finding{}, false
	}
	parts := strings.Split(pr.Version, ".")
	for i, f := range floor {
		if i >= len(parts) {
			return Finding{}, false
		}
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return Finding{}, false
		}
		if n > f {
			return Finding{}, false
		}
		if n < f {
			return Finding{Host: host, Port: port, Type: TypeMisconfiguration, CheckID: "http.outdated_server",
				Title: "Web server version is end of life", Severity: SevMedium, Service: pr.Service, CPE: pr.CPE,
				Evidence:    pr.Product + " " + pr.Version + " is older than the maintained " + joinInts(floor) + " line",
				Remediation: "Upgrade to a maintained release; known CVEs for this version are listed as separate findings."}, true
		}
	}
	return Finding{}, false
}

func joinInts(xs []int) string {
	s := make([]string, len(xs))
	for i, x := range xs {
		s[i] = strconv.Itoa(x)
	}
	return strings.Join(s, ".")
}
