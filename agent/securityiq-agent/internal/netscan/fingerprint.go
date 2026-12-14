package netscan

import (
	"regexp"
	"strings"
)

// product is a CPE vendor:product pair for a fingerprinted service.
type product struct {
	name, vendor, cpeProduct string
}

var versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

// cpeFor builds a CPE 2.3 application name, or "" when the version is not
// clean enough to match on.
func cpeFor(vendor, prod, version string) string {
	if vendor == "" || prod == "" || !versionRe.MatchString(version) {
		return ""
	}
	return "cpe:2.3:a:" + vendor + ":" + prod + ":" + strings.ToLower(version) + ":*:*:*:*:*:*:*"
}

// applyProduct fills product, version and CPE on a port result.
func applyProduct(pr *PortResult, p product, version string) {
	pr.Product = p.name
	if versionRe.MatchString(version) {
		pr.Version = version
		pr.CPE = cpeFor(p.vendor, p.cpeProduct, version)
	}
}

var (
	sshBannerRe = regexp.MustCompile(`^SSH-([0-9.]+)-([^\s\r\n]+)`)
	sshProducts = []struct {
		re *regexp.Regexp
		p  product
	}{
		{regexp.MustCompile(`^OpenSSH_([0-9][0-9A-Za-z.]*)`), product{"OpenSSH", "openbsd", "openssh"}},
		{regexp.MustCompile(`^dropbear_([0-9][0-9.]*)`), product{"Dropbear SSH", "dropbear_ssh_project", "dropbear_ssh"}},
		{regexp.MustCompile(`^libssh[_-]([0-9][0-9.]*)`), product{"libssh", "libssh", "libssh"}},
	}
)

// fingerprintSSH parses "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3".
func fingerprintSSH(banner string, pr *PortResult) bool {
	m := sshBannerRe.FindStringSubmatch(banner)
	if m == nil {
		return false
	}
	pr.Service = "ssh"
	pr.Banner = clip(banner, 200)
	for _, sp := range sshProducts {
		if v := sp.re.FindStringSubmatch(m[2]); v != nil {
			applyProduct(pr, sp.p, v[1])
			return true
		}
	}
	pr.Product = clip(m[2], 64)
	return true
}

var httpServers = []struct {
	re *regexp.Regexp
	p  product
}{
	{regexp.MustCompile(`(?i)^nginx/([0-9][0-9.]*)`), product{"nginx", "f5", "nginx"}},
	{regexp.MustCompile(`(?i)^Apache/([0-9][0-9.]*)`), product{"Apache HTTP Server", "apache", "http_server"}},
	{regexp.MustCompile(`(?i)^Microsoft-IIS/([0-9][0-9.]*)`), product{"Microsoft IIS", "microsoft", "internet_information_services"}},
	{regexp.MustCompile(`(?i)^lighttpd/([0-9][0-9.]*)`), product{"lighttpd", "lighttpd", "lighttpd"}},
	{regexp.MustCompile(`(?i)^Apache-Coyote/([0-9][0-9.]*)`), product{"Apache Tomcat (Coyote)", "", ""}},
	{regexp.MustCompile(`(?i)^Jetty\(([0-9][0-9.]*)`), product{"Eclipse Jetty", "eclipse", "jetty"}},
}

// fingerprintHTTPServer parses a Server header.
func fingerprintHTTPServer(server string, pr *PortResult) {
	server = strings.TrimSpace(server)
	if server == "" {
		return
	}
	pr.Banner = clip("Server: "+server, 200)
	for _, hs := range httpServers {
		if m := hs.re.FindStringSubmatch(server); m != nil {
			applyProduct(pr, hs.p, m[1])
			return
		}
	}
	pr.Product = clip(strings.Fields(server)[0], 64)
}

var ftpProducts = []struct {
	re *regexp.Regexp
	p  product
}{
	{regexp.MustCompile(`(?i)vsFTPd ([0-9][0-9.]*)`), product{"vsftpd", "vsftpd_project", "vsftpd"}},
	{regexp.MustCompile(`(?i)ProFTPD ([0-9][0-9.a-z]*)`), product{"ProFTPD", "proftpd", "proftpd"}},
	{regexp.MustCompile(`(?i)Pure-FTPd`), product{"Pure-FTPd", "", ""}},
	{regexp.MustCompile(`(?i)FileZilla Server(?: version)? ([0-9][0-9.]*)`), product{"FileZilla Server", "filezilla-project", "filezilla_server"}},
	{regexp.MustCompile(`(?i)Microsoft FTP Service`), product{"Microsoft FTP Service", "", ""}},
}

var smtpProducts = []struct {
	re *regexp.Regexp
	p  product
}{
	{regexp.MustCompile(`(?i)Exim ([0-9][0-9.]*)`), product{"Exim", "exim", "exim"}},
	{regexp.MustCompile(`(?i)Postfix`), product{"Postfix", "", ""}},
	{regexp.MustCompile(`(?i)Sendmail ([0-9][0-9.]*)`), product{"Sendmail", "sendmail", "sendmail"}},
	{regexp.MustCompile(`(?i)Microsoft ESMTP MAIL Service`), product{"Microsoft Exchange SMTP", "", ""}},
}

func fingerprintGreeting(banner string, table []struct {
	re *regexp.Regexp
	p  product
}, pr *PortResult) {
	pr.Banner = clip(banner, 200)
	for _, t := range table {
		if m := t.re.FindStringSubmatch(banner); m != nil {
			if len(m) > 1 {
				applyProduct(pr, t.p, m[1])
			} else {
				pr.Product = t.p.name
			}
			return
		}
	}
}

var mariaDBRe = regexp.MustCompile(`^(?:5\.5\.5-)?([0-9][0-9.]*)-MariaDB`)
var mysqlVersionRe = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+)`)

// fingerprintMySQLVersion maps a greeting's server version.
func fingerprintMySQLVersion(v string, pr *PortResult) {
	pr.Banner = clip("server version "+v, 200)
	if m := mariaDBRe.FindStringSubmatch(v); m != nil {
		applyProduct(pr, product{"MariaDB", "mariadb", "mariadb"}, m[1])
		return
	}
	if m := mysqlVersionRe.FindStringSubmatch(v); m != nil {
		applyProduct(pr, product{"MySQL", "oracle", "mysql"}, m[1])
	}
}
