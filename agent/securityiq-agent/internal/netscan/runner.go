package netscan

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

// RunOptions are the node's own settings for running a verified plan.
type RunOptions struct {
	// ProbeLogPath is where the probe audit log for this job is written
	// (0600, created new). Empty keeps only the digest (tests).
	ProbeLogPath string
	Resolver     Resolver
	Now          func() time.Time
	// DialTimeout per connection attempt (default 3 s; 1.5 s for discovery).
	DialTimeout time.Duration
	// dial replaces net.Dialer in tests.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// noICMP disables ICMP discovery (tests).
	noICMP bool
}

var plainHTTPPorts = map[int]bool{80: true, 81: true, 8080: true, 8000: true, 8008: true, 8081: true, 8888: true, 8880: true,
	9000: true, 9090: true, 3000: true, 5000: true, 8086: true, 8161: true, 7001: true, 4848: true, 8500: true, 5601: true, 15672: true, 9200: true, 5985: true}
var tlsPorts = map[int]bool{443: true, 8443: true, 4443: true, 9443: true, 636: true, 993: true, 995: true, 465: true, 5986: true, 6443: true, 10250: true, 2376: true}
var httpsPorts = map[int]bool{443: true, 8443: true, 4443: true, 9443: true}

// plaintextPorts speak a protocol whose own check runs instead of TLS.
var plaintextPorts = map[int]bool{21: true, 22: true, 23: true, 25: true, 587: true, 110: true, 143: true, 139: true, 445: true,
	3306: true, 5432: true, 6379: true, 27017: true, 389: true, 3268: true, 3389: true, 53: true, 135: true, 111: true}

// Run executes a verified plan and returns the result to upload. It never
// probes outside plan.Scope and stops at the end of the window.
func Run(ctx context.Context, plan *Plan, opts RunOptions) (*Result, error) {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	j := plan.Job
	res := &Result{JobID: j.ID, Profile: j.Profile, StartedAt: now().Unix(), Status: "completed", Hosts: []HostResult{}, Findings: []Finding{}}
	log, err := OpenProbeLog(opts.ProbeLogPath)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, plan.NotAfter)
	defer cancel()

	p := &Prober{
		JobID: j.ID, Scope: plan.Scope, Log: log, NotAfter: plan.NotAfter,
		Limiter:     NewLimiter(j.Rate.MaxProbesPerSecond, j.Rate.MaxProbesPerHostPerSecond),
		DialTimeout: opts.DialTimeout, dial: opts.dial, now: opts.Now,
		sem: make(chan struct{}, j.Rate.MaxConcurrency),
	}
	hosts, refused := plan.Expand(ctx, opts.Resolver)
	res.Refused = refused
	res.HostsTried = len(hosts)
	for _, r := range refused {
		_ = log.Record(ProbeRecord{Time: now().UTC(), Job: j.ID, Host: r, Proto: "dns", Check: "scope.resolve", Result: "refused-scope"})
	}
	res.ICMP = !opts.noICMP && icmpAvailable()

	var mu sync.Mutex
	workers := j.Rate.MaxConcurrency / 4
	if workers < 1 {
		workers = 1
	}
	if workers > len(hosts) {
		workers = len(hosts)
	}
	queue := make(chan HostAddr)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range queue {
				hr, fs := scanHost(ctx, p, plan, h, res.ICMP)
				if hr == nil {
					continue
				}
				mu.Lock()
				res.Hosts = append(res.Hosts, *hr)
				res.Findings = append(res.Findings, fs...)
				mu.Unlock()
			}
		}()
	}
feed:
	for _, h := range hosts {
		select {
		case queue <- h:
		case <-ctx.Done():
			break feed
		}
	}
	close(queue)
	wg.Wait()

	summary, lerr := log.Close()
	res.Probes = summary
	res.FinishedAt = now().Unix()
	switch {
	case lerr != nil:
		res.Status, res.Detail = "failed", "probe log: "+lerr.Error()
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || !now().Before(plan.NotAfter):
		res.Status, res.Detail = "partial", "the scan window closed before every host was scanned"
	case ctx.Err() != nil:
		res.Status, res.Detail = "partial", "the scan was stopped"
	}
	res.sort()
	return res, nil
}

// scanHost discovers one host and, if it is alive, runs the profile on it.
func scanHost(ctx context.Context, p *Prober, plan *Plan, h HostAddr, icmp bool) (*HostResult, []Finding) {
	hr := &HostResult{Address: h.Addr.String(), Name: h.Name, Ports: []PortResult{}}
	open := map[int]bool{}
	if icmp && p.AdmitICMP(ctx, h.Addr) == nil && icmpEcho(h.Addr, time.Second) {
		hr.Alive, hr.Method = true, "icmp"
	}
	if !hr.Alive {
		dp := *p
		if dp.DialTimeout <= 0 {
			dp.DialTimeout = 1500 * time.Millisecond
		}
		for _, port := range DiscoveryPorts {
			if ctx.Err() != nil {
				return nil, nil
			}
			c, err := dp.DialTCP(ctx, h.Addr, port, "discovery.tcp")
			if err == nil {
				c.Close()
				open[port] = true
				hr.Alive, hr.Method = true, "tcp-open"
				break
			}
			if isRefused(err) {
				hr.Alive, hr.Method = true, "tcp-reset"
				break
			}
			if errors.Is(err, ErrWindowClosed) || errors.Is(err, ErrOutOfScope) {
				return nil, nil
			}
		}
	}
	if !hr.Alive {
		return nil, nil
	}

	// TCP connect scan of the profile's ports.
	ports := portsFor(plan.Job.Profile, plan.Job.TopPorts)
	var mu sync.Mutex
	var wg sync.WaitGroup
	lane := make(chan struct{}, 16)
	for _, port := range ports {
		if open[port] {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		lane <- struct{}{}
		go func(port int) {
			defer wg.Done()
			defer func() { <-lane }()
			c, err := p.DialTCP(ctx, h.Addr, port, "portscan.tcp_connect")
			if err != nil {
				return
			}
			c.Close()
			mu.Lock()
			open[port] = true
			mu.Unlock()
		}(port)
	}
	wg.Wait()

	var findings []Finding
	for _, port := range ports {
		if !open[port] {
			continue
		}
		pr := PortResult{Port: port, Proto: "tcp"}
		switch plan.Job.Profile {
		case ProfileStandard:
			findings = append(findings, standardChecks(ctx, p, plan, h, port, &pr)...)
		case ProfileWeb:
			findings = append(findings, webChecks(ctx, p, h, port, &pr)...)
		case ProfileTLSOnly:
			if tlsPorts[port] || (!plaintextPorts[port] && !plainHTTPPorts[port]) {
				if rep, ok := probeTLS(ctx, p, h.Addr, port, h.Name); ok {
					pr.TLS = true
					findings = append(findings, tlsFindings(h.Addr.String(), port, "tls", h.Name, rep, p.clock())...)
				}
			}
		}
		hr.Ports = append(hr.Ports, pr)
	}
	return hr, findings
}

// standardChecks fingerprints one open port and runs every check that fits.
func standardChecks(ctx context.Context, p *Prober, plan *Plan, h HostAddr, port int, pr *PortResult) []Finding {
	host := h.Addr.String()
	switch port {
	case 23:
		pr.Service = "telnet"
		return []Finding{telnetFinding(host, port)}
	case 445:
		return checkSMB(ctx, p, h, port, pr)
	case 3389:
		return checkRDP(ctx, p, h, port, pr)
	case 5432:
		return checkPostgres(ctx, p, h, port, pr)
	case 6379:
		return checkRedis(ctx, p, h, port, pr)
	case 27017:
		return checkMongo(ctx, p, h, port, pr)
	case 389, 3268:
		return checkLDAP(ctx, p, h, port, pr)
	}
	if plainHTTPPorts[port] {
		return checkHTTP(ctx, p, h, port, nil, pr)
	}
	if !tlsPorts[port] {
		bp := *p
		bp.IOTimeout = 2 * time.Second
		if banner, err := grabBanner(ctx, &bp, h.Addr, port); err == nil && banner != "" {
			return bannerChecks(ctx, p, plan, h, port, banner, pr)
		}
	}
	rep, ok := probeTLS(ctx, p, h.Addr, port, h.Name)
	if ok {
		pr.TLS = true
		svc := "tls"
		if httpsPorts[port] {
			svc = "https"
		}
		out := tlsFindings(host, port, svc, h.Name, rep, p.clock())
		if httpsPorts[port] || !tlsPorts[port] {
			if len(rep.Chain) > 0 {
				if cfg := pinnedTLSConfig(rep.Chain[0], h.Name); cfg != nil {
					out = append(out, checkHTTP(ctx, p, h, port, cfg, pr)...)
				}
			}
		}
		if pr.Service == "" {
			pr.Service = svc
		}
		return out
	}
	if !tlsPorts[port] {
		return checkHTTP(ctx, p, h, port, nil, pr)
	}
	return nil
}

// webChecks runs the HTTP checks on one HTTP or HTTPS port (web profile).
// HTTPS uses the certificate the TLS handshake presented, pinned, exactly as
// the standard profile does; nothing skips verification.
func webChecks(ctx context.Context, p *Prober, h HostAddr, port int, pr *PortResult) []Finding {
	if plainHTTPPorts[port] {
		return checkHTTP(ctx, p, h, port, nil, pr)
	}
	rep, ok := probeTLS(ctx, p, h.Addr, port, h.Name)
	if !ok || len(rep.Chain) == 0 {
		return checkHTTP(ctx, p, h, port, nil, pr)
	}
	pr.TLS = true
	cfg := pinnedTLSConfig(rep.Chain[0], h.Name)
	if cfg == nil {
		return nil
	}
	return checkHTTP(ctx, p, h, port, cfg, pr)
}

// bannerChecks handles services that greet first.
func bannerChecks(ctx context.Context, p *Prober, plan *Plan, h HostAddr, port int, banner string, pr *PortResult) []Finding {
	host := h.Addr.String()
	switch {
	case len(banner) >= 4 && banner[:4] == "SSH-":
		return checkSSHBanner(host, port, banner, pr)
	case len(banner) >= 3 && banner[:3] == "220":
		if port == 25 || port == 587 || port == 465 || containsFold(banner, "SMTP") || containsFold(banner, " mail") {
			return checkSMTP(ctx, p, h, port, banner, pr)
		}
		return checkFTP(ctx, p, h, port, banner, plan.Job.AllowAnonymousFTP, pr)
	}
	if v, ok := parseMySQLGreeting([]byte(banner)); ok {
		pr.Service = "mysql"
		if v != "" {
			fingerprintMySQLVersion(v, pr)
		} else {
			pr.Product = "MySQL"
		}
		return nil
	}
	pr.Banner = clip(banner, 200)
	return nil
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}
