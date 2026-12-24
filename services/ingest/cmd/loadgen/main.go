// Command loadgen simulates N devices sending realistic event batches to
// the ingest service's publish API (the hop agent-control calls after it
// has authenticated and validated a device's batch), then measures how long
// the events take to be searchable in ClickHouse.
//
//	loadgen -url http://127.0.0.1:8080 -token-file ingest-token \
//	  -devices 1500 -duration 3m -interval 10s -events 20 \
//	  -ch-url http://127.0.0.1:8123 -ch-password-file clickhouse-writer-password
//
// Like the agent, a device whose batch is refused (503) keeps it and sends
// the same batch again at its next tick, so a refusal never loses events.
// docs/agent/EVENT-PIPELINE.md "Load test" has the results and the
// commands for 10,000 and 25,000 devices.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/securityiq/ingest/internal/chstore"
	"github.com/securityiq/ingest/internal/envelope"
)

type result struct {
	Devices          int     `json:"devices"`
	DurationSeconds  float64 `json:"duration_seconds"`
	IntervalSeconds  float64 `json:"interval_seconds"`
	EventsPerBatch   int     `json:"events_per_batch"`
	Batches          int64   `json:"batches_accepted"`
	Refused          int64   `json:"batches_refused_503"`
	Errors           int64   `json:"batch_errors"`
	EventsAccepted   int64   `json:"events_accepted"`
	EventsStored     int64   `json:"events_stored"`
	AcceptRate       float64 `json:"events_per_second_accepted"`
	StoreRate        float64 `json:"events_per_second_stored"`
	PublishP50       float64 `json:"publish_ms_p50"`
	PublishP95       float64 `json:"publish_ms_p95"`
	PublishP99       float64 `json:"publish_ms_p99"`
	PipelineP50      float64 `json:"pipeline_ms_p50"`
	PipelineP95      float64 `json:"pipeline_ms_p95"`
	PipelineP99      float64 `json:"pipeline_ms_p99"`
	PipelineMax      float64 `json:"pipeline_ms_max"`
	DrainSeconds     float64 `json:"drain_seconds_after_stop"`
	BytesPerEventCH  float64 `json:"clickhouse_compressed_bytes_per_event"`
	BytesPerEventRaw float64 `json:"wire_bytes_per_event"`
	Tenant           string  `json:"tenant"`
}

func main() {
	url := flag.String("url", "http://127.0.0.1:8080", "ingest service")
	tokenFile := flag.String("token-file", "", "file with the ingest bearer token")
	devices := flag.Int("devices", 1500, "simulated devices")
	duration := flag.Duration("duration", 3*time.Minute, "how long to send")
	interval := flag.Duration("interval", 10*time.Second, "batch interval per device")
	events := flag.Int("events", 20, "events per batch")
	conc := flag.Int("concurrency", 256, "maximum requests in flight")
	chURL := flag.String("ch-url", "", "ClickHouse HTTP URL for the end-to-end measurement")
	chUser := flag.String("ch-user", "siq_writer", "ClickHouse user (needs SELECT on siq.* and system.parts)")
	chPassFile := flag.String("ch-password-file", "", "file with the ClickHouse password")
	drainMax := flag.Duration("drain-timeout", 5*time.Minute, "how long to wait for every accepted event to be stored")
	out := flag.String("out", "", "write the JSON result here")
	maxP95 := flag.Duration("max-pipeline-p95", 0, "fail when the pipeline p95 is above this (0: no check)")
	flag.Parse()

	tok := readSecret(*tokenFile)
	tenant := newUUID()
	res := result{Devices: *devices, DurationSeconds: duration.Seconds(), IntervalSeconds: interval.Seconds(), EventsPerBatch: *events, Tenant: tenant}
	hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{MaxIdleConns: *conc, MaxIdleConnsPerHost: *conc, MaxConnsPerHost: *conc}}
	sem := make(chan struct{}, *conc)
	var lat []float64
	var latMu sync.Mutex
	var batches, refused, errs, accepted, wire atomic.Int64

	ctx, cancel := context.WithTimeout(context.Background(), *duration)
	defer cancel()
	start := time.Now()
	var wg sync.WaitGroup
	for d := 0; d < *devices; d++ {
		wg.Add(1)
		go func(d int) {
			defer wg.Done()
			dev := fmt.Sprintf("LOAD-%06d", d)
			host := fmt.Sprintf("pt-lt-%05d", d)
			rng := mrand.New(mrand.NewPCG(uint64(d), uint64(time.Now().UnixNano())))
			// Spread the first batches over one interval.
			t := time.NewTimer(time.Duration(rng.Int64N(int64(*interval))))
			defer t.Stop()
			var pending []byte
			var pendingN int
			seq := 0
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				t.Reset(*interval)
				if pending == nil {
					e := makeBatch(tenant, dev, host, &seq, *events, rng)
					pending, _ = json.Marshal(e)
					pendingN = len(e.Rows)
				}
				sem <- struct{}{}
				t0 := time.Now()
				code, err := post(hc, *url, tok, pending)
				ms := float64(time.Since(t0).Microseconds()) / 1000
				<-sem
				switch {
				case err != nil:
					errs.Add(1)
				case code == http.StatusAccepted:
					batches.Add(1)
					accepted.Add(int64(pendingN))
					wire.Add(int64(len(pending)))
					latMu.Lock()
					lat = append(lat, ms)
					latMu.Unlock()
					pending = nil
				case code == http.StatusServiceUnavailable:
					refused.Add(1) // keep the batch, like the agent's spool
				default:
					errs.Add(1)
					log.Printf("device %s: HTTP %d", dev, code)
					pending = nil
				}
			}
		}(d)
	}
	wg.Wait()
	sendTime := time.Since(start).Seconds()
	res.Batches, res.Refused, res.Errors, res.EventsAccepted = batches.Load(), refused.Load(), errs.Load(), accepted.Load()
	res.AcceptRate = float64(res.EventsAccepted) / sendTime
	sort.Float64s(lat)
	res.PublishP50, res.PublishP95, res.PublishP99 = pct(lat, 50), pct(lat, 95), pct(lat, 99)
	if res.EventsAccepted > 0 {
		res.BytesPerEventRaw = float64(wire.Load()) / float64(res.EventsAccepted)
	}

	if *chURL != "" {
		ch, err := chstore.New(*chURL, *chUser, readSecret(*chPassFile), "siq")
		if err != nil {
			log.Fatal(err)
		}
		stopAt := time.Now()
		deadline := stopAt.Add(*drainMax)
		for {
			n := count(ch, tenant)
			res.EventsStored = n
			if n >= res.EventsAccepted || time.Now().After(deadline) {
				break
			}
			time.Sleep(time.Second)
		}
		res.DrainSeconds = time.Since(stopAt).Seconds()
		var q []struct {
			P50, P95, P99, Max float64
			First, Last        string
		}
		err = ch.QueryJSON(context.Background(), `SELECT
		    quantile(0.5)(d) AS P50, quantile(0.95)(d) AS P95, quantile(0.99)(d) AS P99, max(d) AS Max,
		    toString(min(ingested_at)) AS First, toString(max(ingested_at)) AS Last
		  FROM (SELECT toFloat64(dateDiff('millisecond', received_at, ingested_at)) AS d, ingested_at
		          FROM siq.events WHERE tenant_id = {t:UUID})`, map[string]string{"t": tenant}, &q)
		if err == nil && len(q) == 1 {
			res.PipelineP50, res.PipelineP95, res.PipelineP99, res.PipelineMax = q[0].P50, q[0].P95, q[0].P99, q[0].Max
			if f, e1 := time.Parse("2006-01-02 15:04:05.000", q[0].First); e1 == nil {
				if l, e2 := time.Parse("2006-01-02 15:04:05.000", q[0].Last); e2 == nil && l.After(f) {
					res.StoreRate = float64(res.EventsStored) / l.Sub(f).Seconds()
				}
			}
		} else if err != nil {
			log.Printf("latency query: %v", err)
		}
		var sz []struct {
			B float64 `json:"b"`
			R float64 `json:"r"`
		}
		if err := ch.QueryJSON(context.Background(), `SELECT toFloat64(sum(data_compressed_bytes)) AS b, toFloat64(sum(rows)) AS r
		    FROM system.parts WHERE database = 'siq' AND table = 'events' AND active`, nil, &sz); err == nil && len(sz) == 1 && sz[0].R > 0 {
			res.BytesPerEventCH = sz[0].B / sz[0].R
		}
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	fmt.Println(string(b))
	if *out != "" {
		_ = os.WriteFile(*out, b, 0o644)
	}
	if s := os.Getenv("GITHUB_STEP_SUMMARY"); s != "" {
		if f, err := os.OpenFile(s, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644); err == nil {
			fmt.Fprintf(f, "### Event pipeline load test: %d simulated devices, %s\n\n| measure | value |\n| --- | --- |\n", res.Devices, *duration)
			fmt.Fprintf(f, "| events accepted / stored | %d / %d |\n| accepted events/s | %.0f |\n| stored events/s | %.0f |\n", res.EventsAccepted, res.EventsStored, res.AcceptRate, res.StoreRate)
			fmt.Fprintf(f, "| publish latency p50 / p95 / p99 (ms) | %.1f / %.1f / %.1f |\n", res.PublishP50, res.PublishP95, res.PublishP99)
			fmt.Fprintf(f, "| publish -> searchable p50 / p95 / p99 / max (ms) | %.0f / %.0f / %.0f / %.0f |\n", res.PipelineP50, res.PipelineP95, res.PipelineP99, res.PipelineMax)
			fmt.Fprintf(f, "| batches refused (503, kept and re-sent) | %d |\n| errors | %d |\n| ClickHouse bytes/event (compressed) | %.0f |\n| wire bytes/event | %.0f |\n\n", res.Refused, res.Errors, res.BytesPerEventCH, res.BytesPerEventRaw)
			f.Close()
		}
	}
	fail := false
	if res.Errors > 0 {
		log.Printf("FAIL: %d batch errors", res.Errors)
		fail = true
	}
	if *chURL != "" && res.EventsStored != res.EventsAccepted {
		log.Printf("FAIL: %d events accepted, %d stored", res.EventsAccepted, res.EventsStored)
		fail = true
	}
	if *maxP95 > 0 && res.PipelineP95 > float64(maxP95.Milliseconds()) {
		log.Printf("FAIL: pipeline p95 %.0f ms is over %s", res.PipelineP95, *maxP95)
		fail = true
	}
	if fail {
		os.Exit(1)
	}
}

func readSecret(p string) string {
	if p == "" {
		log.Fatal("a secret file is required")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		log.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func post(hc *http.Client, url, tok string, body []byte) (int, error) {
	req, _ := http.NewRequest(http.MethodPost, url+"/v1/publish", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res.StatusCode, nil
}

func count(ch *chstore.Client, tenant string) int64 {
	var out []struct {
		N string `json:"n"`
	}
	if err := ch.QueryJSON(context.Background(), "SELECT count() AS n FROM siq.events FINAL WHERE tenant_id = {t:UUID}", map[string]string{"t": tenant}, &out); err != nil || len(out) == 0 {
		return 0
	}
	var n int64
	fmt.Sscan(out[0].N, &n)
	return n
}

func pct(s []float64, p float64) float64 {
	if len(s) == 0 {
		return 0
	}
	i := int(float64(len(s)-1) * p / 100)
	return s[i]
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	x := hex.EncodeToString(b)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

var procs = []struct{ name, path, cmd string }{
	{"chrome.exe", `C:\Program Files\Google\Chrome\Application\chrome.exe`, `"chrome.exe" --type=renderer --lang=en-GB`},
	{"Teams.exe", `C:\Users\%s\AppData\Local\Microsoft\Teams\current\Teams.exe`, `Teams.exe --process-start-args`},
	{"OUTLOOK.EXE", `C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE`, `"OUTLOOK.EXE" /recycle`},
	{"powershell.exe", `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `powershell.exe -NoProfile -Command Get-Service`},
	{"svchost.exe", `C:\Windows\System32\svchost.exe`, `svchost.exe -k netsvcs -p -s Schedule`},
	{"code.exe", `C:\Users\%s\AppData\Local\Programs\Microsoft VS Code\Code.exe`, `Code.exe --unity-launch`},
}
var domains = []string{"login.microsoftonline.com", "outlook.office365.com", "teams.microsoft.com", "www.google.com", "github.com", "intranet.peopletech.example"}

func strp(s string) *string { return &s }
func intp(i int) *int       { return &i }

// makeBatch builds a batch shaped like the pilot telemetry set (process,
// network, DNS, logon, FIM) after agent-control's mapping.
func makeBatch(tenant, dev, host string, seq *int, n int, rng *mrand.Rand) *envelope.Envelope {
	now := time.Now().UTC()
	user := fmt.Sprintf("PTG\\user%04d", rng.IntN(10000))
	e := &envelope.Envelope{V: envelope.Version, TenantID: tenant, DeviceID: dev, ReceivedAt: now, SchemaVersion: "2.10.0", AgentVersion: "1.4.0-load"}
	for i := 0; i < n; i++ {
		*seq++
		key := fmt.Sprintf("%s-%d-%d", dev, now.UnixNano(), *seq)
		p := procs[rng.IntN(len(procs))]
		pid := 1000 + rng.IntN(60000)
		r := envelope.Row{ID: envelope.EventID(tenant, key), TenantID: tenant, EventKey: key, Severity: "info", DeviceID: dev,
			OccurredAt: now.Add(-time.Duration(rng.IntN(5000)) * time.Millisecond), Hostname: strp(host), UserName: strp(user)}
		var agent map[string]any
		switch x := rng.IntN(100); {
		case x < 35:
			r.EventType = "process_start"
			hash := make([]byte, 32)
			_, _ = rand.Read(hash)
			r.ProcessName, r.ProcessPath, r.CommandLine = strp(p.name), strp(fmt.Sprintf(p.path, "user")), strp(p.cmd)
			r.FileHash = strp(hex.EncodeToString(hash))
			agent = map[string]any{"module": "telemetry", "process": map[string]any{"pid": pid, "ppid": pid - 7, "process_name": p.name, "signer": "Microsoft Corporation"}}
		case x < 55:
			r.EventType = "process_exit"
			r.ProcessName, r.ProcessPath = strp(p.name), strp(fmt.Sprintf(p.path, "user"))
			agent = map[string]any{"module": "telemetry", "process": map[string]any{"pid": pid, "exit_code": 0}}
		case x < 80:
			r.EventType = "network_connect"
			r.ProcessName = strp(p.name)
			r.SourceIP, r.DestinationIP = strp(fmt.Sprintf("10.20.%d.%d", rng.IntN(255), rng.IntN(255))), strp(fmt.Sprintf("52.%d.%d.%d", rng.IntN(255), rng.IntN(255), rng.IntN(255)))
			r.SourcePort, r.DestinationPort = intp(49152+rng.IntN(16000)), intp(443)
			agent = map[string]any{"module": "telemetry", "network": map[string]any{"protocol": "tcp", "direction": "outbound", "domain": domains[rng.IntN(len(domains))]}}
		case x < 95:
			r.EventType = "dns_query"
			d := domains[rng.IntN(len(domains))]
			agent = map[string]any{"module": "telemetry", "network": map[string]any{"domain": d, "protocol": "udp"}}
			r.DestinationIP, r.DestinationPort = strp("10.0.0.53"), intp(53)
		case x < 98:
			r.EventType = "logon"
			agent = map[string]any{"module": "telemetry"}
			r.RawEvent = json.RawMessage(`{"logon_type":"interactive","result":"success"}`)
		default:
			r.EventType = "fim_change"
			r.FilePath = strp(`C:\Windows\System32\drivers\etc\hosts`)
			agent = map[string]any{"module": "telemetry", "file": map[string]any{"file_path": `C:\Windows\System32\drivers\etc\hosts`, "change": "modified"}}
		}
		agent["schema_version"], agent["agent_version"] = "2.10.0", "1.4.0-load"
		r.Metadata, _ = json.Marshal(map[string]any{"agent": agent})
		e.Rows = append(e.Rows, r)
	}
	return e
}
