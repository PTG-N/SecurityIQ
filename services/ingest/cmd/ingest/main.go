// Command ingest is the SecurityIQ event ingestion service
// (docs/agent/EVENT-PIPELINE.md):
//
//	ingest serve         publish API for agent-control + ClickHouse writer
//	ingest pilot-init    LOCAL PILOT ONLY: generate the pipeline secrets
//	ingest healthcheck   container health check
//
// Configuration is environment only; secrets come from files (*_FILE) and
// are required: a missing token or password stops the service (fail closed).
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/securityiq/ingest/internal/chstore"
	"github.com/securityiq/ingest/internal/natsjs"
	"github.com/securityiq/ingest/internal/service"
)

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ingest serve | pilot-init -state DIR | healthcheck [-addr host:port]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve()
	case "pilot-init":
		err = pilotInit(os.Args[2:], os.Stdout)
	case "healthcheck":
		err = healthcheck(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Printf("ingest: %v", err)
		os.Exit(1)
	}
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// secretFile reads a required secret from the file named by key.
func secretFile(key string) (string, error) {
	p := os.Getenv(key)
	if p == "" {
		return "", fmt.Errorf("%s is required", key)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	s := strings.TrimSpace(string(b))
	if len(s) < 16 {
		return "", fmt.Errorf("%s: secret is missing or shorter than 16 characters", key)
	}
	return s, nil
}

type config struct {
	listen, natsURL, natsToken, token string
	chURL, chUser, chPassword, chDB   string
	maxBytes                          int64
	maxAge                            time.Duration
	replicas, batch                   int
	writer, single                    bool
}

func loadConfig() (*config, error) {
	c := &config{listen: env("INGEST_LISTEN", ":8080"), natsURL: env("NATS_URL", "nats://nats:4222"),
		chURL: env("CLICKHOUSE_URL", "http://clickhouse:8123"), chUser: env("CLICKHOUSE_USER", "siq_writer"), chDB: env("CLICKHOUSE_DATABASE", "siq")}
	var err error
	if c.token, err = secretFile("INGEST_TOKEN_FILE"); err != nil {
		return nil, err
	}
	if c.natsToken, err = secretFile("NATS_TOKEN_FILE"); err != nil {
		return nil, err
	}
	if c.chPassword, err = secretFile("CLICKHOUSE_PASSWORD_FILE"); err != nil {
		return nil, err
	}
	if c.maxBytes, err = strconv.ParseInt(env("STREAM_MAX_BYTES", strconv.Itoa(1<<30)), 10, 64); err != nil || c.maxBytes < 1<<20 {
		return nil, errors.New("STREAM_MAX_BYTES must be at least 1048576")
	}
	if c.maxAge, err = time.ParseDuration(env("STREAM_MAX_AGE", "168h")); err != nil || c.maxAge < time.Minute {
		return nil, errors.New("STREAM_MAX_AGE must be a duration of at least 1m")
	}
	if c.replicas, err = strconv.Atoi(env("STREAM_REPLICAS", "1")); err != nil || c.replicas < 1 || c.replicas > 5 {
		return nil, errors.New("STREAM_REPLICAS must be 1 to 5")
	}
	if c.batch, err = strconv.Atoi(env("WRITER_BATCH", "500")); err != nil || c.batch < 1 || c.batch > 5000 {
		return nil, errors.New("WRITER_BATCH must be 1 to 5000")
	}
	c.writer = env("WRITER_ENABLED", "true") == "true"
	c.single = env("WRITER_SINGLE", "true") == "true"
	return c, nil
}

// jsPublisher refuses quickly while disconnected so agent-control can answer 503.
type jsPublisher struct {
	nc *natsjs.Conn
	js *natsjs.JS
}

func (p jsPublisher) Publish(ctx context.Context, subject, msgID string, data []byte) (*natsjs.PubAck, error) {
	if !p.nc.Connected() {
		return nil, natsjs.ErrDisconnected
	}
	return p.js.Publish(ctx, subject, msgID, data)
}

func retry(ctx context.Context, what string, f func(context.Context) error) error {
	backoff := 500 * time.Millisecond
	for {
		actx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := f(actx)
		cancel()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("%s: %v (retrying in %s)", what, err, backoff)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 10*time.Second {
			backoff *= 2
		}
	}
}

func serve() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	ch, err := chstore.New(cfg.chURL, cfg.chUser, cfg.chPassword, cfg.chDB)
	if err != nil {
		return err
	}
	var nc *natsjs.Conn
	if err := retry(ctx, "nats connect", func(c context.Context) error {
		var err error
		nc, err = natsjs.Connect(c, natsjs.Options{URL: cfg.natsURL, Token: cfg.natsToken, Name: "siq-ingest", Logf: log.Printf})
		return err
	}); err != nil {
		return err
	}
	defer nc.Close()
	js := nc.JetStream(10 * time.Second)
	if err := retry(ctx, "jetstream stream", func(c context.Context) error {
		_, err := js.EnsureStream(c, service.StreamConfig(cfg.maxBytes, cfg.maxAge, cfg.replicas))
		return err
	}); err != nil {
		return err
	}
	var startSeq uint64
	if err := retry(ctx, "jetstream consumer", func(c context.Context) error {
		ci, err := js.EnsureConsumer(c, service.StreamName, service.ConsumerConfig())
		if err == nil {
			startSeq = ci.AckFloor.Stream
		}
		return err
	}); err != nil {
		return err
	}
	log.Printf("stream %s ready (max age %s, max bytes %d, replicas %d)", service.StreamName, cfg.maxAge, cfg.maxBytes, cfg.replicas)

	stats := &service.Stats{}
	api := &service.API{
		Token: cfg.token, Pub: jsPublisher{nc: nc, js: js}, Stats: stats, Logf: log.Printf,
		Healthy: nc.Connected,
		Status: func(c context.Context) map[string]any {
			out := map[string]any{"nats_connected": nc.Connected(), "mode": map[string]any{"writer": cfg.writer, "single_writer": cfg.single}}
			if si, err := js.StreamInfo(c, service.StreamName); err == nil {
				st := map[string]any{"messages": si.State.Messages, "bytes": si.State.Bytes, "first_seq": si.State.FirstSeq,
					"last_seq": si.State.LastSeq, "max_bytes": si.Config.MaxBytes, "max_age_seconds": si.Config.MaxAge / int64(time.Second)}
				if si.State.Messages > 0 && !si.State.FirstTime.IsZero() {
					st["oldest_pending_age_seconds"] = time.Since(si.State.FirstTime).Seconds()
				} else {
					st["oldest_pending_age_seconds"] = 0
				}
				out["stream"] = st
			} else {
				out["stream_error"] = err.Error()
			}
			if ci, err := js.ConsumerInfo(c, service.StreamName, service.ConsumerName); err == nil {
				out["consumer"] = map[string]any{"num_pending": ci.NumPending, "num_ack_pending": ci.NumAckPending,
					"num_redelivered": ci.NumRedelivered, "ack_floor_stream_seq": ci.AckFloor.Stream}
			}
			if err := ch.Ping(c); err != nil {
				out["clickhouse_ok"] = false
				out["clickhouse_error"] = err.Error()
			} else {
				out["clickhouse_ok"] = true
			}
			return out
		},
	}
	srv := &http.Server{Addr: cfg.listen, Handler: api.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	if cfg.writer {
		go func() {
			if err := retry(ctx, "clickhouse schema", ch.Migrate); err != nil {
				return
			}
			log.Printf("clickhouse schema ready (%s.events, %s.event_loss)", cfg.chDB, cfg.chDB)
			w := &service.Writer{Fetch: js, Store: ch, Stats: stats, Batch: cfg.batch, Wait: 2 * time.Second, Logf: log.Printf,
				StartSeq: startSeq, SingleWriter: cfg.single}
			w.Run(ctx)
		}()
	}
	log.Printf("ingest listening on %s", cfg.listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func healthcheck(args []string) error {
	addr := "127.0.0.1:8080"
	if len(args) == 2 && args[0] == "-addr" {
		addr = args[1]
	}
	c := &http.Client{Timeout: 4 * time.Second}
	res, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		return err
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: HTTP %d", res.StatusCode)
	}
	return nil
}
