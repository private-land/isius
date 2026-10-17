package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
)

func TestProbeRejectsInvalidTimeout(t *testing.T) {
	handlers := map[string]http.HandlerFunc{
		"tcp": handleCheckTCP, "quic": handleCheckQUIC, "ping": handleCheckPing,
		"http": makeHTTPCheckHandler("test"),
	}
	for name, handler := range handlers {
		for _, timeout := range []string{"0", "-1", "9223372036854775807"} {
			t.Run(name+"/"+timeout, func(t *testing.T) {
				r := httptest.NewRequest("GET", "/", nil)
				r.Header.Set("X-Timeout", timeout)
				r = mux.SetURLVars(r, map[string]string{
					"ip": "127.0.0.1", "host": "127.0.0.1", "port": "1", "status": "200", "method": "get", "http_scheme": "check_http",
				})
				w := httptest.NewRecorder()
				handler(w, r)
				if w.Code != http.StatusBadRequest {
					t.Fatalf("invalid timeout returned HTTP %d, want 400: %s", w.Code, w.Body.String())
				}
			})
		}
	}
}

func TestCanceledProbeDoesNotStartDNS(t *testing.T) {
	var dials atomic.Int32
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("DNS unavailable")
	}}
	t.Cleanup(func() { net.DefaultResolver = original })
	for _, handler := range []http.HandlerFunc{handleCheckTCP, handleCheckQUIC, handleCheckPing} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		r := httptest.NewRequest("GET", "/", nil).WithContext(ctx)
		r = mux.SetURLVars(r, map[string]string{"ip": "probe.invalid", "port": "1"})
		handler(httptest.NewRecorder(), r)
	}
	if got := dials.Load(); got != 0 {
		t.Fatalf("canceled probes started %d DNS requests", got)
	}
}

type deadlinePinger struct{ timeout time.Duration }

func (p *deadlinePinger) PingContext(ctx context.Context, _ *net.IPAddr) (time.Duration, error) {
	deadline, _ := ctx.Deadline()
	p.timeout = time.Until(deadline)
	return time.Millisecond, nil
}

func TestPingAttemptRespectsRemainingBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	p := &deadlinePinger{}
	probePing(ctx, p, &net.IPAddr{}, 1, 0, time.Hour)
	if p.timeout > 50*time.Millisecond || p.timeout <= 0 {
		t.Fatalf("attempt timeout %v exceeds remaining probe budget", p.timeout)
	}
}
