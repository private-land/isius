package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/quic-go/quic-go"
)

func hy2Request(t *testing.T, addr, body string) *httptest.ResponseRecorder {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/check_hy2/"+host+"/"+port, strings.NewReader(body))
	r.Header.Set("X-Timeout", "1")
	r = mux.SetURLVars(r, map[string]string{"ip": host, "port": port})
	w := httptest.NewRecorder()
	handleCheckHY2(w, r)
	return w
}
func TestHY2RejectsInvalidRequestsWithoutSecrets(t *testing.T) {
	for _, body := range []string{`null`, `{`, `{"obfs_password":"abc"}`, `{"unknown":1}`, `{} {}`, `{"server_name":"` + strings.Repeat("a", 4096) + `"}`} {
		w := hy2Request(t, "127.0.0.1:443", body)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("status=%d %s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "abc") {
			t.Fatal("secret in response")
		}
	}
	for _, addr := range []string{"127.0.0.1:0", "127.0.0.1:65536"} {
		if w := hy2Request(t, addr, `{}`); w.Code != 400 {
			t.Fatal(w.Body.String())
		}
	}
}
func hy2Listener(t testing.TB, password string) *quic.Listener {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer s.Close()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	c := pc
	if password != "" {
		c = &salamanderConn{PacketConn: pc, password: []byte(password)}
	}
	l, err := quic.Listen(c, &tls.Config{Certificates: s.TLS.Certificates, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-conn.Context().Done() }()
		}
	}()
	return l
}
func TestHY2RealHandshake(t *testing.T) {
	for _, password := range []string{"", "test-salamander"} {
		t.Run(password, func(t *testing.T) {
			l := hy2Listener(t, password)
			b, _ := json.Marshal(hy2ProbeRequest{ServerName: "example.com", ObfsPassword: password})
			w := hy2Request(t, l.Addr().String(), string(b))
			if w.Code != 200 {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
		})
	}
}
func TestHY2WrongKeyIsBounded(t *testing.T) {
	l := hy2Listener(t, "correct-password")
	start := time.Now()
	w := hy2Request(t, l.Addr().String(), `{"obfs_password":"wrong-password"}`)
	if w.Code != 500 || !strings.Contains(w.Body.String(), `"code":2`) {
		t.Fatal(w.Body.String())
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("timeout %v", elapsed)
	}
	if strings.Contains(w.Body.String(), "wrong-password") {
		t.Fatal("secret leaked")
	}
}
func TestHY2CancellationAndCapacity(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := probeHY2(ctx, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, hy2ProbeRequest{})
	if err == nil {
		t.Fatal("expected cancellation")
	}
	for i := 0; i < cap(hy2Slots); i++ {
		hy2Slots <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(hy2Slots); i++ {
			<-hy2Slots
		}
	}()
	start := time.Now()
	w := hy2Request(t, "127.0.0.1:443", `{}`)
	if w.Code != 503 || !strings.Contains(w.Body.String(), `"code":3`) {
		t.Fatal(w.Body.String())
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("capacity rejection blocked")
	}
}

func BenchmarkHY2Handshake(b *testing.B) {
	l := hy2Listener(b, "benchmark-password")
	addr := l.Addr().(*net.UDPAddr)
	req := hy2ProbeRequest{ServerName: "example.com", ObfsPassword: "benchmark-password"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		err := probeHY2(ctx, addr, req)
		cancel()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func TestHY2LocalFailuresAreUnknown(t *testing.T) {
	for _, err := range []error{context.Canceled, &net.OpError{Op: "write", Err: syscall.ENOBUFS}, &net.OpError{Op: "read", Err: syscall.EMFILE}, &net.OpError{Op: "write", Err: syscall.ENETUNREACH}, errors.New("TLS configuration error")} {
		if hy2FailureCode(err) != UNKNOWN {
			t.Fatalf("local error marked blocked: %v", err)
		}
	}
	for _, err := range []error{context.DeadlineExceeded, &net.OpError{Op: "read", Err: syscall.ECONNREFUSED}} {
		if hy2FailureCode(err) != CRITICAL {
			t.Fatalf("target failure not preserved: %v", err)
		}
	}
}

func TestHY2HostnameFallback(t *testing.T) {
	l := hy2Listener(t, "hostname-password")
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	w := hy2Request(t, net.JoinHostPort("localhost", port), `{"obfs_password":"hostname-password"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("hostname fallback failed: %d %s", w.Code, w.Body.String())
	}
}

func TestHY2IdleTimeoutIsTargetFailure(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	host, port, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/check_hy2/"+host+"/"+port, strings.NewReader(`{}`))
	r.Header.Set("X-Timeout", "4")
	r = mux.SetURLVars(r, map[string]string{"ip": host, "port": port})
	w := httptest.NewRecorder()
	start := time.Now()
	handleCheckHY2(w, r)
	var result res
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusInternalServerError || result.Code != CRITICAL {
		t.Fatalf("idle deadline must remain a target failure: %d %s", w.Code, w.Body.String())
	}
	if elapsed := time.Since(start); elapsed > 4500*time.Millisecond {
		t.Fatalf("deadline exceeded: %v", elapsed)
	}
}
