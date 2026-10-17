package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
)

func httpProbeRequest(target string) *http.Request {
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(target, "http://"))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("X-Timeout", "3")
	return mux.SetURLVars(r, map[string]string{
		"host": host, "port": port, "status": "200", "method": "get", "http_scheme": "check_http",
	})
}

func TestHTTPProbeClosesConnectionAfterCompletion(t *testing.T) {
	closed := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- struct{}{}
		}
	}
	server.Start()
	defer server.Close()
	w := httptest.NewRecorder()
	makeHTTPCheckHandler("test")(w, httpProbeRequest(server.URL))
	if w.Code != http.StatusOK {
		t.Fatalf("probe failed: %s", w.Body.String())
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("completed probe retained an idle target connection")
	}
}

func TestHTTPProbeRejectsTruncatedBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("short"))
	}))
	defer server.Close()
	w := httptest.NewRecorder()
	makeHTTPCheckHandler("test")(w, httpProbeRequest(server.URL))
	var result res
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusInternalServerError || result.Code != CRITICAL {
		t.Fatalf("truncated response reported healthy: HTTP %d %s", w.Code, w.Body.String())
	}
}

func TestHTTPProbePreservesHostAndUserAgent(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "" || r.UserAgent() != "probe-client" {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	r := httpProbeRequest(strings.Replace(server.URL, "https:", "http:", 1))
	r.Header.Set("User-Agent", "probe-client")
	vars := mux.Vars(r)
	vars["http_scheme"] = "check_https"
	w := httptest.NewRecorder()
	makeHTTPCheckHandler("test")(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("HTTPS probe failed: %s", w.Body.String())
	}
}

func TestHTTPSProbePreservesSNIWithoutSharingTargetConnections(t *testing.T) {
	helloNames := make(chan string, 3)
	hosts := make(chan string, 3)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hosts <- r.Host
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		helloNames <- hello.ServerName
		return nil, nil
	}}
	server.StartTLS()
	defer server.Close()
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	handler := makeHTTPCheckHandler("test")
	for _, host := range []string{"localhost", "127.0.0.1", "localhost"} {
		expectedHost := net.JoinHostPort(host, port)
		r := httpProbeRequest("http://" + expectedHost)
		mux.Vars(r)["http_scheme"] = "check_https"
		w := httptest.NewRecorder()
		handler(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("HTTPS probe failed: %s", w.Body.String())
		}
		expectedSNI := host
		if host == "127.0.0.1" {
			expectedSNI = ""
		}
		sni := <-helloNames
		if actualHost := <-hosts; actualHost != expectedHost {
			t.Fatalf("Host = %q, want %q", actualHost, expectedHost)
		}
		if sni != expectedSNI {
			t.Fatalf("SNI = %q, want %q", sni, expectedSNI)
		}
	}
}

func TestHTTP2ProbesCloseFreshConnectionsInParallel(t *testing.T) {
	var opened, closed, http2Requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 {
			http2Requests.Add(1)
		}
		_, _ = w.Write([]byte("OK"))
	}))
	server.EnableHTTP2 = true
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			opened.Add(1)
		case http.StateClosed:
			closed.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()
	handler := makeHTTPCheckHandler("test")
	var workers sync.WaitGroup
	for range 32 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			r := httpProbeRequest(strings.Replace(server.URL, "https:", "http:", 1))
			mux.Vars(r)["http_scheme"] = "check_https"
			w := httptest.NewRecorder()
			handler(w, r)
			if w.Code != http.StatusOK {
				t.Errorf("HTTP/2 probe failed: %s", w.Body.String())
			}
		}()
	}
	workers.Wait()
	deadline := time.Now().Add(time.Second)
	for closed.Load() != opened.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if opened.Load() != 32 || closed.Load() != 32 || http2Requests.Load() != 32 {
		t.Fatalf("connections opened=%d closed=%d HTTP/2 requests=%d, want 32 each", opened.Load(), closed.Load(), http2Requests.Load())
	}
}

func BenchmarkHTTPProbeParallel(b *testing.B) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "OK")
	}))
	defer server.Close()
	handler := makeHTTPCheckHandler("test")
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			w := httptest.NewRecorder()
			handler(w, httpProbeRequest(server.URL))
			if w.Code != http.StatusOK {
				b.Error("HTTP probe failed: " + strconv.Itoa(w.Code))
			}
		}
	})
}
