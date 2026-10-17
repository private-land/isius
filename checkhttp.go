package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
)

type probeConn struct {
	net.Conn
	stop func() bool
}

func (c *probeConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

func dialProbe(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	// Transport detaches cancellation while dialing. Close the actual socket
	// when the probe ends, including during TLS and proxy CONNECT handshakes.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return &probeConn{Conn: conn, stop: stop}, nil
}

func makeTransport(ctx context.Context) *http.Transport {
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			return dialProbe(ctx, network, address)
		},
		ExpectContinueTimeout: 1 * time.Second,
		// Every probe must establish a fresh target connection. The request
		// context bounds DNS, dialing, TLS, headers, and response body reads.
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
	}
}

func makeHTTPCheckHandler(defaultUA string) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		vars := mux.Vars(r)

		mainTimeout, err := probeTimeout(r, monTimeout)
		if err != nil {
			userErrorJSON(w, err)
			return
		}

		if vars["port"] == "" {
			userErrorJSON(w, fmt.Errorf("no Port number Specified"))
			return
		}
		port, err := strconv.Atoi(vars["port"])
		if err != nil {
			userErrorJSON(w, fmt.Errorf("could not parse port number: %v", err))
			return
		}

		if vars["status"] == "" {
			userErrorJSON(w, fmt.Errorf("no Status code Specified"))
			return
		}
		expectedStatus, err := strconv.Atoi(vars["status"])
		if err != nil {
			userErrorJSON(w, fmt.Errorf("could not parse status number: %v", err))
			return
		}

		if vars["method"] == "" {
			userErrorJSON(w, fmt.Errorf("no HTTP method code Specified"))
			return
		}
		method := strings.ToUpper(vars["method"])

		vhost := vars["host"]
		host := net.JoinHostPort(vhost, fmt.Sprintf("%d", port))
		path := vars["path"]
		path = "/" + path

		schema := "http"
		if vars["http_scheme"] == "check_https" {
			schema = "https"
		}
		uri := fmt.Sprintf("%s://%s%s", schema, host, path)
		if r.URL.RawQuery != "" {
			uri += "?" + r.URL.RawQuery
		}

		ctx, cancel := context.WithTimeout(r.Context(), mainTimeout)
		defer cancel()
		transport := makeTransport(ctx)
		defer transport.CloseIdleConnections()
		client := &http.Client{
			Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		req, err := http.NewRequestWithContext(
			ctx,
			method,
			uri,
			nil,
		)
		if err != nil {
			userErrorJSON(w, fmt.Errorf("failed create request: %v", err))
			return
		}
		ua := r.UserAgent()
		if ua == "" {
			ua = defaultUA
		}
		req.Header.Set("User-Agent", ua)

		start := time.Now()
		res, err := client.Do(req)

		if err != nil {
			outJSON(w, CRITICAL, fmt.Sprintf("duration:%f", time.Since(start).Seconds()), err)
			return
		}

		defer func() { _ = res.Body.Close() }()
		_, err = io.Copy(io.Discard, res.Body)
		duration := time.Since(start)
		if err != nil {
			outJSON(w, CRITICAL, fmt.Sprintf("duration:%f", duration.Seconds()), err)
			return
		}
		if res.StatusCode != expectedStatus {
			outJSON(w, CRITICAL, fmt.Sprintf("duration:%f", duration.Seconds()), fmt.Errorf("status code %d not match %d", res.StatusCode, expectedStatus))
			return
		}

		outJSON(w, OK, fmt.Sprintf("duration:%f", duration.Seconds()))
	}
}
