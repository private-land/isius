package main

import (
	"context"
	"io"
	"net"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"golang.org/x/net/dns/dnsmessage"
)

func TestCanceledHTTPSProbeClosesStalledHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	closed := make(chan struct{})
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			close(closed)
			return
		}
		defer func() { _ = conn.Close() }()
		t.Cleanup(func() { _ = conn.Close() })
		_, _ = io.Copy(io.Discard, conn)
		close(closed)
	}()
	r := httpProbeRequest("http://" + listener.Addr().String())
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Millisecond)
	defer cancel()
	r = r.WithContext(ctx)
	mux.Vars(r)["http_scheme"] = "check_https"
	makeHTTPCheckHandler("test")(httptest.NewRecorder(), r)
	select {
	case <-closed:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("canceled HTTPS probe left a TLS handshake connection open")
	}
}

func TestIPv4ProbeDoesNotQueryAAAA(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	var aaaa atomic.Int32
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, remote, readErr := server.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(buffer[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			question := query.Questions[0]
			answer := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true}, Questions: query.Questions}
			switch question.Type {
			case dnsmessage.TypeAAAA:
				aaaa.Add(1)
			case dnsmessage.TypeA:
				answer.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}}}
			}
			packet, _ := answer.Pack()
			_, _ = server.WriteTo(packet, remote)
		}
	}()
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", server.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = original })
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	address, err := parseIP(ctx, "v4probe.invalid")
	if err != nil || !address.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("IPv4 lookup failed: %v %v", address, err)
	}
	if count := aaaa.Load(); count != 0 {
		t.Fatalf("IPv4 probe made %d unnecessary AAAA queries", count)
	}
}
