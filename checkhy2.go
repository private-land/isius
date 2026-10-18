package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"syscall"
	"time"

	"github.com/gorilla/mux"
	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/blake2b"
)

// A busy detector is unknown, never evidence that a target is blocked.
var hy2Slots = make(chan struct{}, 64)

type hy2ProbeRequest struct {
	ServerName   string `json:"server_name"`
	ObfsPassword string `json:"obfs_password"`
}

func handleCheckHY2(w http.ResponseWriter, r *http.Request) {
	timeout, err := probeTimeout(r, 3*time.Second)
	if err != nil || timeout > 10*time.Second {
		userErrorJSON(w, errors.New("Hy2 timeout must be between 1 and 10 seconds"))
		return
	}
	vars := mux.Vars(r)
	port, err := strconv.Atoi(vars["port"])
	if vars["ip"] == "" || err != nil || port < 1 || port > 65535 {
		userErrorJSON(w, errors.New("invalid Hy2 host or port"))
		return
	}
	var req *hy2ProbeRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&req); err != nil || req == nil {
		userErrorJSON(w, errors.New("invalid Hy2 probe JSON"))
		return
	}
	if err = decoder.Decode(new(any)); err != io.EOF {
		userErrorJSON(w, errors.New("invalid Hy2 probe JSON"))
		return
	}
	if len(req.ServerName) > 253 || (req.ObfsPassword != "" && (len(req.ObfsPassword) < 4 || len(req.ObfsPassword) > 1024)) {
		userErrorJSON(w, errors.New("invalid Hy2 probe configuration"))
		return
	}
	select {
	case hy2Slots <- struct{}{}:
		defer func() { <-hy2Slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(&res{UNKNOWN, "Hy2 detector busy", []string{}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	start := time.Now()
	// Registered IPs avoid DNS entirely. Preserve the panel's hostname fallback
	// for nodes without registrations, inside the same request deadline.
	ip, err := parseIP(ctx, vars["ip"])
	if err != nil {
		outJSON(w, UNKNOWN, fmt.Sprintf("duration:%f", time.Since(start).Seconds()), errors.New("Hy2 target resolution failed"))
		return
	}
	if req.ServerName == "" {
		req.ServerName = vars["ip"]
	}
	err = probeHY2(ctx, &net.UDPAddr{IP: ip.IP, Port: port}, *req)
	metric := fmt.Sprintf("duration:%f", time.Since(start).Seconds())
	if err != nil {
		// TLS/ALPN/configuration errors and local resource failures must not rotate
		// nodes. Only handshake deadlines or remote UDP failures are target failures.
		outJSON(w, hy2FailureCode(err), metric, errors.New("Hy2 handshake failed"))
		return
	}
	outJSON(w, OK, metric)
}

func hy2FailureCode(err error) int {
	var timeout *quic.HandshakeTimeoutError
	var idleTimeout *quic.IdleTimeoutError
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) || errors.As(err, &idleTimeout) {
		return CRITICAL
	}
	for _, remoteError := range []error{syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ETIMEDOUT} {
		if errors.Is(err, remoteError) {
			return CRITICAL
		}
	}
	return UNKNOWN
}

func probeHY2(ctx context.Context, addr *net.UDPAddr, req hy2ProbeRequest) error {
	network := "udp4"
	bind := "0.0.0.0:0"
	if addr.IP.To4() == nil {
		network = "udp6"
		bind = "[::]:0"
	}
	pc, err := net.ListenPacket(network, bind)
	if err != nil {
		return err
	}
	defer func() { _ = pc.Close() }()
	packetConn := pc
	if req.ObfsPassword != "" {
		packetConn = &salamanderConn{PacketConn: pc, password: []byte(req.ObfsPassword)}
	}
	serverName := req.ServerName
	if serverName == "" {
		serverName = addr.IP.String()
	}
	// Self-signed certificates are normal for these nodes. This probe measures
	// handshake reachability rather than certificate identity or user auth.
	conn, err := quic.Dial(ctx, packetConn, addr, &tls.Config{
		ServerName: serverName, InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"},
	}, &quic.Config{Versions: []quic.Version{quic.Version1}, HandshakeIdleTimeout: 3 * time.Second, MaxIdleTimeout: 3 * time.Second, DisablePathMTUDiscovery: true})
	if err != nil {
		return err
	}
	_ = conn.CloseWithError(0, "")
	return nil
}

// Expose only PacketConn methods so quic-go cannot bypass obfuscation through
// UDPConn's optimized/OOB path. Each datagram has its own salt and derived key.
type salamanderConn struct {
	net.PacketConn
	password []byte
}

func (c *salamanderConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	b := make([]byte, len(p)+8)
	if _, err := rand.Read(b[:8]); err != nil {
		return 0, err
	}
	key := c.key(b[:8])
	for i, v := range p {
		b[i+8] = v ^ key[i%len(key)]
	}
	n, err := c.PacketConn.WriteTo(b, addr)
	if n >= 8 {
		n -= 8
	} else {
		n = 0
	}
	return n, err
}
func (c *salamanderConn) ReadFrom(p []byte) (int, net.Addr, error) {
	// quic-go supplies a full-size buffer; keep an independent wire buffer for
	// the extra Salamander salt and truncate just as a normal PacketConn would.
	b := make([]byte, len(p)+8)
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, addr, err
		}
		if n <= 8 {
			continue
		}
		key := c.key(b[:8])
		n = min(n-8, len(p))
		for i := 0; i < n; i++ {
			p[i] = b[i+8] ^ key[i%len(key)]
		}
		return n, addr, nil
	}
}
func (c *salamanderConn) key(salt []byte) [32]byte {
	b := make([]byte, len(c.password)+len(salt))
	copy(b, c.password)
	copy(b[len(c.password):], salt)
	return blake2b.Sum256(b)
}

func (c *salamanderConn) SetReadBuffer(bytes int) error {
	if conn, ok := c.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return conn.SetReadBuffer(bytes)
	}
	return nil
}
func (c *salamanderConn) SetWriteBuffer(bytes int) error {
	if conn, ok := c.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return conn.SetWriteBuffer(bytes)
	}
	return nil
}
