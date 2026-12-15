package engine

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"time"
)

// WARP MASQUE (CONNECT-IP, RFC 9484) in Cloudflare's cf-connect-ip
// variant, over either transport, to an IPv4 or IPv6 anycast endpoint:
//
//   - TLS with a self-signed client certificate whose key was enrolled
//     through the device API; the server certificate is pinned to the
//     endpoint public key returned at registration. SNI is
//     consumer-masque.cloudflareclient.com while the endpoint is an
//     anycast IP (162.159.198.2 / 2606:4700:103::2).
//   - HTTP/3 (QUIC/UDP 443, masque_h3.go): extended CONNECT with
//     :protocol cf-connect-ip, :authority cloudflareaccess.com, :path /.
//     IP packets travel in QUIC DATAGRAM frames as HTTP datagrams:
//     context ID 0 varint, then the raw IP packet.
//   - HTTP/2 (TCP 443, this file): one plain CONNECT stream to authority
//     cloudflareaccess.com:443 with headers "cf-connect-proto:
//     cf-connect-ip" and "pq-enabled: false" (no :protocol/:scheme/:path
//     pseudo-headers). IP packets travel in DATAGRAM capsules (RFC 9297):
//     capsule type 0, QUIC varint length, then the raw IP packet.
//   - The server sends no ADDRESS_ASSIGN / ROUTE_ADVERTISEMENT capsules;
//     the addresses from registration are used as-is and packets may be
//     sent immediately after the 200 response.
const (
	masqueSNI       = "consumer-masque.cloudflareclient.com"
	masqueAuthority = "cloudflareaccess.com:443"
	masqueURL       = "https://cloudflareaccess.com"
)

type Options struct {
	// Transport is "h2" (HTTP/2 over TCP, default) or "h3" (HTTP/3 over
	// QUIC/UDP).
	Transport string
	// IPVersion selects the endpoint address family: 4 (default) or 6.
	IPVersion int
	// InsecureSkipPin disables endpoint public-key pinning. Only for
	// debugging behind a TLS-intercepting proxy; never in the app.
	InsecureSkipPin bool
	// ContextID prefixes each HTTP/2 capsule payload with datagram
	// context ID 0. Cloudflare's HTTP/2 mode carries the raw packet
	// without it; this exists so the desktop test tool can probe both
	// framings. HTTP/3 always uses context ID 0.
	ContextID bool
}

func (o Options) normalized() (Options, error) {
	if o.Transport == "" {
		o.Transport = "h2"
	}
	if o.Transport != "h2" && o.Transport != "h3" {
		return o, fmt.Errorf("unknown transport %q, want h2 or h3", o.Transport)
	}
	if o.IPVersion == 0 {
		o.IPVersion = 4
	}
	if o.IPVersion != 4 && o.IPVersion != 6 {
		return o, fmt.Errorf("unknown ip version %d, want 4 or 6", o.IPVersion)
	}
	return o, nil
}

// EndpointHost returns the anycast endpoint IP for the selected transport
// and address family.
func EndpointHost(cfg *Config, opts Options) string {
	opts, _ = opts.normalized()
	if opts.IPVersion == 6 {
		if opts.Transport == "h2" && cfg.EndpointH2V6 != "" {
			return cfg.EndpointH2V6
		}
		if cfg.EndpointV6 != "" {
			return cfg.EndpointV6
		}
		return DefaultEndpointV6
	}
	if opts.Transport == "h2" && cfg.EndpointH2V4 != "" {
		return cfg.EndpointH2V4
	}
	if cfg.EndpointV4 != "" {
		return cfg.EndpointV4
	}
	return DefaultH2EndpointV4
}

// Conn is one established MASQUE tunnel, over either transport.
type Conn interface {
	SendPacket(pkt []byte) error
	RecvPacket() ([]byte, error)
	Close() error
}

type h2Conn struct {
	opts      Options
	body      io.ReadCloser
	reader    *bufio.Reader
	pipeW     *io.PipeWriter
	cancel    context.CancelFunc
	transport *http.Transport
	tracker   *connTracker

	writeMu   sync.Mutex
	closeOnce sync.Once
}

type connTracker struct {
	mu    sync.Mutex
	conns []net.Conn
}

func (t *connTracker) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	t.conns = append(t.conns, conn)
	t.mu.Unlock()
	return conn, nil
}

func (t *connTracker) closeAll() {
	t.mu.Lock()
	conns := t.conns
	t.conns = nil
	t.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func selfSignedCert(priv *ecdsa.PrivateKey) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// Dial establishes the MASQUE tunnel over the selected transport and
// endpoint family, returning after the server accepts the CONNECT stream.
func Dial(cfg *Config, opts Options) (Conn, error) {
	opts, err := opts.normalized()
	if err != nil {
		return nil, err
	}
	if opts.Transport == "h3" {
		return dialH3(cfg, opts)
	}
	return dialH2(cfg, opts)
}

// buildTLSConfig creates the mTLS configuration shared by both transports:
// self-signed client certificate from the enrolled device key, SNI that
// does not name the endpoint, and pinning to the endpoint public key from
// registration.
func buildTLSConfig(cfg *Config, opts Options, nextProto string) (*tls.Config, error) {
	priv, err := cfg.ECPrivateKey()
	if err != nil {
		return nil, err
	}
	peerPub, err := cfg.EndpointPublicKey()
	if err != nil {
		return nil, err
	}
	cert, err := selfSignedCert(priv)
	if err != nil {
		return nil, fmt.Errorf("client certificate: %w", err)
	}
	tlsConfig := &tls.Config{
		Certificates:       []tls.Certificate{cert},
		ServerName:         masqueSNI,
		NextProtos:         []string{nextProto},
		InsecureSkipVerify: true, // SNI does not name the endpoint; pin instead
		MinVersion:         tls.VersionTLS12,
		// Match the official client's key-exchange groups: PQ hybrids
		// first, then the NIST curves. Notably no plain X25519: the
		// endpoint resets connections that offer it.
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.CurveP384,
			tls.CurveP521,
			tls.CurveP256,
		},
	}
	if !opts.InsecureSkipPin {
		tlsConfig.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("endpoint sent no certificate")
			}
			serverCert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			serverPub, ok := serverCert.PublicKey.(*ecdsa.PublicKey)
			if !ok {
				return errors.New("endpoint certificate is not ECDSA")
			}
			if !serverPub.Equal(peerPub) {
				return errors.New("endpoint public key does not match the key from registration")
			}
			return nil
		}
	}
	return tlsConfig, nil
}

func dialH2(cfg *Config, opts Options) (Conn, error) {
	tlsConfig, err := buildTLSConfig(cfg, opts, "h2")
	if err != nil {
		return nil, err
	}
	endpointAddr := net.JoinHostPort(EndpointHost(cfg, opts), "443")

	tracker := &connTracker{}
	transport := &http.Transport{
		Proxy:                 nil, // never route the tunnel through a proxy env
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		TLSClientConfig:       tlsConfig,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return tracker.dial(ctx, network, endpointAddr)
		},
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			raw, err := tracker.dial(ctx, network, endpointAddr)
			if err != nil {
				return nil, err
			}
			tlsConn := tls.Client(raw, tlsConfig)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != "h2" {
				_ = raw.Close()
				return nil, fmt.Errorf("endpoint negotiated %q instead of h2", proto)
			}
			return tlsConn, nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	pipeR, pipeW := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, masqueURL, pipeR)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Host = masqueAuthority
	req.ContentLength = -1
	req.Header.Set("cf-connect-proto", "cf-connect-ip")
	req.Header.Set("pq-enabled", "false")
	req.Header.Set("User-Agent", "")

	resp, err := transport.RoundTrip(req)
	if err != nil {
		cancel()
		_ = pipeW.Close()
		tracker.closeAll()
		return nil, fmt.Errorf("connect-ip dial: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		_ = pipeW.Close()
		tracker.closeAll()
		return nil, fmt.Errorf("connect-ip dial: server responded %s: %s", resp.Status, string(body))
	}
	return &h2Conn{
		opts:      opts,
		body:      resp.Body,
		reader:    bufio.NewReaderSize(resp.Body, 64*1024),
		pipeW:     pipeW,
		cancel:    cancel,
		transport: transport,
		tracker:   tracker,
	}, nil
}

func (c *h2Conn) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		_ = c.pipeW.Close()
		_ = c.body.Close()
		c.transport.CloseIdleConnections()
		c.tracker.closeAll()
	})
	return nil
}

// SendPacket encapsulates one raw IP packet in a DATAGRAM capsule.
func (c *h2Conn) SendPacket(pkt []byte) error {
	prepared, err := prepareOutbound(pkt)
	if err != nil {
		return err
	}
	payloadLen := len(prepared)
	if c.opts.ContextID {
		payloadLen++
	}
	frame := make([]byte, 0, payloadLen+8)
	frame = appendVarint(frame, 0) // DATAGRAM capsule type
	frame = appendVarint(frame, uint64(payloadLen))
	if c.opts.ContextID {
		frame = appendVarint(frame, 0) // context ID 0
	}
	frame = append(frame, prepared...)

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err = c.pipeW.Write(frame)
	return err
}

// RecvPacket returns the next IP packet from the tunnel, skipping any
// non-DATAGRAM capsules.
func (c *h2Conn) RecvPacket() ([]byte, error) {
	for {
		capsuleType, err := readVarint(c.reader)
		if err != nil {
			return nil, err
		}
		length, err := readVarint(c.reader)
		if err != nil {
			return nil, err
		}
		if length > 1<<20 {
			return nil, fmt.Errorf("capsule too large: %d bytes", length)
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(c.reader, payload); err != nil {
			return nil, err
		}
		if capsuleType != 0 {
			continue
		}
		if c.opts.ContextID {
			// strip the leading context ID varint
			_, n := decodeVarint(payload)
			if n <= 0 || n >= len(payload) {
				continue
			}
			payload = payload[n:]
		}
		if err := validateIPPacket(payload); err != nil {
			continue
		}
		return payload, nil
	}
}

func validateIPPacket(pkt []byte) error {
	if len(pkt) == 0 {
		return errors.New("empty packet")
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return errors.New("ipv4 packet too short")
		}
	case 6:
		if len(pkt) < 40 {
			return errors.New("ipv6 packet too short")
		}
	default:
		return fmt.Errorf("unknown ip version %d", pkt[0]>>4)
	}
	return nil
}

// prepareOutbound copies the packet and acts as one routing hop:
// TTL/hop-limit is decremented (with the IPv4 header checksum fixed up).
func prepareOutbound(pkt []byte) ([]byte, error) {
	if err := validateIPPacket(pkt); err != nil {
		return nil, err
	}
	out := make([]byte, len(pkt))
	copy(out, pkt)
	switch out[0] >> 4 {
	case 4:
		if out[8] <= 1 {
			return nil, errors.New("ipv4 ttl too small")
		}
		out[8]--
		ihl := int(out[0]&0x0f) * 4
		if ihl < 20 || ihl > len(out) {
			return nil, errors.New("invalid ipv4 header length")
		}
		binary.BigEndian.PutUint16(out[10:12], 0)
		binary.BigEndian.PutUint16(out[10:12], ipv4Checksum(out[:ihl]))
	case 6:
		if out[7] <= 1 {
			return nil, errors.New("ipv6 hop limit too small")
		}
		out[7]--
	}
	return out, nil
}

func ipv4Checksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	for sum>>16 > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// QUIC variable-length integers (RFC 9000 section 16), also used by the
// capsule protocol.
func appendVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(dst, byte(v))
	case v < 1<<14:
		return append(dst, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(dst, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(dst,
			byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func decodeVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, -1
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, -1
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(b[i])
	}
	return v, n
}

func readVarint(r io.ByteReader) (uint64, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, err
	}
	n := 1 << (first >> 6)
	v := uint64(first & 0x3f)
	for i := 1; i < n; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v = v<<8 | uint64(b)
	}
	return v, nil
}
