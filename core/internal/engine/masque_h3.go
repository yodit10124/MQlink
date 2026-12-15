package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// HTTP/3 transport: CONNECT-IP over QUIC (UDP 443).
//
// The request is an extended CONNECT exactly as the official client sends
// it: :method CONNECT, :protocol cf-connect-ip, :scheme https,
// :authority cloudflareaccess.com, :path /. IP packets are HTTP
// datagrams (RFC 9297) in QUIC DATAGRAM frames, payload = context ID 0
// varint + raw IP packet. The request stream itself carries capsules,
// which Cloudflare does not use; it is drained so flow control never
// stalls.
type h3Conn struct {
	stream    *http3.RequestStream
	hconn     *http3.ClientConn
	transport *http3.Transport
	qconn     *quic.Conn
	udpConn   *net.UDPConn
	ctx       context.Context

	closeOnce sync.Once
}

func dialH3(cfg *Config, opts Options) (Conn, error) {
	tlsConfig, err := buildTLSConfig(cfg, opts, http3.NextProtoH3)
	if err != nil {
		return nil, err
	}
	endpointIP := net.ParseIP(EndpointHost(cfg, opts))
	if endpointIP == nil {
		return nil, fmt.Errorf("invalid endpoint %q", EndpointHost(cfg, opts))
	}
	udpAddr := &net.UDPAddr{IP: endpointIP, Port: 443}

	network := "udp4"
	local := &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	if opts.IPVersion == 6 {
		network = "udp6"
		local = &net.UDPAddr{IP: net.IPv6zero, Port: 0}
	}
	udpConn, err := net.ListenUDP(network, local)
	if err != nil {
		return nil, fmt.Errorf("listen udp: %w", err)
	}
	cleanup := func() { _ = udpConn.Close() }

	quicConfig := &quic.Config{
		EnableDatagrams: true,
		KeepAlivePeriod: 30 * time.Second,
		// Big enough that a full 1280-byte tunnel packet fits in one
		// DATAGRAM frame without fragmentation.
		InitialPacketSize: 1350,
	}
	// Without a 20-byte connection ID the backend occasionally throws
	// PROTOCOL_VIOLATION and closes the connection.
	qtr := &quic.Transport{Conn: udpConn, ConnectionIDLength: 20}

	dialCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	qconn, err := qtr.Dial(dialCtx, udpAddr, tlsConfig, quicConfig)
	if err != nil {
		_ = qtr.Close()
		cleanup()
		return nil, fmt.Errorf("quic dial %s: %w", udpAddr, err)
	}
	fail := func(err error) (Conn, error) {
		_ = qconn.CloseWithError(0, "connect-ip dial failed")
		_ = qtr.Close()
		cleanup()
		return nil, err
	}

	transport := &http3.Transport{
		EnableDatagrams: true,
		AdditionalSettings: map[uint64]uint64{
			// SETTINGS_H3_DATAGRAM_00, still sent by the official client
			0x276: 1,
		},
		DisableCompression: true,
	}
	hconn := transport.NewClientConn(qconn)

	streamCtx, streamCancel := context.WithTimeout(context.Background(), 20*time.Second)
	stream, err := hconn.OpenRequestStream(streamCtx)
	streamCancel()
	if err != nil {
		_ = transport.Close()
		return fail(fmt.Errorf("open request stream: %w", err))
	}
	req, err := http.NewRequest(http.MethodConnect, "https://cloudflareaccess.com/", nil)
	if err != nil {
		_ = transport.Close()
		return fail(err)
	}
	// quic-go encodes req.Proto as the :protocol pseudo-header for
	// extended CONNECT requests.
	req.Proto = "cf-connect-ip"
	req.Header.Set("User-Agent", "")
	if err := stream.SendRequestHeader(req); err != nil {
		_ = transport.Close()
		return fail(fmt.Errorf("send connect-ip request: %w", err))
	}
	resp, err := stream.ReadResponse()
	if err != nil {
		_ = transport.Close()
		return fail(fmt.Errorf("connect-ip dial: %w", err))
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_ = transport.Close()
		return fail(fmt.Errorf("connect-ip dial: server responded %s", resp.Status))
	}

	conn := &h3Conn{
		stream:    stream,
		hconn:     hconn,
		transport: transport,
		qconn:     qconn,
		udpConn:   udpConn,
		ctx:       qconn.Context(),
	}
	// Drain capsules on the request stream (Cloudflare sends none, but
	// never let flow control stall the stream).
	go func() { _, _ = io.Copy(io.Discard, stream) }()
	return conn, nil
}

func (c *h3Conn) Close() error {
	c.closeOnce.Do(func() {
		_ = c.stream.Close()
		_ = c.hconn.CloseWithError(0, "tunnel closed")
		_ = c.transport.Close()
		_ = c.qconn.CloseWithError(0, "tunnel closed")
		_ = c.udpConn.Close()
	})
	return nil
}

// SendPacket sends one raw IP packet as an HTTP datagram with context ID 0.
func (c *h3Conn) SendPacket(pkt []byte) error {
	prepared, err := prepareOutbound(pkt)
	if err != nil {
		return err
	}
	payload := make([]byte, 0, len(prepared)+1)
	payload = appendVarint(payload, 0) // context ID 0
	payload = append(payload, prepared...)
	return c.stream.SendDatagram(payload)
}

// RecvPacket returns the next IP packet from an HTTP datagram.
func (c *h3Conn) RecvPacket() ([]byte, error) {
	for {
		payload, err := c.stream.ReceiveDatagram(c.ctx)
		if err != nil {
			return nil, err
		}
		pkt := stripContextID(payload)
		if pkt == nil {
			continue
		}
		if err := validateIPPacket(pkt); err != nil {
			continue
		}
		return pkt, nil
	}
}

// stripContextID removes the leading datagram context ID varint. Only
// context 0 (raw IP packets) is used; anything else is dropped. A payload
// that already looks like a raw IP packet is passed through, in case the
// server ever omits the context ID.
func stripContextID(payload []byte) []byte {
	if len(payload) == 0 {
		return nil
	}
	if payload[0]>>4 == 4 || payload[0]>>4 == 6 {
		if err := validateIPPacket(payload); err == nil {
			return payload
		}
	}
	contextID, n := decodeVarint(payload)
	if n <= 0 || contextID != 0 || n >= len(payload) {
		return nil
	}
	return payload[n:]
}
