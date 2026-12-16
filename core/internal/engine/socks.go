package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// DialFunc dials a target through the tunnel (or direct, for excluded
// destinations). network is "tcp" or "udp", addr is host:port where
// host may be a domain name.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// SocksServer is a minimal SOCKS5 server (no auth, CONNECT and UDP
// ASSOCIATE) forwarding through a DialFunc.
type SocksServer struct {
	ln   net.Listener
	dial DialFunc
	log  func(string)
	wg   sync.WaitGroup
}

func StartSocksServer(addr string, dial DialFunc, logf func(string)) (*SocksServer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if logf == nil {
		logf = func(string) {}
	}
	s := &SocksServer{ln: ln, dial: dial, log: logf}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

func (s *SocksServer) Addr() string { return s.ln.Addr().String() }

func (s *SocksServer) Close() error {
	err := s.ln.Close()
	s.wg.Wait()
	return err
}

func (s *SocksServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(conn)
		}()
	}
}

func (s *SocksServer) handle(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	buf := make([]byte, 512)
	if _, err := io.ReadFull(client, buf[:2]); err != nil || buf[0] != 5 {
		return
	}
	if _, err := io.ReadFull(client, buf[:int(buf[1])]); err != nil {
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil { // no auth
		return
	}
	if _, err := io.ReadFull(client, buf[:4]); err != nil || buf[0] != 5 {
		return
	}
	cmd, atyp := buf[1], buf[3]
	host, err := readSocksAddr(client, atyp, buf)
	if err != nil {
		return
	}
	if _, err := io.ReadFull(client, buf[:2]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(buf[:2])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	_ = client.SetDeadline(time.Time{})

	switch cmd {
	case 1: // CONNECT
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		remote, err := s.dial(ctx, "tcp", target)
		cancel()
		if err != nil {
			s.log("socks connect " + target + " failed: " + err.Error())
			_, _ = client.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer remote.Close()
		if _, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		relay(client, remote)
	case 3: // UDP ASSOCIATE
		s.handleUDPAssociate(client)
	default:
		_, _ = client.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
	}
}

func readSocksAddr(r io.Reader, atyp byte, buf []byte) (string, error) {
	switch atyp {
	case 1:
		if _, err := io.ReadFull(r, buf[:4]); err != nil {
			return "", err
		}
		return net.IP(buf[:4]).String(), nil
	case 3:
		if _, err := io.ReadFull(r, buf[:1]); err != nil {
			return "", err
		}
		n := int(buf[0])
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	case 4:
		if _, err := io.ReadFull(r, buf[:16]); err != nil {
			return "", err
		}
		return net.IP(buf[:16]).String(), nil
	default:
		return "", errors.New("unknown address type")
	}
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

func (s *SocksServer) handleUDPAssociate(client net.Conn) {
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_, _ = client.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udp.Close()
	local := udp.LocalAddr().(*net.UDPAddr)
	reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, byte(local.Port >> 8), byte(local.Port)}
	if _, err := client.Write(reply); err != nil {
		return
	}
	// End the association when the TCP control connection closes.
	go func() {
		_, _ = io.Copy(io.Discard, client)
		_ = udp.Close()
	}()

	type remoteEntry struct {
		conn   net.Conn
		target string
	}
	remotes := map[string]*remoteEntry{}
	var mu sync.Mutex
	buf := make([]byte, 65536)
	for {
		n, clientAddr, err := udp.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 10 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue // fragmented datagrams unsupported
		}
		host, headerLen, err := parseSocksUDPHeader(buf[:n])
		if err != nil {
			continue
		}
		payload := append([]byte(nil), buf[headerLen:n]...)
		mu.Lock()
		entry := remotes[host]
		mu.Unlock()
		if entry == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			conn, err := s.dial(ctx, "udp", host)
			cancel()
			if err != nil {
				s.log("socks udp " + host + " failed: " + err.Error())
				continue
			}
			entry = &remoteEntry{conn: conn, target: host}
			mu.Lock()
			remotes[host] = entry
			mu.Unlock()
			go func(e *remoteEntry, to net.Addr) {
				rbuf := make([]byte, 65536)
				for {
					m, err := e.conn.Read(rbuf)
					if err != nil {
						return
					}
					pkt := buildSocksUDPHeader(e.target, rbuf[:m])
					if pkt != nil {
						_, _ = udp.WriteTo(pkt, to)
					}
				}
			}(entry, clientAddr)
		}
		_, _ = entry.conn.Write(payload)
	}
}

func parseSocksUDPHeader(pkt []byte) (target string, headerLen int, err error) {
	if len(pkt) < 4 {
		return "", 0, errors.New("short packet")
	}
	rest := pkt[3:]
	var host string
	switch pkt[3] {
	case 1:
		if len(rest) < 1+4+2 {
			return "", 0, errors.New("short packet")
		}
		host = net.IP(rest[1:5]).String()
		headerLen = 3 + 1 + 4 + 2
	case 3:
		if len(rest) < 2 {
			return "", 0, errors.New("short packet")
		}
		n := int(rest[1])
		if len(rest) < 1+1+n+2 {
			return "", 0, errors.New("short packet")
		}
		host = string(rest[2 : 2+n])
		headerLen = 3 + 1 + 1 + n + 2
	case 4:
		if len(rest) < 1+16+2 {
			return "", 0, errors.New("short packet")
		}
		host = net.IP(rest[1:17]).String()
		headerLen = 3 + 1 + 16 + 2
	default:
		return "", 0, fmt.Errorf("unknown address type %d", pkt[3])
	}
	port := binary.BigEndian.Uint16(pkt[headerLen-2 : headerLen])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), headerLen, nil
}

func buildSocksUDPHeader(target string, payload []byte) []byte {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil
	}
	port, _ := strconv.Atoi(portStr)
	ip := net.ParseIP(host)
	var out []byte
	switch {
	case ip != nil && ip.To4() != nil:
		out = append([]byte{0, 0, 0, 1}, ip.To4()...)
	case ip != nil:
		out = append([]byte{0, 0, 0, 4}, ip.To16()...)
	default:
		out = append([]byte{0, 0, 0, 3, byte(len(host))}, host...)
	}
	out = append(out, byte(port>>8), byte(port))
	return append(out, payload...)
}
