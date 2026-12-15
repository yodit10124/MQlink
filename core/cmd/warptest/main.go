// warptest is a desktop smoke test for the core engine: it registers a
// fresh anonymous WARP account (or reuses -config), dials the MASQUE
// tunnel over HTTP/2, and sends a real DNS query as a raw IP packet
// through it. A DNS response coming back proves registration, enrollment,
// mTLS, CONNECT-IP and the capsule framing all work end to end.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/uty/warp-masque-android/core/internal/engine"
)

func main() {
	configPath := flag.String("config", "/tmp/warp-masque-test.json", "config file path")
	forceRegister := flag.Bool("register", false, "register a fresh account even if config exists")
	insecure := flag.Bool("insecure", false, "skip endpoint key pinning (TLS-intercepting proxy debugging)")
	contextID := flag.Bool("context-id", false, "prefix capsule payloads with context ID 0")
	transport := flag.String("transport", "h2", "transport: h2 (HTTP/2/TCP) or h3 (HTTP/3/QUIC)")
	ipVersion := flag.Int("ip-version", 4, "endpoint address family: 4 or 6")
	flag.Parse()

	var cfg *engine.Config
	var err error
	if *forceRegister {
		cfg, err = engine.Register(*configPath, "PC", "warptest")
		if err != nil {
			fatal("register: %v", err)
		}
		fmt.Println("registered fresh account:", cfg.Summary())
	} else {
		cfg, err = engine.LoadConfig(*configPath)
		if err != nil {
			fmt.Println("no usable config, registering fresh account...")
			cfg, err = engine.Register(*configPath, "PC", "warptest")
			if err != nil {
				fatal("register: %v", err)
			}
			fmt.Println("registered fresh account:", cfg.Summary())
		} else {
			fmt.Println("using existing config:", cfg.Summary())
		}
	}

	opts := engine.Options{
		Transport:       *transport,
		IPVersion:       *ipVersion,
		InsecureSkipPin: *insecure,
		ContextID:       *contextID,
	}
	conn, err := engine.Dial(cfg, opts)
	if err != nil {
		fatal("dial masque: %v", err)
	}
	defer conn.Close()
	fmt.Printf("MASQUE tunnel up: %s:443 %s IPv%d endpoint, tunnel %s / %s\n",
		engine.EndpointHost(cfg, opts), *transport, *ipVersion, cfg.IPv4, cfg.IPv6)

	srcIP := net.ParseIP(cfg.IPv4).To4()
	dstIP := net.ParseIP("1.1.1.1").To4()
	query := buildDNSQueryPacket(srcIP, dstIP, "example.com")
	if err := conn.SendPacket(query); err != nil {
		fatal("send dns packet: %v", err)
	}
	fmt.Printf("sent DNS query packet (%d bytes) %s -> 1.1.1.1:53\n", len(query), cfg.IPv4)

	type result struct {
		pkt []byte
		err error
	}
	ch := make(chan result, 1)
	go func() {
		for {
			pkt, err := conn.RecvPacket()
			if err != nil {
				ch <- result{nil, err}
				return
			}
			// only interested in the DNS response
			if len(pkt) > 28 && pkt[0]>>4 == 4 && pkt[9] == 17 {
				ch <- result{pkt, nil}
				return
			}
			fmt.Printf("ignoring non-DNS packet: %d bytes proto=%d\n", len(pkt), pkt[9])
		}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			fatal("recv: %v", r.err)
		}
		describeDNSResponse(r.pkt)
		fmt.Println("PASS: IP packet round-tripped through WARP MASQUE tunnel")
	case <-time.After(20 * time.Second):
		fatal("timed out waiting for DNS response through tunnel")
	}
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", args...)
	os.Exit(1)
}

func buildDNSQueryPacket(srcIP, dstIP net.IP, name string) []byte {
	// DNS query: id 0x1234, RD set, one A question
	dns := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, label := range splitLabels(name) {
		dns = append(dns, byte(len(label)))
		dns = append(dns, label...)
	}
	dns = append(dns, 0x00, 0x00, 0x01, 0x00, 0x01) // root, A, IN

	udpLen := 8 + len(dns)
	pkt := make([]byte, 20+udpLen)
	pkt[0] = 0x45 // IPv4, IHL 5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	binary.BigEndian.PutUint16(pkt[4:6], 0x4242)
	pkt[8] = 64 // TTL
	pkt[9] = 17 // UDP
	copy(pkt[12:16], srcIP)
	copy(pkt[16:20], dstIP)
	binary.BigEndian.PutUint16(pkt[10:12], checksum(pkt[:20]))
	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], 53123)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], dns)
	return pkt
}

func splitLabels(name string) []string {
	var labels []string
	start := 0
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			labels = append(labels, name[start:i])
			start = i + 1
		}
	}
	labels = append(labels, name[start:])
	return labels
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	for sum>>16 > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func describeDNSResponse(pkt []byte) {
	ihl := int(pkt[0]&0x0f) * 4
	src := net.IP(pkt[12:16]).String()
	dst := net.IP(pkt[16:20]).String()
	fmt.Printf("received packet: %d bytes %s -> %s proto=%d\n", len(pkt), src, dst, pkt[9])
	if len(pkt) < ihl+8+12 {
		return
	}
	dns := pkt[ihl+8:]
	id := binary.BigEndian.Uint16(dns[0:2])
	flags := binary.BigEndian.Uint16(dns[2:4])
	qd := binary.BigEndian.Uint16(dns[4:6])
	an := binary.BigEndian.Uint16(dns[6:8])
	fmt.Printf("DNS response: id=0x%04x flags=0x%04x rcode=%d questions=%d answers=%d\n",
		id, flags, flags&0x000f, qd, an)
	// walk to the first answer's rdata if present
	off := 12
	for off < len(dns) && dns[off] != 0 {
		off += int(dns[off]) + 1
	}
	off += 1 + 4 // root + qtype + qclass
	if an > 0 && off+12 <= len(dns) {
		off += 2 // name pointer
		typ := binary.BigEndian.Uint16(dns[off : off+2])
		rdlen := int(binary.BigEndian.Uint16(dns[off+8 : off+10]))
		rdata := dns[off+10:]
		if typ == 1 && rdlen == 4 && len(rdata) >= 4 {
			fmt.Printf("example.com A = %s\n", net.IP(rdata[:4]).String())
		}
	}
}
