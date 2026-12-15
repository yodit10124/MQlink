package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// PacketDevice is a TUN-like device exchanging raw IP packets: an
// Android VpnService fd, a Windows Wintun adapter, etc.
type PacketDevice interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) (int, error)
	Close() error
}

type fdDevice struct{ f *os.File }

func (d fdDevice) ReadPacket(buf []byte) (int, error)  { return d.f.Read(buf) }
func (d fdDevice) WritePacket(pkt []byte) (int, error) { return d.f.Write(pkt) }
func (d fdDevice) Close() error                        { return d.f.Close() }

// Tunnel forwards packets between a PacketDevice and the MASQUE
// connection, reconnecting with backoff when the connection drops. The
// TUN interface stays up across reconnects; packets arriving while
// disconnected are dropped.
type Tunnel struct {
	cfg  *Config
	tun  PacketDevice
	opts Options
	log  func(string)

	mu   sync.Mutex
	conn Conn

	stopped  chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup

	txPackets  atomic.Uint64
	rxPackets  atomic.Uint64
	txBytes    atomic.Uint64
	rxBytes    atomic.Uint64
	dropped    atomic.Uint64
	reconnects atomic.Uint64
	connected  atomic.Bool
}

// StartTunnel takes ownership of tunFd (it is closed by Stop, or on
// failure). It returns only after the first MASQUE connection is up, so
// the caller knows immediately whether connecting worked.
func StartTunnel(cfg *Config, tunFd int, opts Options, logf func(string)) (*Tunnel, error) {
	tun := os.NewFile(uintptr(tunFd), "tun")
	if tun == nil {
		return nil, fmt.Errorf("invalid tun fd %d", tunFd)
	}
	return StartTunnelDevice(cfg, fdDevice{tun}, opts, logf)
}

// StartTunnelDevice is StartTunnel over an arbitrary PacketDevice. It
// takes ownership of dev (closed by Stop, or on failure).
func StartTunnelDevice(cfg *Config, dev PacketDevice, opts Options, logf func(string)) (*Tunnel, error) {
	opts, err := opts.normalized()
	if err != nil {
		_ = dev.Close()
		return nil, err
	}
	tun := dev
	if logf == nil {
		logf = func(string) {}
	}
	t := &Tunnel{
		cfg:     cfg,
		tun:     tun,
		opts:    opts,
		log:     logf,
		stopped: make(chan struct{}),
	}
	// The first dial can hit transient resets on some networks; retry a
	// few times before giving up so one tap on "connect" is enough.
	var conn Conn
	for attempt := 1; attempt <= 3; attempt++ {
		conn, err = Dial(cfg, opts)
		if err == nil {
			break
		}
		logf(fmt.Sprintf("connect attempt %d failed: %v", attempt, err))
		if attempt < 3 {
			time.Sleep(time.Duration(attempt) * time.Second)
		}
	}
	if err != nil {
		_ = tun.Close()
		return nil, err
	}
	t.conn = conn
	t.connected.Store(true)
	t.log(fmt.Sprintf("MASQUE tunnel connected via %s:443 (%s, IPv%d endpoint)",
		EndpointHost(cfg, opts), transportName(opts.Transport), opts.IPVersion))

	t.wg.Add(2)
	go t.tunLoop()
	go t.connectionLoop(conn)
	return t, nil
}

func (t *Tunnel) Stop() {
	t.stopOnce.Do(func() {
		close(t.stopped)
		t.mu.Lock()
		conn := t.conn
		t.conn = nil
		t.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		_ = t.tun.Close()
		t.connected.Store(false)
	})
	t.wg.Wait()
}

func (t *Tunnel) Connected() bool { return t.connected.Load() }

func (t *Tunnel) Stats() string {
	m := map[string]any{
		"connected":  t.connected.Load(),
		"tx_packets": t.txPackets.Load(),
		"rx_packets": t.rxPackets.Load(),
		"tx_bytes":   t.txBytes.Load(),
		"rx_bytes":   t.rxBytes.Load(),
		"dropped":    t.dropped.Load(),
		"reconnects": t.reconnects.Load(),
	}
	data, _ := json.Marshal(m)
	return string(data)
}

func (t *Tunnel) currentConn() Conn {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conn
}

func (t *Tunnel) setConn(conn Conn) {
	t.mu.Lock()
	t.conn = conn
	t.mu.Unlock()
	t.connected.Store(conn != nil)
}

func (t *Tunnel) isStopped() bool {
	select {
	case <-t.stopped:
		return true
	default:
		return false
	}
}

// tunLoop reads IP packets from the TUN device and sends them into the
// tunnel.
func (t *Tunnel) tunLoop() {
	defer t.wg.Done()
	buf := make([]byte, 16384)
	for {
		n, err := t.tun.ReadPacket(buf)
		if err != nil {
			if !t.isStopped() {
				t.log("tun read error: " + err.Error())
			}
			return
		}
		if n == 0 {
			continue
		}
		conn := t.currentConn()
		if conn == nil {
			t.dropped.Add(1)
			continue
		}
		if err := conn.SendPacket(buf[:n]); err != nil {
			t.dropped.Add(1)
			continue
		}
		t.txPackets.Add(1)
		t.txBytes.Add(uint64(n))
	}
}

// connectionLoop receives packets for the current connection and, when it
// dies, reconnects with backoff until stopped.
func (t *Tunnel) connectionLoop(first Conn) {
	defer t.wg.Done()
	conn := first
	backoff := time.Second
	for {
		err := t.recvLoop(conn)
		_ = conn.Close()
		t.setConn(nil)
		if t.isStopped() {
			return
		}
		if err != nil {
			t.log("MASQUE tunnel disconnected: " + err.Error())
		}
		for {
			t.log(fmt.Sprintf("reconnecting in %s", backoff))
			select {
			case <-t.stopped:
				return
			case <-time.After(backoff):
			}
			newConn, dialErr := Dial(t.cfg, t.opts)
			if dialErr == nil {
				conn = newConn
				t.setConn(conn)
				t.reconnects.Add(1)
				backoff = time.Second
				t.log("MASQUE tunnel reconnected")
				break
			}
			t.log("reconnect failed: " + dialErr.Error())
			if backoff < 30*time.Second {
				backoff *= 2
				if backoff > 30*time.Second {
					backoff = 30 * time.Second
				}
			}
			if t.isStopped() {
				return
			}
		}
	}
}

func (t *Tunnel) recvLoop(conn Conn) error {
	for {
		pkt, err := conn.RecvPacket()
		if err != nil {
			return err
		}
		if _, err := t.tun.WritePacket(pkt); err != nil {
			if t.isStopped() {
				return nil
			}
			return fmt.Errorf("tun write: %w", err)
		}
		t.rxPackets.Add(1)
		t.rxBytes.Add(uint64(len(pkt)))
	}
}

func transportName(transport string) string {
	if transport == "h3" {
		return "HTTP/3"
	}
	return "HTTP/2"
}
