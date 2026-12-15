// Package warpcore is the gomobile-bound API used by the Android app.
// All functions are safe to call from any thread; Register, ApplyLicense
// and StartTunnel do network I/O and must not be called on the UI thread.
package warpcore

import (
	"errors"
	"sync"

	"github.com/uty/warp-masque-android/core/internal/engine"
)

// Logger receives human-readable tunnel events (connect, disconnect,
// reconnect). Implement it in Java/Kotlin and pass it to SetLogger.
type Logger interface {
	Log(message string)
}

var (
	mu     sync.Mutex
	logger Logger
	tunnel *engine.Tunnel
)

func logf(msg string) {
	mu.Lock()
	l := logger
	mu.Unlock()
	if l != nil {
		l.Log(msg)
	}
}

func SetLogger(l Logger) {
	mu.Lock()
	logger = l
	mu.Unlock()
}

func Version() string { return "1.1.0" }

// Register creates a brand-new anonymous WARP account, enrolls a MASQUE
// device key, and saves the config (with secrets) to configPath, which
// must be in app-private storage. Returns a JSON summary without secrets.
func Register(configPath, model, deviceName string) (string, error) {
	cfg, err := engine.Register(configPath, model, deviceName)
	if err != nil {
		return "", err
	}
	logf("registered new WARP account, tunnel IPv4 " + cfg.IPv4)
	return cfg.Summary(), nil
}

// Summary returns the JSON account summary for an existing config file.
func Summary(configPath string) (string, error) {
	cfg, err := engine.LoadConfig(configPath)
	if err != nil {
		return "", err
	}
	return cfg.Summary(), nil
}

// ApplyLicense binds a WARP+ license key to the registered device.
func ApplyLicense(configPath, license string) (string, error) {
	cfg, err := engine.ApplyLicense(configPath, license)
	if err != nil {
		return "", err
	}
	return cfg.Summary(), nil
}

// StartTunnel connects the MASQUE tunnel and forwards packets to and from
// the given TUN file descriptor (from VpnService.Builder.establish()).
// transport is "h2" (HTTP/2 over TCP) or "h3" (HTTP/3 over QUIC/UDP);
// ipVersion is 4 or 6 and selects the endpoint address family. It takes
// ownership of the fd: the fd is closed by StopTunnel, or if starting
// fails. Returns after the first connection is established.
func StartTunnel(configPath string, tunFd int32, transport string, ipVersion int32) error {
	mu.Lock()
	if tunnel != nil {
		mu.Unlock()
		return errors.New("tunnel already running")
	}
	mu.Unlock()

	cfg, err := engine.LoadConfig(configPath)
	if err != nil {
		return err
	}
	t, err := engine.StartTunnel(cfg, int(tunFd), engine.Options{
		Transport: transport,
		IPVersion: int(ipVersion),
	}, logf)
	if err != nil {
		return err
	}
	mu.Lock()
	tunnel = t
	mu.Unlock()
	return nil
}

func StopTunnel() {
	mu.Lock()
	t := tunnel
	tunnel = nil
	mu.Unlock()
	if t != nil {
		t.Stop()
		logf("tunnel stopped")
	}
}

func IsRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return tunnel != nil
}

func IsConnected() bool {
	mu.Lock()
	t := tunnel
	mu.Unlock()
	return t != nil && t.Connected()
}

// Stats returns tunnel counters as JSON.
func Stats() string {
	mu.Lock()
	t := tunnel
	mu.Unlock()
	if t == nil {
		return `{"connected":false,"tx_packets":0,"rx_packets":0,"tx_bytes":0,"rx_bytes":0,"dropped":0,"reconnects":0}`
	}
	return t.Stats()
}
