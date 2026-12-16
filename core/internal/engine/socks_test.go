package engine

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestParseAndMatchExclusions(t *testing.T) {
	ex, bad := ParseExclusions("192.168.0.0/16\n10.0.0.1\n# comment\n*.example.com\n2001:db8::/32\nnonsense\n")
	if len(bad) != 1 || bad[0] != "nonsense" {
		t.Fatalf("bad = %v", bad)
	}
	for host, want := range map[string]bool{
		"192.168.1.5":     true,
		"192.169.1.5":     false,
		"10.0.0.1":        true,
		"example.com":     true,
		"www.example.com": true,
		"badexample.com":  false,
		"2001:db8::1":     true,
		"2001:db9::1":     false,
	} {
		if got := ex.MatchHost(host); got != want {
			t.Errorf("MatchHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestSocksConnect(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	var dialer net.Dialer
	srv, err := StartSocksServer("127.0.0.1:0", func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, addr)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	conn, err := net.DialTimeout("tcp", srv.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if _, err := io.ReadFull(conn, buf[:2]); err != nil || buf[1] != 0 {
		t.Fatalf("auth reply %v %v", buf[:2], err)
	}
	port := echo.Addr().(*net.TCPAddr).Port
	req := []byte{5, 1, 0, 3, 9}
	req = append(req, "localhost"...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, buf[:10]); err != nil || buf[1] != 0 {
		t.Fatalf("connect reply %v %v", buf[:10], err)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, buf[:4]); err != nil || string(buf[:4]) != "ping" {
		t.Fatalf("echo %q %v", buf[:4], err)
	}
}
