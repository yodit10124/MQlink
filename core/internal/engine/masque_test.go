package engine

import (
	"bytes"
	"testing"
)

func TestVarintRoundTrip(t *testing.T) {
	for _, v := range []uint64{0, 1, 63, 64, 1280, 16383, 16384, 1 << 20, 1<<30 - 1, 1 << 30, 1<<62 - 1} {
		enc := appendVarint(nil, v)
		got, n := decodeVarint(enc)
		if got != v || n != len(enc) {
			t.Fatalf("varint %d: encoded %x decoded %d (n=%d)", v, enc, got, n)
		}
		// canonical length classes
		wantLen := 1
		switch {
		case v >= 1<<30:
			wantLen = 8
		case v >= 1<<14:
			wantLen = 4
		case v >= 1<<6:
			wantLen = 2
		}
		if len(enc) != wantLen {
			t.Fatalf("varint %d: len %d want %d", v, len(enc), wantLen)
		}
	}
}

func TestPrepareOutboundIPv4(t *testing.T) {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	pkt[8] = 64
	copy(pkt[12:16], []byte{172, 16, 0, 2})
	copy(pkt[16:20], []byte{1, 1, 1, 1})
	out, err := prepareOutbound(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if out[8] != 63 {
		t.Fatalf("ttl = %d want 63", out[8])
	}
	if pkt[8] != 64 {
		t.Fatal("input packet was modified")
	}
	// checksum must verify to zero over the header
	if ipv4Checksum(out[:20]) != 0 {
		t.Fatal("ipv4 header checksum does not verify")
	}
}

func TestPrepareOutboundRejects(t *testing.T) {
	if _, err := prepareOutbound([]byte{0x45}); err == nil {
		t.Fatal("short packet accepted")
	}
	pkt := make([]byte, 20)
	pkt[0] = 0x45
	pkt[8] = 1
	if _, err := prepareOutbound(pkt); err == nil {
		t.Fatal("ttl=1 packet accepted")
	}
	pkt6 := make([]byte, 40)
	pkt6[0] = 0x60
	pkt6[7] = 64
	out, err := prepareOutbound(pkt6)
	if err != nil {
		t.Fatal(err)
	}
	if out[7] != 63 {
		t.Fatalf("hop limit = %d want 63", out[7])
	}
}

func TestStripEndpointPort(t *testing.T) {
	cases := map[string]string{
		"162.159.198.2:0":      "162.159.198.2",
		"[2606:4700:103::2]:0": "2606:4700:103::2",
		"162.159.198.2":        "162.159.198.2",
		" 162.159.198.2:443 ":  "162.159.198.2",
	}
	for in, want := range cases {
		if got := stripEndpointPort(in); got != want {
			t.Fatalf("stripEndpointPort(%q) = %q want %q", in, got, want)
		}
	}
}

func TestCapsuleFraming(t *testing.T) {
	// DATAGRAM capsule: type 0, length varint, raw packet
	pkt := []byte{0x45, 0, 0, 28}
	frame := appendVarint(nil, 0)
	frame = appendVarint(frame, uint64(len(pkt)))
	frame = append(frame, pkt...)
	if !bytes.Equal(frame, []byte{0x00, 0x04, 0x45, 0, 0, 28}) {
		t.Fatalf("frame = %x", frame)
	}
}

func TestEndpointHostSelection(t *testing.T) {
	cfg := &Config{
		EndpointV4:   "162.159.198.2",
		EndpointV6:   "2606:4700:103::2",
		EndpointH2V4: "162.159.198.2",
		EndpointH2V6: "2606:4700:103::2",
	}
	cases := []struct {
		opts Options
		want string
	}{
		{Options{}, "162.159.198.2"},
		{Options{Transport: "h2", IPVersion: 4}, "162.159.198.2"},
		{Options{Transport: "h3", IPVersion: 4}, "162.159.198.2"},
		{Options{Transport: "h2", IPVersion: 6}, "2606:4700:103::2"},
		{Options{Transport: "h3", IPVersion: 6}, "2606:4700:103::2"},
	}
	for _, c := range cases {
		if got := EndpointHost(cfg, c.opts); got != c.want {
			t.Fatalf("EndpointHost(%+v) = %q want %q", c.opts, got, c.want)
		}
	}
	// empty config falls back to the anycast defaults
	if got := EndpointHost(&Config{}, Options{IPVersion: 6}); got != DefaultEndpointV6 {
		t.Fatalf("default v6 endpoint = %q", got)
	}
	if _, err := (Options{Transport: "h1"}).normalized(); err == nil {
		t.Fatal("bad transport accepted")
	}
	if _, err := (Options{IPVersion: 5}).normalized(); err == nil {
		t.Fatal("bad ip version accepted")
	}
}

func TestStripContextID(t *testing.T) {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	withCtx := append([]byte{0x00}, pkt...)
	if got := stripContextID(withCtx); !bytes.Equal(got, pkt) {
		t.Fatalf("stripContextID with context = %x", got)
	}
	if got := stripContextID(pkt); !bytes.Equal(got, pkt) {
		t.Fatalf("stripContextID raw packet = %x", got)
	}
	if got := stripContextID([]byte{0x02, 0x45}); got != nil {
		t.Fatalf("nonzero context accepted: %x", got)
	}
	if got := stripContextID(nil); got != nil {
		t.Fatalf("empty payload accepted: %x", got)
	}
}
