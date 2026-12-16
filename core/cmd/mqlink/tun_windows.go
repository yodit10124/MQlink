//go:build windows

package main

import (
	_ "embed"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/uty/mqlink/core/internal/engine"
)

//go:embed assets/wintun-amd64.dll
var wintunAMD64 []byte

//go:embed assets/wintun-arm64.dll
var wintunARM64 []byte

const adapterName = "MQlink"

// tunDevice adapts wireguard-go's batched TUN API to engine.PacketDevice.
type tunDevice struct {
	dev  tun.Device
	bufs [][]byte
}

func (d *tunDevice) ReadPacket(buf []byte) (int, error) {
	sizes := make([]int, 1)
	bufs := [][]byte{buf}
	_, err := d.dev.Read(bufs, sizes, 0)
	if err != nil {
		return 0, err
	}
	return sizes[0], nil
}

func (d *tunDevice) WritePacket(pkt []byte) (int, error) {
	_, err := d.dev.Write([][]byte{pkt}, 0)
	if err != nil {
		return 0, err
	}
	return len(pkt), nil
}

func (d *tunDevice) Close() error { return d.dev.Close() }

// ensureWintunDLL extracts the embedded Wintun driver next to the
// executable: wireguard-go loads it with
// LOAD_LIBRARY_SEARCH_APPLICATION_DIR|SYSTEM32, so SetDllDirectory and
// the config directory do not work. If the exe directory is not
// writable, fall back to preloading the DLL by full path from the
// config directory (an already-loaded module satisfies the by-name
// load).
func ensureWintunDLL(dir string) error {
	var dll []byte
	switch runtime.GOARCH {
	case "amd64":
		dll = wintunAMD64
	case "arm64":
		dll = wintunARM64
	default:
		return fmt.Errorf("unsupported architecture %s", runtime.GOARCH)
	}
	write := func(path string) error {
		if data, err := os.ReadFile(path); err == nil && len(data) == len(dll) {
			return nil
		}
		return os.WriteFile(path, dll, 0o644)
	}
	if exe, err := os.Executable(); err == nil {
		if err := write(filepath.Join(filepath.Dir(exe), "wintun.dll")); err == nil {
			return nil
		}
	}
	path := filepath.Join(dir, "wintun.dll")
	if err := write(path); err != nil {
		return fmt.Errorf("extract wintun.dll: %w", err)
	}
	if _, err := windows.LoadLibrary(path); err != nil {
		return fmt.Errorf("load wintun.dll: %w", err)
	}
	return nil
}

func runHidden(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// defaultRoute returns the current default gateway and interface index
// for the given address family (4 or 6), before our split routes exist.
func defaultRoute(family int) (gateway string, ifIndex string, err error) {
	prefix := "0.0.0.0/0"
	if family == 6 {
		prefix = "::/0"
	}
	script := fmt.Sprintf(
		"$r = Get-NetRoute -DestinationPrefix '%s' | Where-Object { $_.NextHop -ne '0.0.0.0' -and $_.NextHop -ne '::' } | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1; if ($r) { \"$($r.NextHop) $($r.InterfaceIndex)\" }",
		prefix)
	out, err := runHidden("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	if err != nil {
		return "", "", err
	}
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) != 2 {
		return "", "", fmt.Errorf("no IPv%d default route found", family)
	}
	return fields[0], fields[1], nil
}

// networkSetup holds everything needed to undo the routing changes.
type networkSetup struct {
	endpoint     string
	endpointIsV6 bool
	gateway4     string
	ifIndex4     string
	gateway6     string
	ifIndex6     string
	addedRoutes  [][]string // netsh args for each added route, for deletion
}

func (n *networkSetup) addRoute(logf func(string), args ...string) {
	if _, err := runHidden("netsh", args...); err != nil {
		logf("route warning: " + err.Error())
		return
	}
	n.addedRoutes = append(n.addedRoutes, args)
}

func (n *networkSetup) teardown(logf func(string)) {
	for _, args := range n.addedRoutes {
		// args look like: interface ipv4 add route ... -> delete route
		del := make([]string, len(args))
		copy(del, args)
		for i, a := range del {
			if a == "add" {
				del[i] = "delete"
			}
		}
		if _, err := runHidden("netsh", del...); err != nil {
			logf("route cleanup warning: " + err.Error())
		}
	}
	n.addedRoutes = nil
}

// setupAdapter creates the Wintun adapter, assigns tunnel addresses and
// DNS, and pins a host route to the MASQUE endpoint via the physical
// gateway so the tunnel connection itself bypasses the tunnel. Split
// default routes are added separately after the tunnel is up.
func setupAdapter(cfg *engine.Config, opts engine.Options, dataDir string, logf func(string)) (*tunDevice, *networkSetup, error) {
	if err := ensureWintunDLL(dataDir); err != nil {
		return nil, nil, err
	}
	endpoint := engine.EndpointHost(cfg, opts)
	endpointIsV6 := strings.Contains(endpoint, ":")
	family := 4
	if endpointIsV6 {
		family = 6
	}
	gateway, ifIndex, err := defaultRoute(family)
	if err != nil {
		return nil, nil, err
	}
	logf(fmt.Sprintf("physical gateway %s (interface %s), endpoint %s", gateway, ifIndex, endpoint))

	dev, err := tun.CreateTUN(adapterName, 1280)
	if err != nil {
		return nil, nil, fmt.Errorf("create Wintun adapter (run as administrator?): %w", err)
	}
	td := &tunDevice{dev: dev}
	ns := &networkSetup{endpoint: endpoint, endpointIsV6: endpointIsV6}
	if family == 4 {
		ns.gateway4, ns.ifIndex4 = gateway, ifIndex
		if gw, idx, err := defaultRoute(6); err == nil {
			ns.gateway6, ns.ifIndex6 = gw, idx
		}
	} else {
		ns.gateway6, ns.ifIndex6 = gateway, ifIndex
		if gw, idx, err := defaultRoute(4); err == nil {
			ns.gateway4, ns.ifIndex4 = gw, idx
		}
	}
	fail := func(err error) (*tunDevice, *networkSetup, error) {
		ns.teardown(logf)
		_ = td.Close()
		return nil, nil, err
	}

	// Tunnel IPv4 address + DNS.
	if _, err := runHidden("netsh", "interface", "ipv4", "set", "address",
		"name="+adapterName, "static", cfg.IPv4, "255.255.255.255"); err != nil {
		return fail(err)
	}
	_, _ = runHidden("netsh", "interface", "ipv4", "set", "dnsservers",
		"name="+adapterName, "static", "1.1.1.1", "primary", "validate=no")
	// Tunnel IPv6 address + DNS (best effort).
	if cfg.IPv6 != "" {
		if _, err := runHidden("netsh", "interface", "ipv6", "set", "address",
			"interface="+adapterName, "address="+cfg.IPv6+"/128"); err != nil {
			logf("ipv6 address warning: " + err.Error())
		}
		_, _ = runHidden("netsh", "interface", "ipv6", "set", "dnsservers",
			"interface="+adapterName, "static", "2606:4700:4700::1111", "primary", "validate=no")
	}

	// Endpoint bypass host route via the physical gateway.
	if endpointIsV6 {
		ns.addRoute(logf, "interface", "ipv6", "add", "route",
			"prefix="+endpoint+"/128", "interface="+ifIndex, "nexthop="+gateway, "metric=1", "store=active")
	} else {
		ns.addRoute(logf, "interface", "ipv4", "add", "route",
			"prefix="+endpoint+"/32", "interface="+ifIndex, "nexthop="+gateway, "metric=1", "store=active")
	}
	return td, ns, nil
}

// addSplitRoutes routes all traffic into the tunnel via two /1 routes,
// which win over the physical default route without replacing it.
func (n *networkSetup) addSplitRoutes(cfg *engine.Config, logf func(string)) {
	n.addRoute(logf, "interface", "ipv4", "add", "route",
		"prefix=0.0.0.0/1", "interface="+adapterName, "nexthop="+cfg.IPv4, "metric=5", "store=active")
	n.addRoute(logf, "interface", "ipv4", "add", "route",
		"prefix=128.0.0.0/1", "interface="+adapterName, "nexthop="+cfg.IPv4, "metric=5", "store=active")
	if cfg.IPv6 != "" && net.ParseIP(cfg.IPv6) != nil {
		n.addRoute(logf, "interface", "ipv6", "add", "route",
			"prefix=::/1", "interface="+adapterName, "nexthop="+cfg.IPv6, "metric=5", "store=active")
		n.addRoute(logf, "interface", "ipv6", "add", "route",
			"prefix=8000::/1", "interface="+adapterName, "nexthop="+cfg.IPv6, "metric=5", "store=active")
	}
}

// addExclusionRoutes pins excluded subnets and resolved domain
// addresses to the physical gateway so they bypass the tunnel. The
// routes are more specific than the /1 split routes, so they win.
func (n *networkSetup) addExclusionRoutes(ex *engine.Exclusions, logf func(string)) {
	if ex.Empty() {
		return
	}
	add := func(prefix string, is6 bool) {
		if is6 {
			if n.gateway6 == "" {
				logf("排除 " + prefix + " 跳过：没有 IPv6 物理网关")
				return
			}
			n.addRoute(logf, "interface", "ipv6", "add", "route",
				"prefix="+prefix, "interface="+n.ifIndex6, "nexthop="+n.gateway6, "metric=1", "store=active")
		} else {
			if n.gateway4 == "" {
				logf("排除 " + prefix + " 跳过：没有 IPv4 物理网关")
				return
			}
			n.addRoute(logf, "interface", "ipv4", "add", "route",
				"prefix="+prefix, "interface="+n.ifIndex4, "nexthop="+n.gateway4, "metric=1", "store=active")
		}
	}
	for _, prefix := range ex.Prefixes() {
		add(prefix.String(), prefix.Addr().Is6())
		logf("排除网段直连：" + prefix.String())
	}
	for _, domain := range ex.Domains() {
		ips, err := net.LookupIP(domain)
		if err != nil {
			logf("排除域名 " + domain + " 解析失败：" + err.Error())
			continue
		}
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil {
				add(ip4.String()+"/32", false)
			} else {
				add(ip.String()+"/128", true)
			}
		}
		logf("排除域名直连：" + domain)
	}
}
