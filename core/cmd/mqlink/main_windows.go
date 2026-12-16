//go:build windows

// MQlink for Windows: Cloudflare WARP MASQUE client with in-app
// registration. Needs administrator rights for the Wintun adapter and
// routes; it re-launches itself elevated when needed.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/uty/mqlink/core/internal/engine"
)

//go:embed assets/icon.ico
var iconICO []byte

type settings struct {
	Transport  string `json:"transport"` // h2 | h3
	IPVersion  int    `json:"ip_version"`
	Mode       string `json:"mode"` // tun | socks
	Exclusions string `json:"exclusions"`
}

type app struct {
	mw          *walk.MainWindow
	statusLabel *walk.Label
	accountLbl  *walk.Label
	statsLabel  *walk.Label
	logEdit     *walk.TextEdit
	connectBtn  *walk.PushButton
	registerBtn *walk.PushButton
	h2Radio     *walk.RadioButton
	h3Radio     *walk.RadioButton
	v4Radio     *walk.RadioButton
	v6Radio     *walk.RadioButton
	tunRadio    *walk.RadioButton
	socksRadio  *walk.RadioButton
	excludeEdit *walk.TextEdit
	ni          *walk.NotifyIcon

	dataDir    string
	configPath string
	set        settings

	mu      sync.Mutex
	tunnel  *engine.Tunnel
	network *networkSetup
	socks   *engine.SocksServer
	busy    bool
	quiting bool
}

func main() {
	if !isElevated() {
		if err := relaunchElevated(); err != nil {
			walk.MsgBox(nil, "MQlink", "需要管理员权限创建虚拟网卡："+err.Error(), walk.MsgBoxIconError)
		}
		return
	}
	a := &app{set: settings{Transport: "h2", IPVersion: 4, Mode: "tun"}}
	appData, err := os.UserConfigDir()
	if err != nil {
		appData = os.TempDir()
	}
	a.dataDir = filepath.Join(appData, "MQlink")
	_ = os.MkdirAll(a.dataDir, 0o700)
	a.configPath = filepath.Join(a.dataDir, "config.json")
	a.loadSettings()

	icon := a.loadIcon()
	err = MainWindow{
		AssignTo: &a.mw,
		Title:    "MQlink",
		Icon:     icon,
		MinSize:  Size{Width: 520, Height: 680},
		Size:     Size{Width: 520, Height: 680},
		Layout:   VBox{},
		Children: []Widget{
			Label{AssignTo: &a.statusLabel, Text: "未连接"},
			Label{AssignTo: &a.accountLbl, Text: "尚未注册"},
			Composite{
				Layout: HBox{},
				Children: []Widget{
					Label{Text: "协议"},
					RadioButton{AssignTo: &a.h2Radio, Text: "HTTP/2 (TCP)", OnClicked: func() { a.setTransport("h2") }},
					RadioButton{AssignTo: &a.h3Radio, Text: "HTTP/3 (QUIC)", OnClicked: func() { a.setTransport("h3") }},
				},
			},
			Composite{
				Layout: HBox{},
				Children: []Widget{
					Label{Text: "端点"},
					RadioButton{AssignTo: &a.v4Radio, Text: "IPv4", OnClicked: func() { a.setIPVersion(4) }},
					RadioButton{AssignTo: &a.v6Radio, Text: "IPv6", OnClicked: func() { a.setIPVersion(6) }},
				},
			},
			Composite{
				Layout: HBox{},
				Children: []Widget{
					Label{Text: "模式"},
					RadioButton{AssignTo: &a.tunRadio, Text: "全局 TUN", OnClicked: func() { a.setMode("tun") }},
					RadioButton{AssignTo: &a.socksRadio, Text: "SOCKS5 代理 (127.0.0.1:1080)", OnClicked: func() { a.setMode("socks") }},
				},
			},
			Label{Text: "排除直连（每行一个网段或域名，如 192.168.0.0/16、example.com）"},
			TextEdit{AssignTo: &a.excludeEdit, VScroll: true, MinSize: Size{Height: 70}},
			Composite{
				Layout: HBox{},
				Children: []Widget{
					PushButton{AssignTo: &a.registerBtn, Text: "直接注册", OnClicked: a.onRegister},
					PushButton{AssignTo: &a.connectBtn, Text: "连接", OnClicked: a.onConnectToggle},
				},
			},
			Label{AssignTo: &a.statsLabel, Text: ""},
			TextEdit{AssignTo: &a.logEdit, ReadOnly: true, VScroll: true},
		},
	}.Create()
	if err != nil {
		walk.MsgBox(nil, "MQlink", err.Error(), walk.MsgBoxIconError)
		return
	}

	a.h2Radio.SetChecked(a.set.Transport != "h3")
	a.h3Radio.SetChecked(a.set.Transport == "h3")
	a.v4Radio.SetChecked(a.set.IPVersion != 6)
	a.v6Radio.SetChecked(a.set.IPVersion == 6)
	a.tunRadio.SetChecked(a.set.Mode != "socks")
	a.socksRadio.SetChecked(a.set.Mode == "socks")
	_ = a.excludeEdit.SetText(strings.ReplaceAll(a.set.Exclusions, "\n", "\r\n"))
	a.refreshAccount()
	a.setupTray(icon)

	// Closing the window hides it to the tray; exit via tray menu.
	a.mw.Closing().Attach(func(canceled *bool, reason walk.CloseReason) {
		a.mu.Lock()
		quiting := a.quiting
		a.mu.Unlock()
		if !quiting {
			*canceled = true
			a.mw.Hide()
		}
	})

	go a.statsLoop()
	a.log("MQlink 已启动，配置目录 " + a.dataDir)
	a.mw.Run()
}

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

func relaunchElevated() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	cwd, _ := windows.UTF16PtrFromString(filepath.Dir(exe))
	return windows.ShellExecute(0, verb, file, nil, cwd, windows.SW_SHOWNORMAL)
}

func (a *app) loadIcon() *walk.Icon {
	path := filepath.Join(a.dataDir, "icon.ico")
	if err := os.WriteFile(path, iconICO, 0o644); err != nil {
		return nil
	}
	icon, err := walk.NewIconFromFile(path)
	if err != nil {
		return nil
	}
	return icon
}

func (a *app) setupTray(icon *walk.Icon) {
	ni, err := walk.NewNotifyIcon(a.mw)
	if err != nil {
		return
	}
	a.ni = ni
	if icon != nil {
		_ = ni.SetIcon(icon)
	}
	_ = ni.SetToolTip("MQlink")
	_ = ni.SetVisible(true)
	ni.MouseDown().Attach(func(x, y int, button walk.MouseButton) {
		if button == walk.LeftButton {
			a.mw.Show()
			a.mw.Activate()
		}
	})
	show := walk.NewAction()
	_ = show.SetText("显示窗口")
	show.Triggered().Attach(func() { a.mw.Show(); a.mw.Activate() })
	_ = ni.ContextMenu().Actions().Add(show)
	exit := walk.NewAction()
	_ = exit.SetText("退出")
	exit.Triggered().Attach(func() {
		a.mu.Lock()
		a.quiting = true
		a.mu.Unlock()
		go func() {
			a.disconnect()
			a.mw.Synchronize(func() {
				_ = ni.SetVisible(false)
				walk.App().Exit(0)
			})
		}()
	})
	_ = ni.ContextMenu().Actions().Add(exit)
}

func (a *app) loadSettings() {
	data, err := os.ReadFile(filepath.Join(a.dataDir, "settings.json"))
	if err == nil {
		_ = json.Unmarshal(data, &a.set)
	}
	if a.set.Transport != "h3" {
		a.set.Transport = "h2"
	}
	if a.set.IPVersion != 6 {
		a.set.IPVersion = 4
	}
	if a.set.Mode != "socks" {
		a.set.Mode = "tun"
	}
}

func (a *app) saveSettings() {
	data, _ := json.Marshal(a.set)
	_ = os.WriteFile(filepath.Join(a.dataDir, "settings.json"), data, 0o600)
}

func (a *app) setTransport(t string) {
	a.set.Transport = t
	a.saveSettings()
	a.log("协议切换为 " + strings.ToUpper(t) + "，重连后生效")
}

func (a *app) setMode(m string) {
	a.set.Mode = m
	a.saveSettings()
	if m == "socks" {
		a.log("模式切换为 SOCKS5 代理，重连后生效")
	} else {
		a.log("模式切换为全局 TUN，重连后生效")
	}
}

func (a *app) exclusions() *engine.Exclusions {
	text := strings.ReplaceAll(a.excludeEdit.Text(), "\r\n", "\n")
	a.set.Exclusions = text
	a.saveSettings()
	ex, bad := engine.ParseExclusions(text)
	for _, entry := range bad {
		a.log("排除条目无法识别，已忽略：" + entry)
	}
	return ex
}

func (a *app) setIPVersion(v int) {
	a.set.IPVersion = v
	a.saveSettings()
	a.log(fmt.Sprintf("端点切换为 IPv%d，重连后生效", v))
}

func (a *app) log(msg string) {
	line := time.Now().Format("15:04:05") + "  " + msg + "\r\n"
	if a.mw == nil {
		return
	}
	a.mw.Synchronize(func() {
		text := a.logEdit.Text() + line
		if len(text) > 60000 {
			text = text[len(text)-60000:]
		}
		_ = a.logEdit.SetText(text)
		a.logEdit.SetTextSelection(len(text), len(text))
	})
}

func (a *app) refreshAccount() {
	cfg, err := engine.LoadConfig(a.configPath)
	if err != nil {
		_ = a.accountLbl.SetText("尚未注册，点「直接注册」")
		return
	}
	acct := cfg.AccountType
	if acct == "" {
		acct = "free"
	}
	_ = a.accountLbl.SetText(fmt.Sprintf("账号 %s · 隧道 %s / %s", acct, cfg.IPv4, cfg.IPv6))
}

func (a *app) setBusy(busy bool) {
	a.mu.Lock()
	a.busy = busy
	a.mu.Unlock()
	a.mw.Synchronize(func() {
		a.registerBtn.SetEnabled(!busy)
		a.connectBtn.SetEnabled(!busy)
	})
}

func (a *app) onRegister() {
	a.mu.Lock()
	connected := a.tunnel != nil
	a.mu.Unlock()
	if connected {
		walk.MsgBox(a.mw, "MQlink", "先断开连接再重新注册", walk.MsgBoxIconInformation)
		return
	}
	if _, err := engine.LoadConfig(a.configPath); err == nil {
		if walk.MsgBox(a.mw, "MQlink", "已有账号，重新注册会覆盖当前账号，继续？",
			walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
			return
		}
	}
	a.setBusy(true)
	go func() {
		defer a.setBusy(false)
		host, _ := os.Hostname()
		a.log("正在注册匿名账号…")
		cfg, err := engine.Register(a.configPath, "PC", host)
		if err != nil {
			a.log("注册失败：" + err.Error())
			return
		}
		a.log("注册成功，隧道地址 " + cfg.IPv4 + " / " + cfg.IPv6)
		a.mw.Synchronize(a.refreshAccount)
	}()
}

func (a *app) onConnectToggle() {
	a.mu.Lock()
	connected := a.tunnel != nil
	a.mu.Unlock()
	if connected {
		a.setBusy(true)
		go func() {
			defer a.setBusy(false)
			a.disconnect()
		}()
		return
	}
	a.setBusy(true)
	go func() {
		defer a.setBusy(false)
		a.connect()
	}()
}

func (a *app) connect() {
	cfg, err := engine.LoadConfig(a.configPath)
	if err != nil {
		a.log("还没有账号，先点「直接注册」")
		return
	}
	opts := engine.Options{Transport: a.set.Transport, IPVersion: a.set.IPVersion}
	ex := a.exclusions()
	if a.set.Mode == "socks" {
		a.connectSocks(cfg, opts, ex)
		return
	}
	a.log(fmt.Sprintf("正在连接（全局 TUN，%s，IPv%d 端点）…", strings.ToUpper(opts.Transport), opts.IPVersion))
	dev, ns, err := setupAdapter(cfg, opts, a.dataDir, a.log)
	if err != nil {
		a.log("网卡/路由准备失败：" + err.Error())
		return
	}
	tunnel, err := engine.StartTunnelDevice(cfg, dev, opts, a.log)
	if err != nil {
		ns.teardown(a.log)
		a.log("连接失败：" + err.Error())
		return
	}
	ns.addExclusionRoutes(ex, a.log)
	ns.addSplitRoutes(cfg, a.log)
	a.mu.Lock()
	a.tunnel = tunnel
	a.network = ns
	a.mu.Unlock()
	a.mw.Synchronize(func() {
		_ = a.statusLabel.SetText("已连接")
		_ = a.connectBtn.SetText("断开")
		if a.ni != nil {
			_ = a.ni.SetToolTip("MQlink · 已连接")
		}
	})
	a.log("已连接，全部流量走 WARP")
}

func (a *app) disconnect() {
	a.mu.Lock()
	tunnel := a.tunnel
	ns := a.network
	socks := a.socks
	a.tunnel = nil
	a.network = nil
	a.socks = nil
	a.mu.Unlock()
	if socks != nil {
		_ = socks.Close()
	}
	if ns != nil {
		ns.teardown(a.log)
	}
	if tunnel != nil {
		tunnel.Stop()
		a.log("已断开")
	}
	if a.mw != nil {
		a.mw.Synchronize(func() {
			_ = a.statusLabel.SetText("未连接")
			_ = a.connectBtn.SetText("连接")
			_ = a.statsLabel.SetText("")
			if a.ni != nil {
				_ = a.ni.SetToolTip("MQlink")
			}
		})
	}
}

func (a *app) statsLoop() {
	for {
		time.Sleep(time.Second)
		a.mu.Lock()
		tunnel := a.tunnel
		a.mu.Unlock()
		if tunnel == nil || a.mw == nil {
			continue
		}
		var st map[string]any
		if err := json.Unmarshal([]byte(tunnel.Stats()), &st); err != nil {
			continue
		}
		text := fmt.Sprintf("↑ %s · ↓ %s · 重连 %v 次",
			humanBytes(st["tx_bytes"]), humanBytes(st["rx_bytes"]), st["reconnects"])
		a.mw.Synchronize(func() { _ = a.statsLabel.SetText(text) })
	}
}

func humanBytes(v any) string {
	f, _ := v.(float64)
	switch {
	case f >= 1<<30:
		return fmt.Sprintf("%.2f GB", f/(1<<30))
	case f >= 1<<20:
		return fmt.Sprintf("%.2f MB", f/(1<<20))
	case f >= 1<<10:
		return fmt.Sprintf("%.1f KB", f/(1<<10))
	default:
		return fmt.Sprintf("%.0f B", f)
	}
}

// connectSocks runs the tunnel over a userspace netstack and exposes
// it as a local SOCKS5 proxy; excluded destinations dial direct.
func (a *app) connectSocks(cfg *engine.Config, opts engine.Options, ex *engine.Exclusions) {
	a.log(fmt.Sprintf("正在连接（SOCKS5 模式，%s，IPv%d 端点）…", strings.ToUpper(opts.Transport), opts.IPVersion))
	localAddrs := []netip.Addr{netip.MustParseAddr(cfg.IPv4)}
	dnsServers := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	if cfg.IPv6 != "" {
		if addr, err := netip.ParseAddr(cfg.IPv6); err == nil {
			localAddrs = append(localAddrs, addr)
			dnsServers = append(dnsServers, netip.MustParseAddr("2606:4700:4700::1111"))
		}
	}
	dev, stack, err := netstack.CreateNetTUN(localAddrs, dnsServers, 1280)
	if err != nil {
		a.log("netstack 创建失败：" + err.Error())
		return
	}
	tunnel, err := engine.StartTunnelDevice(cfg, &tunDevice{dev: dev}, opts, a.log)
	if err != nil {
		a.log("连接失败：" + err.Error())
		return
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, _ := strconv.Atoi(portStr)
		if ex.MatchHost(host) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			addrs, lookupErr := stack.LookupHost(host)
			if lookupErr != nil || len(addrs) == 0 {
				return nil, fmt.Errorf("resolve %s: %v", host, lookupErr)
			}
			ip, err = netip.ParseAddr(addrs[0])
			if err != nil {
				return nil, err
			}
			if ex.MatchIP(ip) {
				var d net.Dialer
				return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), portStr))
			}
		}
		target := netip.AddrPortFrom(ip, uint16(port))
		if network == "udp" {
			return stack.DialUDPAddrPort(netip.AddrPort{}, target)
		}
		return stack.DialContextTCPAddrPort(ctx, target)
	}
	socks, err := engine.StartSocksServer("127.0.0.1:1080", dial, a.log)
	if err != nil {
		tunnel.Stop()
		a.log("SOCKS5 监听失败（1080 端口被占用？）：" + err.Error())
		return
	}
	a.mu.Lock()
	a.tunnel = tunnel
	a.socks = socks
	a.mu.Unlock()
	a.mw.Synchronize(func() {
		_ = a.statusLabel.SetText("已连接（SOCKS5 127.0.0.1:1080）")
		_ = a.connectBtn.SetText("断开")
		if a.ni != nil {
			_ = a.ni.SetToolTip("MQlink · SOCKS5 已连接")
		}
	})
	a.log("SOCKS5 代理已启动：127.0.0.1:1080，排除条目直连")
}
