# MQlink

一个可以直接注册的 Cloudflare WARP MASQUE 协议客户端，支持安卓和
Windows：打开应用点「直接注册」就会自动向 Cloudflare 注册匿名账号、
登记 MASQUE 设备密钥，然后点「连接」即可走隧道。不需要导入任何配置，
也不需要先在电脑上注册。

## 使用（Windows）

1. 下载 `MQlink.exe`（x64；ARM64 设备用 `MQlink-arm64.exe`），双击运行，
   按提示允许管理员权限（创建 Wintun 虚拟网卡和路由需要）。
2. 点「直接注册」，再选协议（HTTP/2 / HTTP/3）、端点（IPv4 / IPv6）和模式，点「连接」。
   - 全局 TUN：全部流量走隧道。
   - SOCKS5 代理：不改系统路由，本机开 `127.0.0.1:1080` SOCKS5（含 UDP 转发），
     在浏览器/应用里填这个代理才走隧道。
3. 排除直连：界面文本框每行填一个网段（`192.168.0.0/16`）或域名
   （`example.com`，含子域名），这些目标不走隧道。TUN 模式下给它们加
   物理网关路由（域名在连接时解析）；SOCKS5 模式下直接拨号。
4. 关窗口会最小化到系统托盘，右键托盘图标可显示窗口或退出。
5. 配置保存在 `%AppData%\MQlink\config.json`，Wintun 驱动内嵌在 exe 里，
   首次连接时释放到同一目录。

## 使用（安卓）

1. 安装 `MQlink.apk`（Android 8.0 / API 26 以上，arm64 或 armv7）。
2. 打开应用，点「直接注册」，等日志显示注册成功。
3. 用「传输协议」按钮选 HTTP/2 (TCP) 或 HTTP/3 (QUIC)，用「端点」按钮选
   IPv4 或 IPv6 端点（选择会被记住；连接中切换在断开重连后生效）。
4. 点「连接」，按系统提示允许 VPN 权限。
5. 状态区会显示账号类型、隧道 IPv4/IPv6、当前选择和上下行流量；断线会自动重连。
6. 可选：在界面里填 WARP+ 密钥并点「绑定密钥」，重新连接后生效。
7. 点「重新注册」会生成一个全新的匿名账号覆盖当前账号（连接中不可用）。

账号配置（含私钥和 access token）只保存在应用私有目录的 `config.json`
（0600 权限），且关闭了系统备份。字段布局和 usque 的 `config.json` 兼容，
两边的配置可以互相替换使用。

## 协议实现

- 注册：`POST https://api.cloudflareclient.com/v0a4471/reg` 先以临时
  WireGuard 密钥创建匿名设备，再 `PATCH /reg/{id}` 登记 ECDSA P-256
  公钥并把隧道类型切换为 `masque`（`key_type: secp256r1`）。
- 隧道：MASQUE 的 CONNECT-IP（RFC 9484），传输协议和端点地址族都可
  手动切换（HTTP/2 或 HTTP/3 × IPv4 或 IPv6 端点）：
  - TLS 客户端证书为自签证书，私钥就是登记过的设备密钥；服务端证书
    按注册返回的端点公钥做 pinning 校验，SNI 为
    `consumer-masque.cloudflareclient.com`，端点为 anycast
    `162.159.198.2:443`（IPv4）或 `2606:4700:103::2:443`（IPv6）。
  - TLS 密钥交换组与官方客户端一致：PQ 混合组优先，其次 NIST 曲线
    （P-384/P-521/P-256），不提供纯 X25519——端点对纯 X25519 会重置连接。
  - HTTP/3（QUIC/UDP 443）：extended CONNECT，`:protocol:
    cf-connect-ip`、`:authority: cloudflareaccess.com`、`:path: /`；
    IP 包走 QUIC DATAGRAM 帧里的 HTTP datagram（context ID 0 + 原始
    IP 包）。
  - HTTP/2（TCP 443）：一条普通 CONNECT 流，`:authority:
    cloudflareaccess.com:443`，头 `cf-connect-proto: cf-connect-ip`、
    `pq-enabled: false`（没有 `:protocol/:scheme/:path`）；IP 包用
    DATAGRAM capsule（RFC 9297）承载：capsule 类型 0、QUIC varint
    长度、原始 IP 包。在 UDP 被封或不稳定的网络上选这个。
  - 服务端不发 ADDRESS_ASSIGN / ROUTE_ADVERTISEMENT，隧道地址直接用
    注册返回的地址，200 响应后即可发包。
- 安卓侧：界面是 Kotlin + Jetpack Compose / Material3（动态配色、
  分段按钮切换协议/端点）；`VpnService` 建 TUN（MTU 1280，IPv4/IPv6 双栈默认路由，
  DNS 1.1.1.1 / 2606:4700:4700::1111），把 TUN fd 交给 Go 核心转发；
  应用自身被排除在 VPN 之外，核心到端点的连接不会回环。首次连接自动
  重试 3 次，之后断线按 1s→30s 退避重连，TUN 在重连期间保持不掉。

## 结构

```
core/
  mqlinkcore/            gomobile 绑定的 API（Register/StartTunnel/…）
  internal/engine/     注册、MASQUE 拨号、capsule 编解码、TUN 转发与重连
  cmd/warptest/        桌面冒烟测试：注册新账号→连隧道→发 DNS 包验证回包
android/
  AndroidManifest.xml
  build.gradle              Compose / Material3 依赖与签名配置
  src/com/uty/warpmasque/   MainActivity.kt (Compose UI) / MQlinkVpnService / AppLog
  res/                      图标等资源
build.sh               gomobile 打核心 + Gradle 打 APK
settings.gradle / build.gradle / gradlew   Gradle 工程
```

## 构建

需要 Go、gomobile/gobind、JDK 17、Android SDK（platform 34、
build-tools 34.0.0、NDK 26）；Gradle 用自带 wrapper（8.9），首次构建会
下载 AGP / Kotlin / Compose 依赖：

```sh
go install golang.org/x/mobile/cmd/gomobile@latest
go install golang.org/x/mobile/cmd/gobind@latest
export JAVA_HOME=/path/to/jdk17
export ANDROID_HOME=/path/to/android-sdk
./build.sh        # 产物 warp-masque.apk
```

桌面验证核心（会真的注册一个匿名账号并连隧道发 DNS 包）：

```sh
cd core && go test ./... && go run ./cmd/warptest -register -transport h2 -ip-version 4
```

APK 用正式 release 钥匙签名：`signing/release.keystore` + 密码文件
`signing/keystore.properties`（都在 .gitignore 里，绝不提交）。没有这两个
文件时（比如刚克隆的仓库）build.sh 会生成 debug 钥匙兜底构建，但签名不同、
不能覆盖升级正式版。正式钥匙丢了就再也签不出能覆盖升级的包，务必备份。
登记 Android 开发者验证时上传的公开证书是 `signing/release-cert.pem`。

## 已知限制

- HTTP/3 需要网络放行 UDP 443；被封时切回 HTTP/2。HTTP/2 有队头
  阻塞，日常使用足够。
- 切换协议/端点在断开重连后生效，不会热切换正在跑的隧道。
- 没有分应用代理、没有开机自启；系统「始终开启 VPN」可以正常拉起服务。
- 非官方客户端，Cloudflare 随时可能调整注册 API 或端点行为。

## 许可证

[MIT](LICENSE)
