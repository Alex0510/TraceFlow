# No-CA Proxy 模式（免 CA 代理 / MitmCat 引擎集成）

本文档说明 Trace 新增的第四种抓包模式 **No-CA Proxy**（`CaptureMode.noCAProxy`）：
原理、构建、使用、限制与未验证风险。Go 引擎源码在 `ThirdParty/MitmCatGo/`
（AGPL-3.0），Swift 集成代码在 `TraceVPN/Providers/NoCAEngineController.swift` 与
`NoCACaptureBridge.swift`。

## 原理

### 为什么不需要装 CA

常规 MITM（如 Trace 现有的 NIOSSL 代理）要在本机用自签根 CA 签发叶子证书，
客户端必须先安装并信任这张根 CA，否则 TLS 校验失败。

No-CA 模式利用的是 iOS 系统 TLS 栈的一个校验缺陷（CVE-2026-114015，
iOS 27.3.1 已修复）：服务端在握手时发送一条**畸形叶子证书 + 真实证书链**，
系统栈在校验链时错误地放行，于是代理可以用自己生成的密钥完成 TLS 终止，
客户端却认为自己在和真实服务器通信，全程不需要安装任何 CA。

要点：

- 叶子证书是畸形的（故意构造），其后的中间/根链是目标站点真实链的原样转发；
  只有能原样拼装并发送这条链的 TLS 实现才能触发该缺陷。
- 只对走**系统 TLS 栈**（URLSession / Network.framework / CFNetwork 等）的
  App 有效。自带 TLS 实现（OpenSSL、BoringSSL、Go crypto/tls 等）、做了证书
  绑定（pinning）的 App 不受影响，引擎会把这类连接按 CONNECT 透传，
  抓包列表里只会看到一条隧道记录、没有明文内容。

### 为什么嵌 Go 引擎，而不是改 NIOSSL

Trace 现有 MITM 基于 SwiftNIO 的 NIOSSL（OpenSSL/BoringSSL 系）。这类库在
加载证书时就会解析并拒绝畸形叶子（实测 OpenSSL 拒绝解析），无法把畸形叶
原样发上线路；要绕过就得 fork 并大改 TLS 栈，维护成本不可接受。

MitmCat 的 Go 引擎用 Go `crypto/tls`，可以原样发送任意 raw 证书链，
正好满足触发条件。因此集成方式是把 Go 引擎以 `c-archive` 静态库
（`libmitmcat_go.a`）编进 TraceVPN 扩展进程，Swift 侧通过 C API 控制它：

```c
int32_t mitmcat_start_with_config(int32_t port, const char *configJSON);
void    mitmcat_stop(void);
char   *mitmcat_captures_since_json(int64_t afterID);
void    mitmcat_clear_captures(void);
void    mitmcat_free_string(char *pointer);
```

声明见 `TraceVPN/TraceVPN-Bridging-Header.h`；Swift 侧实际用
`@_silgen_name` 绑定（`NoCAEngineController.swift`），且整体用
`#if TRACE_NO_CA_ENGINE` 包裹：只有 Xcode 的 TraceVPN target 定义该宏并链接
Go 静态库；SwiftPM / LogicTests 构建走同接口 stub（`start` 抛错说明），
避免无 Go 库时链接失败。

### 流量形态

No-CA 模式是 proxy-only 形态，与 Proxy Only 模式的网络设置相同
（不做 packet 路由、不改 DNS），区别只是系统 HTTP/HTTPS 代理指向的端口：

| 模式 | 系统代理端口 | 监听者 |
| --- | --- | --- |
| Proxy Only / Full Tunnel | 8888 | Trace NIOSSL MITM 服务器 |
| No-CA Proxy | 11451 | MitmCat Go 引擎（127.0.0.1） |

引擎出站可直连，也可经一个上游代理（SOCKS5 / HTTP CONNECT）转发；
直连域名后缀列表内的主机绕过上游、由引擎直拨。

运行时切换模式或修改上游配置时，扩展在
`refreshCaptureConfiguration()` 的重配置流程里先启停/重启引擎、
再重配网络设置（`reconcileNoCAEngine`），避免系统代理指向已死的监听端口；
离开 No-CA 模式且 NIOSSL 服务器从未启动过（开机即 No-CA）时，会先补启它。
引擎启动失败会记入事件日志并回滚本次重配置，不会让扩展崩溃；
若失败发生在“已在 No-CA 模式内改上游重启”时，旧引擎已被停掉，
系统代理会指向无监听的 11451，直到下一次保存设置触发重试或重启 VPN。

### 抓包桥接通道的选择

引擎把抓到的请求/响应缓存在进程内，Swift 侧每 1 秒轮询
`mitmcat_captures_since_json(lastID)`，逐条映射为 `NetworkRequest` 后调用
`AppGroupStorage.shared.saveRequest(...)` 写入 App Group 数据库；
该方法内部已发 Darwin 通知（`com.trace.newRequest`），主 App UI 即读此库刷新。

选这条通道的理由：它与现有 NIOSSL MITM 的落库路径完全一致
（`TraceProxy/MITM/MITMProxyServer.swift` 同样是 `saveRequest`），
主 App 侧零改动，列表/详情/导出等既有功能直接可用；不需要新增 IPC 协议、
文件格式或通知名。代价是最多约 1 秒的显示延迟，以及 body 只能存引擎给的
预览（上限 16 KB，超出部分以截断形式记录总大小；二进制 body 以
`[binary N bytes] base64:...` 文本形式存入）。

映射约定（`NoCACaptureBridge.swift`）：

- URL 由 `scheme://host+path` 拼装（path 已含 query）；CONNECT 透传时
  path 形如 `:443`，拼为 `https://host:443/` 表示隧道目标。
- 无法映射到 `HTTPMethod` 的方法用 `.get` + `requestMethodRaw` 保留原 token。
- `status == 0` 映射为 `nil`；`duration = durationMs / 1000`；
  协议版本记 `.http11`；`capturePath = .proxy`。
- 来源标注在 `initiatorDisplayName = "No-CA (MitmCat)"` 与一条
  `executionLog`；引擎 `error` 非空时写入 `executionErrors`。
- 时间按 RFC3339Nano 解析（`ISO8601DateFormatter` 带小数秒，失败逐级回退）。

## 构建

前置条件：

- Xcode 26.2+（工程 `CreatedOnToolsVersion = 26.2`）。
- Go 工具链在 PATH 中（GUI Xcode 的 PATH 很精简，构建脚本会自动探测
  `/opt/homebrew/bin`、`/usr/local/bin`、`/usr/local/go/bin`）。
- 付费 Apple Developer 账号：NetworkExtension entitlement 需要付费账号的
  签名能力；免费账号无法真机运行 packet tunnel 扩展。
- 签名 / App Group / bundle ID 三者必须一致：主 App、TraceVPN 扩展、
  entitlements 里的 App Group（工程内为 `group.com.justin.trace`，
  见 `APP_GROUP_IDENTIFIER`）、以及 `TraceFeatures/VPN/VPNManager.swift`
  里的 `providerBundleIdentifier`。改 bundle ID 时按仓库 AGENTS.md 的要求
  同步改这几处。

步骤：

```bash
git submodule update --init --recursive   # 拉取 ThirdParty/MitmCatGo 等子模块
open Trace.xcodeproj
# 选择 Trace scheme、真机（arm64）或 Apple Silicon 模拟器，Build & Run
```

构建时 TraceVPN target 的第一个 build phase
「Build MitmCat Go Engine」会执行等价于：

```bash
GOOS=ios GOARCH=arm64 CGO_ENABLED=1 \
CC="<clang> -arch arm64 -isysroot <SDK> -miphoneos-version-min=<部署目标>" \
go build -trimpath -buildmode=c-archive \
  -o "${BUILT_PRODUCTS_DIR}/libmitmcat_go.a" .   # 在 ThirdParty/MitmCatGo 内
```

模拟器构建自动换 `iphonesimulator` SDK 与 `-mios-simulator-version-min`；
**x86_64 模拟器不支持**，脚本会直接报错（请用 arm64 设备/模拟器）。
该 phase 设了 `alwaysOutOfDate = 1`（Go 源码未逐个登记为 input，
靠 Go 自身缓存增量），每次构建都会跑一遍 `go build`。

工程改动由 `Tools/patch_pbxproj_no_ca.py` 生成（幂等，可重跑 `--check`
核查），内容包括：上述 script phase；TraceVPN Debug/Release 的
`SWIFT_OBJC_BRIDGING_HEADER`、`LIBRARY_SEARCH_PATHS += $(BUILT_PRODUCTS_DIR)`、
`OTHER_LDFLAGS += -lmitmcat_go`、`OTHER_SWIFT_FLAGS += -DTRACE_NO_CA_ENGINE`；
以及把 bridging header 加入 TraceVPN 同步组的 `membershipExceptions`
（避免 Xcode 又把它当普通 header build file 加入，bridging header 按路径引用）。

注意：TraceVPN target 的 `ENABLE_USER_SCRIPT_SANDBOXING` 被设为 `NO`。
工程级默认是 `YES`，但 Go 工具链、模块缓存与构建缓存都在脚本沙箱之外，
沙箱开启时 GUI 构建跑不了 `go`。这是有意的安全取舍，仅限 TraceVPN target。

SwiftPM 构建（`swift build` / LogicTests）不编 Go 引擎：
`Package.swift` 里 `TraceVPNKit` target 排除了 bridging header，
`NoCAEngineController` 走 stub，此模式下启动引擎会抛错并在日志中说明。

## 使用

1. 打开 Trace → VPN & Proxy Mode 设置，Mode 选择 **No-CA Proxy**
   （模式 Picker 已改为 menu 样式：四项 segmented 在 iPhone 上会截断标签）。
2. 按需填写：
   - **No-CA Upstream Proxy**（可选）：上游代理 URL，留空为直连出站。
     格式示例（均为占位符，替换成自己的）：
     - `socks5://user:pass@proxy.example.com:1080`
     - `socks5://proxy.example.com:1080`
     - `http://user:pass@proxy.example.com:8080`
     - `http://proxy.example.com:8080`
   - **Direct Domains**：直连域名后缀，如 `example.com`（自动小写、
     去掉前导 `*.`/`.` 并去重）；主机名以该后缀结尾的连接绕过上游直拨。
3. 回到主界面启动 VPN。无需安装/信任任何 CA。
4. 抓包结果出现在与其它模式相同的请求列表中，来源标注
   `No-CA (MitmCat)`；CONNECT 透传只显示隧道目标、无明文。

VPN 运行中修改模式或上游/直连配置会经 `updateCaptureConfig` 消息热更新：
进/出 No-CA 或上游配置变化时重启引擎并重配系统代理，无需手动重连
（与设置无关的保存不会重启引擎）。

引擎日志写在扩展容器的临时目录 `mitmcat-go.log`
（`NSTemporaryDirectory()/mitmcat-go.log`），启动失败时先看它和事件日志
`vpn_events.ndjson` 里的 `no_ca_engine` 记录。注意上游 URL 可能含账号密码，
日志与事件记录只记“是否配置了上游”，不记 URL 本身。

## 限制

- **iOS 版本**：依赖 CVE-2026-114015，**iOS 27.3.1 及以后失效**
  （届时 HTTPS 将无法解密；普通 HTTP 仍可抓）。这是临时能力，不是长期方案。
- **协议**：仅 HTTP/1.1。无 HTTP/2、无 QUIC/HTTP3、无 WebSocket 抓包、
  无重写/脚本/断点等 Trace 的拦截功能；ALPN 会被压到 http/1.1。
- **客户端范围**：仅系统 TLS 栈的 App；证书绑定、自带 TLS 栈
  （含很多跨平台 App）只能 CONNECT 透传。不走系统代理的流量抓不到
  （与 Proxy Only 模式相同，非全隧道）。
- **与其它 VPN 互斥**：iOS 同一时间只能有一个 packet tunnel 在跑，
  不能与 Surge / Loon / 其它 VPN 并存。要走节点时把节点填为上游代理
  （SOCKS5/HTTP），而不是再开一个代理 App。
- **body 上限**：预览 16 KB 截断（记录总大小）；二进制为 base64 文本形式。
  大文件下载/上传只能看到头部与前 16 KB。
- **扩展内存**：Go runtime 与引擎缓冲都计入 NetworkExtension 的内存限额
  （约 50 MB 量级，超限会被系统杀扩展）。高并发大流量下有被杀风险，
  引擎侧缓冲与连接数需保持克制。
- **许可证**：MitmCat 为 **AGPL-3.0**，Trace 本体为 MIT。把 Go 引擎静态
  链接进 TraceVPN 分发时，合并作品受 AGPL-3.0 约束（需提供对应源码等），
  不能再按纯 MIT 条款分发该构建。自用/内部分发不受影响；上架或公开分发
  前必须先处理许可证问题。
- **安全提示**：该模式本质是利用系统漏洞做中间人。仅在自己设备、
  自己流量上使用；抓包内容含明文凭证，注意 App Group 数据库的保管。

## Swift 未编译验证风险清单

本文档与 Swift 集成代码是在 **Linux 环境**（无 swift/Xcode 工具链）下
完成的静态改动，**未经过 iOS 编译与真机运行验证**。以下风险需在 Mac 上
首次构建时逐项确认：

1. `PacketTunnelProvider` 新增 `override init()` 初始化引擎/桥接：
   NEPacketTunnelProvider 的实例化路径（系统以 `init()` 创建扩展）与
   Swift 存储属性初始化顺序需编译确认。
2. `@_silgen_name` 绑定的 C 签名与 Go 侧导出是否完全一致
   （`port` 的整数宽度、`char*` 的可空性、`mitmcat_free_string` 参数）；
   若 Go 侧签名不同，链接期或运行期才会暴露。
3. `NoCACaptureBridge` 的映射字段与 Go 侧 captures JSON 的实际字段名/类型
   （如 `durationMs` 是否为浮点、`reqSize` 语义是 body 还是整包）；
   字段缺失时映射有默认值兜底，但语义偏差只能联调发现。
4. RFC3339Nano 纳秒时间戳在目标 iOS 版本上 `ISO8601DateFormatter`
   的解析行为（代码已有截断小数秒的回退，但精度会降到秒）。
5. pbxproj 改动未经 Xcode 打开验证：script phase 顺序、input/output 路径、
   `ENABLE_USER_SCRIPT_SANDBOXING = NO` 是否足够让 GUI 构建跑通 `go`、
   bridging header 的 membershipExceptions 是否被 Xcode 接受、
   模拟器 arm64 链接 c-archive 是否有符号/架构警告。
6. 构建脚本假设 `ThirdParty/MitmCatGo` 根目录即 package main 且
   `go build .` 可产出 c-archive；若 Go 侧入口在子目录，需改脚本的
   构建目标路径。
7. 运行时行为未经真机验证：模式热切换时系统代理重配的时序、
   引擎在扩展内存限额下的表现、`cancelTunnelWithError` 里同步 drain
   写库的耗时、以及 iOS 27.x 上缺陷触发的实际成功率。
8. 设置页 menu 样式 Picker 与新增 Section 的 UI 未经模拟器截图确认；
   上游 URL 未做格式校验，填错时靠引擎启动失败日志反馈。
