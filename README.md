# luci-app-modem-probe

OpenWrt / iStoreOS 软路由用的中兴光猫 LuCI 控制面板，通过 Telnet 直连光猫进行状态监控、配置管理、本地 DPI 抓包及内核模块测试。

> [!WARNING]
> **兼容性说明**
>
> - 仅在**电信版中兴 ZXHN F7005TV3**（固件 `V4.3.0P1T1` / Linux `5.4.196` `aarch64`）上完成实机测试。
> - 其他型号电信光猫及移动/联通版均未实机验证，修改配置前请先在面板创建**配置快照**。

---

## 连接光猫需要准备什么

本面板不走网页超密登录，而是通过 **Telnet** 直接连接光猫，使用前需要满足以下条件：

| 需要准备 | 说明 / 常见值 |
| :--- | :--- |
| **1. 光猫开启 Telnet（23 端口）** | 中兴光猫默认关闭 Telnet，需先通过超密或社区开 Telnet 工具（如 `zteOnu`、`zte_factroymode`）开启。<br>连上面板后可在 **LAN 与安全** 里点击 **一键固化永久 Telnet** 写入闪存，避免重启光猫后失效。 |
| **2. 光猫 IP 与 Telnet 账号密码** | - **光猫管理 IP**：一般为 `192.168.1.1`<br>- **Telnet 端口**：一般为 `23`<br>- **Telnet 用户名**：一般为 `root`<br>- **Telnet 密码**：固化常见 `Zte521`，临时开启按工具提示密码 |
| **3. 软路由打通光猫网段** | 软路由接光猫的物理口需配一个同网段静态 IP（如 `192.168.1.254/24`，网关留空，防火墙归入 `wan` 区域），保证路由表可达光猫 IP。 |
| **4. 放行 TCP 9900（仅 DPI 需要）** | 如需使用 DPI 流量观测，需在软路由防火墙允许光猫 IP 访问路由器 TCP `9900` 端口；不用 DPI 可跳过。<br>**单线复用（含 IPTV VLAN）注意**：若同一物理口同时承载上网与 IPTV VLAN 子接口（如 `eth1` + `eth1.85`），光猫发往 `9900` 的 TCP 帧可能同时带 VLAN 标签副本进入 IPTV 区域被 REJECT/RST 导致无数据。请在「连接设置」点击一键放行，或手动在 `wan` 与 IPTV 防火墙区域同时放行 `光猫 IP → 软路由 IP:9900/TCP`。 |

---

## 安装与连接

前往 [Releases](../../releases) 按软路由架构下载安装包（`x86_64` 或 `arm64`）：

- **`.run`（推荐）**：iStoreOS 可直接在商店「手动安装」拖入；SSH 安装：

  ```sh
  sh /tmp/luci-app-modem-probe_1.2.0_x86_64.run
  # 卸载：sh /tmp/luci-app-modem-probe_1.2.0_x86_64.run --uninstall
  ```

- **`.apk`（OpenWrt 25.12+ / apk 版系统）**：`apk add --allow-untrusted /tmp/luci-app-modem-probe_1.2.0_x86_64.apk`
- **`.ipk`（传统 opkg 系统）**：`opkg install /tmp/luci-app-modem-probe_1.2.0_x86_64.ipk`

装完刷新浏览器，打开 **服务 → 光猫控制面板 → 连接设置**，填入光猫 IP、Telnet 端口和账号密码保存连接即可（回连监听地址可留空，由软路由自动探测；配置保存在 `/etc/modem-probe/config.json`，权限 `0600`）。

### 单线复用（IPTV VLAN）防火墙放行示例

若软路由与光猫之间使用单线复用（例如 `eth1` 走 untagged PPPoE/管理，`eth1.85` 走 IPTV 且归属独立防火墙区域 `Iptv`），面板会在「连接设置」自动检测同物理口 VLAN 子接口并提供一键放行按钮；也可以手动在 OpenWrt 上执行：

```sh
uci set firewall.mp_ingest_wan=rule
uci set firewall.mp_ingest_wan.name='Allow-Modem-Probe-9900 (wan)'
uci set firewall.mp_ingest_wan.src='wan'
uci set firewall.mp_ingest_wan.src_ip='192.168.1.1'
uci set firewall.mp_ingest_wan.dest_ip='192.168.1.254'
uci set firewall.mp_ingest_wan.proto='tcp'
uci set firewall.mp_ingest_wan.dest_port='9900'
uci set firewall.mp_ingest_wan.target='ACCEPT'

uci set firewall.mp_ingest_iptv=rule
uci set firewall.mp_ingest_iptv.name='Allow-Modem-Probe-9900 (Iptv)'
uci set firewall.mp_ingest_iptv.src='Iptv'
uci set firewall.mp_ingest_iptv.src_ip='192.168.1.1'
uci set firewall.mp_ingest_iptv.dest_ip='192.168.1.254'
uci set firewall.mp_ingest_iptv.proto='tcp'
uci set firewall.mp_ingest_iptv.dest_port='9900'
uci set firewall.mp_ingest_iptv.target='ACCEPT'

uci commit firewall
/etc/init.d/firewall reload
```

---

## 主要功能

- **多光猫管理（双宽带 / 多 WAN）**：在「连接设置」添加多台光猫后，总览页会自动并排显示所有光猫的在线状态、PON、光功率和温度，顶部栏支持一键切换当前操作的光猫；若多台光猫管理 IP 相同（如均为 `192.168.1.1`），支持按光猫指定出口网卡（`SO_BINDTODEVICE`，如 `eth1` / `eth2`）独立连接。
- **状态与插件管理**：查看光功率、温度、CPU / 内存；扫描并停用光猫内置运营商插件（电信 SAF 架构支持临时杀进程与禁用自启，支持一键还原）。
- **配置管理与快照**：基于 `sendcmd 1 DB` 修改 WAN、桥接、VLAN、TR069、LOID 等，支持快照备份与回滚；平时运行默认不写光猫闪存。
- **网页 Telnet 终端**：内置 WebSocket 转 Telnet 代理，直接在浏览器敲光猫命令。
- **本地 DPI 流量观测**：复用光猫自带的 `m01-b01.ko` 探针并剥离云端上报，仅推回软路由本地，支持在桥接模式下解包 PPPoE 帧抓取 HTTP / HTTPS / DNS / QUIC 记录。
- **单设备 DNS 测试沙盒**：通过独立 `nftables` 表（`inet modem_probe`）仅接管局域网内指定的一台设备，测试网桥层 `dnscheat` 与本地跳转落地页（支持自定义图片和倒计时自动还原），不影响其他设备。
- **内核实验面板**：支持查看与下发 `hredirect`、`pktpolicy`（410+ 款 AppID / 端口策略，支持从光猫 `m01_sig.bin` 实时解密更新）、`urlRedir`、`ebtables dnshijack`，以及带管理网段白名单保护的安全猫 `safecat`/`safecatv6` IP 封禁实验。
- **宿主机安全体检与探针隔离**：只读扫描光猫监听端口暴露面、外联连接、SAF 外独立预置探针（`msec_probe` / 安全猫）及内核 `safecat` 集合，支持纯内存应急停用并在软路由侧一键开启 `nftables` 出网隔离。
- **DPI 特征库在线导出与硬件巡检**：从当前接入光猫实时解密 `m01_sig.bin`，一键导出为 **OpenGFW (`rules.yaml`)**、**iStoreOS OAF (`feature.cfg`)**、**AdGuardHome** 或纯域名清单；并支持只读查看 `/proc/capability` 硬件档案与 `/proc/mtd` 分区表。

---

## 桥接模式 vs 路由模式支持情况

| 功能 | 桥接模式（软路由拨号） | 路由模式（光猫拨号） |
| :--- | :---: | :---: |
| 硬件状态 / 插件管理 / DB 配置 / 网页终端 | 可用 | 可用 |
| 宿主机安全体检 / 软路由隔离 / DPI 规则导出 | 可用 | 可用 |
| 本地 DPI 流量抓取（支持 PPPoE 解包） | 可用 | 可用 |
| `dnscheat` 网桥 DNS 验证 & 单设备沙盒 | 可用 | 可用 |
| `hredirect` / `pktpolicy` / `urlRedir` / `safecat` | 仅可读写或仅限非桥接三层流量 | 可实际拦截 |
| `ebtables dnshijack` | 仅限非 PPPoE 帧 | 可触发 |

---

## 本地编译打包

无需 cgo，装好 Go 和 Python 3 即可交叉编译打包（原生 `.apk` 需要 `apk-tools 3.x`）：

```powershell
$env:CGO_ENABLED="0"; $env:GOOS="linux"
$env:GOARCH="amd64"; go build -ldflags="-s -w" -o dist/modem-probe .
$env:GOARCH="arm64"; go build -ldflags="-s -w" -o dist/modem-probe-arm64 .
$env:GOARCH="arm64"; go build -ldflags="-s -w" -o dist/dnscheat-ctl-arm64 ./cmd/dnscheat-ctl
$env:GOARCH="arm"; $env:GOARM="7"; go build -ldflags="-s -w" -o dist/dnscheat-ctl-arm ./cmd/dnscheat-ctl
python build_ipk.py
```

仅限本地测试与个人折腾使用。修改光猫配置前请先备份快照，跨型号适配或误操作导致的异常请自行通过快照或复位孔恢复。
