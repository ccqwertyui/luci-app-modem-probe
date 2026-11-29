# luci-app-modem-probe

OpenWrt / iStoreOS 软路由上的中兴光猫 LuCI 管理面板，通过 Telnet 直接管理光猫、监测本地流量并调试内核模块。

> [!WARNING]
> **兼容性说明**
> - 仅在**电信版中兴 ZXHN F7005TV3**（固件 `V4.3.0P1T1` / Linux `5.4.196` `aarch64`）上完成完整实机测试。
> - 其他型号电信光猫及移动/联通版均未实机验证，动手修改前请先创建**配置快照**。

---

## 功能

- **状态与插件管理**：查看光功率、温度、CPU / 内存；扫描并停用光猫运营商插件（电信 SAF 架构支持临时杀进程与禁用自启，支持一键还原）。
- **配置管理与快照**：基于 `sendcmd 1 DB` 修改 WAN、桥接、VLAN、TR069、LOID 等，支持快照备份与回滚；日常运行默认不写入光猫闪存。
- **网页 Telnet 终端**：内置 WebSocket 转 Telnet 代理，直接在浏览器操作光猫命令行。
- **本地 DPI 流量观测**：复用光猫自带的 `m01-b01.ko` 探针并移除云端上报，仅推送到本地软路由，支持在桥接模式下解包 PPPoE 帧抓取 HTTP / HTTPS / DNS / QUIC 记录。
- **单设备 DNS 测试沙盒**：通过独立 `nftables` 表（`inet modem_probe`）仅接管局域网指定单台设备，用于测试网桥层 `dnscheat` 与本地跳转落地页（支持自定义图片和倒计时自动还原），不影响其他设备。
- **内核实验面板**：支持 `hredirect`、`pktpolicy`（417 款 AppID / 端口策略，支持从光猫 `m01_sig.bin` 更新）、`urlRedir`、`ebtables dnshijack` 的参数查看与下发。

---

## 前置条件

1. **已开启光猫 Telnet（23 端口）**：中兴光猫默认关闭 Telnet，需先通过超密或社区工具开启临时/永久 Telnet（注：临时 Telnet 在光猫重启后会失效，需重新开启）。
2. **打通光猫管理网段**：软路由连接光猫的物理口需配置同网段静态 IP（如 `192.168.1.254/24`，网关留空，归入 `wan` 区域）。
3. **放行 DPI 回传端口（可选）**：如需使用 DPI 流量观测，请在防火墙允许光猫 IP 访问路由器 TCP `9900` 端口。

---

## 安装与配置

前往 [Releases](../../releases) 按软路由架构下载对应安装包（`x86_64` 或 `arm64`）：

- **`.run`（推荐）**：iStoreOS 可直接通过「手动安装」上传；SSH 安装命令：
  ```sh
  sh /tmp/luci-app-modem-probe_1.0.0_x86_64.run
  # 卸载：sh /tmp/luci-app-modem-probe_1.0.0_x86_64.run --uninstall
  ```
- **`.apk`（OpenWrt 25.12+ / apk 版系统）**：
  ```sh
  apk add --allow-untrusted /tmp/luci-app-modem-probe_1.0.0_x86_64.apk
  ```
- **`.ipk`（传统 opkg 系统）**：
  ```sh
  opkg install /tmp/luci-app-modem-probe_1.0.0_x86_64.ipk
  ```

安装完成后刷新浏览器，进入 **服务 → 光猫控制面板 → 连接设置**，填写光猫 IP、Telnet 账号密码及路由器管理口 IP，保存重连即可（配置保存在 `/etc/modem-probe/config.json`，权限 `0600`）。

---

## 桥接模式 vs 路由模式支持情况

光猫部分内核钩子依赖三层转发，不同拨号模式下的实际效果如下：

| 功能 | 桥接模式（软路由拨号） | 路由模式（光猫拨号） |
| :--- | :---: | :---: |
| 硬件状态 / 插件管理 / DB 配置 / 网页终端 | 可用 | 可用 |
| 本地 DPI 流量抓取（支持 PPPoE 解包） | 可用 | 可用 |
| `dnscheat` 网桥 DNS 验证 & 单设备沙盒 | 可用 | 可用 |
| `hredirect` / `pktpolicy` / `urlRedir` | 仅可读写配置 | 可实际拦截 |
| `ebtables dnshijack` | 仅限非 PPPoE 帧 | 可触发 |

---

## 本地编译打包

无需 cgo，安装 Go 和 Python 3 即可编译打包（原生 `.apk` 需要 `apk-tools 3.x`）：

```powershell
$env:CGO_ENABLED="0"; $env:GOOS="linux"
$env:GOARCH="amd64"; go build -ldflags="-s -w" -o dist/modem-probe .
$env:GOARCH="arm64"; go build -ldflags="-s -w" -o dist/modem-probe-arm64 .
$env:GOARCH="arm64"; go build -ldflags="-s -w" -o dist/dnscheat-ctl-arm64 ./cmd/dnscheat-ctl
$env:GOARCH="arm"; $env:GOARM="7"; go build -ldflags="-s -w" -o dist/dnscheat-ctl-arm ./cmd/dnscheat-ctl
python build_ipk.py
```

---

仅限本地测试与学习折腾使用。修改光猫配置前请先备份快照，跨型号适配或误操作导致的异常请自行通过快照或复位孔恢复。
