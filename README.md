# luci-app-modem-probe

写给 OpenWrt / iStoreOS 软路由用的**中国电信中兴光猫** LuCI 管理面板。

起因很简单：折腾电信中兴光猫时，查光衰、看温度、关内置监控插件、改桥接/VLAN 每次都要手动连 Telnet 敲 `sendcmd` 很麻烦；顺手又把光猫里原本自带的 `m01-b01.ko` 流量探针剥掉了云端上报改成纯本地抓包展示，干脆打包成一个单二进制的 LuCI 插件放出来。

> [!WARNING]
> **先看兼容性，别直接盲刷：**
> - 本项目**只在电信定制版中兴 `ZXHN F7005TV3`**（固件 `V4.3.0P1T1` / Linux `5.4.196` `aarch64`，搭配 x86_64 iStoreOS 软路由）上做过完整实机测试。
> - **其他型号的电信中兴光猫，以及移动、联通版中兴光猫均未实机验证**。不同运营商的固件差别挺大（电信多是 SAF 容器，移动多是 OSGi/AndLink），拿去用之前请先在面板里备份一份配置快照再自己测。
> - 遇到连不上、识别不全或者功能失效，欢迎直接提 [Issue](../../issues)，贴上**光猫型号、运营商版本、固件版本**和面板里的自检/报错日志，看到会尽量适配。

---

## 能做什么

面板做成了一个纯 Go 静态二进制 + LuCI2 前端页面，不依赖额外运行时，平时运行不写光猫闪存（除非你自己点“保存配置到闪存”或“禁用自启”）。

- **硬件与插件管理**：看光功率、温度、CPU/内存负载；盘点光猫里的运营商插件。电信 SAF 架构支持临时杀进程，也支持备份原启动脚本到 `/opt/upt/apps/info/initd_backup/` 后禁用自启（防重启复活，可一键还原）；对移动等非 SAF 架构做了自动探测，不支持禁用插件时会提示改用 TR069 封堵或桥接隔离。
- **常用网络配置**：基于 `sendcmd 1 DB` 的可视化管理，覆盖 WAN、桥接、VLAN、TR069 开关、LOID 等，改动前可以先拍个配置快照防改坏。
- **网页终端**：内置 WebSocket → Telnet 代理，直接在浏览器敲光猫命令，不依赖光猫自身的诊断插件。
- **本地 DPI 流量观测**：复用光猫自带的 `m01-b01.ko`（脚本已去云化，只往软路由本地推数据），支持桥接下剥离 PPPoE 帧抓取 HTTP / HTTPS / DNS / QUIC 记录。
- **单设备 DNS 测试沙盒 & 落地页**：通过独立的 `nftables` 表（`inet modem_probe`）只接管局域网里选中的某一台设备，用来测试光猫网桥层 `dnscheat` 劫持或本地反诈提示演示页，自带倒计时自动还原，不影响家里其他设备正常上网，也不依赖 PassWall / OpenClash。
- **内核实验项**：提供 `hredirect`（HTTP 302 跳转）、`pktpolicy`（按端口或 AppID 阻断，内置 417 款特征并支持从光猫本地 `m01_sig.bin` 实时解密更新，带分类搜索弹窗）、`urlRedir`、`ebtables dnshijack` 的下发与状态查看。

---

## 桥接模式 vs 路由模式实测边界

光猫内核里不少过滤钩子只挂在三层（L3 IPv4）路由转发路径上，所以**光猫改桥接、由软路由拨号**时，有些功能只能验证配置能不能写进去，不会真正拦住流量，提前说清楚免得白折腾：

| 功能 | 桥接模式（软路由拨号） | 路由模式（光猫拨号） | 备注 |
| :--- | :---: | :---: | :--- |
| 硬件状态 / 光衰 / 插件管理 | 可用 | 可用 | 电信 SAF 支持两档停用与恢复 |
| WAN / 桥接 / VLAN / TR069 / 快照 | 可用 | 可用 | 底层走 `sendcmd 1 DB` |
| 网页 Telnet 终端 | 可用 | 可用 | 零插件依赖 |
| 本地 DPI 流量抓取 | 可用 | 可用 | 支持解包 `0x8864` PPPoE 帧 |
| `dnscheat` 桥接 DNS 验证 & 单设备沙盒 | 可用 | 可用 | 挂在网桥层，穿透 PPPoE 生效 |
| `hredirect` (HTTP 302 跳转) | 仅可写配置 | 可触发 | 依赖光猫 L3 转发 |
| `pktpolicy` (417 款 AppID / 端口阻断) | 仅可写配置 | 可触发 | 依赖光猫 L3 转发 |
| `urlRedir` / `urlfilter` | 仅可读写开关 | 可触发 | 依赖光猫 L3 HTTP 转发 |
| `ebtables dnshijack` | 仅普通 IP 帧 | 可触发 | 内核不解封 PPPoE 帧 |

---

## 使用前提

1. **光猫已开 Telnet（23 端口）**：具体开启方式请按各自光猫型号自行处理。
2. **软路由能访问光猫管理口**：比如光猫 LAN 是 `192.168.1.1`，在软路由接光猫的网口配一个同网段静态接口（如 `192.168.1.254/24`），防火墙允许该区域访问软路由本机 TCP `9900` 端口（用于光猫回传探针数据；面板本身的管理接口只监听在 `127.0.0.1:9900`，走 LuCI 鉴权）。
3. **软路由系统**：OpenWrt 22.03+ / 23.05 / 24.10 / ImmortalWrt / iStoreOS（需要 `nftables` 和 LuCI2）。

---

## 安装

去 [Releases](../../releases) 按软路由 CPU 架构下载对应的包。

### 传统 `opkg` 环境（`.ipk`）

把包传到软路由 `/tmp/` 后安装：

```sh
# x86_64
opkg install /tmp/luci-app-modem-probe_1.0.0_x86_64.ipk

# arm64 (R4S / R5S / N1 / 树莓派等)
opkg install /tmp/luci-app-modem-probe_1.0.0_aarch64_generic.ipk
```

卸载：`opkg remove luci-app-modem-probe`

### 新版 `apk` 环境或任意 OpenWrt / iStoreOS（通用离线包）

```sh
mkdir -p /tmp/mp-inst
tar -xzf /tmp/luci-app-modem-probe_1.0.0_x86_64_standalone.tar.gz -C /tmp/mp-inst
sh /tmp/mp-inst/install.sh
```

卸载：`sh /tmp/mp-inst/uninstall.sh`

装完刷新 LuCI，在 **服务 → 光猫控制面板 → 连接设置** 里填好光猫 IP 和 Telnet 账号密码保存即可（凭据存在 `/etc/modem-probe/config.json`，权限 `0600`）。

---

## 自己编译打包

不需要 cgo，装好 Go 和 Python 3 就能交叉编译出全套包：

```powershell
$env:CGO_ENABLED="0"; $env:GOOS="linux"
$env:GOARCH="amd64"; go build -ldflags="-s -w" -o dist/modem-probe .
$env:GOARCH="arm64"; go build -ldflags="-s -w" -o dist/modem-probe-arm64 .
$env:GOARCH="arm64"; go build -ldflags="-s -w" -o dist/dnscheat-ctl-arm64 ./cmd/dnscheat-ctl
$env:GOARCH="arm"; $env:GOARM="7"; go build -ldflags="-s -w" -o dist/dnscheat-ctl-arm ./cmd/dnscheat-ctl
python build_ipk.py
```

---

## 说明

只用于自己折腾家里的光猫与局域网研究测试。动手改配置前记得点快照备份，跨型号使用若出现异常或断网请通过快照或捅复位孔恢复，后果自负。
