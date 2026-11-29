package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// =========================================================================
// ZTE F7005TV3 Native sendcmd DB Parser & Super-Admin Controller
// =========================================================================

type DBRow struct {
	No     int               `json:"no"`
	Fields map[string]string `json:"fields"`
}

type WANEntry struct {
	RowNo           int      `json:"row_no"`
	ViewName        string   `json:"view_name"`
	WANCDViewName   string   `json:"wancd_view_name"`
	WANCName        string   `json:"wanc_name"`
	Enable          string   `json:"enable"`
	ConnType        string   `json:"conn_type"` // 4=Bridge, 2=PPPoE, 1=DHCP/Static
	ModeLabel       string   `json:"mode_label"`
	WANCType        string   `json:"wanc_type"`
	StrServList     string   `json:"str_serv_list"`
	ServList        string   `json:"serv_list"`
	VLANID          string   `json:"vlan_id"`
	MCVLANID        string   `json:"mcvlan_id"`
	Priority        string   `json:"priority"`
	WBDMode         string   `json:"wbd_mode"` // 2=Tag, 0=Untag/Transparent
	IPMode          string   `json:"ip_mode"`  // 1=IPv4, 2=IPv6, 3=IPv4/IPv6
	IsNAT           string   `json:"is_nat"`
	IsDefGW         string   `json:"is_def_gw"`
	IgmpProxy       string   `json:"igmp_proxy"`
	MLDProxy        string   `json:"mld_proxy"`
	PPPRowNo        int      `json:"ppp_row_no"`
	PPPUser         string   `json:"ppp_user,omitempty"`
	PPPMTU          string   `json:"ppp_mtu,omitempty"`
	PPPTrigger      string   `json:"ppp_trigger,omitempty"`
	PPPPassThrough  string   `json:"ppp_passthrough,omitempty"`
	IPRowNo         int      `json:"ip_row_no"`
	IPAddrType      string   `json:"ip_addr_type,omitempty"`
	IPAddress       string   `json:"ip_address,omitempty"`
	BoundPorts      []string `json:"bound_ports"`
}

type AdminSnapshotMeta struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	Reason    string `json:"reason"`
	Tables    int    `json:"tables"`
	SizeBytes int    `json:"size_bytes"`
}

type AdminSnapshotData struct {
	ID        string             `json:"id"`
	CreatedAt int64              `json:"created_at"`
	Reason    string             `json:"reason"`
	RawTables map[string]string  `json:"raw_tables"`
	Parsed    map[string][]DBRow `json:"parsed"`
}

type SAFPluginInfo struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Vendor    string `json:"vendor"`
	Category  string `json:"category"`
	Risk      string `json:"risk"` // 高危 | 中危 | 低危
	Function  string `json:"function"`
	Installed string `json:"installed"` // 已解包 | 仅预置IPK | 系统集成 | 动态发现
	Running   bool   `json:"running"`
	PID       string `json:"pid,omitempty"`
	Dynamic   bool   `json:"dynamic,omitempty"`
	Framework string `json:"framework,omitempty"` // saf | osgi | cplugin | unknown
}

type KernelEngineInfo struct {
	Name   string `json:"name"`
	Hook   string `json:"hook"`
	PPPoE  bool   `json:"pppoe_capable"`
	Active bool   `json:"active"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

var (
	reRowBlock = regexp.MustCompile(`(?s)<Row No="(\d+)">(.*?)</Row>`)
	reDMField  = regexp.MustCompile(`<DM name="([^"]+)" val="([^"]*)"/>`)
	reSafeVal  = regexp.MustCompile(`^[a-zA-Z0-9._:@/\-+=, ]*$`)
	snapMu     sync.Mutex
)

func parseSendcmdTable(xmlText string) []DBRow {
	rows := []DBRow{}
	for _, rm := range reRowBlock.FindAllStringSubmatch(xmlText, -1) {
		no, _ := strconv.Atoi(rm[1])
		fields := map[string]string{}
		for _, dm := range reDMField.FindAllStringSubmatch(rm[2], -1) {
			fields[dm[1]] = dm[2]
		}
		rows = append(rows, DBRow{No: no, Fields: fields})
	}
	return rows
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sanitizeVal(s string, maxLen int) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > maxLen {
		return "", fmt.Errorf("value too long (max %d)", maxLen)
	}
	if strings.ContainsAny(s, "\r\n\x00;`$|&<>") {
		return "", errors.New("value contains illegal characters")
	}
	return s, nil
}

func connTypeLabel(ct, wancType string) string {
	switch ct {
	case "4":
		return "桥接 (Bridge)"
	case "2":
		return "PPPoE 路由"
	case "1":
		if wancType == "1" {
			return "IPoE / DHCP 路由"
		}
		return "静态 / IP 路由"
	default:
		return "模式 " + ct
	}
}

func servListCode(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "INTERNET":
		return "1"
	case "TR069":
		return "2"
	case "TR069_INTERNET":
		return "3"
	case "VOICE":
		return "4"
	case "VOICE_INTERNET":
		return "5"
	case "OTHER":
		return "8"
	default:
		return "1"
	}
}

// GetAdminOverview fetches all key super-admin tables from the modem in two compact telnet roundtrips.
func (m *ModemClient) GetAdminOverview() (map[string]interface{}, error) {
	cmd1 := strings.Join([]string{
		"echo '@@DEVINFO@@'; sendcmd 1 DB p DevInfo 2>/dev/null",
		"echo '@@WANC@@'; sendcmd 1 DB p WANC 2>/dev/null",
		"echo '@@WANCD@@'; sendcmd 1 DB p WANCD 2>/dev/null",
		"echo '@@WANCPPP@@'; sendcmd 1 DB p WANCPPP 2>/dev/null",
		"echo '@@WANCIP@@'; sendcmd 1 DB p WANCIP 2>/dev/null",
		"echo '@@PORTBIND@@'; sendcmd 1 DB p PortBinding 2>/dev/null",
		"echo '@@VLANBIND@@'; sendcmd 1 DB p VLANBIND 2>/dev/null",
		"echo '@@GPONCFG@@'; sendcmd 1 DB p GPONCFG 2>/dev/null",
		"echo '@@PDTCT@@'; sendcmd 1 DB p PDTCTUSERINFO 2>/dev/null",
		"echo '@@LAND@@'; sendcmd 1 DB p LAND 2>/dev/null",
		"echo '@@DHCPSHOST@@'; sendcmd 1 DB p DHCPSHostCfg 2>/dev/null",
		"echo '@@DHCPSCOMM@@'; sendcmd 1 DB p DHCPSComm 2>/dev/null",
		"echo '@@DHCPSPOOL@@'; sendcmd 1 DB p DHCPSPool 2>/dev/null | sed -n 1,30p",
	}, "; ")
	cmd2 := strings.Join([]string{
		"echo '@@IPV6CTRL@@'; sendcmd 1 DB p DevIPv6Ctrl 2>/dev/null",
		"echo '@@ETHPORT@@'; sendcmd 1 DB p EthPortConfProduct 2>/dev/null",
		"echo '@@MGTSVR@@'; sendcmd 1 DB p MgtServer 2>/dev/null",
		"echo '@@DEVAUTH@@'; sendcmd 1 DB p DevAuthInfo 2>/dev/null",
		"echo '@@TELNET@@'; sendcmd 1 DB p TelnetCfg 2>/dev/null",
		"echo '@@FWDMZ@@'; sendcmd 1 DB p FWDMZ 2>/dev/null",
		"echo '@@UPNP@@'; sendcmd 1 DB p UPnPCfg 2>/dev/null",
		"echo '@@FASTFWD@@'; for f in ffe_power hff_power bridge_power UrlMtPower UrlMtPackets; do echo \"$f=$(cat /proc/net/fastforward/$f 2>/dev/null)\"; done",
		"echo '@@SAFLIST@@'; ls -1 /opt/upt/apps/apps/opt/apps/ /opt/upt/apps/apps/opt/preinstall/ 2>/dev/null || true",
		"echo '@@EXTRAPLUG@@'; ls -1 /usr/plugin /opt/apps /var/osgi 2>/dev/null | sed -n 1,30p || true",
		"echo '@@SAFIPK@@'; lxc-attach -P /opt/upt/framework -n saf -- ls /ipks/ 2>/dev/null || true",
		"echo '@@PENV@@'; [ -d /opt/upt/framework/saf ] && echo has_saf=1 || echo has_saf=0; ([ -d /usr/java ] || [ -d /var/osgi ] || [ -f /opt/osgi.img ] || [ -d /usr/plugin ]) && echo has_osgi=1 || echo has_osgi=0; which gdbus >/dev/null 2>&1 && echo has_gdbus=1 || echo has_gdbus=0",
		"echo '@@SAFPS@@'; ps 2>/dev/null | grep -iE 'b01odmv3|redictv3|ipredictd|opmaintain|ommonitor|xrobotv3|u01v3|gamespeed|inter_conn|elinkclt|extcc|cloudclient|cloudclocal|appmgr|dsmonitor|vpnclient|cmccdpi|andlink|cplugin|smartgateway|felix|jamvm|java|osgid' | grep -v grep | grep -v my_b01 || true",
		"echo '@@SAFAUTO@@'; " + buildSAFAutostartStatusShell(),
		"echo '@@KDC@@'; " + kcoreReadDnsCheatShell + "; echo ''",
		"echo '@@KUR@@'; cat /proc/urlRedir_enable 2>/dev/null || echo 0; echo '---'; cat /proc/urlRedir_url 2>/dev/null || true",
		"echo '@@KBD@@'; cat /proc/net/bridgedata 2>/dev/null | sed -n 1,8p || true",
		"echo '@@KMOD@@'; lsmod 2>/dev/null | grep -i m01 || true",
		"echo '@@KEBT@@'; ebtables -t nat -L PREROUTING 2>/dev/null | grep -i domain-name || true",
	}, "; ")

	out1, err := m.execTelnet(cmd1, 12*time.Second)
	if err != nil {
		return nil, err
	}
	out2, err := m.execTelnet(cmd2, 12*time.Second)
	if err != nil {
		return nil, err
	}
	sec := splitSections(out1)
	for k, v := range splitSections(out2) {
		sec[k] = v
	}

	wancRows := parseSendcmdTable(sec["WANC"])
	pppRows := parseSendcmdTable(sec["WANCPPP"])
	ipRows := parseSendcmdTable(sec["WANCIP"])
	bindRows := parseSendcmdTable(sec["PORTBIND"])
	vlanRows := parseSendcmdTable(sec["VLANBIND"])

	pppByView := map[string]DBRow{}
	for _, r := range pppRows {
		pppByView[r.Fields["ViewName"]] = r
	}
	ipByView := map[string]DBRow{}
	for _, r := range ipRows {
		ipByView[r.Fields["ViewName"]] = r
	}
	portsByWan := map[string][]string{}
	for _, r := range bindRows {
		wn := r.Fields["WANViewName"]
		ln := r.Fields["LANViewName"]
		if wn != "" && ln != "" {
			portsByWan[wn] = append(portsByWan[wn], ln)
		}
	}

	wans := make([]WANEntry, 0, len(wancRows))
	for _, r := range wancRows {
		f := r.Fields
		vn := f["ViewName"]
		entry := WANEntry{
			RowNo:         r.No,
			ViewName:      vn,
			WANCDViewName: f["WANCDViewName"],
			WANCName:      f["WANCName"],
			Enable:        f["Enable"],
			ConnType:      f["ConnType"],
			ModeLabel:     connTypeLabel(f["ConnType"], f["WANCType"]),
			WANCType:      f["WANCType"],
			StrServList:   f["StrServList"],
			ServList:      f["ServList"],
			VLANID:        f["VLANID"],
			MCVLANID:      f["MCVLANID"],
			Priority:      f["Priority"],
			WBDMode:       f["WBDMode"],
			IPMode:        f["IPMode"],
			IsNAT:         f["IsNAT"],
			IsDefGW:       f["IsDefGW"],
			IgmpProxy:     f["IgmpProxyEnable"],
			MLDProxy:      f["MLDProxyEnable"],
			PPPRowNo:      -1,
			IPRowNo:       -1,
			BoundPorts:    portsByWan[vn],
		}
		if entry.BoundPorts == nil {
			entry.BoundPorts = []string{}
		}
		if pr, ok := pppByView[vn]; ok {
			entry.PPPRowNo = pr.No
			entry.PPPUser = pr.Fields["UserName"]
			entry.PPPMTU = pr.Fields["MTU"]
			entry.PPPTrigger = pr.Fields["ConnTrigger"]
			entry.PPPPassThrough = pr.Fields["EnablePassThrough"]
		}
		if ir, ok := ipByView[vn]; ok {
			entry.IPRowNo = ir.No
			entry.IPAddrType = ir.Fields["Addressingtype"]
			entry.IPAddress = ir.Fields["IPAddress"]
		}
		wans = append(wans, entry)
	}

	// Fastforward key-value map
	ff := map[string]string{}
	for _, line := range nonEmptyLines(sec["FASTFWD"]) {
		if idx := strings.IndexByte(line, '='); idx > 0 {
			ff[strings.TrimSpace(line[:idx])] = strings.TrimSpace(line[idx+1:])
		}
	}

	// Full 10-plugin catalog enriched with live installed & running state
	catalog := []SAFPluginInfo{
		{Name: "b01odmv3", Version: "4.9.45", Vendor: "maxnet", Category: "深度抓包 / DPI", Risk: "高危", Function: "加载 m01-b01.ko 穿透桥接 PPPoE 抓取 HTTP/TLS/QUIC/DNS/IMEI/终端画像，并内置内核级 HTTP 302 重定向引擎 (hredirect) 与流控丢包策略 (appmlp/pktpolicy)"},
		{Name: "redictv3", Version: "0.0.04", Vendor: "digitallife", Category: "DNS 抢答 / 劫持", Risk: "高危", Function: "自带 libpcap 监听 br0 明文 UDP-53，按云端布隆过滤器用原始套接字抢答伪造 A/AAAA 响应 (fake_dns)，并配合 ipredictd 写入 ct_redict_dnat 规则"},
		{Name: "opmaintainv3", Version: "3.5.17", Vendor: "upointech", Category: "运维远控 / 终端", Risk: "高危", Function: "MQTT 远程运维通道（连接 101.89.205.213），内置 diagterm (ShellInABox 网页远程 Shell)、ommonitord (监控 TR069 存活) 及 20 个诊断执行工具"},
		{Name: "u01v3", Version: "5.0.02", Vendor: "maxnet", Category: "伴生调度", Risk: "中危", Function: "b01odmv3 伴生客户端 (m01_client)，向其他插件提供 D-Bus 消息转发 (com.maxnet.u01v31.sendmsg) 与域名刷新/恶意域名过滤"},
		{Name: "xrobotv3", Version: "3.4.25", Vendor: "vixtel", Category: "拨测 / 测速", Risk: "中危", Function: "运营商主动网络质量拨测机器人，执行定时测速、Ping、Traceroute、DNS 与 HTTP 重定向探测并上报省内平台"},
		{Name: "cloudclient", Version: "V1.0.06", Vendor: "upointech", Category: "云控 / 远程升级", Risk: "高危", Function: "小翼管家云端长连接通道，支持远程下发固件/SAF 框架/插件升级与重启指令 (dbus_map 全量系统映射)"},
		{Name: "extccv3", Version: "2.0.12", Vendor: "ctc", Category: "扩展云控制", Risk: "中危", Function: "扩展云通道插件，负责远程定时重启任务 (/data/reboot_timer.txt) 与黑名单 MAC (black_mac_list.txt) 管控"},
		{Name: "gamespeederv3", Version: "2.1.02", Vendor: "upointech", Category: "游戏 VPN 加速", Risk: "低危", Function: "电信付费游戏加速插件，内置 L2TP vpnclient、vpndns 及多厂商加速脚本，向 gamespeed.189cube.com 拉取配置"},
		{Name: "inter_conndv3", Version: "3.3.12", Vendor: "fenglian", Category: "组网 / 互联互通", Risk: "低危", Function: "天翼互联互通服务端，监听 LAN 侧 32767-32769 端口，管理下挂 AP/EasyMesh/FTTR 拓扑同步、Wi-Fi 漫游与 MAC 黑名单"},
		{Name: "elinkcltv3", Version: "1.0.9", Vendor: "upointech", Category: "FTTR 组网", Risk: "低危", Function: "FTTR 从光猫 E-Link 组网客户端（仅预置在 /ipks/，主猫通常未启用）"},
	}

	// Parse multi-carrier plugin runtime environment (Telecom SAF/LXC vs China Mobile OSGi/Java/AndLink)
	psLines := nonEmptyLines(sec["SAFPS"])
	penvMap := map[string]bool{}
	for _, line := range nonEmptyLines(sec["PENV"]) {
		if idx := strings.IndexByte(line, '='); idx > 0 {
			penvMap[strings.TrimSpace(line[:idx])] = (strings.TrimSpace(line[idx+1:]) == "1")
		}
	}
	hasSaf := penvMap["has_saf"]
	hasOsgi := penvMap["has_osgi"]
	hasGdbus := penvMap["has_gdbus"]
	for _, line := range psLines {
		low := strings.ToLower(line)
		if strings.Contains(low, "osgi") || strings.Contains(low, "felix") || strings.Contains(low, "jamvm") || strings.Contains(low, "cmccdpi") || strings.Contains(low, "andlink") {
			hasOsgi = true
		}
	}

	installedDirs := map[string]bool{}
	for _, line := range nonEmptyLines(sec["SAFLIST"]) {
		if strings.HasSuffix(line, ":") {
			continue
		}
		for _, tok := range strings.Fields(line) {
			low := strings.ToLower(tok)
			if tok != "" && !strings.HasSuffix(low, ".log") && tok != "upgrade" && tok != "data" && tok != "tmp" && tok != "info" {
				installedDirs[tok] = true
			}
		}
	}
	extraDirs := map[string]bool{}
	for _, line := range nonEmptyLines(sec["EXTRAPLUG"]) {
		if strings.HasSuffix(line, ":") {
			continue
		}
		for _, tok := range strings.Fields(line) {
			low := strings.ToLower(tok)
			if tok != "" && !strings.HasSuffix(low, ".log") && tok != "upgrade" && tok != "lost+found" {
				extraDirs[tok] = true
			}
		}
	}
	ipkText := strings.ToLower(sec["SAFIPK"])

	safList := make([]SAFPluginInfo, 0, len(catalog)+8)
	knownNames := map[string]bool{}
	for _, item := range catalog {
		item.Framework = "saf"
		knownNames[strings.ToLower(item.Name)] = true
		if item.Name == "opmaintainv3" {
			knownNames["opmaintain"] = true
			knownNames["xopmaintain"] = true
			knownNames["xopmaintainv3"] = true
		} else if item.Name == "b01odmv3" {
			knownNames["xb01odmv3"] = true
		} else if item.Name == "u01v3" {
			knownNames["au01v3"] = true
		}
		if item.Name == "cloudclient" {
			if hasSaf {
				item.Installed = "系统集成"
			} else {
				item.Installed = "未发现"
			}
		} else if installedDirs[item.Name] || extraDirs[item.Name] {
			item.Installed = "已解包"
		} else if strings.Contains(ipkText, item.Name) || (item.Name == "opmaintainv3" && strings.Contains(ipkText, "xopmaintain")) {
			item.Installed = "仅预置IPK"
		} else {
			item.Installed = "未发现"
		}
		// Check running PIDs
		matchKey := item.Name
		if item.Name == "opmaintainv3" {
			matchKey = "opmaintain"
		}
		for _, line := range psLines {
			low := strings.ToLower(line)
			if strings.Contains(low, matchKey) ||
				(item.Name == "redictv3" && strings.Contains(low, "ipredictd")) ||
				(item.Name == "opmaintainv3" && (strings.Contains(low, "ommonitord") || strings.Contains(low, "diagterm"))) ||
				(item.Name == "gamespeederv3" && strings.Contains(low, "vpnclient")) {
				fs := strings.Fields(line)
				if len(fs) > 0 {
					item.Running = true
					if item.PID == "" {
						item.PID = fs[0]
					} else {
						item.PID += "," + fs[0]
					}
				}
			}
		}
		// On non-SAF (e.g. China Mobile) modems, hide Telecom-only unfound rows unless actually present/running
		if !hasSaf && item.Installed == "未发现" && !item.Running {
			continue
		}
		safList = append(safList, item)
	}

	// Known China Mobile / China Unicom / OSGi / CPlugin descriptors (only appended when detected on modem!)
	carrierExtras := []struct {
		Name     string
		Keys     []string
		Vendor   string
		Category string
		Risk     string
		Fw       string
		Func     string
	}{
		{"cmccdpi", []string{"cmccdpi"}, "中国移动", "移动 DPI 监控", "高危", "osgi", "中国移动定制深度包检测与上网行为上报插件，常运行于 OSGi/Java 或 AppFramework 容器"},
		{"andlink", []string{"andlink"}, "中国移动", "和家亲 / 智能家居", "中危", "osgi", "中国移动 AndLink 协议插件，负责与移动平台和智能家居终端保持云端通信与拓扑同步"},
		{"cplugin", []string{"cplugin"}, "移动/联通", "C 插件底座", "中危", "cplugin", "运营商原生 CPlugin 插件加载框架，用于托管并拉起第三方监控/测速组件"},
		{"smartgateway", []string{"smartgateway"}, "移动/联通", "智能网关云控", "高危", "osgi", "运营商智能网关管理代理，具备云端状态上报与配置下发能力"},
		{"osgi-java", []string{"felix", "jamvm", "java", "osgid"}, "OSGi / JVM", "Java 插件底座", "中危", "osgi", "移动版光猫常见 OSGi/Java 虚拟机运行时（osgi.img），用于加载 CMCCDPI / AndLink 等 JAR 插件"},
	}
	for _, ce := range carrierExtras {
		knownNames[ce.Name] = true
		for _, k := range ce.Keys {
			knownNames[k] = true
		}
		foundDir := false
		for d := range installedDirs {
			dl := strings.ToLower(d)
			for _, k := range ce.Keys {
				if strings.Contains(dl, k) {
					foundDir = true
				}
			}
		}
		for d := range extraDirs {
			dl := strings.ToLower(d)
			for _, k := range ce.Keys {
				if strings.Contains(dl, k) {
					foundDir = true
				}
			}
		}
		var pids []string
		for _, line := range psLines {
			low := strings.ToLower(line)
			for _, k := range ce.Keys {
				if strings.Contains(low, k) {
					fs := strings.Fields(line)
					if len(fs) > 0 {
						pids = append(pids, fs[0])
					}
					break
				}
			}
		}
		if foundDir || len(pids) > 0 {
			inst := "动态发现"
			if foundDir {
				inst = "已安装目录"
			}
			safList = append(safList, SAFPluginInfo{
				Name:      ce.Name,
				Version:   "动态探测",
				Vendor:    ce.Vendor,
				Category:  ce.Category,
				Risk:      ce.Risk,
				Function:  ce.Func,
				Installed: inst,
				Running:   len(pids) > 0,
				PID:       strings.Join(pids, ","),
				Dynamic:   true,
				Framework: ce.Fw,
			})
		}
	}

	// Dynamic discovery of ANY unknown plugin directories or IPKs not in known catalogs
	rePlugName := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{1,40}$`)
	dynAdded := map[string]bool{}
	addDynamicPlug := func(rawName, instLabel, fw string) {
		nm := strings.TrimSpace(rawName)
		low := strings.ToLower(nm)
		if nm == "" || !rePlugName.MatchString(nm) || knownNames[low] || dynAdded[low] {
			return
		}
		if low == "initd_backup" || low == "etc" || low == "bin" || low == "lib" || low == "usr" || low == "var" || low == "tmp" || low == "files" || low == "conf" {
			return
		}
		dynAdded[low] = true
		var pids []string
		for _, line := range psLines {
			if strings.Contains(strings.ToLower(line), low) {
				fs := strings.Fields(line)
				if len(fs) > 0 {
					pids = append(pids, fs[0])
				}
			}
		}
		safList = append(safList, SAFPluginInfo{
			Name:      nm,
			Version:   "未知版本",
			Vendor:    "动态发现",
			Category:  "未收录插件",
			Risk:      "中危",
			Function:  "在光猫插件目录中自动发现的未收录/省分定制插件（支持直接单点停止；禁用 SAF 自启后同样不会拉起）",
			Installed: instLabel,
			Running:   len(pids) > 0,
			PID:       strings.Join(pids, ","),
			Dynamic:   true,
			Framework: fw,
		})
	}
	for d := range installedDirs {
		addDynamicPlug(d, "动态发现 (SAF目录)", "saf")
	}
	for d := range extraDirs {
		addDynamicPlug(d, "动态发现 (系统插件目录)", "other")
	}
	reIpkVer := regexp.MustCompile(`_[0-9vV].*$`)
	for _, tok := range strings.Fields(sec["SAFIPK"]) {
		if strings.HasSuffix(strings.ToLower(tok), ".ipk") {
			base := strings.TrimSuffix(tok, ".ipk")
			base = reIpkVer.ReplaceAllString(base, "")
			if !knownNames[strings.ToLower(base)] {
				addDynamicPlug(base, "动态发现 (预置IPK)", "saf")
			}
		}
	}

	fwType := "none"
	fwLabel := "未检测到已知插件容器"
	fwAdvice := "未检测到电信 SAF 或移动 OSGi 容器；建议使用【一键封堵 TR069】+ 删除管理 WAN + 保持纯桥接模式，即可彻底切断光猫外联上报通道。"
	if hasSaf && hasOsgi {
		fwType = "mixed"
		fwLabel = "SAF 容器 + OSGi/CPlugin 混合框架"
		fwAdvice = "检测到双框架并存：SAF 插件可直接点击「彻底禁用 SAF 自启」防复活；OSGi/移动组件建议同步配合「一键封堵 TR069」+ 删除管理 WAN + 纯桥接断网隔离。"
	} else if hasSaf {
		fwType = "saf_lxc"
		fwLabel = "电信天翼网关 SAF / LXC 容器框架"
		fwAdvice = "支持完整两档控制：「临时停止」即刻清进程并注销 procd 实例；「彻底禁用 SAF 自启」备份并置空容器内 appmgr/cloudclt/dsmonitor/vpnclient 及插件自启脚本，防止 procd 每 5 秒拉起与重启复活，且可随时一键恢复。"
	} else if hasOsgi {
		fwType = "osgi_java"
		fwLabel = "移动/通用 OSGi / Java / CPlugin 框架"
		fwAdvice = "移动版中兴光猫（如 F7607P/F7615V3 移动版）常将插件封在只读签名 osgi.img 中，不支持 overlayfs 置空自启；本面板可临时停止运行中进程（并调用 gdbus 停插件），更彻底的无风险防御方案是「一键封堵 TR069」+ 删除 TR069 管理 WAN + 纯桥接模式（彻底断掉光猫自身公网路由，所有插件即离线空转）。"
	}
	pluginEnv := map[string]interface{}{
		"framework":       fwType,
		"framework_label": fwLabel,
		"has_saf":         hasSaf,
		"has_osgi":        hasOsgi,
		"has_gdbus":       hasGdbus,
		"can_persist_saf": hasSaf,
		"advice":          fwAdvice,
	}

	// Built-in kernel interception/hijack engines live status
	dcVal := parseKcoreUint(sec["KDC"])
	urParts := strings.SplitN(sec["KUR"], "---", 2)
	urVal := parseKcoreUint(urParts[0])
	urURL := ""
	if len(urParts) == 2 {
		urURL = strings.TrimSpace(urParts[1])
	}
	ebtActive := strings.TrimSpace(sec["KEBT"]) != ""
	koActive := strings.Contains(sec["KMOD"], "m01_b01")

	kernelEngines := []KernelEngineInfo{
		{
			Name: "dnscheat (dns_trigger_gregister)", Hook: "网桥 Netfilter 钩子 (nf_dnscheat_ops)", PPPoE: true, Active: dcVal == 1,
			State:  map[bool]string{true: "已激活 (g_DnsCheatEnable=1)", false: "已休眠 (g_DnsCheatEnable=0)"}[dcVal == 1],
			Detail: "未完成首次注册时由 cspd 触发；显式剥离 0x8100 VLAN + 0x8864 PPPoE + 0x0021 IPv4，通过 dns_rsp_pkt_send 原地伪造 PPPoE DNS 应答指向 192.168.1.1（TTL 3600s）",
		},
		{
			Name: "ebt_dns_hijack (ebtables 扩展)", Hook: "ebtables -t nat PREROUTING", PPPoE: false, Active: ebtActive,
			State:  map[bool]string{true: "存在活跃规则", false: "无活跃规则"}[ebtActive],
			Detail: "按单域名规则伪造 A/AAAA 或丢弃；内核 dns_pkt_parse 仅认裸 0x0800/0x86dd 且要求无 EDNS0 (arcount=0)，不拆 0x8864 PPPoE",
		},
		{
			Name: "urlRedir / urlfilter", Hook: "/proc/urlRedir_enable & /proc/net/urlfilter", PPPoE: false, Active: urVal == 1,
			State:  fmt.Sprintf("urlRedir_enable=%d%s", urVal, map[bool]string{true: " (" + urURL + ")", false: ""}[urURL != ""]),
			Detail: "光猫内核 HTTP URL 重定向与黑白名单过滤引擎，配合未注册或家长控制跳转指定地址",
		},
		{
			Name: "m01-b01.ko (DPI 驱动)", Hook: "Netfilter / ct_maxnet_dpi_proc", PPPoE: true, Active: koActive,
			State:  map[bool]string{true: "已加载 (当前由本面板只读旁路复用)", false: "未加载"}[koActive],
			Detail: "内核态剥离 22 字节 0x8864 PPPoE 帧；原版含 HTTP 302 劫持 (hredirect) 与流控丢包，本面板启动时已剥离全部主动劫持与上报代码",
		},
	}

	firstRow := func(rows []DBRow) map[string]string {
		if len(rows) > 0 {
			return rows[0].Fields
		}
		return map[string]string{}
	}

	// Parse SAF persistent autostart state (inside SAF LXC container overlayfs)
	safAutostart := parseSAFAutostartStatus(sec["SAFAUTO"])

	return map[string]interface{}{
		"ok":             true,
		"fetched_at":     time.Now().Unix(),
		"dev_info":       firstRow(parseSendcmdTable(sec["DEVINFO"])),
		"wans":           wans,
		"wancd":          parseSendcmdTable(sec["WANCD"]),
		"port_binding":   bindRows,
		"vlan_binding":   vlanRows,
		"gpon_cfg":       firstRow(parseSendcmdTable(sec["GPONCFG"])),
		"pdt_user":       firstRow(parseSendcmdTable(sec["PDTCT"])),
		"land":           firstRow(parseSendcmdTable(sec["LAND"])),
		"dhcps_host":     firstRow(parseSendcmdTable(sec["DHCPSHOST"])),
		"dhcps_comm":     firstRow(parseSendcmdTable(sec["DHCPSCOMM"])),
		"dhcps_pool0":    firstRow(parseSendcmdTable(sec["DHCPSPOOL"])),
		"ipv6_ctrl":      firstRow(parseSendcmdTable(sec["IPV6CTRL"])),
		"eth_ports":      parseSendcmdTable(sec["ETHPORT"]),
		"mgt_server":     firstRow(parseSendcmdTable(sec["MGTSVR"])),
		"dev_auth":       parseSendcmdTable(sec["DEVAUTH"]),
		"telnet_cfg":     firstRow(parseSendcmdTable(sec["TELNET"])),
		"fw_dmz":         firstRow(parseSendcmdTable(sec["FWDMZ"])),
		"upnp_cfg":       firstRow(parseSendcmdTable(sec["UPNP"])),
		"fastforward":    ff,
		"saf_plugins":    safList,
		"saf_autostart":  safAutostart,
		"plugin_env":     pluginEnv,
		"kernel_engines": kernelEngines,
		"kernel_gate": map[string]interface{}{
			"dnscheat_enable":  dcVal,
			"url_redir_enable": urVal,
			"url_redir_url":    urURL,
			"bridgedata":       strings.TrimSpace(sec["KBD"]),
		},
		"snapshots": ListAdminSnapshots(),
	}, nil
}

// =========================================================================
// Snapshot Backup & Rollback (Stored in /tmp/modem-probe/snapshots)
// =========================================================================

var snapshotTables = []string{
	"WANC", "WANCPPP", "WANCIP", "PortBinding", "VLANBIND",
	"GPONCFG", "PDTCTUSERINFO", "LAND", "DHCPSHostCfg", "DHCPSPool",
	"DevIPv6Ctrl", "EthPortConfProduct", "MgtServer", "TelnetCfg", "FWDMZ", "UPnPCfg",
}

func snapshotDir() string {
	dir := filepath.Join(envOr("LOG_DIR", defaultLogDir), "snapshots")
	_ = os.MkdirAll(dir, 0755)
	return dir
}

func (m *ModemClient) CreateAdminSnapshot(reason string) (AdminSnapshotMeta, error) {
	if reason == "" {
		reason = "手动备份"
	}
	cmds := make([]string, 0, len(snapshotTables))
	for _, t := range snapshotTables {
		cmds = append(cmds, fmt.Sprintf("echo '@@%s@@'; sendcmd 1 DB p %s 2>/dev/null", strings.ToUpper(t), t))
	}
	out, err := m.execTelnet(strings.Join(cmds, "; "), 12*time.Second)
	if err != nil {
		return AdminSnapshotMeta{}, err
	}
	sec := splitSections(out)
	rawMap := map[string]string{}
	parsedMap := map[string][]DBRow{}
	for _, t := range snapshotTables {
		raw := sec[strings.ToUpper(t)]
		rawMap[t] = raw
		parsedMap[t] = parseSendcmdTable(raw)
	}
	now := time.Now()
	id := fmt.Sprintf("snap_%s", now.Format("20060102_150405"))
	snap := AdminSnapshotData{
		ID:        id,
		CreatedAt: now.Unix(),
		Reason:    reason,
		RawTables: rawMap,
		Parsed:    parsedMap,
	}
	b, _ := json.MarshalIndent(snap, "", "  ")

	snapMu.Lock()
	defer snapMu.Unlock()
	dir := snapshotDir()
	fp := filepath.Join(dir, id+".json")
	if err := os.WriteFile(fp, b, 0644); err != nil {
		return AdminSnapshotMeta{}, err
	}
	// Keep at most 12 snapshots in RAM
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "snap_") && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for len(names) > 12 {
		_ = os.Remove(filepath.Join(dir, names[0]))
		names = names[1:]
	}
	return AdminSnapshotMeta{
		ID:        id,
		CreatedAt: snap.CreatedAt,
		Reason:    reason,
		Tables:    len(snapshotTables),
		SizeBytes: len(b),
	}, nil
}

func ListAdminSnapshots() []AdminSnapshotMeta {
	snapMu.Lock()
	defer snapMu.Unlock()
	dir := snapshotDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []AdminSnapshotMeta{}
	}
	out := make([]AdminSnapshotMeta, 0)
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "snap_") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		fp := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(fp)
		if err != nil {
			continue
		}
		var s AdminSnapshotData
		if json.Unmarshal(b, &s) == nil {
			out = append(out, AdminSnapshotMeta{
				ID:        s.ID,
				CreatedAt: s.CreatedAt,
				Reason:    s.Reason,
				Tables:    len(s.Parsed),
				SizeBytes: len(b),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

func GetAdminSnapshotRaw(id string) ([]byte, error) {
	id = filepath.Base(strings.TrimSpace(id))
	if !strings.HasPrefix(id, "snap_") {
		return nil, errors.New("invalid snapshot id")
	}
	if !strings.HasSuffix(id, ".json") {
		id += ".json"
	}
	return os.ReadFile(filepath.Join(snapshotDir(), id))
}

func (m *ModemClient) RestoreAdminSnapshot(id string, saveFlash bool) (map[string]interface{}, error) {
	b, err := GetAdminSnapshotRaw(id)
	if err != nil {
		return nil, err
	}
	var snap AdminSnapshotData
	if err := json.Unmarshal(b, &snap); err != nil {
		return nil, err
	}
	// Restore non-masked fields on safe core tables (WANC, PortBinding, VLANBIND, MgtServer, TelnetCfg, LAND, FWDMZ, UPnPCfg, DevIPv6Ctrl, EthPortConfProduct)
	restoreTables := []string{"WANC", "PortBinding", "VLANBIND", "MgtServer", "TelnetCfg", "LAND", "FWDMZ", "UPnPCfg", "DevIPv6Ctrl", "EthPortConfProduct"}
	cmds := []string{}
	for _, tbl := range restoreTables {
		rows := snap.Parsed[tbl]
		for _, r := range rows {
			for k, v := range r.Fields {
				if v == "******" || k == "ViewName" || k == "OnLineTime" || k == "Status" {
					continue
				}
				if _, err := sanitizeVal(v, 256); err != nil {
					continue
				}
				cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set %s %d %s %s 2>/dev/null", tbl, r.No, k, shQuote(v)))
			}
		}
	}
	if saveFlash {
		cmds = append(cmds, "sendcmd 1 DB save")
	}
	if len(cmds) == 0 {
		return nil, errors.New("snapshot has no restorable fields")
	}
	// Execute in chunks of 30 commands to avoid shell line length overflow
	var outputs []string
	for i := 0; i < len(cmds); i += 30 {
		end := i + 30
		if end > len(cmds) {
			end = len(cmds)
		}
		out, err := m.execTelnet(strings.Join(cmds[i:end], "; "), 12*time.Second)
		outputs = append(outputs, out)
		if err != nil {
			return map[string]interface{}{"ok": false, "output": strings.Join(outputs, "\n")}, err
		}
	}
	return map[string]interface{}{
		"ok":          true,
		"restored_id": snap.ID,
		"cmds_run":    len(cmds),
		"saved_flash": saveFlash,
		"need_reboot": true,
	}, nil
}

// =========================================================================
// Super-Admin Write Operations
// =========================================================================

type WANUpsertReq struct {
	IsNew          bool     `json:"is_new"`
	RowNo          int      `json:"row_no"`
	WANCName       string   `json:"wanc_name"`
	Enable         string   `json:"enable"`          // "0" | "1"
	Mode           string   `json:"mode"`            // "bridge" | "pppoe" | "dhcp"
	ServList       string   `json:"serv_list"`       // "INTERNET" | "OTHER" | "TR069" | "VOICE"
	VLANID         string   `json:"vlan_id"`         // "-1" or "1".."4094"
	Priority       string   `json:"priority"`        // "0".."7"
	IPMode         string   `json:"ip_mode"`         // "1" | "2" | "3"
	IsNAT          string   `json:"is_nat"`          // "0" | "1"
	IgmpProxy      string   `json:"igmp_proxy"`      // "0" | "1"
	PPPUser        string   `json:"ppp_user"`        // optional
	PPPPass        string   `json:"ppp_pass"`        // optional (blank = unchanged)
	PPPMTU         string   `json:"ppp_mtu"`         // default "1492"
	PPPPassThrough string   `json:"ppp_passthrough"` // "0" | "1"
	BoundPorts     []string `json:"bound_ports"`     // ["IGD.LD1.ETH1", ...]
	SaveFlash      bool     `json:"save_flash"`
}

func (m *ModemClient) UpsertWAN(req WANUpsertReq) (map[string]interface{}, error) {
	// Always snapshot before touching WAN!
	snap, _ := m.CreateAdminSnapshot("修改WAN前自动备份")

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	var connType, wancType, isNat, modeShort string
	switch mode {
	case "bridge":
		connType, wancType, isNat, modeShort = "4", "0", "0", "B"
	case "pppoe":
		connType, wancType, isNat, modeShort = "2", "0", "1", "R"
	case "dhcp":
		connType, wancType, isNat, modeShort = "1", "1", "1", "R"
	default:
		return nil, errors.New("mode must be bridge, pppoe, or dhcp")
	}
	if req.IsNAT == "0" || req.IsNAT == "1" {
		if mode != "bridge" {
			isNat = req.IsNAT
		}
	}

	vid := strings.TrimSpace(req.VLANID)
	wbdMode := "2"
	if vid == "" || vid == "-1" || vid == "0" {
		vid = "-1"
		wbdMode = "0"
	} else {
		n, err := strconv.Atoi(vid)
		if err != nil || n < 1 || n > 4094 {
			return nil, errors.New("VLAN ID 必须为 1-4094 或 -1(透传)")
		}
	}
	prio := strings.TrimSpace(req.Priority)
	if prio == "" {
		prio = "0"
	}
	serv := strings.ToUpper(strings.TrimSpace(req.ServList))
	if serv == "" {
		serv = "INTERNET"
	}
	ipMode := strings.TrimSpace(req.IPMode)
	if ipMode != "1" && ipMode != "2" && ipMode != "3" {
		ipMode = "3"
	}
	enable := "1"
	if req.Enable == "0" {
		enable = "0"
	}
	igmp := "1"
	if req.IgmpProxy == "0" {
		igmp = "0"
	}
	mtu := strings.TrimSpace(req.PPPMTU)
	if mtu == "" {
		mtu = "1492"
	}

	// Read current WANC/WANCPPP/PortBinding to find exact row numbers and view names
	ov, err := m.GetAdminOverview()
	if err != nil {
		return nil, err
	}
	wans, _ := ov["wans"].([]WANEntry)
	binds, _ := ov["port_binding"].([]DBRow)

	rowNo := req.RowNo
	var viewName string
	pppRowNo := -1

	cmds := []string{}
	if req.IsNew {
		// Create new WANC row first
		addOut, err := m.execTelnet("sendcmd 1 DB addr WANC; sendcmd 1 DB p WANC | grep '<Row No='", 10*time.Second)
		if err != nil {
			return nil, err
		}
		maxRow := -1
		for _, mm := range regexp.MustCompile(`<Row No="(\d+)">`).FindAllStringSubmatch(addOut, -1) {
			if n, e := strconv.Atoi(mm[1]); e == nil && n > maxRow {
				maxRow = n
			}
		}
		if maxRow < 0 {
			return nil, fmt.Errorf("failed to create WANC row: %s", addOut)
		}
		rowNo = maxRow
		idx := rowNo + 2
		if mode == "dhcp" {
			viewName = fmt.Sprintf("IGD.WD1.WCD2.WCIP%d", idx)
		} else {
			viewName = fmt.Sprintf("IGD.WD1.WCD2.WCPPP%d", idx)
		}
		wname := strings.TrimSpace(req.WANCName)
		if wname == "" {
			if vid == "-1" {
				wname = fmt.Sprintf("%d_%s_%s_UNTAG", rowNo+1, serv, modeShort)
			} else {
				wname = fmt.Sprintf("%d_%s_%s_VID_%s", rowNo+1, serv, modeShort, vid)
			}
		}
		if _, err := sanitizeVal(wname, 64); err != nil {
			return nil, err
		}
		cmds = append(cmds,
			fmt.Sprintf("sendcmd 1 DB set WANC %d ViewName %s", rowNo, shQuote(viewName)),
			fmt.Sprintf("sendcmd 1 DB set WANC %d WANCDViewName 'IGD.WD1.WCD2'", rowNo),
			fmt.Sprintf("sendcmd 1 DB set WANC %d MediaType 2", rowNo),
			fmt.Sprintf("sendcmd 1 DB set WANC %d WANCName %s", rowNo, shQuote(wname)),
			fmt.Sprintf("sendcmd 1 DB set WANC %d WancIndex %d", rowNo, rowNo+1),
		)
		if mode == "pppoe" || mode == "bridge" {
			addP, _ := m.execTelnet("sendcmd 1 DB addr WANCPPP; sendcmd 1 DB p WANCPPP | grep '<Row No='", 8*time.Second)
			for _, mm := range regexp.MustCompile(`<Row No="(\d+)">`).FindAllStringSubmatch(addP, -1) {
				if n, e := strconv.Atoi(mm[1]); e == nil && n > pppRowNo {
					pppRowNo = n
				}
			}
			if pppRowNo >= 0 {
				cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set WANCPPP %d ViewName %s", pppRowNo, shQuote(viewName)))
			}
		}
	} else {
		found := false
		for _, w := range wans {
			if w.RowNo == rowNo {
				found = true
				viewName = w.ViewName
				pppRowNo = w.PPPRowNo
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("WAN row %d not found", rowNo)
		}
		if wname := strings.TrimSpace(req.WANCName); wname != "" {
			if _, err := sanitizeVal(wname, 64); err != nil {
				return nil, err
			}
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set WANC %d WANCName %s", rowNo, shQuote(wname)))
		}
	}

	cmds = append(cmds,
		fmt.Sprintf("sendcmd 1 DB set WANC %d Enable %s", rowNo, enable),
		fmt.Sprintf("sendcmd 1 DB set WANC %d ConnType %s", rowNo, connType),
		fmt.Sprintf("sendcmd 1 DB set WANC %d WANCType %s", rowNo, wancType),
		fmt.Sprintf("sendcmd 1 DB set WANC %d StrServList %s", rowNo, shQuote(serv)),
		fmt.Sprintf("sendcmd 1 DB set WANC %d ServList %s", rowNo, servListCode(serv)),
		fmt.Sprintf("sendcmd 1 DB set WANC %d VLANID %s", rowNo, vid),
		fmt.Sprintf("sendcmd 1 DB set WANC %d Priority %s", rowNo, prio),
		fmt.Sprintf("sendcmd 1 DB set WANC %d WBDMode %s", rowNo, wbdMode),
		fmt.Sprintf("sendcmd 1 DB set WANC %d IPMode %s", rowNo, ipMode),
		fmt.Sprintf("sendcmd 1 DB set WANC %d IsNAT %s", rowNo, isNat),
		fmt.Sprintf("sendcmd 1 DB set WANC %d IgmpProxyEnable %s", rowNo, igmp),
		fmt.Sprintf("sendcmd 1 DB set WANC %d MLDProxyEnable %s", rowNo, igmp),
	)

	if pppRowNo >= 0 {
		cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set WANCPPP %d MTU %s", pppRowNo, shQuote(mtu)))
		if req.PPPPassThrough == "0" || req.PPPPassThrough == "1" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set WANCPPP %d EnablePassThrough %s", pppRowNo, req.PPPPassThrough))
		}
		if u := strings.TrimSpace(req.PPPUser); u != "" && u != "******" {
			if _, err := sanitizeVal(u, 128); err != nil {
				return nil, err
			}
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set WANCPPP %d UserName %s", pppRowNo, shQuote(u)))
		}
		if p := strings.TrimSpace(req.PPPPass); p != "" && p != "******" {
			if _, err := sanitizeVal(p, 128); err != nil {
				return nil, err
			}
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set WANCPPP %d Password %s", pppRowNo, shQuote(p)))
		}
	}

	// Update PortBinding for this WAN if BoundPorts list was explicitly provided
	if req.BoundPorts != nil && viewName != "" {
		// Delete old bindings belonging to this WAN (in reverse row order!)
		var delRows []int
		for _, br := range binds {
			if br.Fields["WANViewName"] == viewName {
				delRows = append(delRows, br.No)
			}
		}
		sort.Sort(sort.Reverse(sort.IntSlice(delRows)))
		for _, dr := range delRows {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB delr PortBinding %d", dr))
		}
	}

	if len(cmds) > 0 {
		if _, err := m.execTelnet(strings.Join(cmds, "; "), 12*time.Second); err != nil {
			return nil, err
		}
	}

	// Add new port bindings cleanly
	if req.BoundPorts != nil && viewName != "" {
		validPorts := map[string]bool{
			"IGD.LD1.ETH1": true, "IGD.LD1.ETH2": true, "IGD.LD1.ETH3": true, "IGD.LD1.ETH4": true,
		}
		for _, port := range req.BoundPorts {
			if !validPorts[port] {
				continue
			}
			addB, _ := m.execTelnet("sendcmd 1 DB addr PortBinding; sendcmd 1 DB p PortBinding | grep '<Row No='", 8*time.Second)
			bRow := -1
			for _, mm := range regexp.MustCompile(`<Row No="(\d+)">`).FindAllStringSubmatch(addB, -1) {
				if n, e := strconv.Atoi(mm[1]); e == nil && n > bRow {
					bRow = n
				}
			}
			if bRow >= 0 {
				bCmd := fmt.Sprintf(
					"sendcmd 1 DB set PortBinding %d ViewName 'IGD.Binding%d'; sendcmd 1 DB set PortBinding %d WANViewName %s; sendcmd 1 DB set PortBinding %d LANViewName %s",
					bRow, bRow+1, bRow, shQuote(viewName), bRow, shQuote(port),
				)
				_, _ = m.execTelnet(bCmd, 8*time.Second)
			}
		}
	}

	if req.SaveFlash {
		_, _ = m.execTelnet("sendcmd 1 DB save", 10*time.Second)
	}

	return map[string]interface{}{
		"ok":          true,
		"row_no":      rowNo,
		"view_name":   viewName,
		"snapshot_id": snap.ID,
		"saved_flash": req.SaveFlash,
		"need_reboot": true,
		"note":        "WAN 配置已写入光猫数据库；新建接口或切换桥接/路由模式需保存闪存并重启光猫重建底层虚拟口后完全生效。",
	}, nil
}

func (m *ModemClient) DeleteWAN(rowNo int, saveFlash bool) (map[string]interface{}, error) {
	snap, _ := m.CreateAdminSnapshot(fmt.Sprintf("删除WAN_%d前自动备份", rowNo))
	ov, err := m.GetAdminOverview()
	if err != nil {
		return nil, err
	}
	wans, _ := ov["wans"].([]WANEntry)
	binds, _ := ov["port_binding"].([]DBRow)

	var target *WANEntry
	for i := range wans {
		if wans[i].RowNo == rowNo {
			target = &wans[i]
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("WAN row %d not found", rowNo)
	}

	cmds := []string{}
	// Remove associated PortBinding rows in reverse order
	var delB []int
	for _, br := range binds {
		if br.Fields["WANViewName"] == target.ViewName {
			delB = append(delB, br.No)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(delB)))
	for _, dr := range delB {
		cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB delr PortBinding %d", dr))
	}
	if target.PPPRowNo >= 0 {
		cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB delr WANCPPP %d", target.PPPRowNo))
	}
	if target.IPRowNo >= 0 {
		cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB delr WANCIP %d", target.IPRowNo))
	}
	cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB delr WANC %d", rowNo))
	if saveFlash {
		cmds = append(cmds, "sendcmd 1 DB save")
	}
	out, err := m.execTelnet(strings.Join(cmds, "; "), 12*time.Second)
	return map[string]interface{}{
		"ok":          err == nil,
		"snapshot_id": snap.ID,
		"output":      out,
		"need_reboot": true,
	}, err
}

func (m *ModemClient) SetVLANBinding(rowNo int, mode, rule string, saveFlash bool) (map[string]interface{}, error) {
	if mode != "0" && mode != "1" {
		return nil, errors.New("mode must be 0(端口绑定) or 1(VLAN绑定)")
	}
	rule, err := sanitizeVal(rule, 128)
	if err != nil {
		return nil, err
	}
	cmds := []string{
		fmt.Sprintf("sendcmd 1 DB set VLANBIND %d BindingMode %s", rowNo, mode),
		fmt.Sprintf("sendcmd 1 DB set VLANBIND %d BindingRule %s", rowNo, shQuote(rule)),
	}
	if saveFlash {
		cmds = append(cmds, "sendcmd 1 DB save")
	}
	out, err := m.execTelnet(strings.Join(cmds, "; "), 10*time.Second)
	return map[string]interface{}{"ok": err == nil, "output": out}, err
}

type RegUpdateReq struct {
	LOID        string `json:"loid"`
	LOIDPwd     string `json:"loid_pwd"`
	GPONPwd     string `json:"gpon_pwd"`
	RegisterID  string `json:"register_id"`
	UserName    string `json:"pdt_username"`
	SaveFlash   bool   `json:"save_flash"`
}

func (m *ModemClient) UpdateRegistration(req RegUpdateReq) (map[string]interface{}, error) {
	snap, _ := m.CreateAdminSnapshot("修改设备注册码前自动备份")
	cmds := []string{}
	add := func(tbl, field, val string, maxLen int) error {
		v := strings.TrimSpace(val)
		if v == "" || v == "******" {
			return nil
		}
		v, err := sanitizeVal(v, maxLen)
		if err != nil {
			return err
		}
		cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set %s 0 %s %s", tbl, field, shQuote(v)))
		return nil
	}
	if err := add("GPONCFG", "Loid", req.LOID, 64); err != nil {
		return nil, err
	}
	if req.LOID != "" && req.LOID != "******" {
		_ = add("PDTCTUSERINFO", "UserName", req.LOID, 64)
	}
	if err := add("PDTCTUSERINFO", "UserName", req.UserName, 64); err != nil {
		return nil, err
	}
	if err := add("GPONCFG", "LoidPwd", req.LOIDPwd, 64); err != nil {
		return nil, err
	}
	if err := add("GPONCFG", "Password", req.GPONPwd, 64); err != nil {
		return nil, err
	}
	if err := add("GPONCFG", "RegisterID", req.RegisterID, 64); err != nil {
		return nil, err
	}
	if len(cmds) == 0 {
		return nil, errors.New("未填写任何需要更新的注册字段")
	}
	if req.SaveFlash {
		cmds = append(cmds, "sendcmd 1 DB save")
	}
	out, err := m.execTelnet(strings.Join(cmds, "; "), 10*time.Second)
	return map[string]interface{}{
		"ok":          err == nil,
		"snapshot_id": snap.ID,
		"saved_flash": req.SaveFlash,
		"output":      out,
		"need_reboot": true,
	}, err
}

type LANSecReq struct {
	Section string `json:"section"` // "lan" | "dhcp" | "ipv6" | "tr069" | "auth" | "telnet" | "dmz" | "upnp" | "ethport" | "fastforward"
	// LAN
	IPAddr  string `json:"ip_addr"`
	NetMask string `json:"netmask"`
	// DHCP
	DHCPEnable string `json:"dhcp_enable"`
	MinAddr    string `json:"min_addr"`
	MaxAddr    string `json:"max_addr"`
	DNS1       string `json:"dns1"`
	// IPv6
	IPv6Mode   string `json:"ipv6_mode"`
	PrefixMode string `json:"prefix_mode"`
	// TR069
	Tr069Enable     string `json:"tr069_enable"`
	PeriodicInform  string `json:"periodic_inform"`
	UpgradesManaged string `json:"upgrades_managed"`
	ACSURL          string `json:"acs_url"`
	// Auth
	AuthRowNo  int    `json:"auth_row_no"`
	AuthEnable string `json:"auth_enable"`
	AuthPass   string `json:"auth_pass"`
	// Telnet
	TelnetLanEnable string `json:"telnet_lan_enable"`
	TelnetWanEnable string `json:"telnet_wan_enable"`
	TelnetExitTime  string `json:"telnet_exit_time"`
	TelnetUser      string `json:"telnet_user"`
	TelnetPass      string `json:"telnet_pass"`
	TelnetMaxCon    string `json:"telnet_max_con"`
	TelnetSyncPanel bool   `json:"telnet_sync_panel"`
	// DMZ / UPnP
	DMZEnable string `json:"dmz_enable"`
	DMZHost   string `json:"dmz_host"`
	UPnPEnable string `json:"upnp_enable"`
	// EthPort
	PortRowNo   int    `json:"port_row_no"`
	PortEnable  string `json:"port_enable"`
	PortIsolate string `json:"port_isolate"`
	// FastForward
	FFEPower    string `json:"ffe_power"`
	HFFPower    string `json:"hff_power"`
	BridgePower string `json:"bridge_power"`

	SaveFlash bool `json:"save_flash"`
}

func validatePersistTelnetCreds(rawUser, rawPass string) (string, string, error) {
	u := strings.TrimSpace(rawUser)
	if u == "******" {
		return "", "", errors.New("无效的 Telnet 用户名")
	}
	if u != "" {
		var err error
		if u, err = sanitizeVal(u, 64); err != nil {
			return "", "", fmt.Errorf("Telnet 用户名不合法: %v", err)
		}
	}
	p := strings.TrimSpace(rawPass)
	if p == "******" {
		return "", "", errors.New("无效的 Telnet 密码")
	}
	if p != "" {
		var err error
		if p, err = sanitizeVal(p, 64); err != nil {
			return "", "", fmt.Errorf("Telnet 密码不合法: %v", err)
		}
	}
	return u, p, nil
}

// buildPersistTelnetCmds generates sendcmd DB set commands tailored to the
// columns actually present in TelnetCfg Row 0, avoiding errors across ZTE firmware variants.
func buildPersistTelnetCmds(existingFields map[string]string, user, pass string, req LANSecReq) ([]string, []string) {
	exitTime := "999999"
	if et := strings.TrimSpace(req.TelnetExitTime); et != "" {
		if n, err := strconv.Atoi(et); err == nil && n >= 60 && n <= 9999999 {
			exitTime = strconv.Itoa(n)
		}
	}
	maxCon := "99"
	if mc := strings.TrimSpace(req.TelnetMaxCon); mc != "" {
		if n, err := strconv.Atoi(mc); err == nil && n >= 1 && n <= 99 {
			maxCon = strconv.Itoa(n)
		}
	}
	wanEnable := "0"
	if req.TelnetWanEnable == "1" {
		wanEnable = "1"
	}

	hasSchema := len(existingFields) > 0
	has := func(col string) bool {
		if !hasSchema {
			return false
		}
		_, ok := existingFields[col]
		return ok
	}

	type colSpec struct {
		col    string
		val    string
		quoted bool
		always bool // included even if schema probing yielded empty table
	}
	specs := []colSpec{
		{col: "Lan_Enable", val: "1", always: true},
		{col: "TS_Enable", val: "1"},
		{col: "Lan_EnableAfterOlt", val: "1"},
		{col: "Wan_Enable", val: wanEnable, always: true},
		{col: "Max_Con_Num", val: maxCon},
		{col: "ExitTime", val: exitTime, always: true},
		{col: "CloseServerTime", val: "9999999"},
		{col: "InitSecLvl", val: "3"},
	}
	if user != "" {
		specs = append(specs,
			colSpec{col: "TSLan_UName", val: user, quoted: true, always: true},
			colSpec{col: "TS_UName", val: user, quoted: true, always: true},
		)
	}
	if pass != "" {
		specs = append(specs,
			colSpec{col: "TSLan_UPwd", val: pass, quoted: true, always: true},
			colSpec{col: "TS_UPwd", val: pass, quoted: true, always: true},
		)
	}

	cmds := make([]string, 0, len(specs)+1)
	applied := make([]string, 0, len(specs))
	for _, s := range specs {
		if hasSchema {
			if !has(s.col) {
				continue
			}
		} else if !s.always {
			continue
		}
		v := s.val
		if s.quoted {
			v = shQuote(v)
		}
		cmd := fmt.Sprintf("sendcmd 1 DB set TelnetCfg 0 %s %s", s.col, v)
		if !hasSchema {
			cmd += " 2>/dev/null || true"
		}
		cmds = append(cmds, cmd)
		applied = append(applied, s.col)
	}
	cmds = append(cmds, "sendcmd 1 DB save")
	return cmds, applied
}

func (m *ModemClient) UpdateLANSec(req LANSecReq) (map[string]interface{}, error) {
	cmds := []string{}
	needReboot := false

	switch req.Section {
	case "lan":
		if ip := net.ParseIP(strings.TrimSpace(req.IPAddr)); ip == nil || ip.To4() == nil {
			return nil, errors.New("无效的 IPv4 管理地址")
		}
		if mask := net.ParseIP(strings.TrimSpace(req.NetMask)); mask == nil || mask.To4() == nil {
			return nil, errors.New("无效的子网掩码")
		}
		_, _ = m.CreateAdminSnapshot("修改LAN管理IP前自动备份")
		cmds = append(cmds,
			fmt.Sprintf("sendcmd 1 DB set LAND 0 IPAddr %s", shQuote(strings.TrimSpace(req.IPAddr))),
			fmt.Sprintf("sendcmd 1 DB set LAND 0 NetMask %s", shQuote(strings.TrimSpace(req.NetMask))),
		)
		needReboot = true
	case "dhcp":
		if req.DHCPEnable == "0" || req.DHCPEnable == "1" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set DHCPSHostCfg 0 Enable %s 2>/dev/null; sendcmd 1 DB set DHCPSPool 0 Enable %s 2>/dev/null", req.DHCPEnable, req.DHCPEnable))
		}
		if ip := net.ParseIP(strings.TrimSpace(req.MinAddr)); ip != nil && ip.To4() != nil {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set DHCPSPool 0 MinAddress %s", shQuote(ip.To4().String())))
		}
		if ip := net.ParseIP(strings.TrimSpace(req.MaxAddr)); ip != nil && ip.To4() != nil {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set DHCPSPool 0 MaxAddress %s", shQuote(ip.To4().String())))
		}
		if ip := net.ParseIP(strings.TrimSpace(req.DNS1)); ip != nil && ip.To4() != nil {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set DHCPSPool 0 DNSServers1 %s", shQuote(ip.To4().String())))
		}
	case "ipv6":
		if req.IPv6Mode == "1" || req.IPv6Mode == "2" || req.IPv6Mode == "3" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set DevIPv6Ctrl 0 IPMode %s", req.IPv6Mode))
		}
		if req.PrefixMode == "WANDelegated" || req.PrefixMode == "Static" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set DevIPv6Ctrl 0 PrefixMode %s", shQuote(req.PrefixMode)))
		}
	case "tr069":
		_, _ = m.CreateAdminSnapshot("修改TR069配置前自动备份")
		if req.Tr069Enable == "0" || req.Tr069Enable == "1" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set MgtServer 0 Tr069Enable %s", req.Tr069Enable))
		}
		if req.PeriodicInform == "0" || req.PeriodicInform == "1" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set MgtServer 0 PeriodicInformEnable %s", req.PeriodicInform))
		}
		if req.UpgradesManaged == "0" || req.UpgradesManaged == "1" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set MgtServer 0 UpgradesManaged %s", req.UpgradesManaged))
		}
		if u := strings.TrimSpace(req.ACSURL); u != "" {
			if _, err := sanitizeVal(u, 200); err != nil {
				return nil, err
			}
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set MgtServer 0 URL %s", shQuote(u)))
		}
	case "auth":
		if req.AuthRowNo < 0 || req.AuthRowNo > 5 {
			return nil, errors.New("invalid auth row")
		}
		if req.AuthEnable == "0" || req.AuthEnable == "1" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set DevAuthInfo %d Enable %s", req.AuthRowNo, req.AuthEnable))
		}
		if p := strings.TrimSpace(req.AuthPass); p != "" && p != "******" {
			if _, err := sanitizeVal(p, 64); err != nil {
				return nil, err
			}
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set DevAuthInfo %d Pass %s", req.AuthRowNo, shQuote(p)))
		}
	case "telnet":
		if req.TelnetLanEnable == "0" || req.TelnetLanEnable == "1" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set TelnetCfg 0 Lan_Enable %s", req.TelnetLanEnable))
		}
		if req.TelnetWanEnable == "0" || req.TelnetWanEnable == "1" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set TelnetCfg 0 Wan_Enable %s", req.TelnetWanEnable))
		}
		if et := strings.TrimSpace(req.TelnetExitTime); et != "" {
			if n, err := strconv.Atoi(et); err == nil && n >= 60 && n <= 9999999 {
				cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set TelnetCfg 0 ExitTime %d", n))
			}
		}
	case "telnet_persist":
		user, pass, err := validatePersistTelnetCreds(req.TelnetUser, req.TelnetPass)
		if err != nil {
			return nil, err
		}

		snap, _ := m.CreateAdminSnapshot("固化永久Telnet前自动备份")
		rawTel, err := m.execTelnet("sendcmd 1 DB p TelnetCfg 2>/dev/null", 8*time.Second)
		if err != nil {
			return nil, fmt.Errorf("读取光猫 TelnetCfg 表失败: %v", err)
		}
		rows := parseSendcmdTable(rawTel)
		var existingFields map[string]string
		if len(rows) > 0 {
			existingFields = rows[0].Fields
		}
		persistCmds, applied := buildPersistTelnetCmds(existingFields, user, pass, req)
		out, err := m.execTelnet(strings.Join(persistCmds, "; "), 12*time.Second)
		panelSynced := false
		if err == nil && req.TelnetSyncPanel && (user != "" || pass != "") {
			cur := LoadAppConfig()
			if user != "" {
				cur.ModemUser = user
			}
			if pass != "" {
				cur.ModemPass = pass
			}
			if saved, serr := SaveAppConfig(cur); serr == nil {
				m.UpdateConnection(saved)
				panelSynced = true
			}
		}
		return map[string]interface{}{
			"ok":             err == nil,
			"saved_flash":    true,
			"need_reboot":    false,
			"snapshot_id":    snap.ID,
			"applied_fields": applied,
			"panel_synced":   panelSynced,
			"output":         out,
		}, err
	case "dmz":
		if req.DMZEnable == "0" || req.DMZEnable == "1" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set FWDMZ 0 Enable %s", req.DMZEnable))
		}
		if ip := net.ParseIP(strings.TrimSpace(req.DMZHost)); ip != nil && ip.To4() != nil {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set FWDMZ 0 InternalHost %s", shQuote(ip.To4().String())))
		}
	case "upnp":
		if req.UPnPEnable == "0" || req.UPnPEnable == "1" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set UPnPCfg 0 EnableUPnPIGD %s", req.UPnPEnable))
		}
	case "ethport":
		if req.PortRowNo < 0 || req.PortRowNo > 3 {
			return nil, errors.New("port_row_no must be 0-3")
		}
		if req.PortEnable == "0" || req.PortEnable == "1" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set EthPortConfProduct %d Enable %s", req.PortRowNo, req.PortEnable))
		}
		if req.PortIsolate == "0" || req.PortIsolate == "1" {
			cmds = append(cmds, fmt.Sprintf("sendcmd 1 DB set EthPortConfProduct %d PortIsolateEn %s", req.PortRowNo, req.PortIsolate))
		}
	case "fastforward":
		if req.FFEPower == "0" || req.FFEPower == "1" {
			cmds = append(cmds, fmt.Sprintf("echo %s > /proc/net/fastforward/ffe_power", req.FFEPower))
		}
		if req.HFFPower == "0" || req.HFFPower == "1" {
			cmds = append(cmds, fmt.Sprintf("echo %s > /proc/net/fastforward/hff_power", req.HFFPower))
		}
		if req.BridgePower == "0" || req.BridgePower == "1" {
			cmds = append(cmds, fmt.Sprintf("echo %s > /proc/net/fastforward/bridge_power", req.BridgePower))
		}
	default:
		return nil, fmt.Errorf("unknown section %s", req.Section)
	}

	if len(cmds) == 0 {
		return nil, errors.New("无有效修改项")
	}
	if req.SaveFlash && req.Section != "fastforward" {
		cmds = append(cmds, "sendcmd 1 DB save")
	}
	out, err := m.execTelnet(strings.Join(cmds, "; "), 10*time.Second)
	return map[string]interface{}{
		"ok":          err == nil,
		"saved_flash": req.SaveFlash,
		"need_reboot": needReboot,
		"output":      out,
	}, err
}

func (m *ModemClient) SaveFlash() (map[string]interface{}, error) {
	out, err := m.execTelnet("sendcmd 1 DB save", 10*time.Second)
	return map[string]interface{}{"ok": err == nil, "output": out}, err
}

func (m *ModemClient) RebootModem() (map[string]interface{}, error) {
	out, err := m.execTelnet("sendcmd 1 DB save; (sleep 1; reboot) >/dev/null 2>&1 & echo REBOOTING", 8*time.Second)
	return map[string]interface{}{"ok": err == nil, "output": out}, err
}

var reSafePluginTarget = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{1,47}$`)

func (m *ModemClient) KillRogueSAFPlugins(target string) (map[string]interface{}, error) {
	allowed := map[string][]string{
		"b01odmv3":      {"b01odmv3"},
		"redictv3":      {"redictv3", "ipredictd"},
		"opmaintainv3":  {"opmaintainv3", "ommonitord", "diagterm"},
		"xrobotv3":      {"xrobotv3"},
		"u01v3":         {"u01v3", "m01_client"},
		"gamespeederv3": {"gamespeederv3", "vpnclient", "vpndns"},
		"inter_conndv3": {"inter_conndv3"},
		"elinkcltv3":    {"elinkcltv3"},
		"extccv3":       {"extccv3"},
		"cloudclient":   {"cloudclient", "cloudclocal"},
		"cmccdpi":       {"cmccdpi"},
		"andlink":       {"andlink"},
		"cplugin":       {"cplugin"},
		"smartgateway":  {"smartgateway"},
		"osgi-java":     {"felix", "jamvm", "osgid"},
	}
	protected := map[string]bool{
		"init": true, "procd": true, "ubusd": true, "cspd": true, "telnetd": true,
		"sshd": true, "dropbear": true, "uhttpd": true, "kthreadd": true, "busybox": true,
		"sh": true, "ash": true, "kernel": true, "my_b01": true, "netifd": true,
		"eponoam": true, "gpon_omci": true, "watchdog": true, "dbus-daemon": true, "logd": true,
	}
	var names []string
	t := strings.ToLower(strings.TrimSpace(target))
	if t != "" {
		if list, ok := allowed[t]; ok {
			names = list
		} else if reSafePluginTarget.MatchString(t) && !protected[t] {
			names = []string{t}
		} else {
			return nil, fmt.Errorf("拒绝停止受保护或非法插件名: %s", target)
		}
	} else {
		for _, v := range allowed {
			names = append(names, v...)
		}
	}
	var gdbusPrefix string
	if t != "" && reSafePluginTarget.MatchString(t) {
		gdbusPrefix = fmt.Sprintf("which gdbus >/dev/null 2>&1 && timeout -t 2 gdbus call -y -d com.ctc.appframework1 -o /com/ctc/appframework1 -m com.ctc.appframework1.AppAgent.Stop %s >/dev/null 2>&1 || true; ", t)
	}
	procdPrefix := buildSAFProcdStopPrefix(t)
	cmd := fmt.Sprintf(
		"%s%sfor name in %s; do for p in $(ps | grep -i $name | grep -v grep | grep -v my_b01 | awk '{print $1}'); do kill -9 $p 2>/dev/null; done; done; echo CLEANED",
		procdPrefix,
		gdbusPrefix,
		strings.Join(names, " "),
	)
	out, err := m.execTelnet(cmd, 12*time.Second)
	m.PollMetrics()
	return map[string]interface{}{"ok": err == nil, "target": t, "output": out}, err
}

const safSystemInitProtectedCase = "boot|cron|done|led|log|rpcd|sysfixtime|sysntpd|system|telnet|uhttpd|umount|network|firewall|dropbear|dnsmasq|odhcpd|dnsproxy|easymesh|ssdpd"

func buildSAFProcdStopPrefix(target string) string {
	var svcs []string
	switch target {
	case "gamespeederv3", "vpnclient":
		svcs = []string{"vpnclient"}
	case "cloudclient":
		svcs = []string{"cloudclt"}
	case "":
		svcs = []string{"cloudclt", "dsmonitor", "vpnclient"}
	default:
		return ""
	}
	return fmt.Sprintf(
		"if [ -d /opt/upt/framework/saf ]; then for s in %s; do if [ -s /opt/upt/apps/apps/etc/init.d/$s ]; then lxc-attach -P /opt/upt/framework -n saf -- /etc/init.d/$s stop >/dev/null 2>&1 || true; fi; done; fi; ",
		strings.Join(svcs, " "),
	)
}

func buildSAFAutostartStatusShell() string {
	return "for s in appmgr cloudclt dsmonitor; do " +
		"F=/opt/upt/apps/apps/etc/init.d/$s; R=/opt/upt/framework/saf/rootfs/etc/init.d/$s; " +
		"if grep -q ':;' \"$F\" 2>/dev/null || ([ -f \"$F\" ] && [ ! -s \"$F\" ]); then echo \"$s=0\"; " +
		"elif [ -e \"$F\" ] || [ -e \"$R\" ]; then echo \"$s=1\"; else echo \"$s=0\"; fi; " +
		"done; " +
		"for f in /opt/upt/apps/apps/etc/init.d/*; do " +
		"[ -f \"$f\" ] || continue; b=${f##*/}; " +
		"case \"$b\" in " + safSystemInitProtectedCase + "|appmgr|cloudclt|dsmonitor) continue ;; esac; " +
		"[ -s \"$f\" ] || continue; grep -q ':;' \"$f\" 2>/dev/null && continue; " +
		"if [ ! -e \"/opt/upt/framework/saf/rootfs/etc/init.d/$b\" ] || grep -qE 'respawn|procd_open_instance' \"$f\" 2>/dev/null; then echo \"$b=1\"; fi; " +
		"done"
}

func parseSAFAutostartStatus(raw string) map[string]interface{} {
	safAutoMap := map[string]bool{}
	var extraActive []string
	for _, line := range nonEmptyLines(raw) {
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		if k == "" || !reSafePluginTarget.MatchString(k) {
			continue
		}
		enabled := v == "1"
		safAutoMap[k] = enabled
		if enabled && k != "appmgr" && k != "cloudclt" && k != "dsmonitor" && k != "vpnclient" {
			extraActive = append(extraActive, k)
		}
	}
	var active []string
	for _, k := range []string{"appmgr", "cloudclt", "dsmonitor", "vpnclient"} {
		if safAutoMap[k] {
			active = append(active, k)
		}
	}
	sort.Strings(extraActive)
	active = append(active, extraActive...)
	return map[string]interface{}{
		"appmgr_enabled":    safAutoMap["appmgr"],
		"cloudclt_enabled":  safAutoMap["cloudclt"],
		"dsmonitor_enabled": safAutoMap["dsmonitor"],
		"vpnclient_enabled": safAutoMap["vpnclient"],
		"active_services":   active,
		"persist_disabled":  len(active) == 0,
	}
}

func buildSAFAutostartDisableShells() (string, string) {
	cmd1 := "mkdir -p /opt/upt/apps/info/initd_backup; T=''; " +
		"for s in appmgr cloudclt dsmonitor vpnclient; do " +
		"if [ -e \"/opt/upt/apps/apps/etc/init.d/$s\" ] || [ -e \"/opt/upt/framework/saf/rootfs/etc/init.d/$s\" ]; then T=\"$T $s\"; fi; " +
		"done; " +
		"for f in /opt/upt/apps/apps/etc/init.d/*; do " +
		"[ -f \"$f\" ] || continue; b=${f##*/}; " +
		"case \"$b\" in " + safSystemInitProtectedCase + "|appmgr|cloudclt|dsmonitor|vpnclient) continue ;; esac; " +
		"[ -s \"$f\" ] || continue; grep -q ':;' \"$f\" 2>/dev/null && continue; " +
		"if [ ! -e \"/opt/upt/framework/saf/rootfs/etc/init.d/$b\" ] || grep -qE 'respawn|procd_open_instance' \"$f\" 2>/dev/null; then T=\"$T $b\"; fi; " +
		"done; " +
		"printf '%s\\n' \"$T\" > /tmp/.mp_saf_targets; " +
		"for s in $T; do " +
		"BKP=/opt/upt/apps/info/initd_backup/$s; ORIG=/opt/upt/framework/saf/rootfs/etc/init.d/$s; CUR=/opt/upt/apps/apps/etc/init.d/$s; " +
		"if [ ! -s \"$BKP\" ]; then " +
		"if [ -s \"$ORIG\" ]; then cp -a \"$ORIG\" \"$BKP\" 2>/dev/null || true; " +
		"elif [ -s \"$CUR\" ] && ! grep -q ':;' \"$CUR\" 2>/dev/null; then cp -a \"$CUR\" \"$BKP\" 2>/dev/null || true; " +
		"elif [ \"$s\" = \"vpnclient\" ] && [ -s /opt/upt/apps/apps/opt/apps/gamespeederv3/files/vpnclient.init ]; then cp -a /opt/upt/apps/apps/opt/apps/gamespeederv3/files/vpnclient.init \"$BKP\" 2>/dev/null || true; " +
		"fi; fi; done; echo SAF_BKP_OK"

	cmd2 := "T=$(cat /tmp/.mp_saf_targets 2>/dev/null); [ -z \"$T\" ] && T=\"appmgr cloudclt dsmonitor\"; rm -f /tmp/.mp_saf_targets; " +
		"for s in $T; do " +
		"lxc-attach -P /opt/upt/framework -n saf -- /etc/init.d/$s stop >/dev/null 2>&1 || true; " +
		"lxc-attach -P /opt/upt/framework -n saf -- /etc/init.d/$s disable >/dev/null 2>&1 || true; " +
		"printf '#!/bin/sh /etc/rc.common\\nUSE_PROCD=1\\nstart_service() { :; }\\n' | " +
		"lxc-attach -P /opt/upt/framework -n saf -- sh -c \"cat > /etc/init.d/$s && chmod 755 /etc/init.d/$s && rm -f /etc/rc.d/S*$s\"; " +
		"done; " +
		"for n in appmgr cloudclient cloudclocal dsmonitor b01odmv3 redictv3 ipredictd opmaintainv3 ommonitord diagterm xrobotv3 u01v3 m01_client gamespeederv3 vpnclient vpndns inter_conndv3 elinkcltv3 extccv3; do " +
		"for p in $(ps | grep -i $n | grep -v grep | grep -v my_b01 | awk '{print $1}'); do kill -9 $p 2>/dev/null; done; done; " +
		"sync; echo SAF_DISABLED_OK"
	return cmd1, cmd2
}

func buildSAFAutostartRestoreShell() string {
	return "T=\"appmgr cloudclt dsmonitor\"; " +
		"if [ -e /opt/upt/apps/apps/etc/init.d/vpnclient ] || [ -s /opt/upt/apps/info/initd_backup/vpnclient ] || [ -s /opt/upt/apps/apps/opt/apps/gamespeederv3/files/vpnclient.init ]; then T=\"$T vpnclient\"; fi; " +
		"for f in /opt/upt/apps/info/initd_backup/*; do " +
		"[ -s \"$f\" ] || continue; b=${f##*/}; " +
		"case \"$b\" in " + safSystemInitProtectedCase + "|appmgr|cloudclt|dsmonitor|vpnclient) continue ;; esac; " +
		"T=\"$T $b\"; done; " +
		"for s in $T; do " +
		"SRC=/opt/upt/apps/info/initd_backup/$s; [ ! -s \"$SRC\" ] && SRC=/opt/upt/framework/saf/rootfs/etc/init.d/$s; " +
		"[ ! -s \"$SRC\" ] && [ \"$s\" = \"vpnclient\" ] && SRC=/opt/upt/apps/apps/opt/apps/gamespeederv3/files/vpnclient.init; " +
		"if [ -s \"$SRC\" ]; then " +
		"cat \"$SRC\" | lxc-attach -P /opt/upt/framework -n saf -- sh -c \"cat > /etc/init.d/$s && chmod 755 /etc/init.d/$s\"; " +
		"lxc-attach -P /opt/upt/framework -n saf -- /etc/init.d/$s enable >/dev/null 2>&1 || true; " +
		"lxc-attach -P /opt/upt/framework -n saf -- /etc/init.d/$s start >/dev/null 2>&1 || true; " +
		"fi; done; sync; echo SAF_RESTORED_OK"
}

// SetSAFAutostart persistently disables or restores SAF plugin launcher services
// (appmgr, cloudclt, dsmonitor, vpnclient and any plugin-added respawn services) inside the SAF LXC container overlayfs.
// Original vendor init scripts are backed up in /opt/upt/apps/info/initd_backup.
func (m *ModemClient) SetSAFAutostart(enable bool) (map[string]interface{}, error) {
	chkOut, chkErr := m.execTelnet("[ -d /opt/upt/framework/saf ] && echo HAS_SAF || echo NO_SAF", 6*time.Second)
	if chkErr == nil && strings.Contains(chkOut, "NO_SAF") {
		return map[string]interface{}{
			"ok":      false,
			"enabled": enable,
			"output":  chkOut,
		}, errors.New("当前光猫不含电信 SAF/LXC 容器（可能为移动 OSGi/Java 或通用固件），请使用「一键封堵 TR069」+ 删除管理 WAN + 纯桥接断网隔离")
	}
	if !enable {
		cmd1, cmd2 := buildSAFAutostartDisableShells()
		out1, err1 := m.execTelnet(cmd1, 15*time.Second)
		if err1 != nil {
			return map[string]interface{}{"ok": false, "enabled": false, "output": out1}, err1
		}
		out2, err2 := m.execTelnet(cmd2, 18*time.Second)
		m.PollMetrics()
		return map[string]interface{}{"ok": err2 == nil, "enabled": false, "output": out1 + "\n" + out2}, err2
	}

	cmd := buildSAFAutostartRestoreShell()
	out, err := m.execTelnet(cmd, 18*time.Second)
	m.PollMetrics()
	return map[string]interface{}{"ok": err == nil, "enabled": true, "output": out}, err
}
