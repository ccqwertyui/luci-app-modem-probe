package main

import (
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type AuditMsecStatus struct {
	FirmwarePresent bool     `json:"firmware_present"`
	Deployed        bool     `json:"deployed"`
	Running         bool     `json:"running"`
	ProcessLines    []string `json:"process_lines"`
	Endpoints       []string `json:"endpoints"`
	FeedbackEnable  bool     `json:"feedback_enable"`
	SafeCatV4Count  int      `json:"safecat_v4_count"`
	SafeCatV6Count  int      `json:"safecat_v6_count"`
	SafeCatPkts     int64    `json:"safecat_drop_pkts"`
	SafeCatBytes    int64    `json:"safecat_drop_bytes"`
}

type AuditListener struct {
	Proto      string `json:"proto"`
	LocalAddr  string `json:"local_addr"`
	Port       string `json:"port"`
	Process    string `json:"process"`
	WanDropped bool   `json:"wan_dropped"`
	Severity   string `json:"severity"` // "high" | "warn" | "info" | "ok"
	Note       string `json:"note"`
}

type AuditDaemonInfo struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
	Role    string `json:"role"`
}

type AuditOutboundConn struct {
	Proto      string `json:"proto"`
	LocalAddr  string `json:"local_addr"`
	RemoteAddr string `json:"remote_addr"`
	State      string `json:"state"`
	Process    string `json:"process"`
}

type AuditMTDPart struct {
	Dev      string `json:"dev"`
	SizeHex  string `json:"size_hex"`
	SizeMiB  string `json:"size_mib"`
	EraseHex string `json:"erase_hex"`
	Name     string `json:"name"`
}

type RouterIsolationStatus struct {
	Active         bool     `json:"active"`
	ModemIP        string   `json:"modem_ip"`
	DropPkts       int64    `json:"drop_pkts"`
	DropBytes      int64    `json:"drop_bytes"`
	ProbeBlockList []string `json:"probe_block_list"`
	Error          string   `json:"error,omitempty"`
}

type HostAuditReport struct {
	OK          bool                  `json:"ok"`
	CheckedAt   int64                 `json:"checked_at"`
	WanMode     string                `json:"wan_mode"`
	InputPolicy string                `json:"input_policy"`
	MsecProbe   AuditMsecStatus       `json:"msec_probe"`
	Listeners   []AuditListener       `json:"listeners"`
	Daemons     []AuditDaemonInfo     `json:"daemons"`
	Outbound    []AuditOutboundConn   `json:"outbound"`
	LeftoverNAT []string              `json:"leftover_nat"`
	Isolation   RouterIsolationStatus `json:"isolation"`
	Advice      []string              `json:"advice"`
	Error       string                `json:"error,omitempty"`
}

type HardwareProfile struct {
	OK             bool           `json:"ok"`
	CheckedAt      int64          `json:"checked_at"`
	BoardType      string         `json:"board_type"`
	VID            string         `json:"vid"`
	CPUName        string         `json:"cpu_name"`
	BoardInfo      string         `json:"board_info"`
	PortInfo       string         `json:"port_info"`
	PonMode        string         `json:"pon_mode"`
	Eth0Line       string         `json:"eth0_line"`
	EthernetMacRaw string         `json:"ethernet_mac_raw"`
	I2CDevices     []string       `json:"i2c_devices"`
	MTDParts       []AuditMTDPart `json:"mtd_parts"`
	ParamTagSizeMB int            `json:"param_tag_size_mb"`
	Warnings       []string       `json:"warnings"`
	Error          string         `json:"error,omitempty"`
}

var (
	guardNftTable   = "modem_probe_guard"
	guardNftComment = "mp_modem_egress_guard"
	probeBlockList  = []string{
		"189cube.com",
		"189smarthome.com",
		"securitycat.damddos.com",
		"101.89.180.237",
	}
	reAddrHostPort = regexp.MustCompile(`"addr"\s*:\s*"([^"]+)"`)
	reNumEntries   = regexp.MustCompile(`Number of entries:\s*(\d+)`)
	rePktLine      = regexp.MustCompile(`^\s*(\d+)\s+(\d+[KMG]?)\s+(ACCEPT|DROP|REJECT|RETURN|MASQUERADE|SNAT|DNAT|REDIRECT)\b`)
	reListenPort   = regexp.MustCompile(`(?:dpt|dports)[: ]([0-9,]+)`)
)

func parseHumanSizeBytes(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	mult := int64(1)
	last := s[len(s)-1]
	switch last {
	case 'K', 'k':
		mult = 1024
		s = s[:len(s)-1]
	case 'M', 'm':
		mult = 1024 * 1024
		s = s[:len(s)-1]
	case 'G', 'g':
		mult = 1024 * 1024 * 1024
		s = s[:len(s)-1]
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0
	}
	return v * mult
}

func parseAuditIptablesWanDrops(iptRaw string) (string, map[string]bool, int64, int64) {
	policy := "UNKNOWN"
	wanDrops := map[string]bool{}
	var scPkts, scBytes int64
	curChain := ""
	pendingRule := ""

	flushLine := func(line string) {
		if line == "" {
			return
		}
		if curChain == "safeCat_filter" {
			if mm := rePktLine.FindStringSubmatch(line); len(mm) >= 3 && strings.Contains(line, "safecat") {
				p, _ := strconv.ParseInt(mm[1], 10, 64)
				scPkts += p
				scBytes += parseHumanSizeBytes(mm[2])
			}
		}
		if strings.Contains(line, "DEVWL match:WANDEV") && (strings.Contains(line, " DROP ") || curChain == "srvdrop") {
			for _, m := range reListenPort.FindAllStringSubmatch(line, -1) {
				for _, pt := range strings.Split(m[1], ",") {
					pt = strings.TrimSpace(pt)
					if pt != "" {
						wanDrops[pt] = true
					}
				}
			}
		}
	}

	for _, rawLine := range strings.Split(iptRaw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "pkts ") {
			continue
		}
		if strings.HasPrefix(line, "Chain ") {
			flushLine(pendingRule)
			pendingRule = ""
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				curChain = fields[1]
			}
			if curChain == "INPUT" {
				if idx := strings.Index(line, "policy "); idx >= 0 {
					rest := strings.Fields(line[idx+7:])
					if len(rest) > 0 {
						policy = rest[0]
					}
				}
			}
			continue
		}
		// ZTE busybox/iptables occasionally wraps long match extensions on a second line.
		if rePktLine.MatchString(line) {
			flushLine(pendingRule)
			pendingRule = line
		} else if pendingRule != "" {
			pendingRule += " " + line
		} else {
			flushLine(line)
		}
	}
	flushLine(pendingRule)
	return policy, wanDrops, scPkts, scBytes
}

func splitHostPortToken(tok string) (string, string) {
	if idx := strings.LastIndex(tok, ":"); idx >= 0 {
		return tok[:idx], tok[idx+1:]
	}
	return tok, ""
}

func parseAuditListeners(netstatRaw string, wanDrops map[string]bool, wanMode string) []AuditListener {
	seen := map[string]bool{}
	var out []AuditListener
	for _, rawLine := range strings.Split(netstatRaw, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "tcp") && !strings.HasPrefix(line, "udp") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		proto := fields[0]
		state := ""
		proc := fields[len(fields)-1]
		if strings.HasPrefix(proto, "tcp") {
			if len(fields) < 7 {
				continue
			}
			state = fields[5]
			if state != "LISTEN" {
				continue
			}
		} else if !strings.Contains(fields[3], ":") {
			continue
		}
		host, port := splitHostPortToken(fields[3])
		if port == "" || port == "*" {
			continue
		}
		if strings.HasPrefix(host, "127.") || host == "::1" {
			continue
		}
		key := proto + "|" + host + "|" + port + "|" + proc
		if seen[key] {
			continue
		}
		seen[key] = true

		wanDropped := wanDrops[port]
		sev := "info"
		note := "常规服务监听"
		procLow := strings.ToLower(proc)
		switch {
		case strings.Contains(procLow, "buservice") || port == "17999":
			if !wanDropped {
				if wanMode == "router" || wanMode == "mixed" {
					sev = "high"
					note = "全网段监听 (0.0.0.0:17999) 且 iptables 未见 WANDEV 丢弃规则；路由模式下存在暴露面风险"
				} else {
					sev = "warn"
					note = "全网段监听且未见 WANDEV 显式 DROP；当前因纯桥接无 WAN 三层 IP 得以缓解，仍建议隔离不可信来宾"
				}
			} else {
				sev = "ok"
				note = "WAN 侧已拦截，仅限内网访问"
			}
		case port == "23" || strings.Contains(procLow, "telnetd"):
			sev = "info"
			if wanDropped {
				note = "仅绑定管理 IP 且 WAN 侧已丢弃，供本面板及本地调试使用"
			} else {
				note = "Telnet 管理端口，请勿对不可信终端开放"
			}
		case port == "52869" || port == "1900" || strings.Contains(procLow, "upnpd"):
			sev = "warn"
			note = "UPnP 服务常驻，WAN 侧已丢弃；若不使用 UPnP 映射可降低暴露"
		case port == "80" || port == "8080":
			sev = "ok"
			note = "光猫 Web 管理端口（WAN 侧已丢弃）"
		case port == "53" || port == "547":
			sev = "ok"
			note = "基础 DNS / DHCPv6 服务"
		}
		if !wanDropped && sev == "info" && (host == "0.0.0.0" || host == "::") {
			sev = "warn"
			note = "监听于全网卡且未匹配显式 WANDEV DROP 规则"
		}
		out = append(out, AuditListener{
			Proto:      proto,
			LocalAddr:  fields[3],
			Port:       port,
			Process:    proc,
			WanDropped: wanDropped,
			Severity:   sev,
			Note:       note,
		})
	}
	return out
}

func parseAuditMsecProbe(fwPresentRaw, deployedRaw, psRaw, cfgRaw, scat4Raw, scat6Raw string, scPkts, scBytes int64) AuditMsecStatus {
	st := AuditMsecStatus{
		FirmwarePresent: strings.Contains(fwPresentRaw, "YES"),
		Deployed:        strings.Contains(deployedRaw, "YES"),
		ProcessLines:    []string{},
		Endpoints:       []string{},
		FeedbackEnable:  strings.Contains(cfgRaw, `"feedback_enable":true`) || strings.Contains(cfgRaw, `"feedback_enable": true`),
		SafeCatPkts:     scPkts,
		SafeCatBytes:    scBytes,
	}
	for _, line := range nonEmptyLines(psRaw) {
		low := strings.ToLower(line)
		if strings.Contains(low, "msecprobe") {
			st.Running = true
			st.ProcessLines = append(st.ProcessLines, line)
		}
	}
	epSeen := map[string]bool{}
	for _, m := range reAddrHostPort.FindAllStringSubmatch(cfgRaw, -1) {
		v := strings.TrimSpace(m[1])
		if v != "" && !epSeen[v] {
			epSeen[v] = true
			st.Endpoints = append(st.Endpoints, v)
		}
	}
	if m := reNumEntries.FindStringSubmatch(scat4Raw); len(m) == 2 {
		st.SafeCatV4Count, _ = strconv.Atoi(m[1])
	}
	if m := reNumEntries.FindStringSubmatch(scat6Raw); len(m) == 2 {
		st.SafeCatV6Count, _ = strconv.Atoi(m[1])
	}
	return st
}

func parseAuditDaemons(psRaw string) []AuditDaemonInfo {
	defs := []struct {
		name string
		role string
	}{
		{"msecprobe", "安全猫（第二套宿主级探针，默认应保持未运行）"},
		{"buservice", "运营商业务控制与诊断 HTTP 服务 (:17999)"},
		{"tr069d", "TR-069 / ACS 远程管理客户端"},
		{"mqttd", "MQTT 云端控制长连接服务"},
		{"plugagent", "SAF 插件代理守护进程"},
		{"ctsgw_proxyd", "电信网关 D-Bus 代理"},
		{"upnpd", "UPnP 端口映射服务 (:52869 / UDP 1900)"},
		{"faultprocd", "故障监测与上报守护进程"},
		{"statistics", "设备运行统计守护进程"},
	}
	lowPS := strings.ToLower(psRaw)
	out := make([]AuditDaemonInfo, 0, len(defs))
	for _, d := range defs {
		out = append(out, AuditDaemonInfo{
			Name:    d.name,
			Running: strings.Contains(lowPS, strings.ToLower(d.name)),
			Role:    d.role,
		})
	}
	return out
}

func parseAuditOutbound(netstatRaw, modemHost, routerLocalIP string) []AuditOutboundConn {
	var out []AuditOutboundConn
	for _, rawLine := range strings.Split(netstatRaw, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "tcp") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		state := fields[5]
		if state != "ESTABLISHED" && state != "SYN_SENT" && state != "SYN_RECV" {
			continue
		}
		remoteHost, _ := splitHostPortToken(fields[4])
		if remoteHost == "" || strings.HasPrefix(remoteHost, "127.") || remoteHost == "::1" {
			continue
		}
		if routerLocalIP != "" && remoteHost == routerLocalIP {
			continue
		}
		if modemHost != "" && remoteHost == modemHost {
			continue
		}
		out = append(out, AuditOutboundConn{
			Proto:      fields[0],
			LocalAddr:  fields[3],
			RemoteAddr: fields[4],
			State:      state,
			Process:    fields[6],
		})
	}
	return out
}

func parseAuditLeftoverNAT(natRaw string) []string {
	var out []string
	curChain := ""
	for _, rawLine := range strings.Split(natRaw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "pkts ") {
			continue
		}
		if strings.HasPrefix(line, "Chain ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				curChain = fields[1]
			}
			continue
		}
		if curChain == "FWK_APP_PRE" || curChain == "FWK_APP_POST" || curChain == "dnsHiJack_nat" {
			out = append(out, "["+curChain+"] "+line)
		}
	}
	return out
}

func GetRouterIsolationStatus(modemIP string) RouterIsolationStatus {
	st := RouterIsolationStatus{
		ModemIP:        modemIP,
		ProbeBlockList: append([]string(nil), probeBlockList...),
	}
	if !hasNftTable("inet", guardNftTable) {
		return st
	}
	out, err := exec.Command("nft", "-a", "list", "table", "inet", guardNftTable).Output()
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Active = true
	reCnt := regexp.MustCompile(`counter packets (\d+) bytes (\d+)`)
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, guardNftComment) {
			if mm := reCnt.FindStringSubmatch(line); len(mm) == 3 {
				st.DropPkts, _ = strconv.ParseInt(mm[1], 10, 64)
				st.DropBytes, _ = strconv.ParseInt(mm[2], 10, 64)
			}
		}
	}
	return st
}

func SetRouterModemIsolation(modemIP string, enable bool) RouterIsolationStatus {
	modemIP = strings.TrimSpace(modemIP)
	_ = exec.Command("nft", "delete", "table", "inet", guardNftTable).Run()
	if !enable {
		return GetRouterIsolationStatus(modemIP)
	}
	ip := net.ParseIP(modemIP)
	if ip == nil || ip.To4() == nil {
		st := GetRouterIsolationStatus(modemIP)
		st.Error = "无效的光猫 IPv4 地址，无法安装隔离规则"
		return st
	}
	var script strings.Builder
	script.WriteString(fmt.Sprintf("add table inet %s\n", guardNftTable))
	script.WriteString(fmt.Sprintf("add chain inet %s forward { type filter hook forward priority -5; policy accept; }\n", guardNftTable))
	script.WriteString(fmt.Sprintf("add rule inet %s forward ip saddr %s ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } counter return\n", guardNftTable, modemIP))
	script.WriteString(fmt.Sprintf("add rule inet %s forward ip saddr %s counter drop comment \"%s\"\n", guardNftTable, modemIP, guardNftComment))

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		st := GetRouterIsolationStatus(modemIP)
		st.Error = fmt.Sprintf("写入 nftables 隔离规则失败: %v (%s)", err, strings.TrimSpace(string(out)))
		return st
	}
	return GetRouterIsolationStatus(modemIP)
}

func (m *ModemClient) RunHostSecurityAudit() (HostAuditReport, error) {
	m.stateMu.RLock()
	wanMode := m.caps.WanModeSummary
	modemHost := m.host
	bindIface := m.bindIface
	m.stateMu.RUnlock()
	if wanMode == "" {
		wanMode = "unknown"
	}
	rep := HostAuditReport{
		CheckedAt: time.Now().Unix(),
		WanMode:   wanMode,
		Isolation: GetRouterIsolationStatus(modemHost),
	}

	cmd := strings.Join([]string{
		"echo '@@MSEC_FW@@'; ([ -d /kmodule/msec_probe ] || [ -f /kmodule/bin/msec_probe.sh ]) && echo YES || echo NO",
		"echo '@@MSEC_DEP@@'; [ -d /opt/upt/apps/msec_probe ] && echo YES || echo NO",
		"echo '@@MSEC_CFG@@'; cat /kmodule/msec_probe/files/config 2>/dev/null || true",
		"echo '@@PS@@'; ps 2>/dev/null || true",
		"echo '@@NETSTAT@@'; netstat -anp 2>/dev/null | sed -n '1,120p'",
		"echo '@@IPT@@'; iptables -L -n -v 2>/dev/null | sed -n '1,180p'",
		"echo '@@NAT@@'; iptables -t nat -L -n -v 2>/dev/null | sed -n '1,120p'",
		"echo '@@SCAT4@@'; ipset list safecat 2>/dev/null | sed -n '1,15p'",
		"echo '@@SCAT6@@'; ipset list safecatv6 2>/dev/null | sed -n '1,15p'",
	}, "; ")

	out, err := m.execTelnet(cmd, 15*time.Second)
	if err != nil {
		rep.Error = err.Error()
		return rep, err
	}
	sec := splitSections(out)
	policy, wanDrops, scPkts, scBytes := parseAuditIptablesWanDrops(sec["IPT"])
	routerLocalIP := detectRouteLocalIPFor(modemHost, bindIface)

	rep.OK = true
	rep.InputPolicy = policy
	rep.MsecProbe = parseAuditMsecProbe(sec["MSEC_FW"], sec["MSEC_DEP"], sec["PS"], sec["MSEC_CFG"], sec["SCAT4"], sec["SCAT6"], scPkts, scBytes)
	rep.Listeners = parseAuditListeners(sec["NETSTAT"], wanDrops, wanMode)
	rep.Daemons = parseAuditDaemons(sec["PS"])
	rep.Outbound = parseAuditOutbound(sec["NETSTAT"], modemHost, routerLocalIP)
	rep.LeftoverNAT = parseAuditLeftoverNAT(sec["NAT"])

	var advice []string
	if rep.MsecProbe.Running {
		advice = append(advice, "检测到隐藏第二探针 msecprobe 正在运行，建议点击「紧急停用并清空集合」并在软路由侧开启隔离。")
	} else if rep.MsecProbe.FirmwarePresent {
		advice = append(advice, "固件中预置了第二套探针 msec_probe（安全猫），当前处于未部署休眠状态。")
	}
	for _, l := range rep.Listeners {
		if l.Port == "17999" && !l.WanDropped {
			if wanMode == "bridge" {
				advice = append(advice, "buservice (:17999) 未见 WAN 侧丢弃规则，当前因纯桥接无 WAN 三层地址缓解，但仍建议仅面向可信管理内网开放。")
			} else {
				advice = append(advice, "buservice (:17999) 对全部网卡监听且缺少 WAN 侧 DROP 规则，路由模式下请务必通过防火墙限制。")
			}
			break
		}
	}
	if !rep.Isolation.Active {
		advice = append(advice, "建议开启下方「软路由出网隔离」，防止光猫在非调试期间主动连接运营商上报端点，并在 AdGuardHome/OpenGFW 中屏蔽探针域名。")
	}
	if len(rep.Outbound) > 0 {
		advice = append(advice, fmt.Sprintf("当前存在 %d 条除本控制通道外的活跃外部 TCP 连接，请核对上方外联清单。", len(rep.Outbound)))
	}
	rep.Advice = advice
	return rep, nil
}

func (m *ModemClient) NeutralizeMsecProbe() (HostAuditReport, error) {
	modemHost, _, _, _, _, _ := m.connParams()
	cmd := "killall msecprobe msecprobe-inner 2>/dev/null || true; " +
		"ipset flush safecat 2>/dev/null || true; " +
		"ipset flush safecatv6 2>/dev/null || true"
	if _, err := m.execTelnet(cmd, 10*time.Second); err != nil {
		return HostAuditReport{Error: err.Error(), Isolation: GetRouterIsolationStatus(modemHost)}, err
	}
	return m.RunHostSecurityAudit()
}

func parseMTDParts(raw string) ([]AuditMTDPart, int) {
	var out []AuditMTDPart
	paramTagMB := 0
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "dev:") {
			continue
		}
		q1 := strings.Index(line, "\"")
		q2 := strings.LastIndex(line, "\"")
		if q1 < 0 || q2 <= q1 {
			continue
		}
		name := line[q1+1 : q2]
		fields := strings.Fields(strings.TrimSpace(line[:q1]))
		if len(fields) < 3 {
			continue
		}
		szVal, _ := strconv.ParseInt(fields[1], 16, 64)
		szMiB := fmt.Sprintf("%.1f MiB", float64(szVal)/(1024*1024))
		if szVal%(1024*1024) == 0 {
			szMiB = fmt.Sprintf("%d MiB", szVal/(1024*1024))
		}
		if name == "parameter tags" {
			paramTagMB = int(szVal / (1024 * 1024))
		}
		out = append(out, AuditMTDPart{
			Dev:      strings.TrimSuffix(fields[0], ":"),
			SizeHex:  "0x" + fields[1],
			SizeMiB:  szMiB,
			EraseHex: "0x" + fields[2],
			Name:     name,
		})
	}
	return out, paramTagMB
}

func (m *ModemClient) GetHardwareProfile() (HardwareProfile, error) {
	prof := HardwareProfile{CheckedAt: time.Now().Unix()}
	cmd := strings.Join([]string{
		"echo '@@BTYPE@@'; cat /proc/capability/boardtype 2>/dev/null || true",
		"echo '@@BINFO@@'; cat /proc/capability/boardinfo 2>/dev/null || true",
		"echo '@@PINFO@@'; cat /proc/capability/portinfo 2>/dev/null || true",
		"echo '@@ETHMAC@@'; cat /proc/capability/ethernetmac 2>/dev/null || true",
		"echo '@@PONM@@'; cat /proc/capability/ponmode 2>/dev/null; cat /proc/capability/def_ponmode 2>/dev/null; cat /proc/capability/rec_ponmode 2>/dev/null",
		"echo '@@I2C@@'; ls /sys/bus/i2c/devices 2>/dev/null || true",
		"echo '@@MTD@@'; cat /proc/mtd 2>/dev/null || true",
	}, "; ")

	out, err := m.execTelnet(cmd, 12*time.Second)
	if err != nil {
		prof.Error = err.Error()
		return prof, err
	}
	sec := splitSections(out)
	prof.OK = true
	prof.BoardInfo = sec["BINFO"]
	prof.PortInfo = sec["PINFO"]
	prof.PonMode = sec["PONM"]
	prof.EthernetMacRaw = sec["ETHMAC"]

	for _, line := range nonEmptyLines(sec["BTYPE"]) {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		switch k {
		case "type":
			prof.BoardType = v
		case "vid":
			prof.VID = v
		case "cpuname":
			prof.CPUName = v
		}
	}
	for _, line := range nonEmptyLines(sec["ETHMAC"]) {
		if strings.HasPrefix(line, "eth0 ") {
			prof.Eth0Line = line
			break
		}
	}
	i2cSet := map[string]bool{}
	for _, tok := range strings.Fields(sec["I2C"]) {
		if tok != "" && !i2cSet[tok] {
			i2cSet[tok] = true
			prof.I2CDevices = append(prof.I2CDevices, tok)
		}
	}
	sort.Strings(prof.I2CDevices)
	prof.MTDParts, prof.ParamTagSizeMB = parseMTDParts(sec["MTD"])

	if prof.ParamTagSizeMB >= 4 {
		prof.Warnings = append(prof.Warnings, fmt.Sprintf("检测到 parameter tags 分区为 %d MiB（内含 BOB 光路与厂区校准参数），若未来研究第三方 OpenWrt/ZWRT 移植，切勿按 2 MiB 模板覆盖！", prof.ParamTagSizeMB))
	}
	if strings.Contains(sec["ETHMAC"], "2500Mbps") && strings.Contains(sec["ETHMAC"], "ZTE") {
		prof.Warnings = append(prof.Warnings, "2.5G 口 eth0 当前报告 PhyMnf=ZTE / XFI_CAB，部分同代机器可能是 RTL8221B/8226B 或 ZX279051，移植 DTS 前需核实 MDIO PHY ID。")
	}
	return prof, nil
}
