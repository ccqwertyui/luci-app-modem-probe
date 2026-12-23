package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultConfigPath = "/etc/modem-probe/config.json"

type AppConfig struct {
	ModemHost    string `json:"modem_host"`
	ModemPort    string `json:"modem_port"`
	ModemUser    string `json:"modem_user"`
	ModemPass    string `json:"modem_pass"`
	IngestAddr   string `json:"ingest_addr"` // e.g. "192.168.1.254:9900" or "" (auto-detect)
	LandingPort  int    `json:"landing_port"`
	ConfigPath   string `json:"config_path,omitempty"`
	DetectedIP   string `json:"detected_ingest_ip,omitempty"`
	Configured   bool   `json:"-"`
}

type SiblingVLANInfo struct {
	Device       string `json:"device"`
	VLANID       string `json:"vlan_id"`
	LogicalIface string `json:"logical_iface,omitempty"`
	FirewallZone string `json:"firewall_zone,omitempty"`
	RuleAllowed  bool   `json:"rule_allowed"`
}

type ModemCapabilities struct {
	Online            bool              `json:"online"`
	Error             string            `json:"error,omitempty"`
	ModelName         string            `json:"model_name"`
	Arch              string            `json:"arch"`
	KernelVer         string            `json:"kernel_ver"`
	HasSendcmd        bool              `json:"has_sendcmd"`
	HasDnsCheat       bool              `json:"has_dnscheat"`
	HasB01Plugin      bool              `json:"has_b01_plugin"`
	HasUrlRedir       bool              `json:"has_urlredir"`
	HasEbtDns         bool              `json:"has_ebt_dns"`
	HasDiagterm       bool              `json:"has_diagterm"`
	HasMsecProbe      bool              `json:"has_msec_probe"`
	HasSafeCatIpset   bool              `json:"has_safecat_ipset"`
	HasCapabilityProc bool              `json:"has_capability_proc"`
	WanModeSummary    string            `json:"wan_mode_summary"` // "bridge" | "router" | "mixed" | "unknown"
	RouterIngestIP    string            `json:"router_ingest_ip"`
	IngestReachOK     bool              `json:"ingest_reach_ok"`
	IngestProbeOK     int               `json:"ingest_probe_ok"`
	IngestProbeTotal  int               `json:"ingest_probe_total"`
	IngestReachDetail string            `json:"ingest_reach_detail,omitempty"`
	ModemRouteDev     string            `json:"modem_route_dev,omitempty"`
	ModemRouteZone    string            `json:"modem_route_zone,omitempty"`
	ModemRouteAllowed bool              `json:"modem_route_allowed"`
	SiblingVLANs      []SiblingVLANInfo `json:"sibling_vlans,omitempty"`
	CheckedAt         int64             `json:"checked_at"`
}

var cfgMu sync.RWMutex

func configFilePath() string {
	return envOr("CONFIG_PATH", defaultConfigPath)
}

// detectRouteLocalIP finds the router's local IP used to reach targetHost (no packets actually sent on UDP dial).
func detectRouteLocalIP(targetHost string) string {
	host := strings.TrimSpace(targetHost)
	if host == "" {
		host = "192.168.1.1"
	}
	conn, err := net.DialTimeout("udp4", net.JoinHostPort(host, "23"), 2*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
		return ua.IP.String()
	}
	return ""
}

func resolveIngestHostPort(cfg AppConfig) string {
	raw := strings.TrimSpace(cfg.IngestAddr)
	if raw != "" && !strings.EqualFold(raw, "auto") {
		if !strings.Contains(raw, ":") {
			raw += ":9900"
		}
		return raw
	}
	if ip := detectRouteLocalIP(cfg.ModemHost); ip != "" {
		return ip + ":9900"
	}
	return envOr("LISTEN_LAN", defaultListenLAN)
}

func LoadAppConfig() AppConfig {
	cfgMu.RLock()
	defer cfgMu.RUnlock()

	cfg := AppConfig{
		ModemHost:   envOr("MODEM_HOST", "192.168.1.1"),
		ModemPort:   envOr("MODEM_PORT", "23"),
		ModemUser:   envOr("MODEM_USER", "root"),
		ModemPass:   envOr("MODEM_PASS", "Zte521"),
		IngestAddr:  envOr("LISTEN_LAN", ""),
		LandingPort: sandboxLandingPort,
	}
	fp := configFilePath()
	if b, err := os.ReadFile(fp); err == nil {
		var disk AppConfig
		if json.Unmarshal(b, &disk) == nil {
			cfg.Configured = true
			if strings.TrimSpace(disk.ModemHost) != "" {
				cfg.ModemHost = strings.TrimSpace(disk.ModemHost)
			}
			if strings.TrimSpace(disk.ModemPort) != "" {
				cfg.ModemPort = strings.TrimSpace(disk.ModemPort)
			}
			if strings.TrimSpace(disk.ModemUser) != "" {
				cfg.ModemUser = strings.TrimSpace(disk.ModemUser)
			}
			if disk.ModemPass != "" {
				cfg.ModemPass = disk.ModemPass
			}
			if strings.TrimSpace(disk.IngestAddr) != "" {
				cfg.IngestAddr = strings.TrimSpace(disk.IngestAddr)
			}
			if disk.LandingPort > 1024 && disk.LandingPort <= 65535 {
				cfg.LandingPort = disk.LandingPort
			}
		}
	}
	cfg.ConfigPath = fp
	cfg.DetectedIP = detectRouteLocalIP(cfg.ModemHost)
	return cfg
}

func SaveAppConfig(in AppConfig) (AppConfig, error) {
	host := strings.TrimSpace(in.ModemHost)
	if ip := net.ParseIP(host); ip == nil || ip.To4() == nil {
		return AppConfig{}, errors.New("光猫管理 IP 必须是合法的 IPv4 地址（例如 192.168.1.1）")
	}
	portStr := strings.TrimSpace(in.ModemPort)
	if portStr == "" {
		portStr = "23"
	}
	if p, err := strconv.Atoi(portStr); err != nil || p < 1 || p > 65535 {
		return AppConfig{}, errors.New("Telnet 端口必须在 1–65535 之间")
	}
	user := strings.TrimSpace(in.ModemUser)
	if user == "" || len(user) > 64 {
		return AppConfig{}, errors.New("Telnet 用户名不能为空且不超过 64 字符")
	}

	cur := LoadAppConfig()
	pass := in.ModemPass
	if pass == "" {
		// Empty password field on save keeps existing stored password
		pass = cur.ModemPass
	}
	ingest := strings.TrimSpace(in.IngestAddr)
	if strings.EqualFold(ingest, "auto") {
		ingest = ""
	}
	if ingest != "" {
		h := ingest
		if strings.Contains(ingest, ":") {
			hh, pp, err := net.SplitHostPort(ingest)
			if err != nil {
				return AppConfig{}, errors.New("回连监听地址格式应为 IP:端口（如 192.168.1.254:9900）或留空自动探测")
			}
			if pn, e := strconv.Atoi(pp); e != nil || pn < 1024 || pn > 65535 {
				return AppConfig{}, errors.New("回连监听端口无效")
			}
			h = hh
		}
		if ip := net.ParseIP(h); ip == nil || ip.To4() == nil {
			return AppConfig{}, errors.New("回连监听 IP 必须是合法 IPv4 地址")
		}
	}

	cfg := AppConfig{
		ModemHost:   host,
		ModemPort:   portStr,
		ModemUser:   user,
		ModemPass:   pass,
		IngestAddr:  ingest,
		LandingPort: cur.LandingPort,
	}

	cfgMu.Lock()
	fp := configFilePath()
	_ = os.MkdirAll(filepath.Dir(fp), 0755)
	b, _ := json.MarshalIndent(cfg, "", "  ")
	err := os.WriteFile(fp, b, 0600)
	cfgMu.Unlock()
	if err != nil {
		return AppConfig{}, fmt.Errorf("写入配置文件失败: %v", err)
	}
	cfg.ConfigPath = fp
	cfg.DetectedIP = detectRouteLocalIP(cfg.ModemHost)
	cfg.Configured = true
	return cfg, nil
}

func (c AppConfig) Redacted() map[string]interface{} {
	return map[string]interface{}{
		"modem_host":         c.ModemHost,
		"modem_port":         c.ModemPort,
		"modem_user":         c.ModemUser,
		"has_password":       c.ModemPass != "",
		"configured":         c.Configured,
		"ingest_addr":        c.IngestAddr,
		"resolved_ingest":    resolveIngestHostPort(c),
		"detected_ingest_ip": detectRouteLocalIP(c.ModemHost),
		"landing_port":       c.LandingPort,
		"config_path":        c.ConfigPath,
	}
}

// UpdateConnection updates ModemClient live connection parameters without daemon restart.
func (m *ModemClient) UpdateConnection(cfg AppConfig) {
	m.mu.Lock()
	m.host = cfg.ModemHost
	m.port = cfg.ModemPort
	m.user = cfg.ModemUser
	m.pass = cfg.ModemPass
	m.ingestHost = resolveIngestHostPort(cfg)
	m.mu.Unlock()
}

// ProbeCapabilities runs a comprehensive read-only capability & compatibility check on the connected modem.
func (m *ModemClient) ProbeCapabilities() ModemCapabilities {
	m.mu.Lock()
	modemHost := m.host
	ingestHost := m.ingestHost
	m.mu.Unlock()

	caps := ModemCapabilities{
		CheckedAt:        time.Now().Unix(),
		RouterIngestIP:   detectRouteLocalIP(modemHost),
		WanModeSummary:   "unknown",
		IngestProbeTotal: 3,
	}
	routeDev, routeZone, routeAllowed, siblingVLANs := detectRouterModemTopology(modemHost, ingestHost)
	caps.ModemRouteDev = routeDev
	caps.ModemRouteZone = routeZone
	caps.ModemRouteAllowed = routeAllowed
	caps.SiblingVLANs = siblingVLANs

	ingestURL := fmt.Sprintf("http://%s/bundle/config", ingestHost)
	ingestProbeCmd := fmt.Sprintf(
		"echo '@@INGEST@@'; _ok=0; _err=''; for _i in 1 2 3; do _out=$(wget -O /dev/null -T 2 %s 2>&1); _rc=$?; if [ \"$_rc\" -eq 0 ]; then _ok=$((_ok+1)); else _err=\"$_out\"; fi; done; echo \"OK=$_ok/3\"; [ -n \"$_err\" ] && echo \"ERR=$_err\"",
		shQuote(ingestURL),
	)
	cmd := strings.Join([]string{
		"echo '@@ARCH@@'; uname -m 2>/dev/null; uname -r 2>/dev/null",
		"echo '@@SENDCMD@@'; which sendcmd 2>/dev/null || echo NO",
		"echo '@@MODEL@@'; sendcmd 1 DB p DevInfo 2>/dev/null | grep -E 'ModelName|SoftwareVer' | sed -n 1,4p",
		"echo '@@WANC@@'; sendcmd 1 DB p WANC 2>/dev/null | grep -E 'ConnType|StrServList' | sed -n 1,24p",
		"echo '@@DC@@'; grep -q ' g_DnsCheatEnable$' /proc/kallsyms 2>/dev/null && echo YES || echo NO",
		"echo '@@B01@@'; [ -f /opt/upt/apps/apps/opt/preinstall/b01odmv3/files/m01-b01.ko ] && echo YES || echo NO",
		"echo '@@UR@@'; [ -e /proc/urlRedir_enable ] && echo YES || echo NO",
		"echo '@@EBT@@'; ebtables -h dnshijack 2>&1 | grep -qi domain-name && echo YES || echo NO",
		"echo '@@DIAG@@'; ls /opt/upt/framework/saf/rootfs/opt/apps/opmaintain/diagapps/diagterm /opt/upt/apps/apps/opt/preinstall/opmaintainv3/files/diagterm 2>/dev/null | sed -n 1p",
		"echo '@@MSEC@@'; ([ -d /kmodule/msec_probe ] || [ -f /kmodule/bin/msec_probe.sh ]) && echo YES || echo NO",
		"echo '@@SCAT@@'; ipset list safecat >/dev/null 2>&1 && echo YES || echo NO",
		"echo '@@CAPPROC@@'; [ -d /proc/capability ] && echo YES || echo NO",
		ingestProbeCmd,
	}, "; ")

	out, err := m.execTelnet(cmd, 18*time.Second)
	if err != nil {
		caps.Online = false
		caps.Error = err.Error()
		m.stateMu.Lock()
		m.caps = caps
		m.stateMu.Unlock()
		return caps
	}
	caps.Online = true
	sec := splitSections(out)

	archLines := nonEmptyLines(sec["ARCH"])
	if len(archLines) >= 1 {
		caps.Arch = archLines[0]
	}
	if len(archLines) >= 2 {
		caps.KernelVer = archLines[1]
	}
	caps.HasSendcmd = strings.Contains(sec["SENDCMD"], "sendcmd")
	caps.HasDnsCheat = strings.Contains(sec["DC"], "YES")
	caps.HasB01Plugin = strings.Contains(sec["B01"], "YES")
	caps.HasUrlRedir = strings.Contains(sec["UR"], "YES")
	caps.HasEbtDns = strings.Contains(sec["EBT"], "YES")
	caps.HasDiagterm = strings.Contains(sec["DIAG"], "diagterm")
	caps.HasMsecProbe = strings.Contains(sec["MSEC"], "YES")
	caps.HasSafeCatIpset = strings.Contains(sec["SCAT"], "YES")
	caps.HasCapabilityProc = strings.Contains(sec["CAPPROC"], "YES")

	okCnt, totalCnt, detail := parseIngestProbeOutput(sec["INGEST"])
	caps.IngestProbeOK = okCnt
	caps.IngestProbeTotal = totalCnt
	caps.IngestReachOK = totalCnt > 0 && okCnt == totalCnt
	if okCnt > 0 && okCnt < totalCnt {
		if detail != "" {
			caps.IngestReachDetail = fmt.Sprintf("回连不稳定（%d/%d 成功，可能存在单线复用 VLAN 副本 RST 干扰）: %s", okCnt, totalCnt, detail)
		} else {
			caps.IngestReachDetail = fmt.Sprintf("回连不稳定（%d/%d 成功，可能存在单线复用 VLAN 副本 RST 干扰）", okCnt, totalCnt)
		}
	} else if !caps.IngestReachOK && detail != "" {
		caps.IngestReachDetail = detail
	}

	for _, r := range parseSendcmdTable("<Tbl><Row No=\"0\">" + sec["MODEL"] + "</Row></Tbl>") {
		if v := r.Fields["ModelName"]; v != "" {
			caps.ModelName = v
		}
	}
	if caps.ModelName == "" {
		caps.ModelName = "ZTE ONT"
	}

	hasBridge := strings.Contains(sec["WANC"], `name="ConnType" val="4"`)
	hasRouter := strings.Contains(sec["WANC"], `name="ConnType" val="2"`) || strings.Contains(sec["WANC"], `name="ConnType" val="1"`)
	if hasBridge && hasRouter {
		caps.WanModeSummary = "mixed"
	} else if hasBridge {
		caps.WanModeSummary = "bridge"
	} else if hasRouter {
		caps.WanModeSummary = "router"
	}

	m.stateMu.Lock()
	m.caps = caps
	m.stateMu.Unlock()
	return caps
}

var (
	reIngestOKRatio = regexp.MustCompile(`OK=(\d+)/(\d+)`)
	reRouteDev      = regexp.MustCompile(`\bdev\s+([^\s@]+)`)
	reValidZoneName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	reVLANSubIface  = regexp.MustCompile(`^(.+)\.(\d+)$`)
)

func parseIngestProbeOutput(raw string) (okCount, total int, detail string) {
	total = 3
	var errLines []string
	foundRatio := false
	for _, line := range nonEmptyLines(raw) {
		if mm := reIngestOKRatio.FindStringSubmatch(line); len(mm) == 3 {
			okCount, _ = strconv.Atoi(mm[1])
			if t, err := strconv.Atoi(mm[2]); err == nil && t > 0 {
				total = t
			}
			foundRatio = true
			continue
		}
		if strings.HasPrefix(line, "ERR=") {
			msg := strings.TrimSpace(strings.TrimPrefix(line, "ERR="))
			if msg != "" {
				errLines = append(errLines, msg)
			}
			continue
		}
		if foundRatio && !strings.HasPrefix(line, "OK=") {
			errLines = append(errLines, line)
		}
	}
	if !foundRatio {
		// Backward compatibility with legacy OK/FAIL output
		if strings.Contains(raw, "OK") {
			return 1, 1, ""
		}
		return 0, 1, strings.TrimSpace(raw)
	}
	if len(errLines) > 0 {
		detail = strings.Join(errLines, " | ")
		if len(detail) > 260 {
			detail = detail[:260] + "..."
		}
	}
	return okCount, total, detail
}

func parseRouteDev(routeOut string) string {
	if mm := reRouteDev.FindStringSubmatch(routeOut); len(mm) == 2 {
		return strings.TrimSpace(mm[1])
	}
	return ""
}

func baseParentDev(dev string) string {
	dev = strings.TrimSpace(dev)
	if idx := strings.Index(dev, "@"); idx > 0 {
		dev = dev[:idx]
	}
	if mm := reVLANSubIface.FindStringSubmatch(dev); len(mm) == 3 {
		return mm[1]
	}
	return dev
}

func findSiblingVLANDevices(routeDev string, allDevs []string) []SiblingVLANInfo {
	routeDev = strings.TrimSpace(routeDev)
	if routeDev == "" {
		return nil
	}
	parent := baseParentDev(routeDev)
	if parent == "" || parent == "lo" {
		return nil
	}
	seen := map[string]bool{}
	var out []SiblingVLANInfo
	for _, raw := range allDevs {
		d := strings.TrimSpace(raw)
		if idx := strings.Index(d, "@"); idx > 0 {
			d = d[:idx]
		}
		if d == "" || d == routeDev || seen[d] {
			continue
		}
		mm := reVLANSubIface.FindStringSubmatch(d)
		if len(mm) == 3 && mm[1] == parent {
			seen[d] = true
			out = append(out, SiblingVLANInfo{
				Device: d,
				VLANID: mm[2],
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		vi, _ := strconv.Atoi(out[i].VLANID)
		vj, _ := strconv.Atoi(out[j].VLANID)
		if vi != vj {
			return vi < vj
		}
		return out[i].Device < out[j].Device
	})
	return out
}

func parseUCIQuotedTokens(val string) []string {
	val = strings.TrimSpace(val)
	var out []string
	var cur strings.Builder
	inQuote := byte(0)
	for i := 0; i < len(val); i++ {
		ch := val[i]
		if inQuote != 0 {
			if ch == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			inQuote = ch
			continue
		}
		if ch == ' ' || ch == '\t' {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func portListContains(spec, targetPort string) bool {
	if targetPort == "" {
		return false
	}
	tp, err := strconv.Atoi(targetPort)
	if err != nil {
		return false
	}
	for _, tok := range parseUCIQuotedTokens(spec) {
		for _, part := range strings.Split(tok, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if part == targetPort {
				return true
			}
			if idx := strings.IndexAny(part, "-:"); idx > 0 {
				lo, e1 := strconv.Atoi(strings.TrimSpace(part[:idx]))
				hi, e2 := strconv.Atoi(strings.TrimSpace(part[idx+1:]))
				if e1 == nil && e2 == nil && tp >= lo && tp <= hi {
					return true
				}
			}
		}
	}
	return false
}

func parseUCINetworkAndFirewall(netRaw, fwRaw, routeDev, modemIP, ingestIP, ingestPort string, siblings []SiblingVLANInfo) (string, bool, []SiblingVLANInfo) {
	// 1. Parse network.<iface>.device / ifname -> map[dev][]logicalIfaces, plus bridge devices
	bridgePorts := map[string][]string{}   // br-iptv -> [eth1.85, ...]
	bridgeNames := map[string]string{}     // @device[0] -> br-iptv
	devSectionPorts := map[string][]string{}
	devToIfaces := map[string][]string{}

	for _, line := range nonEmptyLines(netRaw) {
		eq := strings.Index(line, "=")
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.TrimSpace(line[eq+1:])
		parts := strings.Split(k, ".")
		if len(parts) < 3 || parts[0] != "network" {
			continue
		}
		sec, opt := parts[1], parts[2]
		if strings.HasPrefix(sec, "@device[") {
			toks := parseUCIQuotedTokens(v)
			if opt == "name" && len(toks) > 0 {
				bridgeNames[sec] = toks[0]
			} else if opt == "ports" {
				devSectionPorts[sec] = append(devSectionPorts[sec], toks...)
			}
			continue
		}
		if opt == "device" || opt == "ifname" {
			for _, dev := range parseUCIQuotedTokens(v) {
				devToIfaces[dev] = append(devToIfaces[dev], sec)
			}
		}
	}
	for sec, brName := range bridgeNames {
		bridgePorts[brName] = devSectionPorts[sec]
	}
	for brName, ports := range bridgePorts {
		ifaces := devToIfaces[brName]
		for _, p := range ports {
			devToIfaces[p] = append(devToIfaces[p], ifaces...)
		}
	}

	// 2. Parse firewall zones & rules
	type fwZone struct {
		name     string
		networks []string
		devices  []string
	}
	type fwRule struct {
		src      string
		srcIPs   []string
		dest     string
		destIPs  []string
		proto    []string
		destPort string
		target   string
		enabled  string
	}
	zones := map[string]*fwZone{}
	rules := map[string]*fwRule{}
	zoneTypes := map[string]bool{}
	ruleTypes := map[string]bool{}

	for _, line := range nonEmptyLines(fwRaw) {
		eq := strings.Index(line, "=")
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.TrimSpace(line[eq+1:])
		parts := strings.Split(k, ".")
		if len(parts) < 2 || parts[0] != "firewall" {
			continue
		}
		sec := parts[1]
		if len(parts) == 2 {
			if v == "zone" {
				zoneTypes[sec] = true
				if zones[sec] == nil {
					zones[sec] = &fwZone{}
				}
			} else if v == "rule" {
				ruleTypes[sec] = true
				if rules[sec] == nil {
					rules[sec] = &fwRule{}
				}
			}
			continue
		}
		opt := parts[2]
		toks := parseUCIQuotedTokens(v)
		if zoneTypes[sec] {
			z := zones[sec]
			switch opt {
			case "name":
				if len(toks) > 0 {
					z.name = toks[0]
				}
			case "network":
				z.networks = append(z.networks, toks...)
			case "device":
				z.devices = append(z.devices, toks...)
			}
		} else if ruleTypes[sec] {
			r := rules[sec]
			switch opt {
			case "src":
				if len(toks) > 0 {
					r.src = toks[0]
				}
			case "src_ip":
				r.srcIPs = append(r.srcIPs, toks...)
			case "dest":
				if len(toks) > 0 {
					r.dest = toks[0]
				}
			case "dest_ip":
				r.destIPs = append(r.destIPs, toks...)
			case "proto":
				r.proto = append(r.proto, toks...)
			case "dest_port":
				if r.destPort != "" {
					r.destPort += " "
				}
				r.destPort += v
			case "target":
				if len(toks) > 0 {
					r.target = toks[0]
				}
			case "enabled":
				if len(toks) > 0 {
					r.enabled = toks[0]
				}
			}
		}
	}

	ifaceToZone := map[string]string{}
	devToZone := map[string]string{}
	for _, z := range zones {
		if z.name == "" {
			continue
		}
		for _, nif := range z.networks {
			ifaceToZone[nif] = z.name
		}
		for _, d := range z.devices {
			devToZone[d] = z.name
		}
	}

	isZoneAllowed := func(zoneName string) bool {
		if zoneName == "" {
			return false
		}
		for _, r := range rules {
			if r.enabled == "0" || !strings.EqualFold(r.target, "ACCEPT") {
				continue
			}
			// Input rule to router itself must have empty dest (not a forward rule)
			if r.dest != "" {
				continue
			}
			if r.src != zoneName && r.src != "*" {
				continue
			}
			// Check proto allows tcp
			protoOK := len(r.proto) == 0
			for _, p := range r.proto {
				pl := strings.ToLower(p)
				if pl == "tcp" || pl == "all" || pl == "tcpudp" || pl == "6" {
					protoOK = true
					break
				}
			}
			if !protoOK {
				continue
			}
			if !portListContains(r.destPort, ingestPort) {
				continue
			}
			if len(r.srcIPs) > 0 && modemIP != "" {
				matched := false
				for _, sip := range r.srcIPs {
					if sip == modemIP || sip == modemIP+"/32" {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}
			if len(r.destIPs) > 0 && ingestIP != "" {
				matched := false
				for _, dip := range r.destIPs {
					if dip == ingestIP || dip == ingestIP+"/32" {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}
			return true
		}
		return false
	}

	resolveDev := func(dev string) (string, string) {
		ifaces := devToIfaces[dev]
		var logical, zname string
		if len(ifaces) > 0 {
			logical = ifaces[0]
			for _, lif := range ifaces {
				if zn := ifaceToZone[lif]; zn != "" {
					logical = lif
					zname = zn
					break
				}
			}
		}
		if zname == "" {
			zname = devToZone[dev]
		}
		return logical, zname
	}

	_, routeZone := resolveDev(routeDev)
	routeAllowed := isZoneAllowed(routeZone)

	out := make([]SiblingVLANInfo, len(siblings))
	for i, sv := range siblings {
		lif, zn := resolveDev(sv.Device)
		sv.LogicalIface = lif
		sv.FirewallZone = zn
		sv.RuleAllowed = isZoneAllowed(zn)
		out[i] = sv
	}
	return routeZone, routeAllowed, out
}

func detectRouterModemTopology(modemIP, ingestHostPort string) (string, string, bool, []SiblingVLANInfo) {
	if net.ParseIP(strings.TrimSpace(modemIP)) == nil {
		return "", "", false, nil
	}
	routeOut, err := exec.Command("ip", "-4", "-o", "route", "get", strings.TrimSpace(modemIP)).Output()
	if err != nil {
		return "", "", false, nil
	}
	routeDev := parseRouteDev(string(routeOut))
	if routeDev == "" {
		return "", "", false, nil
	}

	var allDevs []string
	if ifaces, err := net.Interfaces(); err == nil {
		for _, nif := range ifaces {
			allDevs = append(allDevs, nif.Name)
		}
	}
	siblings := findSiblingVLANDevices(routeDev, allDevs)

	ingestIP, ingestPort, err := net.SplitHostPort(strings.TrimSpace(ingestHostPort))
	if err != nil {
		ingestIP = strings.TrimSpace(ingestHostPort)
		ingestPort = "9900"
	}

	netRaw, _ := exec.Command("uci", "show", "network").Output()
	fwRaw, _ := exec.Command("uci", "show", "firewall").Output()
	routeZone, routeAllowed, enriched := parseUCINetworkAndFirewall(string(netRaw), string(fwRaw), routeDev, strings.TrimSpace(modemIP), ingestIP, ingestPort, siblings)
	return routeDev, routeZone, routeAllowed, enriched
}

func validateIngestAllowParams(modemIP, ingestHostPort string, zones []string) (string, string, string, []string, error) {
	mip := strings.TrimSpace(modemIP)
	if ip := net.ParseIP(mip); ip == nil || ip.To4() == nil {
		return "", "", "", nil, errors.New("光猫管理 IP 无效")
	}
	rawIngest := strings.TrimSpace(ingestHostPort)
	if !strings.Contains(rawIngest, ":") {
		rawIngest += ":9900"
	}
	iip, iport, err := net.SplitHostPort(rawIngest)
	if err != nil {
		return "", "", "", nil, errors.New("回连监听地址格式无效")
	}
	if ip := net.ParseIP(iip); ip == nil || ip.To4() == nil {
		return "", "", "", nil, errors.New("回连监听 IP 无效")
	}
	if pn, err := strconv.Atoi(iport); err != nil || pn < 1024 || pn > 65535 {
		return "", "", "", nil, errors.New("回连监听端口无效")
	}
	seen := map[string]bool{}
	var cleanZones []string
	for _, z := range zones {
		z = strings.TrimSpace(z)
		if z == "" || seen[z] {
			continue
		}
		if !reValidZoneName.MatchString(z) {
			return "", "", "", nil, fmt.Errorf("防火墙区域名称不合法: %q", z)
		}
		seen[z] = true
		cleanZones = append(cleanZones, z)
	}
	if len(cleanZones) == 0 {
		return "", "", "", nil, errors.New("请至少指定一个防火墙区域")
	}
	return mip, iip, iport, cleanZones, nil
}

// AllowIngestFirewallZones writes narrowly-scoped, idempotent OpenWrt UCI firewall rules
// permitting ONLY modemIP -> ingestIP:ingestPort/TCP on the requested zones (e.g. wan + Iptv).
func AllowIngestFirewallZones(modemIP, ingestHostPort string, zones []string) (map[string]interface{}, error) {
	mip, iip, iport, cleanZones, err := validateIngestAllowParams(modemIP, ingestHostPort, zones)
	if err != nil {
		return nil, err
	}
	var created []string
	for _, z := range cleanZones {
		sec := "mp_ingest_" + strings.ReplaceAll(z, "-", "_")
		uciOps := [][]string{
			{"set", "firewall." + sec + "=rule"},
			{"set", "firewall." + sec + ".name=Allow-Modem-Probe-" + iport + " (" + z + ")"},
			{"set", "firewall." + sec + ".src=" + z},
			{"set", "firewall." + sec + ".src_ip=" + mip},
			{"set", "firewall." + sec + ".dest_ip=" + iip},
			{"set", "firewall." + sec + ".proto=tcp"},
			{"set", "firewall." + sec + ".dest_port=" + iport},
			{"set", "firewall." + sec + ".family=ipv4"},
			{"set", "firewall." + sec + ".target=ACCEPT"},
			{"set", "firewall." + sec + ".enabled=1"},
		}
		for _, args := range uciOps {
			if out, err := exec.Command("uci", args...).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("uci %s 失败: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
		}
		created = append(created, sec)
	}
	if out, err := exec.Command("uci", "commit", "firewall").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("uci commit firewall 失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	reloadOut, err := exec.Command("/etc/init.d/firewall", "reload").CombinedOutput()
	if err != nil {
		// Fallback to fw4 / fw3 if init script returned error
		if alt, err2 := exec.Command("fw4", "reload").CombinedOutput(); err2 == nil {
			reloadOut = alt
			err = nil
		}
	}
	res := map[string]interface{}{
		"ok":            err == nil,
		"zones":         cleanZones,
		"sections":      created,
		"modem_ip":      mip,
		"ingest":        net.JoinHostPort(iip, iport),
		"reload_output": strings.TrimSpace(string(reloadOut)),
	}
	if err != nil {
		return res, fmt.Errorf("防火墙规则已写入但重载失败: %v (%s)", err, strings.TrimSpace(string(reloadOut)))
	}
	return res, nil
}
