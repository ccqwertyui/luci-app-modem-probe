package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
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

type ModemCapabilities struct {
	Online            bool   `json:"online"`
	Error             string `json:"error,omitempty"`
	ModelName         string `json:"model_name"`
	Arch              string `json:"arch"`
	KernelVer         string `json:"kernel_ver"`
	HasSendcmd        bool   `json:"has_sendcmd"`
	HasDnsCheat       bool   `json:"has_dnscheat"`
	HasB01Plugin      bool   `json:"has_b01_plugin"`
	HasUrlRedir       bool   `json:"has_urlredir"`
	HasEbtDns         bool   `json:"has_ebt_dns"`
	HasDiagterm       bool   `json:"has_diagterm"`
	HasMsecProbe      bool   `json:"has_msec_probe"`
	HasSafeCatIpset   bool   `json:"has_safecat_ipset"`
	HasCapabilityProc bool   `json:"has_capability_proc"`
	WanModeSummary    string `json:"wan_mode_summary"` // "bridge" | "router" | "mixed" | "unknown"
	RouterIngestIP    string `json:"router_ingest_ip"`
	IngestReachOK     bool   `json:"ingest_reach_ok"`
	CheckedAt         int64  `json:"checked_at"`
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
	caps := ModemCapabilities{
		CheckedAt:      time.Now().Unix(),
		RouterIngestIP: detectRouteLocalIP(m.host),
		WanModeSummary: "unknown",
	}
	ingestURL := fmt.Sprintf("http://%s/bundle/config", m.ingestHost)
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
		fmt.Sprintf("echo '@@INGEST@@'; wget -q -O - -T 3 %s >/dev/null 2>&1 && echo OK || echo FAIL", ingestURL),
	}, "; ")

	out, err := m.execTelnet(cmd, 12*time.Second)
	if err != nil {
		caps.Online = false
		caps.Error = err.Error()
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
	caps.IngestReachOK = strings.Contains(sec["INGEST"], "OK")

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
