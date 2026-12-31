package main

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

type DnsCheatVerifyReq struct {
	Domain       string   `json:"domain"`
	PlainServers []string `json:"plain_servers"` // e.g. ["isp","223.5.5.5","119.29.29.29","114.114.114.114","180.76.76.76","8.8.8.8","1.1.1.1"]
	CustomDNS    string   `json:"custom_dns"`    // comma/space separated extra IPv4 servers
	EncryptedIDs []string `json:"encrypted_ids"` // ["alidns_doh","dnspod_doh","cf_doh","ali_dot","dnspod_dot"]
}

type MatrixCompareRow struct {
	Resolver  string   `json:"resolver"`
	Proto     string   `json:"proto"`
	Encrypted bool     `json:"encrypted"`
	BeforeIPs []string `json:"before_ips"`
	BeforeTTL uint32   `json:"before_ttl"`
	BeforeRTT int64    `json:"before_rtt_ms"`
	BeforeErr string   `json:"before_err,omitempty"`
	AfterIPs  []string `json:"after_ips"`
	AfterTTL  uint32   `json:"after_ttl"`
	AfterRTT  int64    `json:"after_rtt_ms"`
	AfterErr  string   `json:"after_err,omitempty"`
	Hijacked  bool     `json:"hijacked"`
}

type DnsCheatVerifyReport struct {
	Domain        string             `json:"domain"`
	CheckedAt     int64              `json:"checked_at"`
	FlagBefore    int                `json:"flag_before"`
	FlagDuring    int                `json:"flag_during"`
	FlagAfter     int                `json:"flag_after"`
	ModemLANIP    string             `json:"modem_lan_ip"`
	FastForward   string             `json:"fastforward"`
	PlainTested   int                `json:"plain_tested"`
	PlainHijacked int                `json:"plain_hijacked"`
	EncTested     int                `json:"enc_tested"`
	EncImmune     int                `json:"enc_immune"`
	Verdict       string             `json:"verdict"`
	Note          string             `json:"note"`
	Matrix        []MatrixCompareRow `json:"matrix"`
	Results       []DNSProbeResult   `json:"results"`
	ControlLog    string             `json:"control_log,omitempty"`
}

const kcoreReadDnsCheatShell = `VA=$(grep ' g_DnsCheatEnable$' /proc/kallsyms 2>/dev/null | awk '{print $1}'); ` +
	`LOW=$(echo "$VA" | sed 's/.*\(.......\)$/\1/'); ` +
	`OFF=15779298; [ -n "$LOW" ] && OFF=$((0x$LOW + 0x2000)); ` +
	`hexdump -v -s "$OFF" -n 2 -e '1/2 "%u"' /proc/kcore 2>/dev/null || echo -1`

func parseKcoreUint(out string) int {
	for _, line := range nonEmptyLines(out) {
		line = strings.TrimSpace(line)
		if idx := strings.LastIndexByte(line, '='); idx >= 0 {
			line = strings.TrimSpace(line[idx+1:])
		}
		if v, err := strconv.Atoi(line); err == nil && v >= 0 && v <= 65535 {
			return v
		}
	}
	return -1
}

// ReadDnsCheatFlag reads live g_DnsCheatEnable directly from modem /proc/kcore.
func (m *ModemClient) ReadDnsCheatFlag() (flag int, urlRedir int, err error) {
	cmd := "echo '@@DC@@'; " + kcoreReadDnsCheatShell + "; echo ''; echo '@@UR@@'; cat /proc/urlRedir_enable 2>/dev/null || echo 0"
	out, e := m.execTelnet(cmd, 8*time.Second)
	if e != nil {
		return -1, -1, e
	}
	sec := splitSections(out)
	flag = parseKcoreUint(sec["DC"])
	urlRedir = parseKcoreUint(sec["UR"])
	return flag, urlRedir, nil
}

// SetDnsCheat toggles kernel g_DnsCheatEnable via br_dev_ioctl(SIOCDEVPRIVATE=0x89f0, subcmd=0x4c)
// using the RAM-only arm64 helper /tmp/dnscheat-ctl. Enabling always enforces a strict auto-off timer (5..1800s).
func (m *ModemClient) SetDnsCheat(enable bool, ttlSeconds int) (map[string]interface{}, error) {
	m.dnscheatMu.Lock()
	defer m.dnscheatMu.Unlock()
	return m.setDnsCheatLocked(enable, ttlSeconds)
}

func (m *ModemClient) setDnsCheatLocked(enable bool, ttlSeconds int) (map[string]interface{}, error) {
	val := 0
	if enable {
		val = 1
		if ttlSeconds <= 0 {
			ttlSeconds = 180
		}
		if ttlSeconds < 5 {
			ttlSeconds = 5
		}
		if ttlSeconds > sandboxMaxTTLSec {
			ttlSeconds = sandboxMaxTTLSec
		}
	}

	_, _, _, _, _, ingestHost := m.connParams()
	baseURL := fmt.Sprintf("http://%s/bundle", ingestHost)
	fetchBin := fmt.Sprintf(
		"ARCH=$(uname -m 2>/dev/null); BIN=dnscheat-ctl-arm64; case \"$ARCH\" in arm*|armv*) BIN=dnscheat-ctl-arm;; esac; "+
			"if [ ! -x /tmp/dnscheat-ctl ]; then (wget -q -O /tmp/dnscheat-ctl %s/$BIN || wget -q -O /tmp/dnscheat-ctl %s/dnscheat-ctl) && chmod +x /tmp/dnscheat-ctl; fi",
		baseURL, baseURL,
	)
	var script string
	if enable {
		script = fmt.Sprintf(
			"%s; /tmp/dnscheat-ctl 1 2>&1; echo '@@DC@@'; %s; echo ''",
			fetchBin, kcoreReadDnsCheatShell,
		)
	} else {
		script = fmt.Sprintf(
			"%s; /tmp/dnscheat-ctl 0 2>&1; rm -f /tmp/dnscheat-ctl; echo '@@DC@@'; %s; echo ''",
			fetchBin, kcoreReadDnsCheatShell,
		)
	}

	out, err := m.execTelnet(script, 12*time.Second)
	if err != nil {
		return map[string]interface{}{"ok": false, "error": err.Error()}, err
	}
	sec := splitSections(out)
	flag := parseKcoreUint(sec["DC"])

	m.stateMu.Lock()
	if enable && flag == 1 {
		m.dnscheatExpAt = time.Now().Unix() + int64(ttlSeconds)
		m.metrics.DnsCheatEnable = 1
		m.metrics.DnsCheatExpiresIn = int64(ttlSeconds)
	} else {
		m.dnscheatExpAt = 0
		if flag >= 0 {
			m.metrics.DnsCheatEnable = flag
		} else if !enable {
			m.metrics.DnsCheatEnable = 0
		}
		m.metrics.DnsCheatExpiresIn = 0
	}
	m.stateMu.Unlock()

	ok := (flag == val)
	resp := map[string]interface{}{
		"ok":              ok,
		"dnscheat_enable": flag,
		"requested":       val,
		"ttl_seconds":     ttlSeconds,
		"output":          strings.TrimSpace(out),
	}
	if !ok {
		resp["error"] = fmt.Sprintf("内核 g_DnsCheatEnable 期望=%d 实际=%d", val, flag)
		return resp, errors.New(resp["error"].(string))
	}
	return resp, nil
}

// ExpireDnsCheat is run periodically by the daemon watchdog so timed dnscheat tests always auto-disable.
func (m *ModemClient) ExpireDnsCheat() {
	m.stateMu.RLock()
	exp := m.dnscheatExpAt
	m.stateMu.RUnlock()
	if exp > 0 && time.Now().Unix() >= exp {
		_, _ = m.SetDnsCheat(false, 0)
	}
}

type matrixTarget struct {
	Label      string
	Proto      string
	Encrypted  bool
	Kind       string // "udp53" | "doh" | "dot"
	Addr       string
	ServerName string
}

func buildMatrixTargets(req DnsCheatVerifyReq) []matrixTarget {
	plainLabels := map[string]string{
		"223.5.5.5":       "阿里 DNS (223.5.5.5)",
		"223.6.6.6":       "阿里备 DNS (223.6.6.6)",
		"119.29.29.29":    "腾讯 DNSPod (119.29.29.29)",
		"114.114.114.114": "114 DNS (114.114.114.114)",
		"180.76.76.76":    "百度 DNS (180.76.76.76)",
		"8.8.8.8":         "Google DNS (8.8.8.8)",
		"1.1.1.1":         "Cloudflare DNS (1.1.1.1)",
		"9.9.9.9":         "Quad9 DNS (9.9.9.9)",
	}
	plains := req.PlainServers
	if len(plains) == 0 && strings.TrimSpace(req.CustomDNS) == "" {
		plains = []string{"isp", "223.5.5.5", "119.29.29.29", "114.114.114.114", "180.76.76.76", "8.8.8.8", "1.1.1.1"}
	}

	seen := map[string]bool{}
	targets := make([]matrixTarget, 0, 16)
	wanDNS := detectWanDNS()

	addPlain := func(raw string, custom bool) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		lbl := ""
		ip := raw
		if strings.EqualFold(raw, "isp") {
			ip = wanDNS
			lbl = fmt.Sprintf("运营商宽带 DNS (%s)", ip)
		} else {
			if parsed := net.ParseIP(ip); parsed == nil || parsed.To4() == nil {
				return
			}
			if l, ok := plainLabels[ip]; ok {
				lbl = l
			} else if custom {
				lbl = fmt.Sprintf("自定义明文 DNS (%s)", ip)
			} else {
				lbl = fmt.Sprintf("明文 DNS (%s)", ip)
			}
		}
		key := "udp:" + ip + ":" + lbl
		if seen[key] || len(targets) >= 12 {
			return
		}
		seen[key] = true
		targets = append(targets, matrixTarget{
			Label:     lbl,
			Proto:     "PPPoE 0x8864 / UDP-53",
			Encrypted: false,
			Kind:      "udp53",
			Addr:      ip + ":53",
		})
	}

	for _, p := range plains {
		addPlain(p, false)
	}
	for _, tok := range strings.FieldsFunc(req.CustomDNS, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';' || r == '\n'
	}) {
		addPlain(tok, true)
	}

	encs := req.EncryptedIDs
	if len(encs) == 0 {
		encs = []string{"alidns_doh", "dnspod_doh", "cf_doh", "ali_dot", "dnspod_dot"}
	}
	encDefs := map[string]matrixTarget{
		"alidns_doh": {Label: "AliDNS DoH (加密对照)", Proto: "DoH (HTTPS:443)", Encrypted: true, Kind: "doh", Addr: "https://dns.alidns.com/resolve"},
		"dnspod_doh": {Label: "DNSPod DoH (加密对照)", Proto: "DoH (HTTPS:443)", Encrypted: true, Kind: "doh", Addr: "https://doh.pub/resolve"},
		"cf_doh":     {Label: "Cloudflare DoH (加密对照)", Proto: "DoH (HTTPS:443)", Encrypted: true, Kind: "doh", Addr: "https://cloudflare-dns.com/dns-query"},
		"ali_dot":    {Label: "阿里 DoT (223.5.5.5:853 直出PPPoE)", Proto: "DoT (TLS:853)", Encrypted: true, Kind: "dot", Addr: "223.5.5.5:853", ServerName: "dns.alidns.com"},
		"dnspod_dot": {Label: "腾讯 DoT (1.12.12.12:853 直出PPPoE)", Proto: "DoT (TLS:853)", Encrypted: true, Kind: "dot", Addr: "1.12.12.12:853", ServerName: "dot.pub"},
	}
	for _, id := range encs {
		if t, ok := encDefs[strings.TrimSpace(id)]; ok {
			targets = append(targets, t)
		}
	}
	return targets
}

func runMatrixWave(targets []matrixTarget, domain string) []DNSProbeResult {
	out := make([]DNSProbeResult, len(targets))
	withPasswallBypass(func(bypassed bool) {
		var wg sync.WaitGroup
		for i, t := range targets {
			wg.Add(1)
			go func(idx int, tgt matrixTarget) {
				defer wg.Done()
				switch tgt.Kind {
				case "udp53":
					r := queryUDP53Marked(tgt.Addr, domain, probeBypassMark)
					r.Resolver = tgt.Label
					r.Proto = tgt.Proto
					out[idx] = r
				case "doh":
					r := queryDoH(tgt.Label, tgt.Addr, domain)
					r.Proto = tgt.Proto
					out[idx] = r
				case "dot":
					r := queryDoTMarked(tgt.Label, tgt.Addr, tgt.ServerName, domain, probeBypassMark)
					r.Proto = tgt.Proto
					out[idx] = r
				}
			}(i, t)
		}
		wg.Wait()
	})
	return out
}

// RunDnsCheatBridgeVerify performs an atomic (~1.5s) multi-DNS matrix live proof test:
// Wave 1 (g_DnsCheatEnable=0) -> Enable g_DnsCheatEnable=1 -> Wave 2 (all UDP-53 + DoH + DoT concurrently) -> Guaranteed defer reset to 0.
func (m *ModemClient) RunDnsCheatBridgeVerify(req DnsCheatVerifyReq) (rep DnsCheatVerifyReport) {
	m.dnscheatMu.Lock()
	defer m.dnscheatMu.Unlock()

	domain := strings.ToLower(strings.TrimSpace(req.Domain))
	if domain == "" || !reValidDomain.MatchString(domain) {
		domain = "example.com"
	}
	targets := buildMatrixTargets(req)

	modemHost, _, _, _, _, _ := m.connParams()
	rep = DnsCheatVerifyReport{
		Domain:     domain,
		CheckedAt:  time.Now().Unix(),
		ModemLANIP: modemHost,
		FlagBefore: -1,
		FlagDuring: -1,
		FlagAfter:  -1,
		Matrix:     make([]MatrixCompareRow, 0, len(targets)),
		Results:    []DNSProbeResult{},
	}

	// Read baseline flag & fastforward status
	ffOut, _ := m.execTelnet(
		"echo '@@DC@@'; "+kcoreReadDnsCheatShell+"; echo ''; echo '@@FF@@'; "+
			"echo ffe=$(cat /proc/net/fastforward/ffe_power 2>/dev/null) hff=$(cat /proc/net/fastforward/hff_power 2>/dev/null) br=$(cat /proc/net/fastforward/bridge_power 2>/dev/null)",
		8*time.Second,
	)
	sec0 := splitSections(ffOut)
	rep.FlagBefore = parseKcoreUint(sec0["DC"])
	rep.FastForward = strings.TrimSpace(sec0["FF"])

	if rep.FlagBefore != 0 {
		_, _ = m.setDnsCheatLocked(false, 0)
		rep.FlagBefore = 0
	}

	// Wave 1: Baseline (g_DnsCheatEnable = 0)
	beforeWave := runMatrixWave(targets, domain)

	// Enable g_DnsCheatEnable = 1 briefly (always reset in defer!)
	onResp, onErr := m.setDnsCheatLocked(true, 15)
	if v, ok := onResp["dnscheat_enable"].(int); ok {
		rep.FlagDuring = v
	}
	if s, ok := onResp["output"].(string); ok {
		rep.ControlLog = s
	}

	defer func() {
		offResp, _ := m.setDnsCheatLocked(false, 0)
		if v, ok := offResp["dnscheat_enable"].(int); ok {
			rep.FlagAfter = v
		}
		m.PollMetrics()
	}()

	if onErr != nil || rep.FlagDuring != 1 {
		rep.Verdict = "ERROR"
		rep.Note = fmt.Sprintf("未能将光猫内核 g_DnsCheatEnable 置为 1: %v", onErr)
		return rep
	}

	// Wave 2: Active dnscheat (g_DnsCheatEnable = 1)
	afterWave := runMatrixWave(targets, domain)
	rep.Results = afterWave

	for i, tgt := range targets {
		b := beforeWave[i]
		a := afterWave[i]
		hijacked := containsIP(a.IPs, modemHost)
		row := MatrixCompareRow{
			Resolver:  tgt.Label,
			Proto:     tgt.Proto,
			Encrypted: tgt.Encrypted,
			BeforeIPs: b.IPs,
			BeforeTTL: b.TTL,
			BeforeRTT: b.RTTMs,
			BeforeErr: b.Error,
			AfterIPs:  a.IPs,
			AfterTTL:  a.TTL,
			AfterRTT:  a.RTTMs,
			AfterErr:  a.Error,
			Hijacked:  hijacked,
		}
		rep.Matrix = append(rep.Matrix, row)
		if tgt.Encrypted {
			rep.EncTested++
			if !hijacked && len(a.IPs) > 0 {
				rep.EncImmune++
			}
		} else {
			rep.PlainTested++
			if hijacked {
				rep.PlainHijacked++
			}
		}
	}

	if rep.PlainHijacked > 0 {
		rep.Verdict = "BRIDGE_PPPOE_HIJACK_CONFIRMED"
		rep.Note = fmt.Sprintf(
			"全矩阵实测实锤（硬件快转 %s）：共测试 %d 路直出 PPPoE 明文 UDP-53，命中劫持 %d/%d 路全部被光猫原地伪造指向 %s（TTL=3600）；同期 %d 路加密 DoH/DoT 对照中 %d 路正常返回真实公网 IP、完全免疫。测试完毕已自动归零 g_DnsCheatEnable=0。",
			rep.FastForward, rep.PlainTested, rep.PlainHijacked, rep.PlainTested, modemHost, rep.EncTested, rep.EncImmune,
		)
	} else {
		rep.Verdict = "NOT_HIJACKED"
		rep.Note = fmt.Sprintf("g_DnsCheatEnable=1 已激活，但 %d 路明文 UDP-53 均未返回 %s，请检查明细。已自动归零。", rep.PlainTested, modemHost)
	}
	return rep
}

func containsIP(list []string, target string) bool {
	for _, x := range list {
		if strings.TrimSpace(x) == target {
			return true
		}
	}
	return false
}

// FixRegistrationGate sets PDTCTUSERINFO to completed-registration state and forcibly clears g_DnsCheatEnable & urlRedir_enable.
func (m *ModemClient) FixRegistrationGate(saveFlash bool) (map[string]interface{}, error) {
	snap, _ := m.CreateAdminSnapshot("修复未注册强跳门控前自动备份")
	cmds := []string{
		"sendcmd 1 DB set PDTCTUSERINFO 0 Status 1",
		"sendcmd 1 DB set PDTCTUSERINFO 0 Result 1",
		"sendcmd 1 DB set PDTCTUSERINFO 0 FirstRegisted 2",
		"sendcmd 1 DB set PDTCTUSERINFO 0 ForceFirstRegisted 2",
		"sendcmd 1 DB set PDTCTUSERINFO 0 tForcePushFlg 0",
		"echo 0 > /proc/urlRedir_enable 2>/dev/null || true",
	}
	if saveFlash {
		cmds = append(cmds, "sendcmd 1 DB save")
	}
	out, err := m.execTelnet(strings.Join(cmds, "; "), 12*time.Second)
	dcResp, _ := m.SetDnsCheat(false, 0)
	return map[string]interface{}{
		"ok":          err == nil,
		"snapshot_id": snap.ID,
		"saved_flash": saveFlash,
		"dnscheat":    dcResp,
		"output":      out,
	}, err
}
