package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ReporterStatInfo struct {
	Target         string `json:"target,omitempty"`
	HTTPTimeout    int    `json:"http_timeout,omitempty"`
	MaxRetries     int    `json:"max_retries,omitempty"`
	Enqueued       int64  `json:"enqueued"`
	Dropped        int64  `json:"dropped"`
	SentOK         int64  `json:"sent_ok"`
	SentErr        int64  `json:"sent_err"`
	Retried        int64  `json:"retried"`
	QueueLen       int64  `json:"queue_len"`
	ConsecutiveErr int64  `json:"consecutive_err"`
	LastErr        string `json:"last_err,omitempty"`
	LastErrAt      int64  `json:"last_err_at,omitempty"`
}

type ModemMetrics struct {
	UpdatedAt     int64    `json:"updated_at"`
	Online        bool     `json:"online"`
	Error         string   `json:"error,omitempty"`
	SoCTempC      float64  `json:"soc_temp_c"`
	SoCVoltMV     int      `json:"soc_volt_mv"`
	OptTempC      float64  `json:"opt_temp_c"`
	OptVoltV      float64  `json:"opt_volt_v"`
	OptBiasMA     float64  `json:"opt_bias_ma"`
	OptTxDBm      float64  `json:"opt_tx_dbm"`
	OptRxDBm      float64  `json:"opt_rx_dbm"`
	PonStatus     string   `json:"pon_status"`
	CPUMHz        int      `json:"cpu_mhz"`
	CPUGovernor   string   `json:"cpu_governor"`
	LoadAvg       string   `json:"load_avg"`
	UptimeSec     int64    `json:"uptime_sec"`
	MemTotalKB    int64    `json:"mem_total_kb"`
	MemFreeKB     int64    `json:"mem_free_kb"`
	MemAvailKB    int64    `json:"mem_avail_kb"`
	LanSpeed      string   `json:"lan_speed"`
	KoLoaded          bool     `json:"ko_loaded"`
	ProbeRunning      bool     `json:"probe_running"`
	ProbePID          string   `json:"probe_pid"`
	RoguePlugins      []string `json:"rogue_plugins"`
	ProbeLogTail      string   `json:"probe_log_tail,omitempty"`
	DnsCheatEnable    int               `json:"dnscheat_enable"`
	UrlRedirEnable    int               `json:"url_redir_enable"`
	DnsCheatExpiresIn int64             `json:"dnscheat_expires_in_sec"`
	ReporterStat      *ReporterStatInfo `json:"reporter_stat,omitempty"`
}

type TrendPoint struct {
	TS           int64   `json:"ts"`
	SoCTempC     float64 `json:"soc_temp_c"`
	MemFreeMB    float64 `json:"mem_free_mb"`
	CPUMHz       int     `json:"cpu_mhz"`
	ProbeRunning bool    `json:"probe_running"`
}

type EbtRule struct {
	ID           string `json:"id"`
	Chain        string `json:"chain"`
	Domain       string `json:"domain"`
	Action       string `json:"action"` // drop | reply-a
	ReplyIP      string `json:"reply_ip,omitempty"`
	Proto        string `json:"proto"` // any | pppoe | ipv4
	RawRule      string `json:"raw_rule"`
	CreatedAt    int64  `json:"created_at"`
	ExpiresAt    int64  `json:"expires_at"`
	ExpiresInSec int64  `json:"expires_in_sec"`
}

type EbtLiveLine struct {
	Chain string `json:"chain"`
	Line  string `json:"line"`
	Pkts  int64  `json:"pkts"`
	Bytes int64  `json:"bytes"`
}

type ProbeToggles struct {
	EnableHTTP   bool `json:"enable_http"`
	EnableHTTPS  bool `json:"enable_https"`
	EnableDNS    bool `json:"enable_dns"`
	EnableQUIC   bool `json:"enable_quic"`
	EnableOsInfo bool `json:"enable_osinfo"`
	EnableTuple  bool `json:"enable_tuple"`
}

type ModemClient struct {
	profileID   string
	profileName string
	host        string
	port        string
	user        string
	pass        string
	bindIface   string
	ingestHost  string
	mu          sync.Mutex

	stateMu       sync.RWMutex
	metrics       ModemMetrics
	caps          ModemCapabilities
	trend         []TrendPoint
	toggles       ProbeToggles
	ebtTracked    []EbtRule
	ebtLive       []EbtLiveLine
	dnscheatMu    sync.Mutex
	dnscheatExpAt int64
}

func NewModemClient(host, port, user, pass, ingestHost string) *ModemClient {
	return &ModemClient{
		host:       host,
		port:       port,
		user:       user,
		pass:       pass,
		ingestHost: ingestHost,
		trend:      make([]TrendPoint, 0, 90),
		toggles: ProbeToggles{
			EnableHTTP:   true,
			EnableHTTPS:  true,
			EnableDNS:    true,
			EnableQUIC:   true,
			EnableOsInfo: true,
			EnableTuple:  true,
		},
	}
}

func (m *ModemClient) connParams() (host, port, user, pass, bindIface, ingestHost string) {
	m.stateMu.RLock()
	host, port, user, pass, bindIface, ingestHost = m.host, m.port, m.user, m.pass, m.bindIface, m.ingestHost
	m.stateMu.RUnlock()
	return
}

func (m *ModemClient) execTelnet(cmd string, timeout time.Duration) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	out, sent, err := m.execTelnetOnce(cmd, timeout)
	if err != nil && !sent {
		// ZTE telnetd occasionally delays slot reclamation on rapid consecutive logins;
		// retry once cleanly ONLY when the command has not been sent yet.
		time.Sleep(450 * time.Millisecond)
		out, _, err = m.execTelnetOnce(cmd, timeout)
	}
	return out, err
}

func (m *ModemClient) execTelnetOnce(cmd string, timeout time.Duration) (string, bool, error) {
	host, port, user, pass, bindIface, _ := m.connParams()
	conn, err := dialModemTCP(host, port, bindIface, 5*time.Second)
	if err != nil {
		return "", false, err
	}
	defer conn.Close()

	readUntil := func(pats [][]byte, d time.Duration) ([]byte, error) {
		var buf bytes.Buffer
		deadline := time.Now().Add(d)
		tmp := make([]byte, 4096)
		for time.Now().Before(deadline) {
			_ = conn.SetReadDeadline(time.Now().Add(800 * time.Millisecond))
			n, rerr := conn.Read(tmp)
			if n > 0 {
				// Strip telnet IAC sequences cleanly without sending DONT/WONT
				// (ZTE CSP telnetd stalls mid-output when client sends DONT ECHO/SGA).
				i := 0
				for i < n {
					if tmp[i] == 255 && i+2 < n {
						i += 3
					} else if tmp[i] == 255 && i+1 < n {
						i += 2
					} else {
						buf.WriteByte(tmp[i])
						i++
					}
				}
				b := buf.Bytes()
				for _, p := range pats {
					if bytes.Contains(b, p) {
						return b, nil
					}
				}
			}
			if rerr != nil {
				if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
					continue
				}
				return buf.Bytes(), rerr
			}
		}
		return buf.Bytes(), errors.New("telnet timeout")
	}

	if _, err := readUntil([][]byte{[]byte("Login:"), []byte("login:")}, 5*time.Second); err != nil {
		return "", false, fmt.Errorf("wait login: %w", err)
	}
	_, _ = conn.Write([]byte(user + "\n"))
	if _, err := readUntil([][]byte{[]byte("Password:"), []byte("password:")}, 5*time.Second); err != nil {
		return "", false, fmt.Errorf("wait password: %w", err)
	}
	_, _ = conn.Write([]byte(pass + "\n"))
	if _, err := readUntil([][]byte{[]byte("/ # "), []byte("# ")}, 5*time.Second); err != nil {
		return "", false, fmt.Errorf("wait prompt: %w", err)
	}

	num := time.Now().UnixNano() % 1000000
	tag := fmt.Sprintf("__MP_%d__", num)
	shellTag := fmt.Sprintf("__MP_''%d__", num)

	sep := "; "
	if strings.Contains(cmd, "\n") {
		sep = "\n"
	}
	_, werr := conn.Write([]byte(cmd + sep + "echo " + shellTag + "\n"))
	if werr != nil {
		return "", false, werr
	}
	raw, err := readUntil([][]byte{[]byte(tag)}, timeout)

	// Gracefully exit shell so ZTE telnetd frees its pty/session slot immediately
	_, _ = conn.Write([]byte("exit\n"))
	_ = conn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	var drain [256]byte
	_, _ = conn.Read(drain[:])

	text := strings.ReplaceAll(string(raw), "\r", "")
	if err != nil {
		tail := text
		if len(tail) > 350 {
			tail = tail[len(tail)-350:]
		}
		log.Printf("[TELNET-ERR] cmdLen=%d err=%v rawLen=%d tail=%q", len(cmd), err, len(text), tail)
	}
	if idx := strings.Index(text, "\n"); idx >= 0 {
		text = text[idx+1:]
	}
	if idx := strings.LastIndex(text, tag); idx >= 0 {
		text = text[:idx]
	}
	return strings.TrimSpace(text), true, err
}

func parseOptDBm(raw int) float64 {
	if raw <= 0 {
		return -40.0
	}
	mw := float64(raw) * 0.0001 // 0.1 uW -> mW
	v := 10.0 * math.Log10(mw)
	return math.Round(v*100) / 100
}

func (m *ModemClient) PollMetrics() ModemMetrics {
	cmd := strings.Join([]string{
		"echo '@@TEMP@@'; cat /proc/tempsensor 2>/dev/null",
		"echo '@@OPT@@'; opticaltst -getpara 2>/dev/null",
		"echo '@@PON@@'; ct_getPonStat 2>/dev/null",
		"echo '@@CPU@@'; cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq 2>/dev/null; cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null; cat /proc/loadavg 2>/dev/null; cat /proc/uptime 2>/dev/null",
		"echo '@@MEM@@'; grep -E '^(MemTotal|MemFree|MemAvailable):' /proc/meminfo 2>/dev/null",
		"echo '@@LAN@@'; cat /proc/lanrate/portspeed 2>/dev/null",
		"echo '@@MOD@@'; lsmod 2>/dev/null | grep -i m01 || true",
		"echo '@@PS@@'; ps 2>/dev/null | grep -iE 'my_b01|m01-b01|b01odmv3|redictv3|ipredictd|opmaintainv3|ommonitord|xrobotv3|u01v3' | grep -v grep || true",
		"echo '@@EBT_NP@@'; ebtables -t nat -L PREROUTING --Lc 2>/dev/null",
		"echo '@@EBT_F@@'; ebtables -L FORWARD --Lc 2>/dev/null",
		"echo '@@EBT_I@@'; ebtables -L INPUT --Lc 2>/dev/null",
		"echo '@@EBT_P@@'; ebtables -L PREROUTING --Lc 2>/dev/null",
		"echo '@@DC@@'; " + kcoreReadDnsCheatShell + "; echo ''",
		"echo '@@UR@@'; cat /proc/urlRedir_enable 2>/dev/null || echo 0",
		"echo '@@RSTAT@@'; ps 2>/dev/null | grep -v grep | grep -q /tmp/my_b01/m01-b01-inner && lxc-attach -P /opt/upt/framework -n saf -- /tmp/my_b01/CLI_client -T /tmp/my_b01/tmp '{\"subtype\":\"my_reporter\",\"action\":\"read\"}' 2>/dev/null || true",
	}, "; ")

	out, err := m.execTelnet(cmd, 10*time.Second)
	res := ModemMetrics{
		UpdatedAt:    time.Now().Unix(),
		RoguePlugins: []string{},
	}
	if err != nil {
		res.Online = false
		res.Error = err.Error()
		m.stateMu.Lock()
		m.metrics = res
		m.stateMu.Unlock()
		return res
	}
	res.Online = true

	sec := splitSections(out)

	// 1. SoC temp & voltage
	if re := regexp.MustCompile(`(?i)temper[^0-9-]*(-?\d+)`); re.MatchString(sec["TEMP"]) {
		if v, e := strconv.ParseFloat(re.FindStringSubmatch(sec["TEMP"])[1], 64); e == nil {
			res.SoCTempC = v
		}
	}
	if re := regexp.MustCompile(`(?i)voltage[^0-9]*(\d+)`); re.MatchString(sec["TEMP"]) {
		res.SoCVoltMV, _ = strconv.Atoi(re.FindStringSubmatch(sec["TEMP"])[1])
	}

	// 2. Optical parameters
	opt := sec["OPT"]
	if v, ok := extractFirstInt(opt, `(?i)temp[^0-9-]*(-?\d+)`); ok {
		res.OptTempC = math.Round((float64(v)/256.0)*100) / 100
	}
	if v, ok := extractFirstInt(opt, `(?i)SupplyVoltage[^0-9]*(\d+)`); ok {
		res.OptVoltV = math.Round((float64(v)*0.0001)*1000) / 1000
	}
	if v, ok := extractFirstInt(opt, `(?i)TXBiasCurrent[^0-9]*(\d+)`); ok {
		res.OptBiasMA = math.Round((float64(v)*0.002)*100) / 100
	}
	if v, ok := extractFirstInt(opt, `(?i)TXPower[^0-9]*(\d+)`); ok {
		res.OptTxDBm = parseOptDBm(v)
	}
	if v, ok := extractFirstInt(opt, `(?i)RXPower[^0-9]*(\d+)`); ok {
		res.OptRxDBm = parseOptDBm(v)
	}

	// 3. PON status
	for _, line := range strings.Split(sec["PON"], "\n") {
		if strings.Contains(line, "PON_STAT") {
			res.PonStatus = strings.TrimSpace(line)
			break
		}
	}
	if res.PonStatus == "" {
		res.PonStatus = strings.TrimSpace(sec["PON"])
	}

	// 4. CPU, governor, loadavg, uptime
	cpuLines := nonEmptyLines(sec["CPU"])
	if len(cpuLines) >= 1 {
		if khz, e := strconv.Atoi(cpuLines[0]); e == nil {
			res.CPUMHz = khz / 1000
		}
	}
	if len(cpuLines) >= 2 {
		res.CPUGovernor = cpuLines[1]
	}
	if len(cpuLines) >= 3 {
		f := strings.Fields(cpuLines[2])
		if len(f) >= 3 {
			res.LoadAvg = strings.Join(f[:3], " ")
		}
	}
	if len(cpuLines) >= 4 {
		f := strings.Fields(cpuLines[3])
		if len(f) >= 1 {
			if up, e := strconv.ParseFloat(f[0], 64); e == nil {
				res.UptimeSec = int64(up)
			}
		}
	}

	// 5. Memory
	for _, line := range strings.Split(sec["MEM"], "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			res.MemTotalKB = v
		case "MemFree:":
			res.MemFreeKB = v
		case "MemAvailable:":
			res.MemAvailKB = v
		}
	}
	if res.MemAvailKB == 0 {
		res.MemAvailKB = res.MemFreeKB
	}

	// 6. LAN speed
	var lanParts []string
	for _, line := range nonEmptyLines(sec["LAN"]) {
		if strings.Contains(strings.ToLower(line), "up") || strings.Contains(line, "1000") || strings.Contains(line, "2500") || strings.Contains(line, "100") {
			lanParts = append(lanParts, line)
		}
	}
	if len(lanParts) > 0 {
		res.LanSpeed = strings.Join(lanParts, " | ")
	} else {
		res.LanSpeed = strings.TrimSpace(strings.ReplaceAll(sec["LAN"], "\n", " "))
	}

	// 7. Kernel module & processes
	res.KoLoaded = strings.Contains(sec["MOD"], "m01_b01")
	rogues := []string{}
	for _, line := range nonEmptyLines(sec["PS"]) {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if strings.Contains(line, "/tmp/my_b01/") {
			res.ProbeRunning = true
			res.ProbePID = f[0]
		} else {
			for _, bad := range []string{"b01odmv3", "redictv3", "ipredictd", "opmaintainv3", "ommonitord", "xrobotv3", "u01v3"} {
				if strings.Contains(line, bad) {
					rogues = append(rogues, bad+"(pid="+f[0]+")")
					break
				}
			}
		}
	}
	res.RoguePlugins = rogues

	// 8. Parse live ebtables rules & counters
	live := make([]EbtLiveLine, 0)
	live = append(live, parseEbtLines("nat:PREROUTING", sec["EBT_NP"])...)
	live = append(live, parseEbtLines("FORWARD", sec["EBT_F"])...)
	live = append(live, parseEbtLines("INPUT", sec["EBT_I"])...)
	live = append(live, parseEbtLines("PREROUTING", sec["EBT_P"])...)

	res.DnsCheatEnable = parseKcoreUint(sec["DC"])
	if res.DnsCheatEnable < 0 {
		res.DnsCheatEnable = 0
	}
	res.UrlRedirEnable = parseKcoreUint(sec["UR"])
	if res.UrlRedirEnable < 0 {
		res.UrlRedirEnable = 0
	}
	res.ReporterStat = parseReporterStatJSON(sec["RSTAT"])

	m.stateMu.Lock()
	if m.dnscheatExpAt > 0 {
		rem := m.dnscheatExpAt - res.UpdatedAt
		if rem < 0 {
			rem = 0
		}
		res.DnsCheatExpiresIn = rem
	}
	m.metrics = res
	m.ebtLive = live
	m.trend = append(m.trend, TrendPoint{
		TS:           res.UpdatedAt,
		SoCTempC:     res.SoCTempC,
		MemFreeMB:    math.Round(float64(res.MemAvailKB)/1024.0*10) / 10,
		CPUMHz:       res.CPUMHz,
		ProbeRunning: res.ProbeRunning,
	})
	if len(m.trend) > 90 {
		m.trend = m.trend[len(m.trend)-90:]
	}
	m.stateMu.Unlock()
	return res
}

func splitSections(s string) map[string]string {
	res := map[string]string{}
	re := regexp.MustCompile(`@@([A-Z0-9_]+)@@`)
	locs := re.FindAllStringSubmatchIndex(s, -1)
	for i, loc := range locs {
		name := s[loc[2]:loc[3]]
		start := loc[1]
		end := len(s)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		res[name] = strings.TrimSpace(s[start:end])
	}
	return res
}

func extractFirstInt(s, pattern string) (int, bool) {
	re := regexp.MustCompile(pattern)
	mm := re.FindStringSubmatch(s)
	if len(mm) < 2 {
		return 0, false
	}
	v, err := strconv.Atoi(mm[1])
	return v, err == nil
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

func parseReporterStatJSON(raw string) *ReporterStatInfo {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	start := strings.Index(raw, "{")
	end := strings.LastIndex(raw, "}")
	if start < 0 || end <= start {
		return nil
	}
	var payload struct {
		Target      string `json:"target"`
		HTTPTimeout int    `json:"http_timeout"`
		MaxRetries  int    `json:"max_retries"`
		Stat        struct {
			Enqueued       int64  `json:"enqueued"`
			Dropped        int64  `json:"dropped"`
			SentOK         int64  `json:"sent_ok"`
			SentErr        int64  `json:"sent_err"`
			Retried        int64  `json:"retried"`
			QueueLen       int64  `json:"queue_len"`
			ConsecutiveErr int64  `json:"consecutive_err"`
			LastErr        string `json:"last_err"`
			LastErrAt      int64  `json:"last_err_at"`
		} `json:"stat"`
	}
	if err := json.Unmarshal([]byte(raw[start:end+1]), &payload); err != nil {
		return nil
	}
	if payload.Target == "" && payload.Stat.Enqueued == 0 && payload.Stat.SentOK == 0 && payload.Stat.SentErr == 0 && payload.Stat.LastErr == "" {
		return nil
	}
	return &ReporterStatInfo{
		Target:         payload.Target,
		HTTPTimeout:    payload.HTTPTimeout,
		MaxRetries:     payload.MaxRetries,
		Enqueued:       payload.Stat.Enqueued,
		Dropped:        payload.Stat.Dropped,
		SentOK:         payload.Stat.SentOK,
		SentErr:        payload.Stat.SentErr,
		Retried:        payload.Stat.Retried,
		QueueLen:       payload.Stat.QueueLen,
		ConsecutiveErr: payload.Stat.ConsecutiveErr,
		LastErr:        payload.Stat.LastErr,
		LastErrAt:      payload.Stat.LastErrAt,
	}
}

var reEbtCounter = regexp.MustCompile(`pcnt\s*=\s*(\d+)\s*--\s*bcnt\s*=\s*(\d+)`)

func parseEbtLines(chain, raw string) []EbtLiveLine {
	var out []EbtLiveLine
	for _, line := range nonEmptyLines(raw) {
		if strings.HasPrefix(line, "Bridge ") || strings.HasPrefix(line, "-j PT_") || strings.HasPrefix(line, "-j GuestNetwork") {
			continue
		}
		it := EbtLiveLine{Chain: chain, Line: line}
		if mm := reEbtCounter.FindStringSubmatch(line); len(mm) == 3 {
			it.Pkts, _ = strconv.ParseInt(mm[1], 10, 64)
			it.Bytes, _ = strconv.ParseInt(mm[2], 10, 64)
		}
		out = append(out, it)
	}
	return out
}

func (m *ModemClient) StartProbe() (map[string]interface{}, error) {
	// 1. Insmod m01-b01.ko on host (read-only copy from preinstall)
	// 2. Inside SAF /tmp/my_b01 (pure RAM), pull sanitized init.lua + config from controller over LAN HTTP,
	//    symlink read-only m01-b01-inner / CLI_client / m01_sig.bin, and start daemon.
	_, _, _, _, _, ingestHost := m.connParams()
	initURL := fmt.Sprintf("http://%s/bundle/init.lua", ingestHost)
	cfgURL := fmt.Sprintf("http://%s/bundle/config", ingestHost)

	startScript := fmt.Sprintf(
		"lsmod | grep -q m01_b01 || insmod /opt/upt/apps/apps/opt/preinstall/b01odmv3/files/m01-b01.ko; "+
			"echo 1 > /proc/net/fastforward/UrlMtPower 2>/dev/null || true; "+
			"echo 1 > /proc/net/fastforward/ffe_entry_clear 2>/dev/null || true; "+
			"lxc-attach -P /opt/upt/framework -n saf -- sh -c '"+
			"killall -9 m01-b01-inner 2>/dev/null || true; "+
			"for p in $(ps | grep /tmp/my_b01/m01-b01-inner | grep -v grep | awk \"{print \\$1}\"); do kill -9 $p 2>/dev/null; done; "+
			"rm -rf /tmp/my_b01 && mkdir -p /tmp/my_b01/tmp /tmp/my_b01/data && "+
			"(wget -T 4 -O /tmp/my_b01/init.lua %s 2>&1 || (echo @@WGET_FAIL@@; false)) && "+
			"(wget -T 4 -O /tmp/my_b01/config %s 2>&1 || (echo @@WGET_FAIL@@; false)) && "+
			"ln -sf /opt/preinstall/b01odmv3/files/m01-b01-inner /tmp/my_b01/m01-b01-inner && "+
			"ln -sf /opt/preinstall/b01odmv3/files/m01-b01-inner /tmp/my_b01/CLI_client && "+
			"ln -sf /opt/preinstall/b01odmv3/files/m01_sig.bin /tmp/my_b01/data/m01_sig.bin && "+
			"ln -sf /opt/preinstall/b01odmv3/files/m01_sig.bin /tmp/my_b01/m01_sig.bin && "+
			"cd /tmp/my_b01 && (trap \"\" HUP; /tmp/my_b01/m01-b01-inner -r /tmp/my_b01 -T /tmp/my_b01/tmp -D /tmp/my_b01/data -O zhongxing_zx279133_v1 >/tmp/my_b01/tmp/run.log 2>&1 </dev/null &) && "+
			"sleep 3 && /tmp/my_b01/CLI_client -T /tmp/my_b01/tmp \"{\\\"subtype\\\":\\\"my_reporter\\\",\\\"action\\\":\\\"write\\\",\\\"target\\\":\\\"http://%s/api/ingest\\\"}\" 2>&1 || true; "+
			"ps | grep my_b01 | grep -v grep; ls -la /tmp/my_b01/tmp; cat /tmp/my_b01/tmp/trace.log 2>/dev/null'",
		initURL, cfgURL, ingestHost,
	)

	out, err := m.execTelnet(startScript, 22*time.Second)
	metrics := m.PollMetrics()
	ok := err == nil && metrics.ProbeRunning && metrics.KoLoaded
	res := map[string]interface{}{
		"ok":            ok,
		"probe_running": metrics.ProbeRunning,
		"ko_loaded":     metrics.KoLoaded,
		"probe_pid":     metrics.ProbePID,
		"output":        out,
	}
	if err == nil && !ok {
		res["error"] = diagnoseProbeStartFailure(metrics, out, ingestHost)
	}
	return res, err
}

func diagnoseProbeStartFailure(metrics ModemMetrics, out, ingestHost string) string {
	if !metrics.KoLoaded {
		return "内核模块 m01-b01.ko 未加载（请确认光猫存在内置 b01odmv3 探针文件或查看启动输出）"
	}
	var wgetErrs []string
	for _, line := range nonEmptyLines(out) {
		low := strings.ToLower(line)
		if strings.Contains(low, "wget:") ||
			strings.Contains(low, "connection reset") ||
			strings.Contains(low, "connection refused") ||
			strings.Contains(low, "timed out") ||
			strings.Contains(low, "can't connect") {
			wgetErrs = append(wgetErrs, line)
		}
	}
	if strings.Contains(out, "@@WGET_FAIL@@") || len(wgetErrs) > 0 {
		detail := strings.Join(wgetErrs, " | ")
		if len(detail) > 160 {
			detail = detail[:160] + "..."
		}
		if detail != "" {
			return fmt.Sprintf("光猫拉取回连脚本失败（%s），请前往「连接设置」检查 %s 回连或单线复用 VLAN 防火墙放行", detail, ingestHost)
		}
		return fmt.Sprintf("光猫无法从 %s 拉取探针脚本，请前往「连接设置」检查 9900/TCP 回连与单线复用 VLAN 防火墙放行", ingestHost)
	}
	return fmt.Sprintf("探针进程未能成功启动，请前往「连接设置」检查 %s 回连与防火墙规则，或在「原始 JSON 与诊断」查看日志", ingestHost)
}

func (m *ModemClient) StopProbe() (map[string]interface{}, error) {
	stopScript := "lxc-attach -P /opt/upt/framework -n saf -- sh -c '" +
		"killall m01-b01-inner 2>/dev/null || true; " +
		"for p in $(ps | grep /tmp/my_b01/m01-b01-inner | grep -v grep | awk \"{print \\$1}\"); do kill $p 2>/dev/null; done; " +
		"sleep 1; killall -9 m01-b01-inner 2>/dev/null || true; " +
		"for p in $(ps | grep /tmp/my_b01/m01-b01-inner | grep -v grep | awk \"{print \\$1}\"); do kill -9 $p 2>/dev/null; done; " +
		"rm -rf /tmp/my_b01'; " +
		"echo 0 > /proc/net/fastforward/UrlMtPower 2>/dev/null || true; " +
		"sleep 1; lsmod | grep -q m01_b01 && rmmod m01_b01 2>/dev/null || true; lsmod | grep m01 || echo UNLOADED_OK"
	out, err := m.execTelnet(stopScript, 15*time.Second)
	metrics := m.PollMetrics()
	return map[string]interface{}{
		"ok":            err == nil && !metrics.ProbeRunning && !metrics.KoLoaded,
		"probe_running": metrics.ProbeRunning,
		"ko_loaded":     metrics.KoLoaded,
		"output":        out,
	}, err
}

func (m *ModemClient) SetProbeToggles(t ProbeToggles) (map[string]interface{}, error) {
	m.stateMu.Lock()
	m.toggles = t
	m.stateMu.Unlock()

	payload, _ := json.Marshal(map[string]interface{}{
		"subtype":       "my_reporter",
		"action":        "write",
		"enable_http":   t.EnableHTTP,
		"enable_https":  t.EnableHTTPS,
		"enable_dns":    t.EnableDNS,
		"enable_quic":   t.EnableQUIC,
		"enable_osinfo": t.EnableOsInfo,
		"enable_tuple":  t.EnableTuple,
	})
	// Single-quote safe JSON
	js := strings.ReplaceAll(string(payload), "'", "")
	cmd := fmt.Sprintf("lxc-attach -P /opt/upt/framework -n saf -- /tmp/my_b01/CLI_client -T /tmp/my_b01/tmp '%s' 2>&1 || true", js)
	out, err := m.execTelnet(cmd, 8*time.Second)
	return map[string]interface{}{
		"ok":      err == nil,
		"toggles": t,
		"reply":   out,
	}, err
}

func (m *ModemClient) ProbeDiag() (string, error) {
	cmd := "lxc-attach -P /opt/upt/framework -n saf -- sh -c 'echo ===TRACE===; cat /tmp/my_b01/tmp/trace.log 2>/dev/null; echo ===REPORTER===; /tmp/my_b01/CLI_client -T /tmp/my_b01/tmp \"{\\\"subtype\\\":\\\"my_reporter\\\",\\\"action\\\":\\\"read\\\"}\" 2>&1 || true; echo ===KENGINE===; /tmp/my_b01/CLI_client -T /tmp/my_b01/tmp \"{\\\"subtype\\\":\\\"pcap_dump\\\",\\\"action\\\":\\\"stat\\\"}\" 2>&1 || true'"
	return m.execTelnet(cmd, 10*time.Second)
}

var (
	reValidDomain = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
)

func buildEbtRuleSpec(chain, domain, action, replyIP, proto string) (tableFlag, chainName, ruleBody string, err error) {
	c := strings.ToUpper(strings.TrimSpace(chain))
	switch c {
	case "NAT_PREROUTING", "NAT:PREROUTING":
		tableFlag = "-t nat "
		chainName = "PREROUTING"
	case "FORWARD", "PREROUTING", "INPUT":
		tableFlag = ""
		chainName = c
	default:
		return "", "", "", errors.New("chain must be NAT_PREROUTING, FORWARD, INPUT, or PREROUTING")
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	if len(domain) == 0 || len(domain) > 128 || !reValidDomain.MatchString(domain) {
		return "", "", "", errors.New("invalid single domain (no wildcards allowed)")
	}
	protoArg := ""
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "", "any":
		protoArg = ""
	case "pppoe", "0x8864":
		protoArg = "-p 0x8864 "
	case "ipv4", "0x0800":
		protoArg = "-p 0x0800 "
	default:
		return "", "", "", errors.New("proto must be any, pppoe, or ipv4")
	}

	targetArg := ""
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "drop":
		targetArg = "-j dnstarget --do-drop"
	case "reply-a":
		ip := net.ParseIP(strings.TrimSpace(replyIP))
		if ip == nil || ip.To4() == nil {
			return "", "", "", errors.New("valid IPv4 address required for reply-a")
		}
		targetArg = fmt.Sprintf("-j dnstarget --reply-A %s --reply-ttl 30", ip.To4().String())
	default:
		return "", "", "", errors.New("action must be drop or reply-a")
	}
	return tableFlag, chainName, fmt.Sprintf("%s--domain-name %s %s", protoArg, domain, targetArg), nil
}

func (m *ModemClient) ApplyEbtTestRule(chain, domain, action, replyIP, proto string, ttlMinutes int) (map[string]interface{}, error) {
	tFlag, cName, body, err := buildEbtRuleSpec(chain, domain, action, replyIP, proto)
	if err != nil {
		return nil, err
	}
	if ttlMinutes <= 0 || ttlMinutes > 30 {
		ttlMinutes = 10
	}

	// Ensure at most 5 active test rules at once
	m.stateMu.RLock()
	curLen := len(m.ebtTracked)
	m.stateMu.RUnlock()
	if curLen >= 5 {
		return nil, errors.New("max 5 concurrent test rules reached, please clear first")
	}

	delCmd := fmt.Sprintf("ebtables %s-D %s %s", tFlag, cName, body)
	insCmd := fmt.Sprintf("ebtables %s-I %s 1 %s", tFlag, cName, body)
	rawRule := strings.TrimSpace(fmt.Sprintf("%s%s %s", tFlag, cName, body))

	cmd := fmt.Sprintf("%s 2>/dev/null || true; %s 2>&1; echo RC=$?", delCmd, insCmd)
	out, err := m.execTelnet(cmd, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(out, "RC=0") {
		return map[string]interface{}{"ok": false, "error": out, "spec": rawRule}, fmt.Errorf("ebtables error: %s", out)
	}

	now := time.Now().Unix()
	rule := EbtRule{
		ID:        fmt.Sprintf("ebt_%d", time.Now().UnixNano()%1000000),
		Chain:     strings.ToUpper(chain),
		Domain:    strings.ToLower(strings.TrimSpace(domain)),
		Action:    strings.ToLower(strings.TrimSpace(action)),
		ReplyIP:   strings.TrimSpace(replyIP),
		Proto:     strings.ToLower(strings.TrimSpace(proto)),
		RawRule:   delCmd,
		CreatedAt: now,
		ExpiresAt: now + int64(ttlMinutes*60),
	}
	m.stateMu.Lock()
	filtered := make([]EbtRule, 0, len(m.ebtTracked)+1)
	for _, r := range m.ebtTracked {
		if r.RawRule != delCmd {
			filtered = append(filtered, r)
		}
	}
	m.ebtTracked = append(filtered, rule)
	m.stateMu.Unlock()

	m.PollMetrics()
	return map[string]interface{}{"ok": true, "rule": rule, "output": out}, nil
}

func (m *ModemClient) ClearEbtTestRules() (map[string]interface{}, error) {
	m.stateMu.Lock()
	rules := append([]EbtRule(nil), m.ebtTracked...)
	m.ebtTracked = nil
	m.stateMu.Unlock()

	cmds := []string{}
	for _, r := range rules {
		if strings.HasPrefix(r.RawRule, "ebtables ") {
			cmds = append(cmds, r.RawRule+" 2>/dev/null || true")
		} else {
			cmds = append(cmds, "ebtables -D "+r.RawRule+" 2>/dev/null || true")
		}
	}
	cmds = append(cmds,
		"ebtables -t nat -L PREROUTING | grep -i 'domain-name' | while read line; do ebtables -t nat -D PREROUTING $line 2>/dev/null || true; done",
		"ebtables -L FORWARD | grep -i 'domain-name' | while read line; do ebtables -D FORWARD $line 2>/dev/null || true; done",
		"ebtables -L INPUT | grep -i 'domain-name' | while read line; do ebtables -D INPUT $line 2>/dev/null || true; done",
		"ebtables -L PREROUTING | grep -i 'domain-name' | while read line; do ebtables -D PREROUTING $line 2>/dev/null || true; done",
	)
	out, err := m.execTelnet(strings.Join(cmds, "; "), 10*time.Second)
	m.PollMetrics()
	return map[string]interface{}{"ok": err == nil, "output": out}, err
}

func (m *ModemClient) ExpireEbtRules() {
	now := time.Now().Unix()
	var expired []EbtRule
	m.stateMu.Lock()
	keep := make([]EbtRule, 0, len(m.ebtTracked))
	for _, r := range m.ebtTracked {
		if now >= r.ExpiresAt {
			expired = append(expired, r)
		} else {
			keep = append(keep, r)
		}
	}
	m.ebtTracked = keep
	m.stateMu.Unlock()

	if len(expired) > 0 {
		cmds := make([]string, 0, len(expired))
		for _, r := range expired {
			if strings.HasPrefix(r.RawRule, "ebtables ") {
				cmds = append(cmds, r.RawRule+" 2>/dev/null || true")
			} else {
				cmds = append(cmds, "ebtables -D "+r.RawRule+" 2>/dev/null || true")
			}
		}
		_, _ = m.execTelnet(strings.Join(cmds, "; "), 10*time.Second)
	}
}

func (m *ModemClient) Snapshot() map[string]interface{} {
	m.stateMu.RLock()
	defer m.stateMu.RUnlock()

	now := time.Now().Unix()
	tracked := make([]EbtRule, 0, len(m.ebtTracked))
	for _, r := range m.ebtTracked {
		cp := r
		rem := cp.ExpiresAt - now
		if rem < 0 {
			rem = 0
		}
		cp.ExpiresInSec = rem
		tracked = append(tracked, cp)
	}
	trend := append([]TrendPoint(nil), m.trend...)
	live := append([]EbtLiveLine(nil), m.ebtLive...)
	metricsCopy := m.metrics
	if m.dnscheatExpAt > 0 {
		rem := m.dnscheatExpAt - now
		if rem < 0 {
			rem = 0
		}
		metricsCopy.DnsCheatExpiresIn = rem
	} else {
		metricsCopy.DnsCheatExpiresIn = 0
	}
	return map[string]interface{}{
		"active_profile_id":   m.profileID,
		"active_profile_name": m.profileName,
		"bind_iface":          m.bindIface,
		"metrics":             metricsCopy,
		"caps":                m.caps,
		"modem_host":          m.host,
		"trend":               trend,
		"toggles":             m.toggles,
		"ebt_tracked":         tracked,
		"ebt_live":            live,
	}
}
