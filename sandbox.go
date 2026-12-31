package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	sandboxListenPort = 19053
	sandboxNftComment = "mp_dev_sandbox"
	sandboxMaxTTLSec  = 1800
)

type LanDevice struct {
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Name   string `json:"name"`
	Iface  string `json:"iface"`
	State  string `json:"state"`
	Online bool   `json:"online"`
}

type SandboxStartReq struct {
	TargetIP       string `json:"target_ip"`
	TargetMAC      string `json:"target_mac"`
	TargetName     string `json:"target_name"`
	DurationSec    int    `json:"duration_sec"` // 10..1800
	Mode           string `json:"mode"`         // "all" | "split" | "single"
	UpstreamDNS    string `json:"upstream_dns"` // e.g. "223.5.5.5" or "isp"
	TestDomain     string `json:"test_domain"`  // used in "single" mode
	EnableDnsCheat     bool   `json:"enable_dnscheat"`
	RewriteTTL5s       bool   `json:"rewrite_ttl_5s"`
	BlockDoT853        bool   `json:"block_dot_853"`
	CustomLanding      bool   `json:"custom_landing"`
	BypassCaptiveProbe *bool  `json:"bypass_captive_probe,omitempty"`
}

type LandingLogEntry struct {
	TS       int64  `json:"ts"`
	ClientIP string `json:"client_ip"`
	Host     string `json:"host"`
	URI      string `json:"uri"`
	Status   int    `json:"status"`
	Note     string `json:"note,omitempty"`
	UA       string `json:"ua,omitempty"`
}

type SandboxLogEntry struct {
	TS          int64    `json:"ts"`
	ClientIP    string   `json:"client_ip"`
	Domain      string   `json:"domain"`
	QType       string   `json:"qtype"`
	Route       string   `json:"route"`
	Upstream    string   `json:"upstream"`
	IPs         []string `json:"ips"`
	OriginalTTL uint32   `json:"original_ttl"`
	SentTTL     uint32   `json:"sent_ttl"`
	RTTMs       int64    `json:"rtt_ms"`
	Hijacked    bool     `json:"hijacked"`
	Error       string   `json:"error,omitempty"`
}

type DeviceSandbox struct {
	mu              sync.Mutex
	modem           *ModemClient
	active          bool
	conn            *net.UDPConn
	targetIP        string
	targetMAC       string
	targetName      string
	mode            string
	upstreamDNS     string
	testDomain      string
	enableDnsCheat     bool
	rewriteTTL5s       bool
	blockDoT853        bool
	customLanding      bool
	bypassCaptiveProbe bool
	startedAt          int64
	expiresAt          int64
	totalQueries       int64
	hijackedQueries    int64
	landingHits        int64
	lastLandingURL     string
	logs               []SandboxLogEntry
	landingLogs        []LandingLogEntry
}

func NewDeviceSandbox(m *ModemClient) *DeviceSandbox {
	return &DeviceSandbox{
		modem:       m,
		logs:        make([]SandboxLogEntry, 0, 100),
		landingLogs: make([]LandingLogEntry, 0, 30),
	}
}

func ListLanDevices() []LanDevice {
	byIP := map[string]*LanDevice{}

	// 1. Read DHCP leases (/tmp/dhcp.leases): expiry mac ip hostname clientid
	if b, err := os.ReadFile("/tmp/dhcp.leases"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			mac := strings.ToLower(f[1])
			ip := f[2]
			name := f[3]
			if name == "*" {
				name = ""
			}
			byIP[ip] = &LanDevice{IP: ip, MAC: mac, Name: name, State: "DHCP"}
		}
	}

	modemHost := LoadAppConfig().ModemHost
	// 2. Read live neighbor table (ip -4 neigh show)
	if out, err := exec.Command("ip", "-4", "neigh", "show").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			ip := f[0]
			if ip == modemHost || strings.HasPrefix(ip, "127.") {
				continue
			}
			iface, mac, state := "", "", f[len(f)-1]
			for i := 1; i < len(f)-1; i++ {
				if f[i] == "dev" {
					iface = f[i+1]
				} else if f[i] == "lladdr" {
					mac = strings.ToLower(f[i+1])
				}
			}
			if state == "FAILED" || state == "INCOMPLETE" {
				continue
			}
			d, ok := byIP[ip]
			if !ok {
				d = &LanDevice{IP: ip, MAC: mac}
				byIP[ip] = d
			}
			if d.MAC == "" {
				d.MAC = mac
			}
			d.Iface = iface
			d.State = state
			d.Online = (state == "REACHABLE" || state == "DELAY" || state == "PROBE")
		}
	}

	list := make([]LanDevice, 0, len(byIP))
	for _, d := range byIP {
		list = append(list, *d)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Online != list[j].Online {
			return list[i].Online
		}
		ni := list[i].Name != ""
		nj := list[j].Name != ""
		if ni != nj {
			return ni
		}
		return list[i].IP < list[j].IP
	})
	return list
}

var (
	reValidMAC      = regexp.MustCompile(`^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$`)
	foreignSuffixes = []string{
		"google.com", "gstatic.com", "googleapis.com", "googlevideo.com", "googleusercontent.com",
		"youtube.com", "youtu.be", "ytimg.com", "ggpht.com",
		"github.com", "githubusercontent.com", "githubassets.com",
		"twitter.com", "x.com", "twimg.com", "t.co",
		"openai.com", "chatgpt.com", "anthropic.com", "claude.ai",
		"telegram.org", "t.me", "facebook.com", "instagram.com", "whatsapp.net",
		"reddit.com", "wikipedia.org", "cloudflare.com", "netflix.com", "discord.com",
	}
)

func isForeignHintDomain(dom string) bool {
	d := strings.ToLower(strings.TrimSuffix(dom, "."))
	for _, suf := range foreignSuffixes {
		if d == suf || strings.HasSuffix(d, "."+suf) {
			return true
		}
	}
	return false
}

func isPrivateLanIPv4(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4[0] == 10 {
		return true
	}
	if v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 {
		return true
	}
	if v4[0] == 192 && v4[1] == 168 {
		return true
	}
	return false
}

func (s *DeviceSandbox) Start(req SandboxStartReq) (map[string]interface{}, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ipStr := strings.TrimSpace(req.TargetIP)
	modemHost := "192.168.1.1"
	bindIface := ""
	if s.modem != nil {
		if h, _, _, _, bi, _ := s.modem.connParams(); h != "" {
			modemHost = h
			bindIface = bi
		}
	}
	if !isPrivateLanIPv4(ipStr) || ipStr == modemHost || ipStr == detectRouteLocalIPFor(modemHost, bindIface) {
		return nil, errors.New("请选择有效的内网终端 IPv4 地址（不能是光猫或软路由自身）")
	}

	// Auto-resolve MAC & hostname if not supplied
	mac := strings.ToLower(strings.TrimSpace(req.TargetMAC))
	name := strings.TrimSpace(req.TargetName)
	for _, d := range ListLanDevices() {
		if d.IP == ipStr {
			if mac == "" {
				mac = d.MAC
			}
			if name == "" {
				name = d.Name
			}
			break
		}
	}
	if mac != "" && !reValidMAC.MatchString(mac) {
		mac = ""
	}

	// Strictly enforce 10..1800 seconds (30 minutes) max!
	dur := req.DurationSec
	if dur <= 0 {
		dur = 180
	}
	if dur < 10 {
		dur = 10
	}
	if dur > sandboxMaxTTLSec {
		dur = sandboxMaxTTLSec
	}

	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "all" && mode != "split" && mode != "single" {
		mode = "all"
	}

	up := strings.TrimSpace(req.UpstreamDNS)
	if up == "" || strings.EqualFold(up, "isp") {
		up = detectWanDNS()
	}
	if net.ParseIP(up) == nil || net.ParseIP(up).To4() == nil {
		return nil, fmt.Errorf("无效的上游公网 DNS IP: %s", up)
	}

	testDom := strings.ToLower(strings.TrimSpace(req.TestDomain))
	if mode == "single" && (testDom == "" || !reValidDomain.MatchString(testDom)) {
		testDom = "neverssl.com"
	}

	// Clean any previous sandbox session first
	s.stopLocked(false)

	// Start dual-stack UDP forwarder on :19053
	pc, err := net.ListenUDP("udp", &net.UDPAddr{Port: sandboxListenPort})
	if err != nil {
		return nil, fmt.Errorf("监听测试转发端口 :%d 失败: %v", sandboxListenPort, err)
	}

	modemIP := modemHost
	// Install strictly device-scoped nftables rules
	if err := installSandboxNftRules(ipStr, mac, modemIP, req.BlockDoT853, req.CustomLanding); err != nil {
		_ = pc.Close()
		removeSandboxNftRules()
		return nil, fmt.Errorf("写入单设备 nftables 规则失败: %v", err)
	}

	now := time.Now().Unix()
	s.active = true
	s.conn = pc
	s.targetIP = ipStr
	s.targetMAC = mac
	s.targetName = name
	s.mode = mode
	s.upstreamDNS = up
	s.testDomain = testDom
	s.enableDnsCheat = req.EnableDnsCheat
	s.rewriteTTL5s = req.RewriteTTL5s
	s.blockDoT853 = req.BlockDoT853
	s.customLanding = req.CustomLanding
	if req.BypassCaptiveProbe == nil {
		s.bypassCaptiveProbe = false
	} else {
		s.bypassCaptiveProbe = *req.BypassCaptiveProbe
	}
	s.startedAt = now
	s.expiresAt = now + int64(dur)
	s.totalQueries = 0
	s.hijackedQueries = 0
	s.landingHits = 0
	s.lastLandingURL = ""
	s.logs = make([]SandboxLogEntry, 0, 100)
	s.landingLogs = make([]LandingLogEntry, 0, 30)

	go s.serveLoop(pc)

	// Optionally enable modem kernel g_DnsCheatEnable for the exact same duration (<=1800s)
	var dcResp map[string]interface{}
	if req.EnableDnsCheat && s.modem != nil {
		var dcErr error
		dcResp, dcErr = s.modem.SetDnsCheat(true, dur)
		if dcErr != nil {
			s.stopLocked(true)
			return nil, fmt.Errorf("开启光猫内核 dnscheat 失败: %v", dcErr)
		}
	}

	return map[string]interface{}{
		"ok":       true,
		"status":   s.statusLocked(),
		"dnscheat": dcResp,
	}, nil
}

func (s *DeviceSandbox) Stop(resetModem bool) map[string]interface{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked(resetModem)
	return map[string]interface{}{
		"ok":     true,
		"status": s.statusLocked(),
	}
}

func (s *DeviceSandbox) Expire() {
	s.mu.Lock()
	active := s.active
	exp := s.expiresAt
	s.mu.Unlock()
	if active && exp > 0 && time.Now().Unix() >= exp {
		s.Stop(true)
	}
}

func (s *DeviceSandbox) stopLocked(resetModem bool) {
	wasActive := s.active
	wasCheat := s.enableDnsCheat
	s.active = false
	s.expiresAt = 0
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
	removeSandboxNftRules()
	if resetModem && (wasCheat || wasActive) && s.modem != nil {
		_, _ = s.modem.SetDnsCheat(false, 0)
	}
}

func (s *DeviceSandbox) Status() map[string]interface{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *DeviceSandbox) statusLocked() map[string]interface{} {
	rem := int64(0)
	if s.active && s.expiresAt > 0 {
		rem = s.expiresAt - time.Now().Unix()
		if rem < 0 {
			rem = 0
		}
	}
	logsCopy := append([]SandboxLogEntry(nil), s.logs...)
	landingLogsCopy := append([]LandingLogEntry(nil), s.landingLogs...)
	nftPkts := int64(0)
	if s.active {
		nftPkts = readSandboxNftPackets()
	}
	return map[string]interface{}{
		"active":               s.active,
		"target_ip":            s.targetIP,
		"target_mac":           s.targetMAC,
		"target_name":          s.targetName,
		"mode":                 s.mode,
		"upstream_dns":         s.upstreamDNS,
		"test_domain":          s.testDomain,
		"enable_dnscheat":      s.enableDnsCheat,
		"rewrite_ttl_5s":       s.rewriteTTL5s,
		"block_dot_853":        s.blockDoT853,
		"custom_landing":       s.customLanding,
		"bypass_captive_probe": s.bypassCaptiveProbe,
		"started_at":           s.startedAt,
		"expires_at":           s.expiresAt,
		"expires_in_sec":       rem,
		"total_queries":        s.totalQueries,
		"hijacked_queries":     s.hijackedQueries,
		"landing_hits":         s.landingHits,
		"last_landing_url":     s.lastLandingURL,
		"landing":              LoadLandingMeta(),
		"landing_logs":         landingLogsCopy,
		"nft_hit_packets":      nftPkts,
		"logs":                 logsCopy,
	}
}

func (s *DeviceSandbox) recordLandingHit(u string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active {
		s.landingHits++
		s.lastLandingURL = u
	}
}

func (s *DeviceSandbox) recordLandingLog(e LandingLogEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.landingLogs = append([]LandingLogEntry{e}, s.landingLogs...)
	if len(s.landingLogs) > 25 {
		s.landingLogs = s.landingLogs[:25]
	}
}

func hasNftTable(family, table string) bool {
	return exec.Command("nft", "list", "table", family, table).Run() == nil
}

func installSandboxNftRules(ipStr, mac, modemIP string, blockDoT, customLanding bool) error {
	removeSandboxNftRules()
	markHex := fmt.Sprintf("0x%x", probeBypassMark)

	// 1. Create standalone high-priority table `inet modem_probe` (ZERO dependency on PassWall/OpenClash/fw4!)
	var script strings.Builder
	script.WriteString("add table inet modem_probe\n")
	script.WriteString("add chain inet modem_probe prerouting_nat { type nat hook prerouting priority -120; policy accept; }\n")
	script.WriteString(fmt.Sprintf("add rule inet modem_probe prerouting_nat ip saddr %s udp dport 53 counter redirect to :%d comment \"%s\"\n", ipStr, sandboxListenPort, sandboxNftComment))
	if mac != "" {
		script.WriteString(fmt.Sprintf("add rule inet modem_probe prerouting_nat ether saddr %s ip6 nexthdr udp udp dport 53 counter redirect to :%d comment \"%s\"\n", mac, sandboxListenPort, sandboxNftComment))
	}
	if customLanding {
		// ONLY redirects this single device's HTTP traffic that the modem ALREADY hijacked to modemIP:80
		script.WriteString(fmt.Sprintf("add rule inet modem_probe prerouting_nat ip saddr %s ip daddr %s tcp dport 80 counter redirect to :%d comment \"%s\"\n", ipStr, modemIP, sandboxLandingPort, sandboxNftComment))
	}
	// Always create prerouting_filter so TCP-53 is forced back to our UDP-53 sandbox proxy
	script.WriteString("add chain inet modem_probe prerouting_filter { type filter hook prerouting priority -170; policy accept; }\n")
	script.WriteString(fmt.Sprintf("add rule inet modem_probe prerouting_filter ip saddr %s tcp dport 53 counter reject with tcp reset comment \"%s\"\n", ipStr, sandboxNftComment))
	if mac != "" {
		script.WriteString(fmt.Sprintf("add rule inet modem_probe prerouting_filter ether saddr %s tcp dport 53 counter reject with tcp reset comment \"%s\"\n", mac, sandboxNftComment))
	}
	if blockDoT {
		script.WriteString(fmt.Sprintf("add rule inet modem_probe prerouting_filter ip saddr %s tcp dport 853 counter reject with tcp reset comment \"%s\"\n", ipStr, sandboxNftComment))
		if mac != "" {
			script.WriteString(fmt.Sprintf("add rule inet modem_probe prerouting_filter ether saddr %s tcp dport 853 counter reject with tcp reset comment \"%s\"\n", mac, sandboxNftComment))
		}
	}
	if customLanding {
		// Fast TCP RST / ICMP reject on hijacked 443 (TCP + QUIC UDP) so browsers don't hang waiting for modem HTTPS timeout
		script.WriteString(fmt.Sprintf("add rule inet modem_probe prerouting_filter ip saddr %s ip daddr %s tcp dport 443 counter reject with tcp reset comment \"%s\"\n", ipStr, modemIP, sandboxNftComment))
		script.WriteString(fmt.Sprintf("add rule inet modem_probe prerouting_filter ip saddr %s ip daddr %s udp dport 443 counter reject comment \"%s\"\n", ipStr, modemIP, sandboxNftComment))
	}

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("create inet modem_probe nft table: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	// 2. Optional coexistence rules ONLY if PassWall is installed on this router
	if hasNftTable("inet", "passwall") {
		pwCmds := [][]string{
			{"insert", "rule", "inet", "passwall", "nat_output", "meta", "mark", markHex, "return", "comment", sandboxNftComment},
			{"insert", "rule", "inet", "passwall", "mangle_output", "meta", "mark", markHex, "return", "comment", sandboxNftComment},
			{"insert", "rule", "inet", "passwall", "PSW_MANGLE", "ip", "saddr", ipStr, "udp", "dport", "53", "counter", "return", "comment", sandboxNftComment},
		}
		if mac != "" {
			pwCmds = append(pwCmds,
				[]string{"insert", "rule", "inet", "passwall", "PSW_MANGLE_V6", "ether", "saddr", mac, "udp", "dport", "53", "counter", "return", "comment", sandboxNftComment},
			)
		}
		for _, args := range pwCmds {
			_ = exec.Command("nft", args...).Run()
		}
	}
	return nil
}

func removeSandboxNftRules() {
	// Atomically remove our standalone table
	_ = exec.Command("nft", "delete", "table", "inet", "modem_probe").Run()

	// Clean any optional coexistence rules in PassWall if present
	if !hasNftTable("inet", "passwall") {
		return
	}
	reHandle := regexp.MustCompile(`# handle (\d+)`)
	chains := []string{"dstnat", "PSW_DNS", "PSW_MANGLE", "PSW_MANGLE_V6", "nat_output", "mangle_output"}
	for _, ch := range chains {
		out, err := exec.Command("nft", "-a", "list", "chain", "inet", "passwall", ch).Output()
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, sandboxNftComment) {
				if m := reHandle.FindStringSubmatch(line); len(m) == 2 {
					_ = exec.Command("nft", "delete", "rule", "inet", "passwall", ch, "handle", m[1]).Run()
				}
			}
		}
	}
}

func readSandboxNftPackets() int64 {
	rePkts := regexp.MustCompile(`packets\s+(\d+)`)
	out, err := exec.Command("nft", "-a", "list", "chain", "inet", "modem_probe", "prerouting_nat").Output()
	if err != nil {
		return 0
	}
	var sum int64
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, sandboxNftComment) && strings.Contains(line, "dport 53") {
			if m := rePkts.FindStringSubmatch(line); len(m) == 2 {
				if n, e := strconv.ParseInt(m[1], 10, 64); e == nil {
					sum += n
				}
			}
		}
	}
	return sum
}

func (s *DeviceSandbox) serveLoop(pc *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		n, addr, err := pc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go s.handleQuery(pc, addr, pkt)
	}
}

func (s *DeviceSandbox) handleQuery(pc *net.UDPConn, clientAddr *net.UDPAddr, pkt []byte) {
	if len(pkt) < 12 {
		return
	}
	qname, qtype, cleanPkt, ok := parseAndStripEDNS(pkt)
	if !ok {
		return
	}

	s.mu.Lock()
	if !s.active {
		s.mu.Unlock()
		return
	}
	mode := s.mode
	upIP := s.upstreamDNS
	testDom := s.testDomain
	rewriteTTL := s.rewriteTTL5s
	bypassProbe := s.bypassCaptiveProbe
	modemIP := "192.168.1.1"
	if s.modem != nil {
		if h, _, _, _, _, _ := s.modem.connParams(); h != "" {
			modemIP = h
		}
	}
	s.mu.Unlock()

	isProbe := bypassProbe && isCaptivePortalProbeDomain(qname)
	usePlainWAN := false
	if !isProbe {
		switch mode {
		case "all":
			usePlainWAN = true
		case "split":
			usePlainWAN = !isForeignHintDomain(qname)
		case "single":
			d := strings.ToLower(strings.TrimSuffix(qname, "."))
			usePlainWAN = (d == testDom || strings.HasSuffix(d, "."+testDom))
		}
	}

	t0 := time.Now()
	var (
		resp     []byte
		err      error
		routeLbl string
		upAddr   string
	)
	if usePlainWAN {
		if qtype != 1 {
			// Modem kernel dnscheat blindly injects an IPv4 A record even into AAAA/HTTPS queries,
			// which breaks strict Android/iOS resolvers. Return a clean empty NOERROR for non-A queries
			// so the client cleanly uses the hijacked IPv4 A record (192.168.1.1).
			outResp := buildEmptyNoErrorDNS(cleanPkt)
			_, _ = pc.WriteToUDP(outResp, clientAddr)
			s.recordLog(SandboxLogEntry{
				TS:       time.Now().Unix(),
				ClientIP: clientAddr.IP.String(),
				Domain:   qname,
				QType:    dnsTypeName(qtype),
				Route:    "沙盒抑制非A记录",
				Upstream: "local-nodata",
				IPs:      []string{},
				RTTMs:    time.Since(t0).Milliseconds(),
			})
			return
		}
		upAddr = upIP + ":53"
		routeLbl = "PPPoE明文直出"
		// Send clean RFC-1035 packet (ARCOUNT=0) so modem dns_rsp_pkt_send produces a 100% valid response accepted by Android/iOS!
		resp, err = forwardUDP(upAddr, cleanPkt, probeBypassMark, 2500*time.Millisecond)
	} else {
		upAddr = "127.0.0.1:53"
		if isProbe {
			routeLbl = "放行系统联网检测"
		} else {
			routeLbl = "本地默认DNS/代理"
		}
		resp, err = forwardUDP(upAddr, pkt, 0, 2500*time.Millisecond)
	}
	rtt := time.Since(t0).Milliseconds()

	entry := SandboxLogEntry{
		TS:       time.Now().Unix(),
		ClientIP: clientAddr.IP.String(),
		Domain:   qname,
		QType:    dnsTypeName(qtype),
		Route:    routeLbl,
		Upstream: upAddr,
		IPs:      []string{},
		RTTMs:    rtt,
	}

	if err != nil {
		entry.Error = err.Error()
		s.recordLog(entry)
		return
	}

	txid := binary.BigEndian.Uint16(pkt[0:2])
	ips, origTTL, _ := parseDNSAResponse(resp, txid)
	entry.IPs = ips
	entry.OriginalTTL = origTTL
	entry.SentTTL = origTTL
	entry.Hijacked = containsIP(ips, modemIP)

	// Optional anti-cache-poisoning: rewrite returned answer TTL to 5s while preserving original TTL in log
	outResp := resp
	if usePlainWAN && rewriteTTL && entry.Hijacked {
		outResp = rewriteDNSAnswerTTL(resp, 5)
		entry.SentTTL = 5
	}

	_, _ = pc.WriteToUDP(outResp, clientAddr)
	s.recordLog(entry)
}

func (s *DeviceSandbox) recordLog(entry SandboxLogEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.totalQueries++
	if entry.Hijacked {
		s.hijackedQueries++
	}
	s.logs = append([]SandboxLogEntry{entry}, s.logs...)
	if len(s.logs) > 80 {
		s.logs = s.logs[:80]
	}
}

func forwardUDP(addr string, payload []byte, mark int, timeout time.Duration) ([]byte, error) {
	dialer := net.Dialer{Timeout: timeout}
	if mark != 0 {
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			var serr error
			_ = c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soMarkOpt, mark)
			})
			return serr
		}
	}
	conn, err := dialer.Dial("udp4", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(payload); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// parseAndStripEDNS parses the first question and returns a clean RFC-1035 packet with ARCOUNT=0
// (removing trailing EDNS0 OPT pseudo-RR so modem dns_rsp_pkt_send appends the forged Answer RR cleanly).
func parseAndStripEDNS(pkt []byte) (qname string, qtype uint16, clean []byte, ok bool) {
	if len(pkt) < 12 {
		return "", 0, nil, false
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	if qd < 1 {
		return "", 0, nil, false
	}
	pos := 12
	var labels []string
	for pos < len(pkt) {
		l := int(pkt[pos])
		if l == 0 {
			pos++
			break
		}
		if (l&0xc0) != 0 || pos+1+l > len(pkt) {
			return "", 0, nil, false
		}
		labels = append(labels, string(pkt[pos+1:pos+1+l]))
		pos += 1 + l
	}
	if pos+4 > len(pkt) {
		return "", 0, nil, false
	}
	qtype = binary.BigEndian.Uint16(pkt[pos : pos+2])
	qEnd := pos + 4
	clean = make([]byte, qEnd)
	copy(clean, pkt[:qEnd])
	// Zero ANCOUNT, NSCOUNT, ARCOUNT on clean query
	binary.BigEndian.PutUint16(clean[6:8], 0)
	binary.BigEndian.PutUint16(clean[8:10], 0)
	binary.BigEndian.PutUint16(clean[10:12], 0)
	return strings.ToLower(strings.Join(labels, ".")), qtype, clean, true
}

func rewriteDNSAnswerTTL(resp []byte, newTTL uint32) []byte {
	out := make([]byte, len(resp))
	copy(out, resp)
	if len(out) < 12 {
		return out
	}
	qd := int(binary.BigEndian.Uint16(out[4:6]))
	an := int(binary.BigEndian.Uint16(out[6:8]))
	pos := 12
	skip := func() bool {
		for jumps := 0; pos < len(out) && jumps < 64; jumps++ {
			l := int(out[pos])
			if l == 0 {
				pos++
				return true
			}
			if (l & 0xc0) == 0xc0 {
				if pos+1 >= len(out) {
					return false
				}
				pos += 2
				return true
			}
			pos += 1 + l
		}
		return false
	}
	for i := 0; i < qd; i++ {
		if !skip() || pos+4 > len(out) {
			return out
		}
		pos += 4
	}
	for i := 0; i < an; i++ {
		if !skip() || pos+10 > len(out) {
			return out
		}
		binary.BigEndian.PutUint32(out[pos+4:pos+8], newTTL)
		rdlen := int(binary.BigEndian.Uint16(out[pos+8 : pos+10]))
		pos += 10 + rdlen
	}
	return out
}

func isCaptivePortalProbeDomain(qname string) bool {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	switch d {
	case "connectivitycheck.vivo.com.cn",
		"wifi.vivo.com.cn",
		"connectivitycheck.gstatic.com",
		"connectivitycheck.android.com",
		"clients3.google.com",
		"clients4.google.com",
		"connect.rom.miui.com",
		"connectivitycheck.platform.hicloud.com",
		"connectivitycheck.cbg-app.huawei.com",
		"conn1.oppomobile.com",
		"conn2.oppomobile.com",
		"captive.apple.com",
		"www.msftconnecttest.com",
		"www.msftncsi.com":
		return true
	}
	return false
}

func buildEmptyNoErrorDNS(cleanQuery []byte) []byte {
	out := make([]byte, len(cleanQuery))
	copy(out, cleanQuery)
	if len(out) >= 12 {
		// QR=1 (response), preserve RD bit, set RA=1, RCODE=0 (NOERROR)
		out[2] = (out[2] & 0x01) | 0x80
		out[3] = 0x80
		// ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
		binary.BigEndian.PutUint16(out[6:8], 0)
		binary.BigEndian.PutUint16(out[8:10], 0)
		binary.BigEndian.PutUint16(out[10:12], 0)
	}
	return out
}

func dnsTypeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 28:
		return "AAAA"
	case 65:
		return "HTTPS"
	case 5:
		return "CNAME"
	case 16:
		return "TXT"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}
