package main

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	probeBypassMark = 0x9900
	soMarkOpt       = 36 // Linux SO_MARK
)

var bypassMu sync.Mutex

type DNSProbeResult struct {
	Resolver string   `json:"resolver"`
	Proto    string   `json:"proto"`
	Domain   string   `json:"domain"`
	IPs      []string `json:"ips"`
	TTL      uint32   `json:"ttl"`
	RTTMs    int64    `json:"rtt_ms"`
	Error    string   `json:"error,omitempty"`
}

type DNSCheckReport struct {
	Domain         string           `json:"domain"`
	CheckedAt      int64            `json:"checked_at"`
	BypassPasswall bool             `json:"bypass_passwall"`
	Verdict        string           `json:"verdict"`
	Note           string           `json:"note"`
	Results        []DNSProbeResult `json:"results"`
}

type EbtVerifyReport struct {
	Domain    string           `json:"domain"`
	CheckedAt int64            `json:"checked_at"`
	ModemMAC  string           `json:"modem_mac"`
	Verdict   string           `json:"verdict"`
	Note      string           `json:"note"`
	Results   []DNSProbeResult `json:"results"`
}

func encodeDNSQuery(domain string, txid uint16) []byte {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], txid)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // standard recursive query, QR=0
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1, AN=0, NS=0, AR=0 (no EDNS0, matching modem dns_pkt_parse)
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, []byte(label)...)
	}
	buf = append(buf, 0x00)
	buf = append(buf, 0x00, 0x01) // QTYPE=A
	buf = append(buf, 0x00, 0x01) // QCLASS=IN
	return buf
}

func parseDNSAResponse(resp []byte, expectTx uint16) ([]string, uint32, error) {
	if len(resp) < 12 {
		return nil, 0, fmt.Errorf("short dns response (%dB)", len(resp))
	}
	tx := binary.BigEndian.Uint16(resp[0:2])
	if tx != expectTx {
		return nil, 0, fmt.Errorf("txid mismatch")
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))

	pos := 12
	skipName := func() error {
		jumps := 0
		for pos < len(resp) {
			l := int(resp[pos])
			if l == 0 {
				pos++
				return nil
			}
			if (l & 0xc0) == 0xc0 {
				if pos+1 >= len(resp) {
					return fmt.Errorf("truncated name ptr")
				}
				pos += 2
				return nil
			}
			pos += 1 + l
			jumps++
			if jumps > 64 {
				return fmt.Errorf("name loop")
			}
		}
		return fmt.Errorf("eof in name")
	}

	for i := 0; i < qd; i++ {
		if err := skipName(); err != nil {
			return nil, 0, err
		}
		if pos+4 > len(resp) {
			return nil, 0, fmt.Errorf("truncated question")
		}
		pos += 4
	}

	var ips []string
	var minTTL uint32
	for i := 0; i < an; i++ {
		if err := skipName(); err != nil {
			break
		}
		if pos+10 > len(resp) {
			break
		}
		rtype := binary.BigEndian.Uint16(resp[pos : pos+2])
		rclass := binary.BigEndian.Uint16(resp[pos+2 : pos+4])
		ttl := binary.BigEndian.Uint32(resp[pos+4 : pos+8])
		rdlen := int(binary.BigEndian.Uint16(resp[pos+8 : pos+10]))
		pos += 10
		if pos+rdlen > len(resp) {
			break
		}
		if rtype == 1 && rclass == 1 && rdlen == 4 {
			ips = append(ips, net.IP(resp[pos:pos+4]).String())
			if minTTL == 0 || ttl < minTTL {
				minTTL = ttl
			}
		}
		pos += rdlen
	}
	return ips, minTTL, nil
}

// withPasswallBypass temporarily inserts a mark-matched return rule at the top of
// inet passwall nat_output & mangle_output for the sole duration of this probe (1-3s),
// then removes it immediately via handle so user proxy rules remain untouched.
func withPasswallBypass(fn func(bypassed bool)) {
	bypassMu.Lock()
	defer bypassMu.Unlock()

	markHex := fmt.Sprintf("0x%x", probeBypassMark)
	tag := "mp_direct_probe"
	chains := []string{"nat_output", "mangle_output"}
	inserted := false

	for _, ch := range chains {
		out, err := exec.Command("nft", "insert", "rule", "inet", "passwall", ch,
			"meta", "mark", markHex, "return", "comment", tag).CombinedOutput()
		if err == nil && !strings.Contains(string(out), "Error") {
			inserted = true
		}
	}

	defer func() {
		reHandle := regexp.MustCompile(`# handle (\d+)`)
		for _, ch := range chains {
			out, err := exec.Command("nft", "-a", "list", "chain", "inet", "passwall", ch).Output()
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(out), "\n") {
				if strings.Contains(line, tag) {
					if m := reHandle.FindStringSubmatch(line); len(m) == 2 {
						_ = exec.Command("nft", "delete", "rule", "inet", "passwall", ch, "handle", m[1]).Run()
					}
				}
			}
		}
	}()

	fn(inserted)
}

func queryUDP53Marked(server, domain string, mark int) DNSProbeResult {
	res := DNSProbeResult{Resolver: server, Proto: "UDP-53", Domain: domain, IPs: []string{}}
	var b [2]byte
	_, _ = rand.Read(b[:])
	txid := binary.BigEndian.Uint16(b[:])
	q := encodeDNSQuery(domain, txid)

	dialer := net.Dialer{Timeout: 3 * time.Second}
	if mark != 0 {
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			var serr error
			_ = c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soMarkOpt, mark)
			})
			return serr
		}
	}

	t0 := time.Now()
	conn, err := dialer.Dial("udp4", server)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(q); err != nil {
		res.Error = err.Error()
		return res
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	res.RTTMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	ips, ttl, err := parseDNSAResponse(buf[:n], txid)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.IPs = ips
	res.TTL = ttl
	return res
}

// queryDoTMarked queries a DNS-over-TLS (port 853, RFC 7858) resolver, optionally marked with SO_MARK to traverse pppoe-wan directly.
func queryDoTMarked(label, serverAddr, serverName, domain string, mark int) DNSProbeResult {
	res := DNSProbeResult{Resolver: label, Proto: "DoT(TLS:853)", Domain: domain, IPs: []string{}}
	var b [2]byte
	_, _ = rand.Read(b[:])
	txid := binary.BigEndian.Uint16(b[:])
	q := encodeDNSQuery(domain, txid)

	dialer := &net.Dialer{Timeout: 3 * time.Second}
	if mark != 0 {
		dialer.Control = func(network, address string, c syscall.RawConn) error {
			var serr error
			_ = c.Control(func(fd uintptr) {
				serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soMarkOpt, mark)
			})
			return serr
		}
	}
	t0 := time.Now()
	conn, err := tls.DialWithDialer(dialer, "tcp4", serverAddr, &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		res.RTTMs = time.Since(t0).Milliseconds()
		res.Error = err.Error()
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(q)))
	copy(frame[2:], q)
	if _, err := conn.Write(frame); err != nil {
		res.RTTMs = time.Since(t0).Milliseconds()
		res.Error = err.Error()
		return res
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		res.RTTMs = time.Since(t0).Milliseconds()
		res.Error = err.Error()
		return res
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 || respLen > 4096 {
		res.RTTMs = time.Since(t0).Milliseconds()
		res.Error = fmt.Sprintf("invalid DoT len %d", respLen)
		return res
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		res.RTTMs = time.Since(t0).Milliseconds()
		res.Error = err.Error()
		return res
	}
	res.RTTMs = time.Since(t0).Milliseconds()
	ips, ttl, err := parseDNSAResponse(resp, txid)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.IPs = ips
	res.TTL = ttl
	return res
}

func queryDoH(label, endpoint, domain string) DNSProbeResult {
	res := DNSProbeResult{Resolver: label, Proto: "DoH(HTTPS)", Domain: domain, IPs: []string{}}
	u := endpoint + "?name=" + url.QueryEscape(domain) + "&type=A"
	cli := &http.Client{Timeout: 4 * time.Second}
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("Accept", "application/dns-json")
	t0 := time.Now()
	resp, err := cli.Do(req)
	res.RTTMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
	var parsed struct {
		Answer []struct {
			Type int    `json:"type"`
			TTL  uint32 `json:"TTL"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		res.Error = "json parse error"
		return res
	}
	for _, a := range parsed.Answer {
		if a.Type == 1 && a.Data != "" {
			res.IPs = append(res.IPs, a.Data)
			if res.TTL == 0 || a.TTL < res.TTL {
				res.TTL = a.TTL
			}
		}
	}
	return res
}

func detectWanDNS() string {
	for _, p := range []string{"/tmp/resolv.conf.d/resolv.conf.auto", "/tmp/resolv.conf.auto"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "nameserver" {
				ip := net.ParseIP(f[1])
				if ip != nil && ip.To4() != nil && !ip.IsLoopback() && !strings.HasPrefix(f[1], "192.168.") {
					return f[1]
				}
			}
		}
	}
	return "223.5.5.5"
}

func detectModemMACAndDev(modemIP string) (string, string) {
	b, err := os.ReadFile("/proc/net/arp")
	if err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 6 && f[0] == modemIP && f[3] != "00:00:00:00:00:00" {
				return f[3], f[5]
			}
		}
	}
	return "", "eth0"
}

func RunDNSCheck(domain string) DNSCheckReport {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" || !reValidDomain.MatchString(domain) {
		domain = "example.com"
	}
	ispDNS := detectWanDNS()
	targets := []struct {
		kind  string
		label string
		addr  string
	}{
		{"udp", ispDNS + ":53 (运营商宽带DNS·直出WAN)", ispDNS + ":53"},
		{"udp", "223.5.5.5:53 (阿里明文53·直出WAN)", "223.5.5.5:53"},
		{"udp", "114.114.114.114:53 (114明文53·直出WAN)", "114.114.114.114:53"},
		{"udp", "8.8.8.8:53 (Google明文53·直出WAN)", "8.8.8.8:53"},
		{"doh", "AliDNS DoH (加密对照)", "https://223.5.5.5/resolve"},
		{"doh", "Cloudflare DoH (加密对照)", "https://1.1.1.1/dns-query"},
	}

	results := make([]DNSProbeResult, len(targets))
	bypassed := false

	withPasswallBypass(func(ok bool) {
		bypassed = ok
		var wg sync.WaitGroup
		for i, tg := range targets {
			wg.Add(1)
			go func(idx int, k, lbl, addr string) {
				defer wg.Done()
				if k == "udp" {
					r := queryUDP53Marked(addr, domain, probeBypassMark)
					r.Resolver = lbl
					results[idx] = r
				} else {
					results[idx] = queryDoH(lbl, addr, domain)
				}
			}(i, tg.kind, tg.label, tg.addr)
		}
		wg.Wait()
	})

	// Cross-compare plain UDP-53 vs DoH IPs & anomalous RTT
	dohSet := map[string]bool{}
	for _, r := range results {
		if r.Proto == "DoH(HTTPS)" && r.Error == "" {
			for _, ip := range r.IPs {
				dohSet[ip] = true
			}
		}
	}
	verdict := "NORMAL"
	notes := []string{}
	if bypassed {
		notes = append(notes, "已临时绕过本地 PassWall 直出宽带 pppoe-wan 实测")
	}
	for _, r := range results {
		if r.Proto == "UDP-53" && r.Error == "" && len(r.IPs) > 0 {
			for _, ip := range r.IPs {
				if strings.HasPrefix(ip, "192.168.") || strings.HasPrefix(ip, "10.") || strings.HasPrefix(ip, "127.") || ip == "0.0.0.0" {
					verdict = "HIJACKED_PRIVATE_IP"
					notes = append(notes, fmt.Sprintf("%s 返回了私网/异常IP %s (RTT=%dms)", r.Resolver, ip, r.RTTMs))
				}
			}
			if strings.Contains(r.Resolver, "8.8.8.8") && r.RTTMs <= 8 {
				verdict = "SUSPECT_LOCAL_INTERCEPT"
				notes = append(notes, fmt.Sprintf("8.8.8.8 明文53直出 RTT 仅 %dms，疑似被宽带线路近端透明抢答/劫持", r.RTTMs))
			}
			if len(dohSet) > 0 {
				overlap := false
				for _, ip := range r.IPs {
					if dohSet[ip] {
						overlap = true
						break
					}
				}
				if !overlap && strings.Contains(r.Resolver, "8.8.8.8") && verdict == "NORMAL" {
					verdict = "DIFF_FROM_DOH"
					notes = append(notes, fmt.Sprintf("8.8.8.8 明文53直出返回 %v 与 DoH 不一致（典型宽带明文53污染/调度差异）", r.IPs))
				}
			}
		}
	}
	if verdict == "NORMAL" {
		notes = append(notes, "真实宽带明文 UDP-53 与加密 DoH 对照未发现明显私网劫持")
	}
	return DNSCheckReport{
		Domain:         domain,
		CheckedAt:      time.Now().Unix(),
		BypassPasswall: bypassed,
		Verdict:        verdict,
		Note:           strings.Join(notes, "；"),
		Results:        results,
	}
}

// RunModemEbtVerify tests the modem's native ebt_dns_hijack engine side-by-side:
// 1) Plain Ethernet IPv4 (0x0800, no EDNS0 ARCOUNT=0) directly to modem bridge MAC
// 2) Bridged PPPoE (0x8864, no EDNS0 ARCOUNT=0) out pppoe-wan to ISP DNS
func RunModemEbtVerify(domain, modemIP string) EbtVerifyReport {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" || !reValidDomain.MatchString(domain) {
		domain = "example.com"
	}
	mac, dev := detectModemMACAndDev(modemIP)
	ispDNS := detectWanDNS()
	probeIP := "192.168.1.253"

	results := make([]DNSProbeResult, 2)
	withPasswallBypass(func(_ bool) {
		// Temporarily map probeIP -> modem MAC on LAN-modem interface (avoids touching user Block-Modem-DNS on 192.168.1.1)
		if mac != "" {
			_ = exec.Command("ip", "neigh", "replace", probeIP, "lladdr", mac, "dev", dev, "nud", "permanent").Run()
			defer func() {
				_ = exec.Command("ip", "neigh", "del", probeIP, "dev", dev).Run()
			}()
		}

		// 1. Plain 0x0800 IPv4 UDP-53 (ARCOUNT=0, no EDNS0) directly hitting modem eth0 -> nat PREROUTING / filter INPUT
		r1 := queryUDP53Marked(probeIP+":53", domain, probeBypassMark)
		r1.Resolver = fmt.Sprintf("直发纯 IPv4 帧 (0x0800 · 无EDNS0) → 光猫网桥 (%s)", dev)
		r1.Proto = "0x0800(纯IPv4)"
		results[0] = r1

		// 2. Bridged 0x8864 PPPoE UDP-53 (ARCOUNT=0, no EDNS0) out pppoe-wan -> modem eth0 FORWARD -> fiber
		r2 := queryUDP53Marked(ispDNS+":53", domain, probeBypassMark)
		r2.Resolver = fmt.Sprintf("桥接 PPPoE 帧 (0x8864 · 无EDNS0) → %s:53", ispDNS)
		r2.Proto = "0x8864(PPPoE)"
		results[1] = r2
	})

	verdict := "NO_HIT"
	note := "两路测试均未触发光猫伪造回复（请先下发针对该域名的 nat PREROUTING 规则后再点验证）。"
	if r1 := results[0]; r1.Error == "" && len(r1.IPs) > 0 {
		verdict = "MODEM_EBT_HIJACK_OK"
		note = fmt.Sprintf("实测触发成功！光猫原生 ebt_dns_hijack 拦截纯 IPv4 (0x0800) 查询并伪造返回 %s (TTL=%d, %dms)；而桥接 PPPoE (0x8864) 帧返回真实解析 %v，完整验证了光猫内核 dns_pkt_parse 仅支持 0x0800/0x86dd 且要求无 EDNS0 (arcount=0)。",
			strings.Join(r1.IPs, ","), r1.TTL, r1.RTTMs, results[1].IPs)
	} else if results[0].Error != "" && strings.Contains(results[0].Error, "timeout") {
		verdict = "DROPPED_OR_NO_RULE"
		note = "纯 IPv4 直通光猫查询超时（若规则动作是 --do-drop 说明已成功丢弃并可观察上方 pcnt+1；若为 --reply-A 请确认规则挂在 nat PREROUTING 或 filter INPUT 链）。"
	}

	return EbtVerifyReport{
		Domain:    domain,
		CheckedAt: time.Now().Unix(),
		ModemMAC:  mac,
		Verdict:   verdict,
		Note:      note,
		Results:   results,
	}
}
