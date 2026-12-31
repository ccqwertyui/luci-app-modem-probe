package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type AppCatalogItem struct {
	ID       int      `json:"id"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Domains  []string `json:"domains,omitempty"`
	Popular  bool     `json:"popular,omitempty"`
}

// Curated real AppIDs extracted directly from ZXHN F7005TV3 b01odmv3 m01_sig.bin (417 apps)
var PopularAppCatalog = []AppCatalogItem{
	{ID: 40931, Name: "抖音短视频", Category: "短视频"},
	{ID: 17455, Name: "快手", Category: "短视频"},
	{ID: 11381, Name: "哔哩哔哩 (B站)", Category: "视频"},
	{ID: 11271, Name: "腾讯视频", Category: "视频"},
	{ID: 11280, Name: "爱奇艺", Category: "视频"},
	{ID: 9222, Name: "微信", Category: "社交"},
	{ID: 9228, Name: "腾讯QQ", Category: "社交"},
	{ID: 25726, Name: "小红书", Category: "社区"},
	{ID: 15386, Name: "知乎", Category: "社区"},
	{ID: 25616, Name: "淘宝", Category: "电商"},
	{ID: 25615, Name: "京东", Category: "电商"},
	{ID: 19488, Name: "拼多多", Category: "电商"},
	{ID: 7176, Name: "百度", Category: "搜索"},
	{ID: 13320, Name: "网易云音乐", Category: "音乐"},
	{ID: 13321, Name: "QQ音乐", Category: "音乐"},
	{ID: 40415, Name: "王者荣耀", Category: "游戏"},
	{ID: 41206, Name: "和平精英", Category: "游戏"},
	{ID: 6, Name: "全明文 HTTP 协议", Category: "基础协议"},
	{ID: 7, Name: "全 SSL/TLS 协议", Category: "基础协议"},
	{ID: 5, Name: "明文 DNS 协议", Category: "基础协议"},
}

func appNameByID(id int) string {
	return LookupAppNameByID(id)
}

type HRedirStartReq struct {
	Host        string `json:"host"`
	URI         string `json:"uri"`
	Location    string `json:"location"`
	DurationSec int    `json:"duration_sec"`
}

type PktPolicyStartReq struct {
	PolicyAction string   `json:"policy_action"` // "drop" | "fin" | "continue"
	AppIDs       []int    `json:"app_ids"`
	Ports        []int    `json:"ports"`
	IPPorts      []string `json:"ip_ports"`
	MAC          string   `json:"mac"`
	Direct       string   `json:"direct"` // "" | "in" | "out"
	DurationSec  int      `json:"duration_sec"`
}

type UrlRedirStartReq struct {
	Enable      bool   `json:"enable"`
	RedirectURL string `json:"redirect_url"`
	DurationSec int    `json:"duration_sec"`
}

type SafeCatStartReq struct {
	IPs         []string `json:"ips"`
	DurationSec int      `json:"duration_sec"`
}

type KernelLab struct {
	mu    sync.Mutex
	modem *ModemClient

	// 1. b01odmv3 hredirect (kernel HTTP 302 over bridge PPPoE)
	hredirActive    bool
	hredirHost      string
	hredirURI       string
	hredirLocation  string
	hredirStartedAt int64
	hredirExpiresAt int64
	hredirSendCnt   int64
	hredirErrCnt    int64

	// 2. b01odmv3 pktpolicy (kernel App/IP/Port drop or fin over bridge PPPoE)
	polActive     bool
	polAction     string
	polAppIDs     []int
	polPorts      []int
	polIPPorts    []string
	polMAC        string
	polDirect     string
	polStartedAt  int64
	polExpiresAt  int64
	polTotalHits  int64
	polRecentHits []map[string]interface{}

	// 3. native urlRedir / urlfilter kernel engine
	ufActive      bool
	ufRedirectURL string
	ufStartedAt   int64
	ufExpiresAt   int64

	// 4. SafeCat ipset (safecat / safecatv6 -> iptables safeCat_filter DROP)
	scActive    bool
	scIPs       []string
	scV4        []string
	scV6        []string
	scStartedAt int64
	scExpiresAt int64
	scDropPkts  int64
	scDropBytes int64
}

func NewKernelLab(m *ModemClient) *KernelLab {
	return &KernelLab{
		modem:         m,
		polRecentHits: []map[string]interface{}{},
	}
}

func clampLabDur(sec int) int {
	if sec <= 0 {
		return 180
	}
	if sec < 10 {
		return 10
	}
	if sec > sandboxMaxTTLSec {
		return sandboxMaxTTLSec
	}
	return sec
}

func (l *KernelLab) ensureProbeRunning() error {
	if l.modem == nil {
		return errors.New("modem client unavailable")
	}
	snap := l.modem.Snapshot()
	if m, ok := snap["metrics"].(ModemMetrics); ok && m.ProbeRunning && m.KoLoaded {
		return nil
	}
	res, err := l.modem.StartProbe()
	if err != nil {
		return fmt.Errorf("自动启动光猫 m01-b01 引擎失败: %v", err)
	}
	if ok, _ := res["ok"].(bool); !ok {
		return fmt.Errorf("光猫 m01-b01 引擎未能就绪: %v", res["output"])
	}
	return nil
}

func (l *KernelLab) callProbeCLI(payload map[string]interface{}) (string, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	js := strings.ReplaceAll(string(b), "'", "")
	cmd := fmt.Sprintf("lxc-attach -P /opt/upt/framework -n saf -- /tmp/my_b01/CLI_client -T /tmp/my_b01/tmp '%s' 2>&1", js)
	return l.modem.execTelnet(cmd, 10*time.Second)
}

var reJSONLine = regexp.MustCompile(`(?s)(\{.*\})`)

func extractJSONObj(raw string) map[string]interface{} {
	m := reJSONLine.FindStringSubmatch(raw)
	if len(m) < 2 {
		return nil
	}
	var out map[string]interface{}
	if err := json.Unmarshal([]byte(m[1]), &out); err != nil {
		return nil
	}
	return out
}

// ======================== 1. hredirect (Bridge PPPoE HTTP 302) ========================

func (l *KernelLab) StartHRedir(req HRedirStartReq) (map[string]interface{}, error) {
	host := strings.ToLower(strings.TrimSpace(req.Host))
	host = strings.TrimPrefix(strings.TrimPrefix(host, "http://"), "https://")
	if idx := strings.IndexByte(host, '/'); idx >= 0 {
		host = host[:idx]
	}
	if host == "" || len(host) > 128 || !reValidDomain.MatchString(host) {
		return nil, errors.New("请输入合法的目标域名（例如 neverssl.com 或 example.com）")
	}
	uri := strings.TrimSpace(req.URI)
	if uri == "" {
		uri = "/"
	}
	if !strings.HasPrefix(uri, "/") || len(uri) > 128 || strings.ContainsAny(uri, "'\" \r\n\t") {
		return nil, errors.New("URI 必须以 / 开头且不能含空格或引号")
	}
	loc := strings.TrimSpace(req.Location)
	if loc == "" {
		loc = defaultLandingURL()
	}
	if (!strings.HasPrefix(loc, "http://") && !strings.HasPrefix(loc, "https://")) || len(loc) > 200 || strings.ContainsAny(loc, "'\" \r\n\t") {
		return nil, errors.New("跳转目标地址必须是合法的 http:// 或 https:// URL")
	}
	dur := clampLabDur(req.DurationSec)

	if err := l.ensureProbeRunning(); err != nil {
		return nil, err
	}

	out, err := l.callProbeCLI(map[string]interface{}{
		"subtype": "hredirect",
		"action":  "write",
		"enable":  true,
		"rules": []map[string]string{
			{"host": host, "uri": uri, "location": loc},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("下发 hredirect 规则失败: %v", err)
	}

	now := time.Now().Unix()
	l.mu.Lock()
	l.hredirActive = true
	l.hredirHost = host
	l.hredirURI = uri
	l.hredirLocation = loc
	l.hredirStartedAt = now
	l.hredirExpiresAt = now + int64(dur)
	l.hredirSendCnt = 0
	l.hredirErrCnt = 0
	st := l.statusLocked()
	l.mu.Unlock()

	return map[string]interface{}{
		"ok":     true,
		"output": strings.TrimSpace(out),
		"lab":    st,
	}, nil
}

func (l *KernelLab) StopHRedir() map[string]interface{} {
	if l.modem != nil {
		snap := l.modem.Snapshot()
		if m, ok := snap["metrics"].(ModemMetrics); ok && m.ProbeRunning {
			_, _ = l.callProbeCLI(map[string]interface{}{
				"subtype": "hredirect",
				"action":  "write",
				"enable":  false,
				"rules":   []interface{}{},
			})
		}
	}
	l.mu.Lock()
	l.hredirActive = false
	l.hredirExpiresAt = 0
	st := l.statusLocked()
	l.mu.Unlock()
	return map[string]interface{}{"ok": true, "lab": st}
}

func (l *KernelLab) RefreshHRedirStat() {
	l.mu.Lock()
	active := l.hredirActive
	l.mu.Unlock()
	if !active || l.modem == nil {
		return
	}
	out, err := l.callProbeCLI(map[string]interface{}{
		"subtype": "hredirect",
		"action":  "stat",
	})
	if err != nil {
		return
	}
	obj := extractJSONObj(out)
	if obj == nil {
		return
	}
	stats, _ := obj["stats"].([]interface{})
	var sendSum, errSum int64
	for _, item := range stats {
		if m, ok := item.(map[string]interface{}); ok {
			if v, ok := m["send_cnt"].(float64); ok {
				sendSum += int64(v)
			}
			if v, ok := m["err_cnt"].(float64); ok {
				errSum += int64(v)
			}
		}
	}
	l.mu.Lock()
	l.hredirSendCnt = sendSum
	l.hredirErrCnt = errSum
	l.mu.Unlock()
}

// ======================== 2. pktpolicy (Bridge PPPoE App/Port Drop/FIN) ========================

func (l *KernelLab) StartPktPolicy(req PktPolicyStartReq) (map[string]interface{}, error) {
	act := strings.ToLower(strings.TrimSpace(req.PolicyAction))
	if act != "drop" && act != "fin" && act != "continue" {
		act = "drop"
	}
	dir := strings.ToLower(strings.TrimSpace(req.Direct))
	if dir != "in" && dir != "out" {
		dir = ""
	}
	var appIDs []int
	for _, id := range req.AppIDs {
		if id > 0 && id < 9999999 {
			appIDs = append(appIDs, id)
		}
	}
	var ports []int
	for _, p := range req.Ports {
		if p > 0 && p <= 65535 {
			ports = append(ports, p)
		}
	}
	var ipPorts []string
	for _, s := range req.IPPorts {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		host := s
		if h, pStr, err := net.SplitHostPort(s); err == nil {
			host = h
			if pn, e := strconv.Atoi(pStr); e != nil || pn < 0 || pn > 65535 {
				continue
			}
		}
		if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
			ipPorts = append(ipPorts, s)
		}
	}
	mac := strings.ToLower(strings.TrimSpace(req.MAC))
	macClean := strings.NewReplacer(":", "", "-", "").Replace(mac)
	if macClean != "" && len(macClean) != 12 {
		return nil, errors.New("MAC 地址格式无效（应为 12 位十六进制）")
	}
	if len(appIDs) == 0 && len(ports) == 0 && len(ipPorts) == 0 && macClean == "" {
		return nil, errors.New("请至少选择 1 个目标 App、端口、IP 或终端 MAC")
	}
	dur := clampLabDur(req.DurationSec)

	if err := l.ensureProbeRunning(); err != nil {
		return nil, err
	}

	out, err := l.callProbeCLI(map[string]interface{}{
		"subtype":       "my_policy",
		"action":        "set",
		"enable":        true,
		"id":            1,
		"policy_action": act,
		"appid":         appIDs,
		"ports":         ports,
		"ip_port":       ipPorts,
		"mac":           macClean,
		"direct":        dir,
	})
	if err != nil {
		return nil, fmt.Errorf("下发内核策略失败: %v", err)
	}
	if obj := extractJSONObj(out); obj != nil {
		if ok, has := obj["ok"].(bool); has && !ok {
			return nil, fmt.Errorf("内核策略拒绝: %v", obj["error"])
		}
	}

	now := time.Now().Unix()
	l.mu.Lock()
	l.polActive = true
	l.polAction = act
	l.polAppIDs = appIDs
	l.polPorts = ports
	l.polIPPorts = ipPorts
	l.polMAC = mac
	l.polDirect = dir
	l.polStartedAt = now
	l.polExpiresAt = now + int64(dur)
	l.polTotalHits = 0
	l.polRecentHits = []map[string]interface{}{}
	st := l.statusLocked()
	l.mu.Unlock()

	return map[string]interface{}{
		"ok":     true,
		"output": strings.TrimSpace(out),
		"lab":    st,
	}, nil
}

func (l *KernelLab) StopPktPolicy() map[string]interface{} {
	if l.modem != nil {
		snap := l.modem.Snapshot()
		if m, ok := snap["metrics"].(ModemMetrics); ok && m.ProbeRunning {
			_, _ = l.callProbeCLI(map[string]interface{}{
				"subtype": "my_policy",
				"action":  "clear",
			})
		}
	}
	l.mu.Lock()
	l.polActive = false
	l.polExpiresAt = 0
	st := l.statusLocked()
	l.mu.Unlock()
	return map[string]interface{}{"ok": true, "lab": st}
}

func (l *KernelLab) RefreshPktPolicyStat() {
	l.mu.Lock()
	active := l.polActive
	l.mu.Unlock()
	if !active || l.modem == nil {
		return
	}
	out, err := l.callProbeCLI(map[string]interface{}{
		"subtype": "my_policy",
		"action":  "stat",
	})
	if err != nil {
		return
	}
	obj := extractJSONObj(out)
	if obj == nil {
		return
	}
	l.mu.Lock()
	if v, ok := obj["total_hits"].(float64); ok {
		l.polTotalHits = int64(v)
	}
	if arr, ok := obj["recent_hits"].([]interface{}); ok {
		hits := make([]map[string]interface{}, 0, len(arr))
		for _, it := range arr {
			if m, ok := it.(map[string]interface{}); ok {
				if aid, ok := m["appid"].(float64); ok {
					m["app_name"] = appNameByID(int(aid))
				}
				hits = append(hits, m)
			}
		}
		l.polRecentHits = hits
	}
	l.mu.Unlock()
}

// ======================== 3. urlRedir / urlfilter (4th Native Kernel Engine) ========================

func (l *KernelLab) GetUrlFilterLive() (map[string]interface{}, error) {
	if l.modem == nil {
		return nil, errors.New("modem unavailable")
	}
	cmd := strings.Join([]string{
		"echo '@@EN@@'; cat /proc/urlRedir_enable 2>/dev/null || echo 0",
		"echo '@@URL@@'; cat /proc/urlRedir_url 2>/dev/null || true",
		"echo '@@MODE@@'; cat /proc/net/urlfilter/mode 2>/dev/null || true",
		"echo '@@BLACK@@'; cat /proc/net/urlfilter/black 2>/dev/null || true",
		"echo '@@TRUST@@'; cat /proc/net/urlfilter/trust 2>/dev/null || true",
		"echo '@@FWPURL@@'; sendcmd 1 DB p FWPURL 2>/dev/null",
		"echo '@@FWURLLIST@@'; sendcmd 1 DB p FWURLLIST 2>/dev/null",
		"echo '@@REDIRWEL@@'; sendcmd 1 DB p RedirWel 2>/dev/null",
	}, "; ")
	out, err := l.modem.execTelnet(cmd, 10*time.Second)
	if err != nil {
		return nil, err
	}
	sec := splitSections(out)
	fwpRows := parseSendcmdTable(sec["FWPURL"])
	fwp := map[string]string{}
	if len(fwpRows) > 0 {
		fwp = fwpRows[0].Fields
	}
	welRows := parseSendcmdTable(sec["REDIRWEL"])
	wel := map[string]string{}
	if len(welRows) > 0 {
		wel = welRows[0].Fields
	}
	return map[string]interface{}{
		"ok":               true,
		"url_redir_enable": parseKcoreUint(sec["EN"]),
		"url_redir_url":    strings.TrimSpace(sec["URL"]),
		"uf_mode":          strings.TrimSpace(sec["MODE"]),
		"uf_black":         strings.TrimSpace(sec["BLACK"]),
		"uf_trust":         strings.TrimSpace(sec["TRUST"]),
		"fwpurl":           fwp,
		"fwurllist":        parseSendcmdTable(sec["FWURLLIST"]),
		"redir_wel":        wel,
	}, nil
}

func (l *KernelLab) SetUrlRedir(req UrlRedirStartReq) (map[string]interface{}, error) {
	if l.modem == nil {
		return nil, errors.New("modem unavailable")
	}
	if !req.Enable {
		return l.StopUrlRedir(), nil
	}
	target := strings.TrimSpace(req.RedirectURL)
	if target == "" {
		target = defaultLandingURL()
	}
	if len(target) > 200 || strings.ContainsAny(target, "'\" \r\n\t;|$`") {
		return nil, errors.New("跳转 URL 含非法字符或过长")
	}
	dur := clampLabDur(req.DurationSec)

	cmd := fmt.Sprintf(
		"echo %s > /proc/urlRedir_url 2>&1; echo 1 > /proc/urlRedir_enable 2>&1; "+
			"echo '@@EN@@'; cat /proc/urlRedir_enable 2>/dev/null; "+
			"echo '@@URL@@'; cat /proc/urlRedir_url 2>/dev/null",
		shQuote(target),
	)
	out, err := l.modem.execTelnet(cmd, 10*time.Second)
	if err != nil {
		return nil, err
	}
	sec := splitSections(out)
	en := parseKcoreUint(sec["EN"])
	liveURL := strings.TrimSpace(sec["URL"])

	now := time.Now().Unix()
	l.mu.Lock()
	l.ufActive = (en == 1)
	l.ufRedirectURL = liveURL
	if l.ufRedirectURL == "" {
		l.ufRedirectURL = target
	}
	l.ufStartedAt = now
	if l.ufActive {
		l.ufExpiresAt = now + int64(dur)
	} else {
		l.ufExpiresAt = 0
	}
	st := l.statusLocked()
	l.mu.Unlock()
	l.modem.PollMetrics()

	return map[string]interface{}{
		"ok":               en == 1,
		"url_redir_enable": en,
		"url_redir_url":    liveURL,
		"output":           strings.TrimSpace(out),
		"lab":              st,
	}, nil
}

func (l *KernelLab) StopUrlRedir() map[string]interface{} {
	if l.modem != nil {
		_, _ = l.modem.execTelnet("echo 0 > /proc/urlRedir_enable 2>/dev/null || true; echo '' > /proc/urlRedir_url 2>/dev/null || true", 8*time.Second)
		l.modem.PollMetrics()
	}
	l.mu.Lock()
	l.ufActive = false
	l.ufExpiresAt = 0
	l.ufRedirectURL = ""
	st := l.statusLocked()
	l.mu.Unlock()
	return map[string]interface{}{"ok": true, "lab": st}
}

// ======================== 4. SafeCat ipset Lab ========================

func sameIPv4Slash24(a, b net.IP) bool {
	a4, b4 := a.To4(), b.To4()
	if a4 == nil || b4 == nil {
		return false
	}
	return a4[0] == b4[0] && a4[1] == b4[1] && a4[2] == b4[2]
}

func validateSafeCatIPs(ips []string, modemHost, routerLocalIP string) ([]string, []string, []string, error) {
	if len(ips) == 0 {
		return nil, nil, nil, errors.New("请至少填入 1 个测试 IPv4/IPv6 地址")
	}
	modemIP := net.ParseIP(strings.TrimSpace(modemHost))
	routerIP := net.ParseIP(strings.TrimSpace(routerLocalIP))
	seen := map[string]bool{}
	var v4, v6, all []string
	for _, raw := range ips {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			continue
		}
		ip := net.ParseIP(tok)
		if ip == nil {
			return nil, nil, nil, fmt.Errorf("无效的 IP 地址: %q", tok)
		}
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, nil, nil, fmt.Errorf("安全限制：禁止封禁回环/未指定/组播地址 (%s)", ip.String())
		}
		if modemIP != nil && ip.Equal(modemIP) {
			return nil, nil, nil, fmt.Errorf("安全限制：禁止封禁光猫管理 IP (%s)", ip.String())
		}
		if routerIP != nil && ip.Equal(routerIP) {
			return nil, nil, nil, fmt.Errorf("安全限制：禁止封禁软路由回连 IP (%s)", ip.String())
		}
		if ip4 := ip.To4(); ip4 != nil {
			if modemIP != nil && sameIPv4Slash24(ip4, modemIP) {
				return nil, nil, nil, fmt.Errorf("安全限制：禁止封禁光猫管理网段 /24 (%s)", ip4.String())
			}
			norm := ip4.String()
			if !seen[norm] {
				seen[norm] = true
				v4 = append(v4, norm)
				all = append(all, norm)
			}
		} else {
			norm := ip.String()
			if !seen[norm] {
				seen[norm] = true
				v6 = append(v6, norm)
				all = append(all, norm)
			}
		}
		if len(all) > 20 {
			return nil, nil, nil, errors.New("单次实验最多允许 20 个测试 IP")
		}
	}
	if len(all) == 0 {
		return nil, nil, nil, errors.New("未识别到有效的测试 IP")
	}
	return v4, v6, all, nil
}

func (l *KernelLab) StartSafeCat(req SafeCatStartReq) (map[string]interface{}, error) {
	if l.modem == nil {
		return nil, errors.New("modem not initialized")
	}
	modemHost, _, _, _, bindIface, _ := l.modem.connParams()
	routerLocalIP := detectRouteLocalIPFor(modemHost, bindIface)
	v4, v6, all, err := validateSafeCatIPs(req.IPs, modemHost, routerLocalIP)
	if err != nil {
		return nil, err
	}
	dur := clampLabDur(req.DurationSec)

	l.mu.Lock()
	wasActive := l.scActive
	l.mu.Unlock()
	if wasActive {
		_ = l.StopSafeCat()
	}

	probeOut, err := l.modem.execTelnet("ipset list safecat >/dev/null 2>&1 && echo HAS_SCAT || echo NO_SCAT", 8*time.Second)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(probeOut, "HAS_SCAT") {
		return nil, errors.New("当前光猫未找到 safecat ipset 集合（可能不是支持安全猫链的固件）")
	}

	var cmds []string
	for _, ip := range v4 {
		cmds = append(cmds, "ipset add safecat "+ip+" -exist")
	}
	for _, ip := range v6 {
		cmds = append(cmds, "ipset add safecatv6 "+ip+" -exist")
	}
	cmds = append(cmds, "iptables -L safeCat_filter -n -v 2>/dev/null || true")
	if _, err := l.modem.execTelnet(strings.Join(cmds, "; "), 10*time.Second); err != nil {
		return nil, err
	}

	now := time.Now().Unix()
	l.mu.Lock()
	l.scActive = true
	l.scIPs = all
	l.scV4 = v4
	l.scV6 = v6
	l.scStartedAt = now
	l.scExpiresAt = now + int64(dur)
	l.scDropPkts = 0
	l.scDropBytes = 0
	l.mu.Unlock()

	l.RefreshSafeCatStat()
	l.mu.Lock()
	st := l.statusLocked()
	l.mu.Unlock()
	return map[string]interface{}{"ok": true, "lab": st}, nil
}

func (l *KernelLab) StopSafeCat() map[string]interface{} {
	l.mu.Lock()
	v4 := append([]string(nil), l.scV4...)
	v6 := append([]string(nil), l.scV6...)
	l.mu.Unlock()

	if l.modem != nil && (len(v4) > 0 || len(v6) > 0) {
		var cmds []string
		for _, ip := range v4 {
			cmds = append(cmds, "ipset del safecat "+ip+" 2>/dev/null || true")
		}
		for _, ip := range v6 {
			cmds = append(cmds, "ipset del safecatv6 "+ip+" 2>/dev/null || true")
		}
		_, _ = l.modem.execTelnet(strings.Join(cmds, "; "), 8*time.Second)
	}

	l.mu.Lock()
	l.scActive = false
	l.scIPs = nil
	l.scV4 = nil
	l.scV6 = nil
	l.scExpiresAt = 0
	st := l.statusLocked()
	l.mu.Unlock()
	return map[string]interface{}{"ok": true, "lab": st}
}

func (l *KernelLab) RefreshSafeCatStat() {
	l.mu.Lock()
	active := l.scActive
	l.mu.Unlock()
	if !active || l.modem == nil {
		return
	}
	out, err := l.modem.execTelnet("iptables -L safeCat_filter -n -v 2>/dev/null || true", 8*time.Second)
	if err != nil {
		return
	}
	_, _, pkts, byt := parseAuditIptablesWanDrops("Chain safeCat_filter (1 references)\n" + out)
	l.mu.Lock()
	if l.scActive {
		l.scDropPkts = pkts
		l.scDropBytes = byt
	}
	l.mu.Unlock()
}

// ======================== Watchdog, Status & Cleanup ========================

func (l *KernelLab) Expire() {
	now := time.Now().Unix()
	l.mu.Lock()
	expH := l.hredirActive && l.hredirExpiresAt > 0 && now >= l.hredirExpiresAt
	expP := l.polActive && l.polExpiresAt > 0 && now >= l.polExpiresAt
	expU := l.ufActive && l.ufExpiresAt > 0 && now >= l.ufExpiresAt
	expSC := l.scActive && l.scExpiresAt > 0 && now >= l.scExpiresAt
	l.mu.Unlock()

	if expH {
		l.StopHRedir()
	}
	if expP {
		l.StopPktPolicy()
	}
	if expU {
		l.StopUrlRedir()
	}
	if expSC {
		l.StopSafeCat()
	}
}

func (l *KernelLab) StopAll() {
	l.StopHRedir()
	l.StopPktPolicy()
	l.StopUrlRedir()
	l.StopSafeCat()
}

func (l *KernelLab) Status(pollStats bool) map[string]interface{} {
	if pollStats {
		l.RefreshHRedirStat()
		l.RefreshPktPolicyStat()
		l.RefreshSafeCatStat()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.statusLocked()
}

func (l *KernelLab) statusLocked() map[string]interface{} {
	now := time.Now().Unix()
	rem := func(active bool, exp int64) int64 {
		if !active || exp <= 0 {
			return 0
		}
		if d := exp - now; d > 0 {
			return d
		}
		return 0
	}
	appNames := make([]string, 0, len(l.polAppIDs))
	for _, id := range l.polAppIDs {
		appNames = append(appNames, appNameByID(id))
	}
	hitsCopy := append([]map[string]interface{}(nil), l.polRecentHits...)
	return map[string]interface{}{
		"hredirect": map[string]interface{}{
			"active":         l.hredirActive,
			"host":           l.hredirHost,
			"uri":            l.hredirURI,
			"location":       l.hredirLocation,
			"started_at":     l.hredirStartedAt,
			"expires_in_sec": rem(l.hredirActive, l.hredirExpiresAt),
			"send_cnt":       l.hredirSendCnt,
			"err_cnt":        l.hredirErrCnt,
		},
		"pktpolicy": map[string]interface{}{
			"active":         l.polActive,
			"policy_action":  l.polAction,
			"app_ids":        l.polAppIDs,
			"app_names":      appNames,
			"ports":          l.polPorts,
			"ip_ports":       l.polIPPorts,
			"mac":            l.polMAC,
			"direct":         l.polDirect,
			"started_at":     l.polStartedAt,
			"expires_in_sec": rem(l.polActive, l.polExpiresAt),
			"total_hits":     l.polTotalHits,
			"recent_hits":    hitsCopy,
		},
		"urlredir": map[string]interface{}{
			"active":         l.ufActive,
			"redirect_url":   l.ufRedirectURL,
			"started_at":     l.ufStartedAt,
			"expires_in_sec": rem(l.ufActive, l.ufExpiresAt),
		},
		"safecat": map[string]interface{}{
			"active":         l.scActive,
			"ips":            append([]string(nil), l.scIPs...),
			"started_at":     l.scStartedAt,
			"expires_in_sec": rem(l.scActive, l.scExpiresAt),
			"drop_pkts":      l.scDropPkts,
			"drop_bytes":     l.scDropBytes,
		},
		"app_catalog":         PopularAppCatalog,
		"app_catalog_total":   GetFullAppCatalogMeta()["total"],
		"app_catalog_source":  GetFullAppCatalogMeta()["source"],
		"app_catalog_version": GetFullAppCatalogMeta()["version"],
	}
}
