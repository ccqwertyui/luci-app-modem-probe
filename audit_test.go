package main

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func TestAuditParsersAndListeners(t *testing.T) {
	ipt := `Chain INPUT (policy ACCEPT 378K packets, 109M bytes)
 pkts bytes target     prot opt in     out     source               destination
    0     0 DROP       tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            DEVWL match:WANDEV
 multiport dports 80,8080,443
Chain srvctlext (1 references)
    0     0 DROP       tcp  --  *      *       0.0.0.0/0            0.0.0.0/0            tcp dpt:52869 DEVWL match:WANDEV
Chain safeCat_filter (1 references)
   12   960 DROP       all  --  *      *       0.0.0.0/0            0.0.0.0/0            match-set safecat dst
`
	policy, drops, scPkts, scBytes := parseAuditIptablesWanDrops(ipt)
	if policy != "ACCEPT" {
		t.Fatalf("expected policy ACCEPT, got %q", policy)
	}
	if !drops["80"] || !drops["8080"] || !drops["52869"] || drops["17999"] {
		t.Fatalf("unexpected wanDrops map: %+v", drops)
	}
	if scPkts != 12 || scBytes != 960 {
		t.Fatalf("expected safecat counters 12/960, got %d/%d", scPkts, scBytes)
	}

	netstat := `tcp        0      0 0.0.0.0:17999           0.0.0.0:*               LISTEN      2193/buservice
tcp        0      0 0.0.0.0:8080            0.0.0.0:*               LISTEN      2231/httpd
tcp        0      0 192.168.1.1:23          192.168.1.254:37936     ESTABLISHED 2233/telnetd
tcp        0      0 192.168.1.1:51234       203.0.113.10:443        SYN_SENT    3683/mqttd
`
	lsBridge := parseAuditListeners(netstat, drops, "bridge")
	if len(lsBridge) != 2 {
		t.Fatalf("expected 2 listeners, got %d", len(lsBridge))
	}
	if lsBridge[0].Port != "17999" || lsBridge[0].Severity != "warn" {
		t.Fatalf("expected 17999 warn in bridge mode, got %+v", lsBridge[0])
	}
	lsRouter := parseAuditListeners(netstat, drops, "router")
	if lsRouter[0].Severity != "high" {
		t.Fatalf("expected 17999 high in router mode, got %+v", lsRouter[0])
	}

	out := parseAuditOutbound(netstat, "192.168.1.1", "192.168.1.254")
	if len(out) != 1 || out[0].RemoteAddr != "203.0.113.10:443" {
		t.Fatalf("expected single non-management outbound conn, got %+v", out)
	}
}

func TestParseAuditMsecAndMTD(t *testing.T) {
	cfg := `{"__conf_init":[{"addr":"securitycat.damddos.com:50080"},{"addr":"securitycat.damddos.com:50443"},{"feedback_enable":true}]}`
	scat := "Name: safecat\nNumber of entries: 3\n"
	st := parseAuditMsecProbe("YES", "YES", "4100 root 1234 S ./msecprobe-inner", cfg, scat, "Number of entries: 0", 5, 512)
	if !st.FirmwarePresent || !st.Deployed || !st.Running || !st.FeedbackEnable {
		t.Fatalf("unexpected msec status: %+v", st)
	}
	if len(st.Endpoints) != 2 || st.SafeCatV4Count != 3 || st.SafeCatPkts != 5 {
		t.Fatalf("unexpected msec endpoints/counts: %+v", st)
	}

	mtdRaw := `dev:    size   erasesize  name
mtd0: 10000000 00020000 "whole"
mtd3: 00400000 00020000 "parameter tags"
`
	parts, pmb := parseMTDParts(mtdRaw)
	if len(parts) != 2 || pmb != 4 {
		t.Fatalf("expected 2 mtd parts and 4 MiB parameter tags, got len=%d pmb=%d", len(parts), pmb)
	}
}

func TestValidateSafeCatIPs(t *testing.T) {
	v4, v6, all, err := validateSafeCatIPs([]string{"1.1.1.1", "2606:4700:4700::1111", "1.1.1.1"}, "192.168.1.1", "192.168.1.254")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(v4) != 1 || len(v6) != 1 || len(all) != 2 {
		t.Fatalf("unexpected v4/v6 split: v4=%v v6=%v all=%v", v4, v6, all)
	}

	badCases := [][]string{
		{"127.0.0.1"},
		{"0.0.0.0"},
		{"192.168.1.1"},
		{"192.168.1.88"},
		{"192.168.1.254"},
		{"not-an-ip"},
	}
	for _, bc := range badCases {
		if _, _, _, err := validateSafeCatIPs(bc, "192.168.1.1", "192.168.1.254"); err == nil {
			t.Fatalf("expected rejection for %v", bc)
		}
	}
}

func TestDecryptM01SigDetailedAndExport(t *testing.T) {
	payload := map[string]interface{}{
		"appdesc": map[string]interface{}{
			"1": map[string]interface{}{"appid": 11381, "name": "哔哩哔哩", "stype": "domain", "value": "bilibili.com"},
			"2": map[string]interface{}{"appid": 11381, "name": "哔哩哔哩", "stype": "domain", "value": "biliapi.net"},
			"3": map[string]interface{}{"appid": 11381, "name": "哔哩哔哩", "stype": "domain", "value": "*.bilivideo.com"},
			"4": map[string]interface{}{"appid": 40931, "name": "抖音:短视频 [测试]", "stype": "domain", "value": "amemv.com"},
			"5": map[string]interface{}{"appid": 40931, "name": "抖音:短视频 [测试]", "stype": "diport", "value": "1.2.3.4"},
		},
		"sigs": map[string]interface{}{},
	}
	jb, _ := json.Marshal(payload)
	var zb bytes.Buffer
	zw := zlib.NewWriter(&zb)
	_, _ = zw.Write(jb)
	_ = zw.Close()

	comp := zb.Bytes()
	pad := aes.BlockSize - (len(comp) % aes.BlockSize)
	if pad == aes.BlockSize {
		pad = 0
	}
	padded := append(append([]byte(nil), comp...), make([]byte, pad)...)

	var uncompBE [4]byte
	binary.BigEndian.PutUint32(uncompBE[:], uint32(len(jb)))
	key := []byte{0x02, 0x00, 0x02, 0x01, 0x00, 0x06, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, uncompBE[0], uncompBE[1], uncompBE[2], uncompBE[3]}
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ct := make([]byte, len(padded))
	for off := 0; off < len(padded); off += aes.BlockSize {
		blk.Encrypt(ct[off:off+aes.BlockSize], padded[off:off+aes.BlockSize])
	}

	hdr := make([]byte, 20)
	hdr[0], hdr[1], hdr[2], hdr[3] = 0x20, 0x22, 0x12, 0x20
	binary.BigEndian.PutUint32(hdr[4:8], uint32(20+len(ct)))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(comp)))
	binary.BigEndian.PutUint32(hdr[12:16], uint32(len(jb)))
	hdr[16], hdr[17], hdr[18], hdr[19] = 23, 2, 6, 15
	raw := append(hdr, ct...)

	items, domMap, ver, err := DecryptM01SigDetailed(raw)
	if err != nil {
		t.Fatalf("DecryptM01SigDetailed failed: %v", err)
	}
	if ver != "23.2.6.15" || len(items) != 2 {
		t.Fatalf("unexpected ver=%s len=%d", ver, len(items))
	}
	if len(domMap[11381]) != 3 {
		t.Fatalf("expected 3 full domains for 11381, got %v", domMap[11381])
	}
	if len(domMap[40931]) != 1 || domMap[40931][0] != "amemv.com" {
		t.Fatalf("expected diport filtered out and only amemv.com kept, got %v", domMap[40931])
	}

	setFullAppCatalog(items, domMap, "modem_live", ver)
	defer func() {
		var emb []AppCatalogItem
		_ = json.Unmarshal(embeddedAppCatalogJSON, &emb)
		setFullAppCatalog(emb, nil, "embedded", "23.2.6.15")
	}()

	resOGFW := ExportAppRules(RuleExportReq{Format: "opengfw", IncludeProbeBlock: true})
	if ok, _ := resOGFW["ok"].(bool); !ok {
		t.Fatalf("opengfw export failed: %+v", resOGFW)
	}
	contentOGFW, _ := resOGFW["content"].(string)
	if !strings.Contains(contentOGFW, "bilivideo\\\\.com") || !strings.Contains(contentOGFW, "block-telecom-probe-c2") {
		t.Fatalf("opengfw output missing expected domains/block rule:\n%s", contentOGFW)
	}

	resOAF := ExportAppRules(RuleExportReq{Format: "oaf", StartID: 9100})
	contentOAF, _ := resOAF["content"].(string)
	if !strings.Contains(contentOAF, "9100 ") || !strings.Contains(contentOAF, "9101 抖音_短视频_测试:[tcp;;;amemv.com;;]") {
		t.Fatalf("oaf output format invalid:\n%s", contentOAF)
	}

	resAdg := ExportAppRules(RuleExportReq{Format: "adguard", IncludeProbeBlock: true})
	if !strings.Contains(resAdg["content"].(string), "||securitycat.damddos.com^") {
		t.Fatalf("adguard output missing probe block")
	}

	resDom := ExportAppRules(RuleExportReq{Format: "domains"})
	if !strings.Contains(resDom["content"].(string), "biliapi.net\n") {
		t.Fatalf("domains output missing biliapi.net")
	}
}
