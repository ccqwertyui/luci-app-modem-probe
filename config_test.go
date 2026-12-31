package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseIngestProbeOutput(t *testing.T) {
	ok, tot, det := parseIngestProbeOutput("OK=3/3\n")
	if ok != 3 || tot != 3 || det != "" {
		t.Fatalf("expected 3/3 clean, got %d/%d detail=%q", ok, tot, det)
	}

	ok, tot, det = parseIngestProbeOutput("OK=1/3\nERR=wget: error getting response: Connection reset by peer\n")
	if ok != 1 || tot != 3 || !strings.Contains(det, "Connection reset by peer") {
		t.Fatalf("expected 1/3 RST detail, got %d/%d detail=%q", ok, tot, det)
	}

	ok, tot, det = parseIngestProbeOutput("OK=0/3\nERR=wget: can't connect to remote host (192.168.1.2): Connection refused\n")
	if ok != 0 || tot != 3 || !strings.Contains(det, "Connection refused") {
		t.Fatalf("expected 0/3 refused detail, got %d/%d detail=%q", ok, tot, det)
	}

	// Legacy fallback
	ok, tot, _ = parseIngestProbeOutput("OK\n")
	if ok != 1 || tot != 1 {
		t.Fatalf("expected legacy OK 1/1, got %d/%d", ok, tot)
	}
}

func TestDetectSiblingVLANAndUCIFirewall(t *testing.T) {
	dev := parseRouteDev("192.168.1.1 dev eth1 src 192.168.1.2 uid 0 \\ cache")
	if dev != "eth1" {
		t.Fatalf("expected eth1, got %q", dev)
	}

	sibs := findSiblingVLANDevices(dev, []string{"lo", "eth0", "eth0.10", "eth1", "eth1.85", "eth1.45", "br-lan"})
	if len(sibs) != 2 || sibs[0].Device != "eth1.45" || sibs[0].VLANID != "45" || sibs[1].Device != "eth1.85" || sibs[1].VLANID != "85" {
		t.Fatalf("unexpected sibling vlans: %+v", sibs)
	}

	// Simulate Shanghai Telecom single-line multiplexing:
	// eth1 untagged -> wan + modem (wan zone has 9900 rule), eth1.85 -> iptv (Iptv zone missing 9900 rule)
	netRaw := `network.wan=interface
network.wan.device='eth1'
network.wan.proto='pppoe'
network.modem=interface
network.modem.device='eth1'
network.modem.proto='static'
network.iptv=interface
network.iptv.device='eth1.85'
network.iptv.proto='dhcp'
`
	fwRaw := `firewall.@zone[0]=zone
firewall.@zone[0].name='wan'
firewall.@zone[0].network='wan' 'modem'
firewall.@zone[1]=zone
firewall.@zone[1].name='Iptv'
firewall.@zone[1].network='iptv'
firewall.@rule[0]=rule
firewall.@rule[0].name='Allow-Modem-9900'
firewall.@rule[0].src='wan'
firewall.@rule[0].src_ip='192.168.1.1'
firewall.@rule[0].dest_ip='192.168.1.2'
firewall.@rule[0].proto='tcp'
firewall.@rule[0].dest_port='9900'
firewall.@rule[0].target='ACCEPT'
`
	rZone, rAllowed, enriched := parseUCINetworkAndFirewall(netRaw, fwRaw, "eth1", "192.168.1.1", "192.168.1.2", "9900", findSiblingVLANDevices("eth1", []string{"eth1", "eth1.85"}))
	if rZone != "wan" || !rAllowed {
		t.Fatalf("expected route zone wan allowed=true, got zone=%q allowed=%v", rZone, rAllowed)
	}
	if len(enriched) != 1 || enriched[0].LogicalIface != "iptv" || enriched[0].FirewallZone != "Iptv" || enriched[0].RuleAllowed {
		t.Fatalf("expected eth1.85 -> iptv / Iptv allowed=false, got %+v", enriched)
	}

	// Now add the Iptv zone rule and confirm RuleAllowed flips to true
	fwRawWithIptv := fwRaw + `firewall.mp_ingest_Iptv=rule
firewall.mp_ingest_Iptv.name='Allow-Modem-Probe-9900 (Iptv)'
firewall.mp_ingest_Iptv.src='Iptv'
firewall.mp_ingest_Iptv.src_ip='192.168.1.1'
firewall.mp_ingest_Iptv.dest_ip='192.168.1.2'
firewall.mp_ingest_Iptv.proto='tcp'
firewall.mp_ingest_Iptv.dest_port='9900'
firewall.mp_ingest_Iptv.target='ACCEPT'
firewall.mp_ingest_Iptv.enabled='1'
`
	_, _, enriched2 := parseUCINetworkAndFirewall(netRaw, fwRawWithIptv, "eth1", "192.168.1.1", "192.168.1.2", "9900", findSiblingVLANDevices("eth1", []string{"eth1", "eth1.85"}))
	if !enriched2[0].RuleAllowed {
		t.Fatalf("expected eth1.85 RuleAllowed=true after adding mp_ingest_Iptv, got %+v", enriched2[0])
	}
}

func TestValidateIngestAllowParams(t *testing.T) {
	mip, iip, iport, zones, err := validateIngestAllowParams("192.168.1.1", "192.168.1.2:9900", []string{"wan", "Iptv", "wan"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if mip != "192.168.1.1" || iip != "192.168.1.2" || iport != "9900" || len(zones) != 2 {
		t.Fatalf("unexpected parsed values: %s %s %s %v", mip, iip, iport, zones)
	}

	if _, _, _, _, err := validateIngestAllowParams("192.168.1.1", "192.168.1.2:9900", []string{"wan;rm -rf /"}); err == nil {
		t.Fatalf("expected invalid zone injection to be rejected")
	}
	if _, _, _, _, err := validateIngestAllowParams("not-ip", "192.168.1.2:9900", []string{"wan"}); err == nil {
		t.Fatalf("expected invalid modem ip to be rejected")
	}
	if _, _, _, _, err := validateIngestAllowParams("192.168.1.1", "192.168.1.2:80", []string{"wan"}); err == nil {
		t.Fatalf("expected privileged port <1024 to be rejected")
	}
}

func TestParseReporterStatJSON(t *testing.T) {
	raw := `some prefix log
{"target":"http://192.168.1.2:9900/api/ingest","http_timeout":4,"max_retries":2,"stat":{"enqueued":42,"dropped":0,"sent_ok":0,"sent_err":12,"retried":24,"queue_len":30,"consecutive_err":4,"last_err":"connection reset by peer","last_err_at":1798041000}}
`
	st := parseReporterStatJSON(raw)
	if st == nil {
		t.Fatalf("expected non-nil reporter stat")
	}
	if st.LastErr != "connection reset by peer" || st.Retried != 24 || st.QueueLen != 30 || st.SentErr != 12 || st.HTTPTimeout != 4 {
		t.Fatalf("unexpected reporter stat: %+v", st)
	}
}

func TestDiagnoseProbeStartFailure(t *testing.T) {
	msg1 := diagnoseProbeStartFailure(ModemMetrics{KoLoaded: false, ProbeRunning: false}, "", "192.168.1.2:9900")
	if !strings.Contains(msg1, "m01-b01.ko") {
		t.Fatalf("expected ko load error, got %q", msg1)
	}

	outRST := "Connecting to 192.168.1.2:9900 (192.168.1.2:9900)\nwget: error getting response: Connection reset by peer\n@@WGET_FAIL@@\n"
	msg2 := diagnoseProbeStartFailure(ModemMetrics{KoLoaded: true, ProbeRunning: false}, outRST, "192.168.1.2:9900")
	if !strings.Contains(msg2, "Connection reset by peer") || !strings.Contains(msg2, "VLAN") {
		t.Fatalf("expected wget RST + VLAN hint, got %q", msg2)
	}

	msg3 := diagnoseProbeStartFailure(ModemMetrics{KoLoaded: true, ProbeRunning: false}, "empty", "192.168.1.2:9900")
	if !strings.Contains(msg3, "192.168.1.2:9900") {
		t.Fatalf("expected generic fallback with ingestHost, got %q", msg3)
	}
}

func TestMultiModemProfilesAndLegacyMigration(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	t.Setenv("CONFIG_PATH", cfgPath)

	// 1. Legacy single-modem config.json auto-migrates to 1 default profile
	legacy := `{"modem_host":"192.168.1.1","modem_port":"23","modem_user":"root","modem_pass":"Secret1","ingest_addr":"192.168.1.254:9900"}`
	if err := os.WriteFile(cfgPath, []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	c1 := LoadAppConfig()
	if len(c1.Profiles) != 1 || c1.ActiveProfileID != "default" || c1.ModemPass != "Secret1" {
		t.Fatalf("legacy migration failed: %+v", c1)
	}

	// 2. Add second F7015TV3 on duplicate IP 192.168.1.1 with bind_iface eth2
	c2, p2, err := UpsertModemProfile(ModemProfile{
		Name:       "电信宽带2 F7015TV3",
		ModemHost:  "192.168.1.1",
		ModemPort:  "23",
		ModemUser:  "root",
		ModemPass:  "Secret2",
		BindIface:  "eth2",
		IngestAddr: "192.168.1.253:9900",
	}, true)
	if err != nil {
		t.Fatalf("upsert 2nd profile failed: %v", err)
	}
	if len(c2.Profiles) != 2 || c2.ActiveProfileID != p2.ID || c2.BindIface != "eth2" || c2.ModemPass != "Secret2" {
		t.Fatalf("unexpected 2nd profile state: %+v", c2)
	}

	// 3. Edit 2nd profile with blank password -> preserves existing Secret2
	c3, _, err := UpsertModemProfile(ModemProfile{
		ID:        p2.ID,
		Name:      "副线光猫",
		ModemHost: "192.168.2.1",
		ModemPort: "23",
		ModemUser: "root",
		ModemPass: "",
		BindIface: "eth2",
	}, true)
	if err != nil {
		t.Fatalf("update 2nd profile failed: %v", err)
	}
	if c3.ModemPass != "Secret2" || c3.ModemHost != "192.168.2.1" {
		t.Fatalf("expected Secret2 preserved and host updated, got %+v", c3)
	}

	// 4. Reject invalid bind_iface
	if _, _, err := UpsertModemProfile(ModemProfile{
		Name:      "bad",
		ModemHost: "192.168.3.1",
		ModemUser: "root",
		BindIface: "eth1;reboot",
	}, false); err == nil {
		t.Fatalf("expected invalid bind_iface to be rejected")
	}

	// 5. Switch back to default profile and confirm top-level fields sync
	c4, _, err := SelectActiveModemProfile("default")
	if err != nil {
		t.Fatalf("select default failed: %v", err)
	}
	if c4.ActiveProfileID != "default" || c4.ModemHost != "192.168.1.1" || c4.ModemPass != "Secret1" || c4.BindIface != "" {
		t.Fatalf("expected switch to default, got %+v", c4)
	}

	// 6. Delete active profile -> falls back to remaining profile; deleting last profile fails
	c5, err := DeleteModemProfile("default")
	if err != nil {
		t.Fatalf("delete default failed: %v", err)
	}
	if len(c5.Profiles) != 1 || c5.ActiveProfileID != p2.ID {
		t.Fatalf("expected fallback to p2, got %+v", c5)
	}
	if _, err := DeleteModemProfile(p2.ID); err == nil {
		t.Fatalf("expected deleting last profile to fail")
	}
}

func TestParseFleetPollOutput(t *testing.T) {
	raw := `@@MODEL@@
<DM name="ModelName" val="F7015TV3"/>
@@TEMP@@
SoC temperature: 56 C
@@OPT@@
TXPower: 18000
RXPower: 250
@@PON@@
PON_STAT: O5 (Registered)
@@UP@@
86412.50 170000.00
@@LAN@@
eth0: 2500Mbps Full UP
`
	model, pon, lan, tempC, rx, tx, up := parseFleetPollOutput(raw)
	if model != "F7015TV3" || !strings.Contains(pon, "Registered") || tempC != 56 || up != 86412 || !strings.Contains(lan, "2500Mbps") {
		t.Fatalf("unexpected fleet parse: model=%q pon=%q lan=%q temp=%v up=%d", model, pon, lan, tempC, up)
	}
	if rx >= 0 || tx <= 0 {
		t.Fatalf("unexpected optical power rx=%v tx=%v", rx, tx)
	}
}

func TestSnapshotDoesNotBlockOnTelnetLock(t *testing.T) {
	m := NewModemClient("192.168.1.1", "23", "root", "Zte521", "192.168.1.254:9900")
	m.UpdateConnection(AppConfig{
		ActiveProfileID: "modem-2",
		Profiles: []ModemProfile{{
			ID:        "modem-2",
			Name:      "副猫",
			ModemHost: "192.168.2.1",
			ModemPort: "23",
			ModemUser: "root",
			ModemPass: "Zte521",
			BindIface: "eth2",
		}},
		ModemHost: "192.168.2.1",
		ModemPort: "23",
		ModemUser: "root",
		ModemPass: "Zte521",
		BindIface: "eth2",
	})

	// Simulate an active 20s Telnet call holding m.mu
	m.mu.Lock()
	done := make(chan map[string]interface{}, 1)
	go func() {
		done <- m.Snapshot()
	}()
	snap := <-done
	m.mu.Unlock()

	if snap["active_profile_id"] != "modem-2" || snap["modem_host"] != "192.168.2.1" || snap["bind_iface"] != "eth2" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}
