package main

import (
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
