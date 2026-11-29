package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestValidatePersistTelnetCreds(t *testing.T) {
	u, p, err := validatePersistTelnetCreds(" root ", " Zte521 ")
	if err != nil || u != "root" || p != "Zte521" {
		t.Fatalf("unexpected valid creds result: u=%q p=%q err=%v", u, p, err)
	}
	if _, _, err := validatePersistTelnetCreds("******", "abc"); err == nil {
		t.Fatal("expected placeholder username to be rejected")
	}
	if _, _, err := validatePersistTelnetCreds("root", "******"); err == nil {
		t.Fatal("expected placeholder password to be rejected")
	}
	if _, _, err := validatePersistTelnetCreds("root;id", "Zte521"); err == nil {
		t.Fatal("expected shell metacharacter in username to be rejected")
	}
	if _, _, err := validatePersistTelnetCreds("root", "abc\nid"); err == nil {
		t.Fatal("expected newline in password to be rejected")
	}
}

func TestBuildPersistTelnetCmds_F7005TV3Schema(t *testing.T) {
	xmlOut := `<Tbl name="TelnetCfg" RowCount="1"><Row No="0">
		<DM name="Wan_Enable" val="0"/>
		<DM name="Lan_Enable" val="1"/>
		<DM name="TS_Port" val="23"/>
		<DM name="TSLan_Port" val="23"/>
		<DM name="TS_UName" val="******"/>
		<DM name="TS_UPwd" val="******"/>
		<DM name="TSLan_UName" val="******"/>
		<DM name="TSLan_UPwd" val="******"/>
		<DM name="Max_Con_Num" val="99"/>
		<DM name="ExitTime" val="999999"/>
		<DM name="InitSecLvl" val="3"/>
	</Row></Tbl>`
	rows := parseSendcmdTable(xmlOut)
	if len(rows) != 1 {
		t.Fatalf("expected 1 row, got %d", len(rows))
	}

	cmds, applied := buildPersistTelnetCmds(rows[0].Fields, "root", "Zte521", LANSecReq{})
	joined := strings.Join(cmds, "; ")
	for _, must := range []string{
		"sendcmd 1 DB set TelnetCfg 0 Lan_Enable 1",
		"sendcmd 1 DB set TelnetCfg 0 Wan_Enable 0",
		"sendcmd 1 DB set TelnetCfg 0 Max_Con_Num 99",
		"sendcmd 1 DB set TelnetCfg 0 ExitTime 999999",
		"sendcmd 1 DB set TelnetCfg 0 InitSecLvl 3",
		"sendcmd 1 DB set TelnetCfg 0 TSLan_UName 'root'",
		"sendcmd 1 DB set TelnetCfg 0 TS_UName 'root'",
		"sendcmd 1 DB set TelnetCfg 0 TSLan_UPwd 'Zte521'",
		"sendcmd 1 DB set TelnetCfg 0 TS_UPwd 'Zte521'",
		"sendcmd 1 DB save",
	} {
		if !strings.Contains(joined, must) {
			t.Fatalf("missing command %q in %s", must, joined)
		}
	}
	for _, absent := range []string{"TS_Enable", "Lan_EnableAfterOlt", "CloseServerTime"} {
		if strings.Contains(joined, absent) {
			t.Fatalf("did not expect non-existent column %q for F7005TV3: %s", absent, joined)
		}
	}
	if len(applied) != 9 {
		t.Fatalf("expected 9 applied fields, got %v", applied)
	}
}

func TestBuildPersistTelnetCmds_LegacyAndNoPass(t *testing.T) {
	fields := map[string]string{
		"Lan_Enable":         "0",
		"TS_Enable":          "0",
		"Lan_EnableAfterOlt": "0",
		"Wan_Enable":         "0",
		"ExitTime":           "300",
		"CloseServerTime":    "300",
		"TSLan_UPwd":         "******",
	}
	cmds, applied := buildPersistTelnetCmds(fields, "", "", LANSecReq{TelnetExitTime: "86400"})
	joined := strings.Join(cmds, "; ")
	for _, must := range []string{
		"TS_Enable 1",
		"Lan_EnableAfterOlt 1",
		"CloseServerTime 9999999",
		"ExitTime 86400",
		"sendcmd 1 DB save",
	} {
		if !strings.Contains(joined, must) {
			t.Fatalf("missing %q in %s", must, joined)
		}
	}
	if strings.Contains(joined, "UPwd") || strings.Contains(joined, "UName") {
		t.Fatalf("empty creds must not modify credential columns: %s", joined)
	}
	if len(applied) != 6 {
		t.Fatalf("expected 6 applied fields, got %v", applied)
	}
}

func TestParseSAFAutostartStatus(t *testing.T) {
	// vpnclient still active while core 3 are disabled -> persist_disabled must be false
	s1 := parseSAFAutostartStatus("appmgr=0\ncloudclt=0\ndsmonitor=0\nvpnclient=1\n")
	if disabled, _ := s1["persist_disabled"].(bool); disabled {
		t.Fatalf("expected persist_disabled=false when vpnclient=1: %#v", s1)
	}
	if vp, _ := s1["vpnclient_enabled"].(bool); !vp {
		t.Fatalf("expected vpnclient_enabled=true: %#v", s1)
	}
	act, _ := s1["active_services"].([]string)
	if len(act) != 1 || act[0] != "vpnclient" {
		t.Fatalf("expected active_services=[vpnclient], got %v", act)
	}

	// dynamic extra service active -> persist_disabled must also be false
	s2 := parseSAFAutostartStatus("appmgr=0\ncloudclt=0\ndsmonitor=0\ncustom_monitor=1\n")
	if disabled, _ := s2["persist_disabled"].(bool); disabled {
		t.Fatalf("expected persist_disabled=false when custom_monitor=1: %#v", s2)
	}

	// all disabled -> persist_disabled must be true
	s3 := parseSAFAutostartStatus("appmgr=0\ncloudclt=0\ndsmonitor=0\n")
	if disabled, _ := s3["persist_disabled"].(bool); !disabled {
		t.Fatalf("expected persist_disabled=true when nothing is active: %#v", s3)
	}
}

func TestSAFAutostartShellScriptsSyntaxAndCoverage(t *testing.T) {
	statusSh := buildSAFAutostartStatusShell()
	dis1, dis2 := buildSAFAutostartDisableShells()
	restSh := buildSAFAutostartRestoreShell()
	stopPrefix := buildSAFProcdStopPrefix("gamespeederv3")
	stopAllPrefix := buildSAFProcdStopPrefix("")

	scripts := map[string]string{
		"status":        statusSh,
		"disable_cmd1":  dis1,
		"disable_cmd2":  dis2,
		"restore":       restSh,
		"stop_gamespd":  stopPrefix,
		"stop_all":      stopAllPrefix,
	}
	for name, sh := range scripts {
		if len(sh) >= 1600 {
			t.Errorf("%s script unexpectedly long (%d bytes), risk of tty truncation", name, len(sh))
		}
		if _, err := exec.LookPath("sh"); err == nil {
			out, err := exec.Command("sh", "-n", "-c", sh).CombinedOutput()
			if err != nil {
				t.Fatalf("%s failed POSIX sh -n syntax check: %v\noutput: %s", name, err, string(out))
			}
		}
	}

	for _, must := range []string{"vpnclient", "gamespeederv3/files/vpnclient.init", "initd_backup", safSystemInitProtectedCase} {
		if !strings.Contains(dis1, must) {
			t.Fatalf("disable_cmd1 missing %q", must)
		}
	}
	for _, must := range []string{"/etc/rc.d/S*$s", "vpnclient"} {
		if !strings.Contains(dis2, must) {
			t.Fatalf("disable_cmd2 missing %q", must)
		}
	}
	if !strings.Contains(restSh, "gamespeederv3/files/vpnclient.init") {
		t.Fatalf("restore script missing vpnclient.init fallback")
	}
	if !strings.Contains(stopPrefix, "for s in vpnclient") || !strings.Contains(stopPrefix, "/etc/init.d/$s stop") {
		t.Fatalf("stop prefix for gamespeederv3 unexpected: %s", stopPrefix)
	}
}
