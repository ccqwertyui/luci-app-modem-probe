package main

import (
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
