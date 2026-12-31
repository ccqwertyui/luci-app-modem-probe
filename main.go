package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type ingestListenerMgr struct {
	mu   sync.Mutex
	addr string
	srv  *http.Server
	h    http.Handler
}

func (im *ingestListenerMgr) EnsureListening(targetAddr string) error {
	targetAddr = strings.TrimSpace(targetAddr)
	if targetAddr == "" || strings.HasPrefix(targetAddr, "127.") || strings.HasPrefix(targetAddr, ":") {
		return fmt.Errorf("invalid non-loopback ingest addr: %q", targetAddr)
	}
	im.mu.Lock()
	defer im.mu.Unlock()
	if im.srv != nil && im.addr == targetAddr {
		return nil
	}
	ln, err := net.Listen("tcp", targetAddr)
	if err != nil {
		return err
	}
	if im.srv != nil {
		_ = im.srv.Close()
	}
	srv := &http.Server{Handler: im.h}
	im.srv = srv
	im.addr = targetAddr
	log.Printf("[OK] Listening modem ingest & bundle server on %s (isolated from control API)", targetAddr)
	go func(s *http.Server, l net.Listener, a string) {
		if err := s.Serve(l); err != nil && err != http.ErrServerClosed {
			log.Printf("[WARN] LAN ingest server on %s stopped: %v", a, err)
		}
	}(srv, ln, targetAddr)
	return nil
}

const (
	defaultListenLAN   = "192.168.1.254:9900"
	defaultListenLocal = "127.0.0.1:9900"
	defaultBundleDir   = "/usr/share/modem-probe"
	defaultLogDir      = "/tmp/modem-probe"
)

func runDaemon() {
	cfg := LoadAppConfig()
	lanAddr := resolveIngestHostPort(cfg)
	localAddr := envOr("LISTEN_LOCAL", defaultListenLocal)
	bundleDir := envOr("BUNDLE_DIR", defaultBundleDir)
	logDir := envOr("LOG_DIR", defaultLogDir)

	store := NewStore(logDir, 1500, 10*1024*1024) // 10MB ephemeral RAM log
	modem := NewModemClient(cfg.ModemHost, cfg.ModemPort, cfg.ModemUser, cfg.ModemPass, lanAddr)
	modem.UpdateConnection(cfg)
	fleet := NewModemFleet()
	sandbox := NewDeviceSandbox(modem)
	lab := NewKernelLab(modem)
	sandbox.StartLandingServer()

	// Background poller: hardware metrics + multi-modem fleet + safety sentinel + expiry watchdogs
	go func() {
		modem.PollMetrics()
		modem.ProbeCapabilities()
		fleet.PollInactive(LoadAppConfig())
		tickPoll := time.NewTicker(8 * time.Second)
		tickFleet := time.NewTicker(20 * time.Second)
		tickExp := time.NewTicker(2 * time.Second)
		for {
			select {
			case <-tickPoll.C:
				modem.PollMetrics()
				lab.RefreshHRedirStat()
				lab.RefreshPktPolicyStat()
				lab.RefreshSafeCatStat()
			case <-tickFleet.C:
				fleet.PollInactive(LoadAppConfig())
			case <-tickExp.C:
				modem.ExpireEbtRules()
				modem.ExpireDnsCheat()
				sandbox.Expire()
				lab.Expire()
			}
		}
	}()

	// Ensure timed dnscheat, lab rules & device sandbox are always cleared on daemon shutdown
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
		<-ch
		sandbox.Stop(true)
		lab.StopAll()
		_, _ = modem.SetDnsCheat(false, 0)
		os.Exit(0)
	}()

	mux := http.NewServeMux()

	// 2. Serve sanitized init.lua, config & RAM-only multi-arch dnscheat-ctl to modem over LAN
	ingestMux := http.NewServeMux()
	ingestHandler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST only"})
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		var req struct {
			Events []ProbeEvent `json:"events"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad json: " + err.Error()})
			return
		}
		n := store.AddBatch(req.Events)
		writeJSON(w, 200, map[string]interface{}{"ok": true, "accepted": n})
	}
	bundleHandler := func(w http.ResponseWriter, r *http.Request) {
		name := filepath.Base(r.URL.Path)
		switch name {
		case "init.lua", "config", "dnscheat-ctl", "dnscheat-ctl-arm64", "dnscheat-ctl-arm":
		default:
			http.NotFound(w, r)
			return
		}
		fp := filepath.Join(bundleDir, name)
		http.ServeFile(w, r, fp)
	}
	mux.HandleFunc("/api/ingest", ingestHandler)
	mux.HandleFunc("/bundle/", bundleHandler)
	ingestMux.HandleFunc("/api/ingest", ingestHandler)
	ingestMux.HandleFunc("/bundle/", bundleHandler)
	ingestMgr := &ingestListenerMgr{h: ingestMux}

	// 3. Status & summary API (called by localhost CLI / LuCI2)
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("refresh") == "1" {
			modem.PollMetrics()
		}
		curCfg := LoadAppConfig()
		snap := modem.Snapshot()
		snap["summary"] = store.Summary()
		snap["sandbox"] = sandbox.Status()
		snap["lab"] = lab.Status(false)
		snap["fleet"] = fleet.Snapshot(curCfg, modem)
		writeJSON(w, 200, snap)
	})

	// 4. Query events API
	mux.HandleFunc("/api/events", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		kind := q.Get("kind")
		search := q.Get("q")
		onlyRisk := q.Get("risk") == "1"
		limit, _ := strconv.Atoi(q.Get("limit"))
		evs := store.Query(kind, search, onlyRisk, limit)
		writeJSON(w, 200, map[string]interface{}{
			"events":  evs,
			"summary": store.Summary(),
		})
	})

	// 5. Probe lifecycle control
	mux.HandleFunc("/api/probe/start", func(w http.ResponseWriter, r *http.Request) {
		res, err := modem.StartProbe()
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/probe/stop", func(w http.ResponseWriter, r *http.Request) {
		res, err := modem.StopProbe()
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/probe/toggles", func(w http.ResponseWriter, r *http.Request) {
		var t ProbeToggles
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&t); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		res, err := modem.SetProbeToggles(t)
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/probe/diag", func(w http.ResponseWriter, r *http.Request) {
		out, err := modem.ProbeDiag()
		res := map[string]interface{}{"ok": err == nil, "output": out}
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, 200, res)
	})

	// 6. Native modem ebtables single-domain DNS test bench
	mux.HandleFunc("/api/ebt/apply", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Chain      string `json:"chain"`
			Domain     string `json:"domain"`
			Action     string `json:"action"`
			ReplyIP    string `json:"reply_ip"`
			Proto      string `json:"proto"`
			TTLMinutes int    `json:"ttl_minutes"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		res, err := modem.ApplyEbtTestRule(req.Chain, req.Domain, req.Action, req.ReplyIP, req.Proto, req.TTLMinutes)
		if err != nil {
			if res == nil {
				res = map[string]interface{}{"ok": false}
			}
			res["error"] = err.Error()
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/ebt/clear", func(w http.ResponseWriter, r *http.Request) {
		res, err := modem.ClearEbtTestRules()
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/ebt/verify", func(w http.ResponseWriter, r *http.Request) {
		domain := r.URL.Query().Get("domain")
		host, _, _, _, _, _ := modem.connParams()
		rep := RunModemEbtVerify(domain, host)
		modem.PollMetrics()
		writeJSON(w, 200, rep)
	})

	// 6b. Native modem kernel dnscheat (dns_trigger_gregister) multi-DNS matrix test bench
	mux.HandleFunc("/api/dnscheat/verify", func(w http.ResponseWriter, r *http.Request) {
		var req DnsCheatVerifyReq
		if r.Method == http.MethodPost {
			_ = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req)
		}
		if req.Domain == "" {
			req.Domain = r.URL.Query().Get("domain")
		}
		rep := modem.RunDnsCheatBridgeVerify(req)
		writeJSON(w, 200, rep)
	})

	// 6c. Device-scoped real hijack sandbox (strictly max 60s, single LAN device only)
	mux.HandleFunc("/api/sandbox/devices", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]interface{}{
			"ok":      true,
			"devices": ListLanDevices(),
			"wan_dns": detectWanDNS(),
		})
	})

	mux.HandleFunc("/api/sandbox/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]interface{}{
			"ok":     true,
			"status": sandbox.Status(),
		})
	})

	mux.HandleFunc("/api/sandbox/start", func(w http.ResponseWriter, r *http.Request) {
		var req SandboxStartReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := sandbox.Start(req)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/sandbox/stop", func(w http.ResponseWriter, r *http.Request) {
		res := sandbox.Stop(true)
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/sandbox/landing/style", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Style string `json:"style"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		meta, err := SetCustomLandingStyle(req.Style)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]interface{}{"ok": true, "landing": meta})
	})

	mux.HandleFunc("/api/sandbox/landing/reset", func(w http.ResponseWriter, r *http.Request) {
		meta := ResetCustomLandingImage()
		writeJSON(w, 200, map[string]interface{}{"ok": true, "landing": meta})
	})

	mux.HandleFunc("/api/dnscheat/set", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enable     bool `json:"enable"`
			TTLSeconds int  `json:"ttl_seconds"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := modem.SetDnsCheat(req.Enable, req.TTLSeconds)
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, 200, res)
	})

	// 6d. Kernel & DPI Lab (hredirect, pktpolicy, urlRedir/urlfilter) + Web Terminal
	mux.HandleFunc("/api/lab/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]interface{}{
			"ok":  true,
			"lab": lab.Status(true),
		})
	})

	mux.HandleFunc("/api/lab/hredirect/start", func(w http.ResponseWriter, r *http.Request) {
		var req HRedirStartReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := lab.StartHRedir(req)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/lab/hredirect/stop", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, lab.StopHRedir())
	})

	mux.HandleFunc("/api/lab/pktpolicy/start", func(w http.ResponseWriter, r *http.Request) {
		var req PktPolicyStartReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := lab.StartPktPolicy(req)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/lab/pktpolicy/stop", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, lab.StopPktPolicy())
	})

	mux.HandleFunc("/api/lab/urlfilter/status", func(w http.ResponseWriter, r *http.Request) {
		res, err := lab.GetUrlFilterLive()
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/lab/urlredir/set", func(w http.ResponseWriter, r *http.Request) {
		var req UrlRedirStartReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := lab.SetUrlRedir(req)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/lab/stop_all", func(w http.ResponseWriter, r *http.Request) {
		lab.StopAll()
		writeJSON(w, 200, map[string]interface{}{"ok": true, "lab": lab.Status(false)})
	})

	mux.HandleFunc("/api/lab/app_catalog", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("refresh") == "1" {
			writeJSON(w, 200, RefreshAppCatalogFromModem(modem))
			return
		}
		writeJSON(w, 200, GetFullAppCatalogMeta())
	})

	mux.HandleFunc("/api/lab/rules/export", func(w http.ResponseWriter, r *http.Request) {
		var req RuleExportReq
		if r.Body != nil {
			_ = json.NewDecoder(io.LimitReader(r.Body, 16384)).Decode(&req)
		}
		writeJSON(w, 200, ExportAppRules(req))
	})

	mux.HandleFunc("/api/lab/safecat/start", func(w http.ResponseWriter, r *http.Request) {
		var req SafeCatStartReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := lab.StartSafeCat(req)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/lab/safecat/stop", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, lab.StopSafeCat())
	})

	// 6f. Host Security Audit, Router Egress Isolation & Hardware Profile
	mux.HandleFunc("/api/audit/host", func(w http.ResponseWriter, r *http.Request) {
		rep, err := modem.RunHostSecurityAudit()
		if err != nil && !rep.OK {
			writeJSON(w, 200, rep)
			return
		}
		writeJSON(w, 200, rep)
	})

	mux.HandleFunc("/api/audit/msec_stop", func(w http.ResponseWriter, r *http.Request) {
		rep, _ := modem.NeutralizeMsecProbe()
		writeJSON(w, 200, rep)
	})

	mux.HandleFunc("/api/audit/isolation", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enable bool `json:"enable"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		st := SetRouterModemIsolation(LoadAppConfig().ModemHost, req.Enable)
		writeJSON(w, 200, map[string]interface{}{
			"ok":        st.Error == "",
			"isolation": st,
			"error":     st.Error,
		})
	})

	mux.HandleFunc("/api/hw/profile", func(w http.ResponseWriter, r *http.Request) {
		prof, _ := modem.GetHardwareProfile()
		writeJSON(w, 200, prof)
	})

	mux.HandleFunc("/api/term/exec", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Cmd string `json:"cmd"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := modem.ExecTerminalCommand(req.Cmd)
		if err != nil && res == nil {
			res = map[string]interface{}{"ok": false, "error": err.Error()}
		}
		writeJSON(w, 200, res)
	})

	// 6e. Portable Connection Settings & Capability Probe APIs
	mux.HandleFunc("/api/config/get", func(w http.ResponseWriter, r *http.Request) {
		c := LoadAppConfig()
		modem.stateMu.RLock()
		caps := modem.caps
		modem.stateMu.RUnlock()
		writeJSON(w, 200, map[string]interface{}{
			"ok":     true,
			"config": c.Redacted(),
			"caps":   caps,
		})
	})

	mux.HandleFunc("/api/config/save", func(w http.ResponseWriter, r *http.Request) {
		var req AppConfig
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		saved, err := SaveAppConfig(req)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		modem.UpdateConnection(saved)
		_ = ingestMgr.EnsureListening(resolveIngestHostPort(saved))
		modem.PollMetrics()
		caps := modem.ProbeCapabilities()
		writeJSON(w, 200, map[string]interface{}{
			"ok":     true,
			"config": saved.Redacted(),
			"caps":   caps,
		})
	})

	mux.HandleFunc("/api/config/test", func(w http.ResponseWriter, r *http.Request) {
		caps := modem.ProbeCapabilities()
		modem.PollMetrics()
		writeJSON(w, 200, map[string]interface{}{
			"ok":     caps.Online,
			"caps":   caps,
			"config": LoadAppConfig().Redacted(),
		})
	})

	mux.HandleFunc("/api/config/allow_ingest", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Zones []string `json:"zones"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		cfg := LoadAppConfig()
		res, err := AllowIngestFirewallZones(cfg.ModemHost, resolveIngestHostPort(cfg), req.Zones)
		caps := modem.ProbeCapabilities()
		if err != nil {
			if res == nil {
				res = map[string]interface{}{"ok": false}
			}
			res["ok"] = false
			res["error"] = err.Error()
			res["caps"] = caps
			res["config"] = cfg.Redacted()
			writeJSON(w, 200, res)
			return
		}
		res["caps"] = caps
		res["config"] = cfg.Redacted()
		writeJSON(w, 200, res)
	})

	// 6f. Multi-Modem Profile CRUD & Fleet Refresh APIs (dual-WAN / multi-ONT support)
	mux.HandleFunc("/api/profiles/list", func(w http.ResponseWriter, r *http.Request) {
		c := LoadAppConfig()
		writeJSON(w, 200, map[string]interface{}{
			"ok":     true,
			"config": c.Redacted(),
			"fleet":  fleet.Snapshot(c, modem),
		})
	})

	mux.HandleFunc("/api/profiles/upsert", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ModemProfile
			Activate *bool `json:"activate"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		activate := true
		if req.Activate != nil {
			activate = *req.Activate
		}
		saved, prof, err := UpsertModemProfile(req.ModemProfile, activate)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		var caps ModemCapabilities
		if saved.ActiveProfileID == prof.ID {
			modem.UpdateConnection(saved)
			_ = ingestMgr.EnsureListening(resolveIngestHostPort(saved))
			modem.PollMetrics()
			caps = modem.ProbeCapabilities()
		} else {
			modem.stateMu.RLock()
			caps = modem.caps
			modem.stateMu.RUnlock()
		}
		go fleet.PollInactive(saved)
		writeJSON(w, 200, map[string]interface{}{
			"ok":      true,
			"profile": prof.ID,
			"config":  saved.Redacted(),
			"caps":    caps,
			"fleet":   fleet.Snapshot(saved, modem),
		})
	})

	mux.HandleFunc("/api/profiles/select", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		saved, prof, err := SelectActiveModemProfile(req.ID)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		modem.UpdateConnection(saved)
		_ = ingestMgr.EnsureListening(resolveIngestHostPort(saved))
		modem.PollMetrics()
		caps := modem.ProbeCapabilities()
		go fleet.PollInactive(saved)
		writeJSON(w, 200, map[string]interface{}{
			"ok":      true,
			"profile": prof.ID,
			"config":  saved.Redacted(),
			"caps":    caps,
			"fleet":   fleet.Snapshot(saved, modem),
		})
	})

	mux.HandleFunc("/api/profiles/delete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		prevID := LoadAppConfig().ActiveProfileID
		saved, err := DeleteModemProfile(req.ID)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		fleet.Prune(saved)
		var caps ModemCapabilities
		if prevID != saved.ActiveProfileID {
			modem.UpdateConnection(saved)
			_ = ingestMgr.EnsureListening(resolveIngestHostPort(saved))
			modem.PollMetrics()
			caps = modem.ProbeCapabilities()
		} else {
			modem.stateMu.RLock()
			caps = modem.caps
			modem.stateMu.RUnlock()
		}
		writeJSON(w, 200, map[string]interface{}{
			"ok":     true,
			"config": saved.Redacted(),
			"caps":   caps,
			"fleet":  fleet.Snapshot(saved, modem),
		})
	})

	mux.HandleFunc("/api/fleet/refresh", func(w http.ResponseWriter, r *http.Request) {
		c := LoadAppConfig()
		modem.PollMetrics()
		fleet.PollInactive(c)
		writeJSON(w, 200, map[string]interface{}{
			"ok":    true,
			"fleet": fleet.Snapshot(c, modem),
		})
	})

	// 7. Broadband DNS hijack self-check
	mux.HandleFunc("/api/dns/check", func(w http.ResponseWriter, r *http.Request) {
		domain := r.URL.Query().Get("domain")
		rep := RunDNSCheck(domain)
		writeJSON(w, 200, rep)
	})

	// 8. Clear RAM buffer & ephemeral logs
	mux.HandleFunc("/api/logs/clear", func(w http.ResponseWriter, r *http.Request) {
		store.Clear()
		writeJSON(w, 200, map[string]interface{}{"ok": true})
	})

	// 9. Super-Admin Modem Configuration APIs (sendcmd 1 DB + snapshots)
	mux.HandleFunc("/api/admin/overview", func(w http.ResponseWriter, r *http.Request) {
		res, err := modem.GetAdminOverview()
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/admin/wan/upsert", func(w http.ResponseWriter, r *http.Request) {
		var req WANUpsertReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := modem.UpsertWAN(req)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/admin/wan/delete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RowNo     int  `json:"row_no"`
			SaveFlash bool `json:"save_flash"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := modem.DeleteWAN(req.RowNo, req.SaveFlash)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/admin/vlan/bind", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RowNo     int    `json:"row_no"`
			Mode      string `json:"mode"`
			Rule      string `json:"rule"`
			SaveFlash bool   `json:"save_flash"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := modem.SetVLANBinding(req.RowNo, req.Mode, req.Rule, req.SaveFlash)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/admin/reg/update", func(w http.ResponseWriter, r *http.Request) {
		var req RegUpdateReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := modem.UpdateRegistration(req)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/admin/lansec", func(w http.ResponseWriter, r *http.Request) {
		var req LANSecReq
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := modem.UpdateLANSec(req)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/admin/save_flash", func(w http.ResponseWriter, r *http.Request) {
		res, err := modem.SaveFlash()
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/admin/reboot", func(w http.ResponseWriter, r *http.Request) {
		res, err := modem.RebootModem()
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/admin/reg/fix_gate", func(w http.ResponseWriter, r *http.Request) {
		res, err := modem.FixRegistrationGate(true)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/admin/saf_kill", func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Query().Get("name")
		res, err := modem.KillRogueSAFPlugins(target)
		if err != nil {
			res["error"] = err.Error()
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/admin/saf_autostart", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Enable bool `json:"enable"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := modem.SetSAFAutostart(req.Enable)
		if err != nil {
			if res == nil {
				res = map[string]interface{}{"ok": false}
			}
			res["error"] = err.Error()
		}
		writeJSON(w, 200, res)
	})

	mux.HandleFunc("/api/admin/snap/create", func(w http.ResponseWriter, r *http.Request) {
		reason := r.URL.Query().Get("reason")
		meta, err := modem.CreateAdminSnapshot(reason)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]interface{}{"ok": true, "snapshot": meta})
	})

	mux.HandleFunc("/api/admin/snap/get", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		raw, err := GetAdminSnapshotRaw(id)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]interface{}{"ok": true, "id": id, "content": string(raw)})
	})

	mux.HandleFunc("/api/admin/snap/restore", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID        string `json:"id"`
			SaveFlash bool   `json:"save_flash"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 2048)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		res, err := modem.RestoreAdminSnapshot(req.ID, req.SaveFlash)
		if err != nil {
			writeJSON(w, 200, map[string]interface{}{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, 200, res)
	})

	// Start modem-facing ingest/bundle listener ONLY (never exposes admin control APIs to modem!)
	go func() {
		if err := ingestMgr.EnsureListening(lanAddr); err != nil {
			log.Printf("[WARN] Cannot bind modem ingest %s (%v), retrying every 5s...", lanAddr, err)
			for {
				time.Sleep(5 * time.Second)
				cur := resolveIngestHostPort(LoadAppConfig())
				if ingestMgr.EnsureListening(cur) == nil {
					break
				}
			}
		}
	}()

	log.Printf("[OK] Listening local control API on %s", localAddr)
	log.Fatal(http.ListenAndServe(localAddr, mux))
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// =========================================================================
// CLI & LuCI2 RPC Bridge (calls localhost http://127.0.0.1:9900)
// =========================================================================

func callLocal(method, path string, body []byte) ([]byte, error) {
	cli := &http.Client{Timeout: 25 * time.Second}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, "http://127.0.0.1:9900"+path, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func runAPI(args []string) {
	if len(args) == 0 {
		fmt.Println(`{"error":"missing action"}`)
		return
	}
	act := args[0]
	arg1 := ""
	if len(args) > 1 {
		arg1 = args[1]
	}

	var (
		out []byte
		err error
	)
	switch act {
	case "status":
		path := "/api/status"
		if arg1 == "refresh" {
			path += "?refresh=1"
		}
		out, err = callLocal("GET", path, nil)
	case "events":
		// arg1 is URL query string like "kind=http&limit=100&q=foo"
		path := "/api/events"
		if arg1 != "" {
			path += "?" + arg1
		}
		out, err = callLocal("GET", path, nil)
	case "start":
		out, err = callLocal("POST", "/api/probe/start", nil)
	case "stop":
		out, err = callLocal("POST", "/api/probe/stop", nil)
	case "toggles":
		out, err = callLocal("POST", "/api/probe/toggles", []byte(arg1))
	case "diag":
		out, err = callLocal("GET", "/api/probe/diag", nil)
	case "ebt_apply":
		out, err = callLocal("POST", "/api/ebt/apply", []byte(arg1))
	case "ebt_clear":
		out, err = callLocal("POST", "/api/ebt/clear", nil)
	case "ebt_verify":
		out, err = callLocal("GET", "/api/ebt/verify?domain="+url.QueryEscape(arg1), nil)
	case "dnscheat_verify":
		if strings.HasPrefix(strings.TrimSpace(arg1), "{") {
			out, err = callLocal("POST", "/api/dnscheat/verify", []byte(arg1))
		} else {
			out, err = callLocal("GET", "/api/dnscheat/verify?domain="+url.QueryEscape(arg1), nil)
		}
	case "dnscheat_set":
		out, err = callLocal("POST", "/api/dnscheat/set", []byte(arg1))
	case "sandbox_devices":
		out, err = callLocal("GET", "/api/sandbox/devices", nil)
	case "sandbox_status":
		out, err = callLocal("GET", "/api/sandbox/status", nil)
	case "sandbox_start":
		out, err = callLocal("POST", "/api/sandbox/start", []byte(arg1))
	case "sandbox_stop":
		out, err = callLocal("POST", "/api/sandbox/stop", nil)
	case "sandbox_landing_style":
		out, err = callLocal("POST", "/api/sandbox/landing/style", []byte(arg1))
	case "sandbox_landing_reset":
		out, err = callLocal("POST", "/api/sandbox/landing/reset", nil)
	case "lab_status":
		out, err = callLocal("GET", "/api/lab/status", nil)
	case "lab_hredirect_start":
		out, err = callLocal("POST", "/api/lab/hredirect/start", []byte(arg1))
	case "lab_hredirect_stop":
		out, err = callLocal("POST", "/api/lab/hredirect/stop", nil)
	case "lab_pktpolicy_start":
		out, err = callLocal("POST", "/api/lab/pktpolicy/start", []byte(arg1))
	case "lab_pktpolicy_stop":
		out, err = callLocal("POST", "/api/lab/pktpolicy/stop", nil)
	case "lab_urlfilter_status":
		out, err = callLocal("GET", "/api/lab/urlfilter/status", nil)
	case "lab_urlredir_set":
		out, err = callLocal("POST", "/api/lab/urlredir/set", []byte(arg1))
	case "lab_stop_all":
		out, err = callLocal("POST", "/api/lab/stop_all", nil)
	case "lab_app_catalog":
		path := "/api/lab/app_catalog"
		if arg1 == "refresh" {
			path += "?refresh=1"
		}
		out, err = callLocal("GET", path, nil)
	case "lab_rules_export":
		out, err = callLocal("POST", "/api/lab/rules/export", []byte(arg1))
	case "lab_safecat_start":
		out, err = callLocal("POST", "/api/lab/safecat/start", []byte(arg1))
	case "lab_safecat_stop":
		out, err = callLocal("POST", "/api/lab/safecat/stop", nil)
	case "audit_host":
		out, err = callLocal("GET", "/api/audit/host", nil)
	case "audit_msec_stop":
		out, err = callLocal("POST", "/api/audit/msec_stop", nil)
	case "audit_isolation":
		out, err = callLocal("POST", "/api/audit/isolation", []byte(arg1))
	case "hw_profile":
		out, err = callLocal("GET", "/api/hw/profile", nil)
	case "term_exec":
		out, err = callLocal("POST", "/api/term/exec", []byte(arg1))
	case "cfg_get":
		out, err = callLocal("GET", "/api/config/get", nil)
	case "cfg_save":
		out, err = callLocal("POST", "/api/config/save", []byte(arg1))
	case "cfg_test":
		out, err = callLocal("POST", "/api/config/test", nil)
	case "cfg_allow_ingest":
		out, err = callLocal("POST", "/api/config/allow_ingest", []byte(arg1))
	case "profiles_list":
		out, err = callLocal("GET", "/api/profiles/list", nil)
	case "profile_upsert":
		out, err = callLocal("POST", "/api/profiles/upsert", []byte(arg1))
	case "profile_select":
		out, err = callLocal("POST", "/api/profiles/select", []byte(arg1))
	case "profile_delete":
		out, err = callLocal("POST", "/api/profiles/delete", []byte(arg1))
	case "fleet_refresh":
		out, err = callLocal("POST", "/api/fleet/refresh", nil)
	case "dns_check":
		out, err = callLocal("GET", "/api/dns/check?domain="+url.QueryEscape(arg1), nil)
	case "clear_logs":
		out, err = callLocal("POST", "/api/logs/clear", nil)
	case "admin_overview":
		out, err = callLocal("GET", "/api/admin/overview", nil)
	case "admin_wan_upsert":
		out, err = callLocal("POST", "/api/admin/wan/upsert", []byte(arg1))
	case "admin_wan_del":
		out, err = callLocal("POST", "/api/admin/wan/delete", []byte(arg1))
	case "admin_vlan_bind":
		out, err = callLocal("POST", "/api/admin/vlan/bind", []byte(arg1))
	case "admin_reg_update":
		out, err = callLocal("POST", "/api/admin/reg/update", []byte(arg1))
	case "admin_reg_fix_gate":
		out, err = callLocal("POST", "/api/admin/reg/fix_gate", nil)
	case "admin_lansec":
		out, err = callLocal("POST", "/api/admin/lansec", []byte(arg1))
	case "admin_save_flash":
		out, err = callLocal("POST", "/api/admin/save_flash", nil)
	case "admin_reboot":
		out, err = callLocal("POST", "/api/admin/reboot", nil)
	case "admin_saf_kill":
		path := "/api/admin/saf_kill"
		if arg1 != "" {
			path += "?name=" + url.QueryEscape(arg1)
		}
		out, err = callLocal("POST", path, nil)
	case "admin_saf_autostart":
		out, err = callLocal("POST", "/api/admin/saf_autostart", []byte(arg1))
	case "admin_snap_create":
		out, err = callLocal("POST", "/api/admin/snap/create?reason="+url.QueryEscape(arg1), nil)
	case "admin_snap_get":
		out, err = callLocal("GET", "/api/admin/snap/get?id="+url.QueryEscape(arg1), nil)
	case "admin_snap_restore":
		out, err = callLocal("POST", "/api/admin/snap/restore", []byte(arg1))
	default:
		fmt.Printf(`{"error":"unknown action %s"}`+"\n", act)
		return
	}
	if err != nil {
		b, _ := json.Marshal(map[string]string{"error": "daemon unreachable: " + err.Error()})
		fmt.Println(string(b))
		return
	}
	fmt.Println(string(out))
}

func runPrettyStatus() {
	b, err := callLocal("GET", "/api/status?refresh=1", nil)
	if err != nil {
		fmt.Println("[ERROR] modem-probe 后台未运行:", err)
		os.Exit(1)
	}
	var data struct {
		Metrics ModemMetrics `json:"metrics"`
		Summary struct {
			Counts   map[string]int64 `json:"counts"`
			Total    int              `json:"total"`
			LogBytes int64            `json:"log_bytes"`
		} `json:"summary"`
		EbtLive []EbtLiveLine `json:"ebt_live"`
	}
	_ = json.Unmarshal(b, &data)
	m := data.Metrics
	fmt.Println("================ 光猫探针主控状态 (modem-probe) ================")
	fmt.Printf("光猫连接: %v  |  PON状态: %s\n", m.Online, m.PonStatus)
	fmt.Printf("SoC温度 : %.1f°C (%dmV)  |  光模块: %.1f°C  RX: %.2f dBm  TX: %.2f dBm  偏置: %.2f mA\n",
		m.SoCTempC, m.SoCVoltMV, m.OptTempC, m.OptRxDBm, m.OptTxDBm, m.OptBiasMA)
	fmt.Printf("CPU/内存: %dMHz (%s)  负载: %s  可用内存: %.1f / %.1f MB\n",
		m.CPUMHz, m.CPUGovernor, m.LoadAvg, float64(m.MemAvailKB)/1024, float64(m.MemTotalKB)/1024)
	fmt.Printf("网口速率: %s\n", m.LanSpeed)
	fmt.Printf("策反探针: running=%v (pid=%s)  |  m01_b01.ko=%v  |  原版残留=%v\n",
		m.ProbeRunning, m.ProbePID, m.KoLoaded, m.RoguePlugins)
	fmt.Printf("内存缓存: 共 %d 条 (HTTP:%d HTTPS:%d DNS:%d QUIC:%d TUPLE:%d 风险:%d) 内存日志:%.1fKB\n",
		data.Summary.Total, data.Summary.Counts["http"], data.Summary.Counts["https"],
		data.Summary.Counts["dns"], data.Summary.Counts["quic"], data.Summary.Counts["tuple"],
		data.Summary.Counts["risk"], float64(data.Summary.LogBytes)/1024)
	fmt.Printf("桥接规则: %d 条活跃 ebtables 规则\n", len(data.EbtLive))
	for _, l := range data.EbtLive {
		fmt.Printf("  [%s] %s\n", l.Chain, l.Line)
	}
}

func runTail(kind string, limit int) {
	if kind == "" {
		kind = "all"
	}
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	b, err := callLocal("GET", fmt.Sprintf("/api/events?kind=%s&limit=%d", url.QueryEscape(kind), limit), nil)
	if err != nil {
		fmt.Println("[ERROR]", err)
		os.Exit(1)
	}
	var resp struct {
		Events []ProbeEvent `json:"events"`
	}
	_ = json.Unmarshal(b, &resp)
	for i := len(resp.Events) - 1; i >= 0; i-- {
		e := resp.Events[i]
		ts := time.Unix(int64(e.TS), 0).Format("15:04:05")
		switch e.Kind {
		case "http":
			fmt.Printf("[%s][HTTP ] %s -> %s (%s) %s UA=%s Risk=[%s]\n", ts, e.SIP, e.Host, e.App, e.URL, e.UA, e.Risk)
		case "https", "quic":
			fmt.Printf("[%s][%-5s] %s -> %s:%d SNI=%s (%s)\n", ts, strings.ToUpper(e.Kind), e.SIP, e.DIP, e.Dport, e.Domain, e.App)
		case "dns", "httpdns":
			fmt.Printf("[%s][%-5s] %s -> %s %s => %s (TTL=%d)\n", ts, strings.ToUpper(e.Kind), e.SIP, e.DIP, e.Domain, e.IPs, e.TTL)
		case "tuple":
			fmt.Printf("[%s][TUPLE] %s:%d -> %s:%d proto=%d in=%dB out=%dB app=%s\n", ts, e.SIP, e.Sport, e.DIP, e.Dport, e.Proto, e.BytesIn, e.BytesOut, e.App)
		default:
			fmt.Printf("[%s][%s] %s -> %s %s\n", ts, e.Kind, e.SIP, e.DIP, e.Domain)
		}
	}
}

func main() {
	if len(os.Args) < 2 {
		runPrettyStatus()
		return
	}
	switch os.Args[1] {
	case "daemon":
		runDaemon()
	case "api":
		runAPI(os.Args[2:])
	case "status":
		runPrettyStatus()
	case "start":
		runAPI([]string{"start"})
	case "stop":
		runAPI([]string{"stop"})
	case "tail":
		k := "all"
		lim := 30
		if len(os.Args) > 2 {
			if n, err := strconv.Atoi(os.Args[2]); err == nil && n > 0 {
				lim = n
			} else {
				k = os.Args[2]
				if len(os.Args) > 3 {
					if n, err := strconv.Atoi(os.Args[3]); err == nil && n > 0 {
						lim = n
					}
				}
			}
		}
		runTail(k, lim)
	case "ebt-clear":
		runAPI([]string{"ebt_clear"})
	case "check-dns":
		d := "example.com"
		if len(os.Args) > 2 {
			d = os.Args[2]
		}
		runAPI([]string{"dns_check", d})
	default:
		fmt.Println("Usage: modem-probe [status|start|stop|tail <kind>|ebt-clear|check-dns <domain>|daemon|api <cmd>]")
	}
}
