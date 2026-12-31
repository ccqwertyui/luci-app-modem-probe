package main

import (
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// dialModemTCP dials a modem's Telnet port, optionally pinning the socket to a specific
// Linux network interface (SO_BINDTODEVICE) so dual-WAN modems that both use 192.168.1.1
// on different physical ports (e.g. eth1 / eth2) can still be reached independently.
func dialModemTCP(host, port, bindIface string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	iface := strings.TrimSpace(bindIface)
	if iface != "" {
		d.Control = func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface)
			}); err != nil {
				return err
			}
			return sockErr
		}
	}
	return d.Dial("tcp", net.JoinHostPort(host, port))
}

type ModemFleetItem struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Active    bool    `json:"active"`
	ModemHost string  `json:"modem_host"`
	ModemPort string  `json:"modem_port"`
	BindIface string  `json:"bind_iface,omitempty"`
	Online    bool    `json:"online"`
	Error     string  `json:"error,omitempty"`
	ModelName string  `json:"model_name,omitempty"`
	PonStatus string  `json:"pon_status,omitempty"`
	SoCTempC  float64 `json:"soc_temp_c"`
	OptRxDBm  float64 `json:"opt_rx_dbm"`
	OptTxDBm  float64 `json:"opt_tx_dbm"`
	LanSpeed  string  `json:"lan_speed,omitempty"`
	UptimeSec int64   `json:"uptime_sec"`
	UpdatedAt int64   `json:"updated_at"`
}

// ModemFleet maintains lightweight read-only status snapshots for inactive modem profiles
// so multi-WAN / dual-broadband setups can view all modems side-by-side on the overview page.
type ModemFleet struct {
	mu      sync.RWMutex
	polling bool
	items   map[string]ModemFleetItem
}

func NewModemFleet() *ModemFleet {
	return &ModemFleet{
		items: make(map[string]ModemFleetItem),
	}
}

func (f *ModemFleet) Prune(cfg AppConfig) {
	keep := make(map[string]bool, len(cfg.Profiles))
	for _, p := range cfg.Profiles {
		keep[p.ID] = true
	}
	f.mu.Lock()
	for id := range f.items {
		if !keep[id] {
			delete(f.items, id)
		}
	}
	f.mu.Unlock()
}

func (f *ModemFleet) PollInactive(cfg AppConfig) {
	if len(cfg.Profiles) <= 1 {
		f.Prune(cfg)
		return
	}
	f.mu.Lock()
	if f.polling {
		f.mu.Unlock()
		return
	}
	f.polling = true
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.polling = false
		f.mu.Unlock()
	}()

	var wg sync.WaitGroup
	for _, p := range cfg.Profiles {
		if p.ID == cfg.ActiveProfileID {
			continue
		}
		wg.Add(1)
		go func(prof ModemProfile) {
			defer wg.Done()
			item := pollProfileLite(prof)
			f.mu.Lock()
			f.items[prof.ID] = item
			f.mu.Unlock()
		}(p)
	}
	wg.Wait()
	f.Prune(cfg)
}

func (f *ModemFleet) Snapshot(cfg AppConfig, active *ModemClient) []ModemFleetItem {
	f.mu.RLock()
	cached := make(map[string]ModemFleetItem, len(f.items))
	for k, v := range f.items {
		cached[k] = v
	}
	f.mu.RUnlock()

	var actMetrics ModemMetrics
	var actCaps ModemCapabilities
	if active != nil {
		active.stateMu.RLock()
		actMetrics = active.metrics
		actCaps = active.caps
		active.stateMu.RUnlock()
	}

	out := make([]ModemFleetItem, 0, len(cfg.Profiles))
	for _, p := range cfg.Profiles {
		if p.ID == cfg.ActiveProfileID {
			out = append(out, ModemFleetItem{
				ID:        p.ID,
				Name:      p.Name,
				Active:    true,
				ModemHost: p.ModemHost,
				ModemPort: p.ModemPort,
				BindIface: p.BindIface,
				Online:    actMetrics.Online,
				Error:     actMetrics.Error,
				ModelName: actCaps.ModelName,
				PonStatus: actMetrics.PonStatus,
				SoCTempC:  actMetrics.SoCTempC,
				OptRxDBm:  actMetrics.OptRxDBm,
				OptTxDBm:  actMetrics.OptTxDBm,
				LanSpeed:  actMetrics.LanSpeed,
				UptimeSec: actMetrics.UptimeSec,
				UpdatedAt: actMetrics.UpdatedAt,
			})
			continue
		}
		if it, ok := cached[p.ID]; ok {
			it.Name = p.Name
			it.Active = false
			it.ModemHost = p.ModemHost
			it.ModemPort = p.ModemPort
			it.BindIface = p.BindIface
			out = append(out, it)
		} else {
			out = append(out, ModemFleetItem{
				ID:        p.ID,
				Name:      p.Name,
				Active:    false,
				ModemHost: p.ModemHost,
				ModemPort: p.ModemPort,
				BindIface: p.BindIface,
			})
		}
	}
	return out
}

func pollProfileLite(p ModemProfile) ModemFleetItem {
	item := ModemFleetItem{
		ID:        p.ID,
		Name:      p.Name,
		Active:    false,
		ModemHost: p.ModemHost,
		ModemPort: p.ModemPort,
		BindIface: p.BindIface,
		UpdatedAt: time.Now().Unix(),
	}
	tmpClient := NewModemClient(p.ModemHost, p.ModemPort, p.ModemUser, p.ModemPass, resolveProfileIngestHostPort(p))
	tmpClient.bindIface = p.BindIface

	cmd := strings.Join([]string{
		"echo '@@MODEL@@'; sendcmd 1 DB p DevInfo 2>/dev/null | grep -E 'ModelName' | sed -n 1,2p",
		"echo '@@TEMP@@'; cat /proc/tempsensor 2>/dev/null",
		"echo '@@OPT@@'; opticaltst -getpara 2>/dev/null",
		"echo '@@PON@@'; ct_getPonStat 2>/dev/null",
		"echo '@@UP@@'; cat /proc/uptime 2>/dev/null",
		"echo '@@LAN@@'; cat /proc/lanrate/portspeed 2>/dev/null",
	}, "; ")

	out, err := tmpClient.execTelnet(cmd, 6*time.Second)
	if err != nil {
		item.Online = false
		item.Error = err.Error()
		return item
	}
	item.Online = true
	model, pon, lan, tempC, rxDBm, txDBm, uptime := parseFleetPollOutput(out)
	item.ModelName = model
	item.PonStatus = pon
	item.LanSpeed = lan
	item.SoCTempC = tempC
	item.OptRxDBm = rxDBm
	item.OptTxDBm = txDBm
	item.UptimeSec = uptime
	return item
}

var reFleetTemp = regexp.MustCompile(`(?i)temper[^0-9-]*(-?\d+)`)

func parseFleetPollOutput(raw string) (model, pon, lan string, tempC, rxDBm, txDBm float64, uptimeSec int64) {
	sec := splitSections(raw)

	for _, r := range parseSendcmdTable("<Tbl><Row No=\"0\">" + sec["MODEL"] + "</Row></Tbl>") {
		if v := r.Fields["ModelName"]; v != "" {
			model = v
			break
		}
	}
	if model == "" {
		model = "ZTE ONT"
	}

	if mm := reFleetTemp.FindStringSubmatch(sec["TEMP"]); len(mm) == 2 {
		if v, err := strconv.ParseFloat(mm[1], 64); err == nil {
			tempC = math.Round(v*10) / 10
		}
	}

	opt := sec["OPT"]
	if v, ok := extractFirstInt(opt, `(?i)TXPower[^0-9]*(\d+)`); ok {
		txDBm = parseOptDBm(v)
	}
	if v, ok := extractFirstInt(opt, `(?i)RXPower[^0-9]*(\d+)`); ok {
		rxDBm = parseOptDBm(v)
	}

	for _, line := range strings.Split(sec["PON"], "\n") {
		if strings.Contains(line, "PON_STAT") {
			pon = strings.TrimSpace(line)
			break
		}
	}
	if pon == "" {
		pon = strings.TrimSpace(sec["PON"])
	}

	if upFields := strings.Fields(sec["UP"]); len(upFields) >= 1 {
		if up, err := strconv.ParseFloat(upFields[0], 64); err == nil {
			uptimeSec = int64(up)
		}
	}

	var lanParts []string
	for _, line := range nonEmptyLines(sec["LAN"]) {
		low := strings.ToLower(line)
		if strings.Contains(low, "up") || strings.Contains(line, "1000") || strings.Contains(line, "2500") || strings.Contains(line, "100") {
			lanParts = append(lanParts, line)
		}
	}
	if len(lanParts) > 0 {
		lan = strings.Join(lanParts, " | ")
	}
	return model, pon, lan, tempC, rxDBm, txDBm, uptimeSec
}
