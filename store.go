package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type FlexInt64 int64

func (f *FlexInt64) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	s = strings.Trim(s, `"`)
	if idx := strings.IndexByte(s, '.'); idx >= 0 {
		s = s[:idx]
	}
	var v int64
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return err
	}
	*f = FlexInt64(v)
	return nil
}

type ProbeEvent struct {
	ID        int64          `json:"id"`
	RecvAt    int64          `json:"recv_at"`
	Kind      string         `json:"kind"`
	TS        FlexInt64      `json:"ts"`
	MAC       string         `json:"mac,omitempty"`
	SIP       string         `json:"sip,omitempty"`
	DIP       string         `json:"dip,omitempty"`
	Sport     int            `json:"sport,omitempty"`
	Dport     int            `json:"dport,omitempty"`
	Proto     int            `json:"proto,omitempty"`
	Method    int            `json:"method,omitempty"`
	Host      string         `json:"host,omitempty"`
	URL       string         `json:"url,omitempty"`
	Ref       string         `json:"ref,omitempty"`
	UA        string         `json:"ua,omitempty"`
	Cookie    string         `json:"cookie,omitempty"`
	Domain    string         `json:"domain,omitempty"`
	IPs       string         `json:"ips,omitempty"`
	TTL       int            `json:"ttl,omitempty"`
	AppID     int            `json:"appid,omitempty"`
	App       string         `json:"app,omitempty"`
	Risk      string         `json:"risk,omitempty"`
	BytesIn   int64          `json:"bytes_in,omitempty"`
	BytesOut  int64          `json:"bytes_out,omitempty"`
	PktsIn    int64          `json:"pkts_in,omitempty"`
	PktsOut   int64          `json:"pkts_out,omitempty"`
	LatStatus string         `json:"lat_status,omitempty"`
	Devices   []OsInfoDevice `json:"devices,omitempty"`
}

type OsInfoDevice struct {
	MAC       string   `json:"mac"`
	IP        string   `json:"ip"`
	Hostname  string   `json:"hostname"`
	OSID      int      `json:"osid"`
	FirstTime int64    `json:"firsttime"`
	LastTime  int64    `json:"lasttime"`
	TermUA    []string `json:"term_ua"`
	TermURI   []string `json:"term_uri"`
	IMEI      []string `json:"imei"`
}

type AppRankItem struct {
	App   string `json:"app"`
	AppID int    `json:"appid"`
	Count int64  `json:"count"`
}

type LeakItem struct {
	Time   int64  `json:"time"`
	Kind   string `json:"kind"`
	Tag    string `json:"tag"`
	SIP    string `json:"sip"`
	Host   string `json:"host"`
	Detail string `json:"detail"`
}

type Store struct {
	mu          sync.RWMutex
	nextID      int64
	maxEvents   int
	events      []ProbeEvent
	counts      map[string]int64
	appCounts   map[string]*AppRankItem
	devices     map[string]*OsInfoDevice
	leaks       []LeakItem
	uaSeen      map[string]int64
	logPath     string
	maxLogBytes int64
}

func NewStore(logDir string, maxEvents int, maxLogBytes int64) *Store {
	_ = os.MkdirAll(logDir, 0755)
	return &Store{
		maxEvents:   maxEvents,
		events:      make([]ProbeEvent, 0, maxEvents),
		counts:      map[string]int64{"http": 0, "https": 0, "dns": 0, "httpdns": 0, "quic": 0, "tuple": 0, "osinfo": 0, "risk": 0},
		appCounts:   make(map[string]*AppRankItem),
		devices:     make(map[string]*OsInfoDevice),
		leaks:       make([]LeakItem, 0, 200),
		uaSeen:      make(map[string]int64),
		logPath:     filepath.Join(logDir, "events.ndjson"),
		maxLogBytes: maxLogBytes,
	}
}

func (s *Store) AddBatch(batch []ProbeEvent) int {
	if len(batch) == 0 {
		return 0
	}
	now := time.Now().Unix()
	var lines [][]byte

	s.mu.Lock()
	for _, ev := range batch {
		s.nextID++
		ev.ID = s.nextID
		ev.RecvAt = now
		if ev.TS == 0 {
			ev.TS = FlexInt64(now)
		}
		if ev.Kind == "osinfo" && len(ev.Devices) > 0 {
			for i := range ev.Devices {
				d := ev.Devices[i]
				if d.MAC != "" {
					cp := d
					s.devices[d.MAC] = &cp
				}
			}
			s.counts["osinfo"]++
		} else {
			s.counts[ev.Kind]++
		}

		if ev.App != "" {
			it, ok := s.appCounts[ev.App]
			if !ok {
				it = &AppRankItem{App: ev.App, AppID: ev.AppID}
				s.appCounts[ev.App] = it
			}
			it.Count++
		}

		if ev.UA != "" {
			s.uaSeen[ev.UA]++
		}

		if ev.Risk != "" {
			s.counts["risk"]++
			detail := ev.URL
			if ev.Cookie != "" {
				detail = detail + " | Cookie: " + ev.Cookie
			}
			if len(detail) > 220 {
				detail = detail[:220] + "..."
			}
			s.leaks = append(s.leaks, LeakItem{
				Time:   int64(ev.TS),
				Kind:   ev.Kind,
				Tag:    ev.Risk,
				SIP:    ev.SIP,
				Host:   ev.Host,
				Detail: detail,
			})
			if len(s.leaks) > 200 {
				s.leaks = s.leaks[len(s.leaks)-200:]
			}
		}

		s.events = append(s.events, ev)
		if len(s.events) > s.maxEvents {
			s.events = s.events[len(s.events)-s.maxEvents:]
		}
		if b, err := json.Marshal(ev); err == nil {
			lines = append(lines, b)
		}
	}
	s.mu.Unlock()

	s.appendLog(lines)
	return len(batch)
}

func (s *Store) appendLog(lines [][]byte) {
	if len(lines) == 0 || s.logPath == "" {
		return
	}
	if fi, err := os.Stat(s.logPath); err == nil && fi.Size() >= s.maxLogBytes {
		// Ephemeral RAM rotation: keep one .prev file, overwrite oldest
		_ = os.Rename(s.logPath, s.logPath+".prev")
	}
	f, err := os.OpenFile(s.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for _, b := range lines {
		_, _ = w.Write(b)
		_ = w.WriteByte('\n')
	}
	_ = w.Flush()
}

func (s *Store) Query(kind, q string, onlyRisk bool, limit int) []ProbeEvent {
	if limit <= 0 || limit > 500 {
		limit = 150
	}
	ql := strings.ToLower(strings.TrimSpace(q))
	kinds := map[string]bool{}
	if kind != "" && kind != "all" {
		for _, k := range strings.Split(kind, ",") {
			k = strings.TrimSpace(k)
			if k != "" {
				kinds[k] = true
			}
		}
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]ProbeEvent, 0, limit)
	for i := len(s.events) - 1; i >= 0 && len(out) < limit; i-- {
		ev := s.events[i]
		if len(kinds) > 0 && !kinds[ev.Kind] {
			continue
		}
		if onlyRisk && ev.Risk == "" {
			continue
		}
		if ql != "" {
			hay := strings.ToLower(ev.Host + " " + ev.URL + " " + ev.Domain + " " + ev.UA + " " + ev.Cookie + " " + ev.SIP + " " + ev.DIP + " " + ev.App + " " + ev.Risk + " " + ev.IPs)
			if !strings.Contains(hay, ql) {
				continue
			}
		}
		out = append(out, ev)
	}
	return out
}

func (s *Store) Summary() map[string]interface{} {
	s.mu.RLock()
	defer s.mu.RUnlock()

	counts := make(map[string]int64, len(s.counts))
	for k, v := range s.counts {
		counts[k] = v
	}

	apps := make([]AppRankItem, 0, len(s.appCounts))
	for _, it := range s.appCounts {
		apps = append(apps, *it)
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].Count > apps[j].Count })
	if len(apps) > 30 {
		apps = apps[:30]
	}

	devs := make([]OsInfoDevice, 0, len(s.devices))
	for _, d := range s.devices {
		devs = append(devs, *d)
	}
	sort.Slice(devs, func(i, j int) bool { return devs[i].LastTime > devs[j].LastTime })

	type uaItem struct {
		UA    string `json:"ua"`
		Count int64  `json:"count"`
	}
	uas := make([]uaItem, 0, len(s.uaSeen))
	for u, c := range s.uaSeen {
		uas = append(uas, uaItem{UA: u, Count: c})
	}
	sort.Slice(uas, func(i, j int) bool { return uas[i].Count > uas[j].Count })
	if len(uas) > 30 {
		uas = uas[:30]
	}

	leaks := make([]LeakItem, len(s.leaks))
	for i := range s.leaks {
		leaks[i] = s.leaks[len(s.leaks)-1-i]
	}

	var logBytes int64
	if fi, err := os.Stat(s.logPath); err == nil {
		logBytes = fi.Size()
	}

	return map[string]interface{}{
		"counts":    counts,
		"total":     len(s.events),
		"log_path":  s.logPath,
		"log_bytes": logBytes,
		"top_apps":  apps,
		"devices":   devs,
		"top_uas":   uas,
		"leaks":     leaks,
	}
}

func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = s.events[:0]
	for k := range s.counts {
		s.counts[k] = 0
	}
	s.appCounts = make(map[string]*AppRankItem)
	s.devices = make(map[string]*OsInfoDevice)
	s.leaks = s.leaks[:0]
	s.uaSeen = make(map[string]int64)
	_ = os.Remove(s.logPath)
	_ = os.Remove(s.logPath + ".prev")
}
