package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Keep the defaults, validation, CLI names and web controls in one schema.
type performanceField struct {
	Key, Label, Group, Kind, Default, Help string
	Min                                    int64
	Live                                   bool
}

var performanceFields = []performanceField{
	{"dns_cache_max_entries", "DNS cache entries", "DNS cache & admission", "int", strconv.Itoa(defaultDNSCacheEntries), "Maximum cached DNS responses.", 1, false},
	{"dns_max_inflight", "DNS handlers", "DNS cache & admission", "int64", "4096", "Maximum active DNS handlers; 0 = unlimited.", 0, true},
	{"dns_max_forward_inflight", "Upstream cache misses", "DNS cache & admission", "int", "512", "Maximum unique client misses in flight; 0 = unlimited.", 0, true},
	{"dns_max_routing_inflight", "DNS routing waiters", "DNS cache & admission", "int", "512", "Maximum DNS handlers waiting for routing; 0 = unlimited.", 0, true},
	{"cymru_cache_max_entries", "Cymru cache entries", "Cymru & routing", "int", "65536", "Maximum exact-IP prefix cache entries.", 1, false},
	{"cymru_workers", "Cymru workers", "Cymru & routing", "int", "32", "Maximum simultaneous Cymru lookups.", 1, false},
	{"cymru_timeout", "Cymru timeout", "Cymru & routing", "duration", "5s", "Shared lookup deadline including queue wait (e.g. 5s).", 1, true},
	{"route_workers", "Route workers", "Cymru & routing", "int", "16", "Maximum simultaneous route operations.", 1, false},
	{"route_queue_size", "Route queue capacity", "Cymru & routing", "int", "4096", "Maximum queued asynchronous routing operations.", 1, false},
	{"route_resync_interval", "Route resync interval", "Cymru & routing", "duration", "1m0s", "Full kernel snapshot interval; 0 = legacy five-second polling.", 0, false},
	{"upstream_timeout", "Upstream timeout", "Upstream performance", "duration", "0s", "Total failover deadline; 0 = no extra deadline.", 0, true},
	{"upstream_adaptive", "Adaptive upstream selection", "Upstream performance", "bool", "false", "Prefer low RTT within an equal-priority group.", 0, true},
	{"upstream_hedge_delay", "Upstream hedge delay", "Upstream performance", "duration", "0s", "Delay before racing an equal-priority backup; 0 = disabled.", 0, true},
	{"upstream_hedge_max", "Concurrent upstream races", "Upstream performance", "int", "128", "Global cap including canceled attempts still running.", 1, false},
	{"pprof", "Profiling listener", "Diagnostics", "address", "", "Blank = disabled. Explicit loopback IP and port only (e.g. 127.0.0.1:6060).", 0, false},
}

func (f performanceField) flagName() string { return strings.ReplaceAll(f.Key, "_", "-") }

func (f performanceField) canonical(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	var err error
	switch f.Kind {
	case "int", "int64":
		bits := strconv.IntSize
		if f.Kind == "int64" {
			bits = 64
		}
		var n int64
		n, err = strconv.ParseInt(raw, 10, bits)
		if err == nil && n >= f.Min {
			return strconv.FormatInt(n, 10), nil
		}
	case "duration":
		var d time.Duration
		d, err = time.ParseDuration(raw)
		if err == nil && d >= time.Duration(f.Min) {
			return d.String(), nil
		}
	case "bool":
		var b bool
		b, err = strconv.ParseBool(raw)
		if err == nil {
			return strconv.FormatBool(b), nil
		}
	case "address":
		if err = validateProfilingAddress(raw); err == nil {
			return raw, nil
		}
	}
	if err != nil {
		return "", fmt.Errorf("invalid %s: %w", f.Key, err)
	}
	return "", fmt.Errorf("invalid %s: value must be at least %d", f.Key, f.Min)
}

func validateProfilingAddress(address string) error {
	if address == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(address)
	ip := net.ParseIP(host)
	_, portErr := net.LookupPort("tcp", port)
	if err != nil || ip == nil || !ip.IsLoopback() || port == "" || portErr != nil {
		return fmt.Errorf("pprof address must be an explicit loopback IP and port")
	}
	return nil
}

// Values is immutable once published; the typed fields keep the DNS hot path
// free of string parsing, map lookups, locks and allocations.
type performanceSettings struct {
	values                                                                           map[string]string
	dnsCacheLimit, cymruCacheLimit, cymruWorkers, routeWorkers, routeQueue, hedgeMax int
	dnsMaxInflight, forwardLimit, routingLimit                                       int64
	cymruTimeout, upstreamTimeout, hedgeDelay, routeResync                           time.Duration
	adaptive                                                                         bool
	pprof                                                                            string
}

func parsePerformanceSettings(settings map[string]string) (*performanceSettings, error) {
	values := make(map[string]string, len(performanceFields))
	for _, field := range performanceFields {
		raw, ok := settings[field.Key]
		if !ok {
			raw = field.Default
		}
		value, err := field.canonical(raw)
		if err != nil {
			return nil, err
		}
		values[field.Key] = value
	}
	integer := func(key string) int64 { n, _ := strconv.ParseInt(values[key], 10, 64); return n }
	duration := func(key string) time.Duration { d, _ := time.ParseDuration(values[key]); return d }
	return &performanceSettings{
		values:        values,
		dnsCacheLimit: int(integer("dns_cache_max_entries")), cymruCacheLimit: int(integer("cymru_cache_max_entries")),
		cymruWorkers: int(integer("cymru_workers")), routeWorkers: int(integer("route_workers")), routeQueue: int(integer("route_queue_size")),
		hedgeMax: int(integer("upstream_hedge_max")), dnsMaxInflight: integer("dns_max_inflight"),
		forwardLimit: integer("dns_max_forward_inflight"), routingLimit: integer("dns_max_routing_inflight"),
		cymruTimeout: duration("cymru_timeout"), upstreamTimeout: duration("upstream_timeout"),
		hedgeDelay: duration("upstream_hedge_delay"), routeResync: duration("route_resync_interval"),
		adaptive: values["upstream_adaptive"] == "true", pprof: values["pprof"],
	}, nil
}

func seedPerformanceSettings(db *sql.DB) error {
	return withSQLiteWriteTx(context.Background(), db, func(conn *sql.Conn) error {
		for _, field := range performanceFields {
			if _, err := conn.ExecContext(context.Background(), "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO NOTHING", field.Key, field.Default); err != nil {
				return err
			}
		}
		return nil
	})
}

func registerPerformanceFlags(fs *flag.FlagSet) {
	for _, field := range performanceFields {
		help := field.Help + " (explicit flag overrides SQLite)"
		switch field.Kind {
		case "int":
			n, _ := strconv.Atoi(field.Default)
			fs.Int(field.flagName(), n, help)
		case "int64":
			n, _ := strconv.ParseInt(field.Default, 10, 64)
			fs.Int64(field.flagName(), n, help)
		case "duration":
			d, _ := time.ParseDuration(field.Default)
			fs.Duration(field.flagName(), d, help)
		case "bool":
			fs.Bool(field.flagName(), field.Default == "true", help)
		default:
			fs.String(field.flagName(), field.Default, help)
		}
	}
}

func performanceFlagOverrides(fs *flag.FlagSet) map[string]string {
	overrides := make(map[string]string)
	fs.Visit(func(f *flag.Flag) {
		for _, field := range performanceFields {
			if f.Name == field.flagName() {
				overrides[field.Key] = f.Value.String()
				break
			}
		}
	})
	return overrides
}

type performanceRuntime struct {
	active    atomic.Pointer[performanceSettings]
	overrides map[string]string // immutable for the lifetime of the daemon
}

func newPerformanceRuntime(saved *performanceSettings, overrides map[string]string) (*performanceRuntime, error) {
	p := &performanceRuntime{overrides: make(map[string]string, len(overrides))}
	for k, v := range overrides {
		p.overrides[k] = v
	}
	active, err := p.resolve(saved, nil)
	if err != nil {
		return nil, err
	}
	p.active.Store(active)
	return p, nil
}

func (p *performanceRuntime) resolve(saved, previous *performanceSettings) (*performanceSettings, error) {
	values := make(map[string]string, len(performanceFields))
	for _, f := range performanceFields {
		value := saved.values[f.Key]
		if override, ok := p.overrides[f.Key]; ok {
			value = override
		}
		if previous != nil && !f.Live {
			value = previous.values[f.Key]
		}
		values[f.Key] = value
	}
	return parsePerformanceSettings(values)
}

// Call under reloadMu, only after the database transaction has committed.
func (a *App) applyLivePerformance(saved *performanceSettings) {
	if a.performance == nil || saved == nil {
		return
	}
	active, err := a.performance.resolve(saved, a.performance.active.Load())
	if err != nil {
		log.Printf("PERFORMANCE_RELOAD_ERROR %v", err)
		return
	}
	a.performance.active.Store(active)
}

func (a *App) livePerformance() *performanceSettings {
	if a.performance == nil {
		return nil
	}
	return a.performance.active.Load()
}

type performanceFieldView struct {
	performanceField
	Value, Active       string
	Overridden, Pending bool
}
type performanceGroupView struct {
	Name   string
	Fields []performanceFieldView
}

func (a *App) performanceView(settings map[string]string) ([]performanceGroupView, error) {
	saved, err := parsePerformanceSettings(settings)
	if err != nil {
		return nil, err
	}
	active := a.livePerformance()
	if active == nil {
		active = saved
	}
	groups := make([]performanceGroupView, 0, 4)
	for _, f := range performanceFields {
		if len(groups) == 0 || groups[len(groups)-1].Name != f.Group {
			groups = append(groups, performanceGroupView{Name: f.Group})
		}
		v := performanceFieldView{performanceField: f, Value: saved.values[f.Key], Active: active.values[f.Key]}
		if a.performance != nil {
			_, v.Overridden = a.performance.overrides[f.Key]
		}
		v.Pending = !v.Overridden && !f.Live && v.Active != v.Value
		groups[len(groups)-1].Fields = append(groups[len(groups)-1].Fields, v)
	}
	return groups, nil
}

func (a *App) savePerformanceSettings(ctx context.Context, changes map[string]string) (invalid bool, err error) {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()
	var saved *performanceSettings
	err = withSQLiteWriteTx(ctx, a.db, func(conn *sql.Conn) error {
		settings, err := readSettingsFrom(ctx, conn)
		if err != nil {
			return err
		}
		for k, v := range changes {
			settings[k] = v
		}
		saved, err = parsePerformanceSettings(settings)
		if err != nil {
			invalid = true
			return err
		}
		// Persist atomically, without reconfiguring DNS listeners, routes,
		// IPSet, or evicting cached answers.
		for _, f := range performanceFields {
			if _, err := conn.ExecContext(ctx, "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", f.Key, saved.values[f.Key]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return invalid, err
	}
	a.applyLivePerformance(saved)
	return false, nil
}

func (a *App) handlePerformanceSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		renderError(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	if err := r.ParseForm(); err != nil {
		renderError(w, http.StatusBadRequest, err)
		return
	}
	changes := make(map[string]string)
	for _, f := range performanceFields {
		if values, ok := r.PostForm[f.Key]; ok {
			if len(values) != 1 {
				renderError(w, http.StatusBadRequest, fmt.Errorf("duplicate %s", f.Key))
				return
			}
			changes[f.Key] = values[0]
		}
	}
	if invalid, err := a.savePerformanceSettings(r.Context(), changes); err != nil {
		status := http.StatusInternalServerError
		if invalid {
			status = http.StatusBadRequest
		}
		renderError(w, status, err)
		return
	}
	http.Redirect(w, r, "/settings#performance", http.StatusSeeOther)
}
