package main

import (
	"context"
	"flag"
	"github.com/miekg/dns"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustPerformance(t *testing.T, values map[string]string) *performanceSettings {
	t.Helper()
	p, err := parsePerformanceSettings(values)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func mustPerformanceRuntime(t *testing.T, saved *performanceSettings, overrides map[string]string) *performanceRuntime {
	t.Helper()
	p, err := newPerformanceRuntime(saved, overrides)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPerformanceSettingsMigration(t *testing.T) {
	db := openDNSRecordTestDB(t)
	// Simulate a pre-upgrade database with a partially configured section.
	if _, err := db.Exec("DELETE FROM settings"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO settings(key,value) VALUES ('dns_cache_max_entries','12345'), ('wg_interface','wg-test')"); err != nil {
		t.Fatal(err)
	}
	if err := initDB(db); err != nil {
		t.Fatal(err)
	}
	values, err := readSettings(db)
	if err != nil {
		t.Fatal(err)
	}
	if len(performanceFields) != 15 {
		t.Fatalf("unexpected number of options: %d", len(performanceFields))
	}
	for _, f := range performanceFields {
		want := f.Default
		if f.Key == "dns_cache_max_entries" {
			want = "12345"
		}
		if got, ok := values[f.Key]; !ok || got != want {
			t.Errorf("%s=%q, want %q", f.Key, got, want)
		}
	}
	if values["wg_interface"] != "wg-test" {
		t.Fatal("unrelated setting overwritten")
	}
	cfg, err := loadConfigFromDB(db)
	if err != nil {
		t.Fatal(err)
	}
	if p := cfg.performance; p.dnsCacheLimit != 12345 || p.routeResync != time.Minute || p.cymruWorkers != 32 || p.dnsMaxInflight != 4096 {
		t.Fatalf("incorrect startup settings: %+v", p)
	}
	if err := initDB(db); err != nil {
		t.Fatal(err)
	}
	values, _ = readSettings(db)
	if values["dns_cache_max_entries"] != "12345" {
		t.Fatal("migration changed existing value")
	}
}

func TestPerformanceCLIExplicitOverrides(t *testing.T) {
	fs := flag.NewFlagSet("dns-route", flag.ContinueOnError)
	registerPerformanceFlags(fs)
	if err := fs.Parse([]string{"-dns-max-inflight=0", "-upstream-adaptive=false", "-route-workers", "7", "-pprof="}); err != nil {
		t.Fatal(err)
	}
	saved := mustPerformance(t, map[string]string{"dns_max_inflight": "88", "upstream_adaptive": "true", "route_workers": "11", "dns_cache_max_entries": "99", "pprof": "127.0.0.1:6060"})
	runtime := mustPerformanceRuntime(t, saved, performanceFlagOverrides(fs))
	a := &App{performance: runtime}
	active := a.livePerformance()
	if active.dnsMaxInflight != 0 || active.adaptive || active.routeWorkers != 7 || active.dnsCacheLimit != 99 || active.pprof != "" {
		t.Fatalf("CLI precedence broken: %+v", active)
	}
	a.applyLivePerformance(mustPerformance(t, map[string]string{"dns_max_inflight": "100", "upstream_adaptive": "true", "route_workers": "12", "upstream_timeout": "3s"}))
	if p := a.livePerformance(); p.dnsMaxInflight != 0 || p.adaptive || p.routeWorkers != 7 || p.upstreamTimeout != 3*time.Second {
		t.Fatalf("reload lost CLI override: %+v", p)
	}
}

func TestPerformanceSettingsValidation(t *testing.T) {
	for key, values := range map[string][]string{
		"dns_cache_max_entries": {"0", "-1", "1.5", "9999999999999999999999"},
		"dns_max_inflight":      {"-1", "abc"}, "cymru_workers": {"0"}, "route_workers": {"-1"}, "route_queue_size": {"0"},
		"cymru_timeout": {"0", "-1s", "5"}, "upstream_hedge_delay": {"-1ms"}, "upstream_timeout": {"invalid"},
		"route_resync_interval": {"-1s"}, "upstream_adaptive": {"maybe"}, "upstream_hedge_max": {"0"},
		"pprof": {"0.0.0.0:6060", "[::]:6060", "localhost:6060", "127.0.0.1:99999", "127.0.0.1"},
	} {
		for _, raw := range values {
			if _, err := parsePerformanceSettings(map[string]string{key: raw}); err == nil {
				t.Errorf("accepted invalid %s=%q", key, raw)
			}
		}
	}
	for _, values := range []map[string]string{
		{"pprof": "[::1]:6060", "dns_max_inflight": "0", "upstream_timeout": "0", "upstream_hedge_delay": "0", "route_resync_interval": "0", "dns_max_forward_inflight": "0", "dns_max_routing_inflight": "0"},
		{"pprof": "127.0.0.1:0", "upstream_adaptive": "1", "cymru_timeout": "100ms"},
	} {
		mustPerformance(t, values)
	}
}

func TestPerformanceWebSaveAndRestart(t *testing.T) {
	db := openDNSRecordTestDB(t)
	cfg, err := loadConfigFromDB(db)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{db: db, cfg: cfg, performance: mustPerformanceRuntime(t, cfg.performance, map[string]string{"upstream_adaptive": "false"}), forwardGate: &admissionGate{}, routingGate: &admissionGate{}}
	submit := func(values url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/settings/performance/save", strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		a.handlePerformanceSave(rec, req)
		return rec
	}
	form := url.Values{
		"dns_cache_max_entries": {"8192"}, "cymru_cache_max_entries": {"32768"}, "cymru_workers": {"6"}, "route_workers": {"3"},
		"route_queue_size": {"23"}, "route_resync_interval": {"22s"}, "upstream_hedge_max": {"5"}, "pprof": {"127.0.0.1:6060"},
		"dns_max_inflight": {"92"}, "dns_max_forward_inflight": {"0"}, "dns_max_routing_inflight": {"2"}, "cymru_timeout": {"700ms"},
		"upstream_timeout": {"2s"}, "upstream_adaptive": {"true"}, "upstream_hedge_delay": {"12ms"},
	}
	if rec := submit(form); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/settings#performance" {
		t.Fatalf("save failed: %d %s", rec.Code, rec.Body.String())
	}
	if a.getConfig() != cfg {
		t.Fatal("performance save unexpectedly reloaded routing config")
	}
	p := a.livePerformance()
	for _, f := range performanceFields {
		want := f.Default
		if f.Live && f.Key != "upstream_adaptive" {
			want, _ = f.canonical(form.Get(f.Key))
		}
		want, _ = f.canonical(want)
		if got := p.values[f.Key]; got != want {
			t.Errorf("active %s=%q want %q", f.Key, got, want)
		}
	}
	stored, err := readSettings(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range performanceFields {
		want, _ := f.canonical(form.Get(f.Key))
		if stored[f.Key] != want {
			t.Errorf("stored %s=%q want %q", f.Key, stored[f.Key], want)
		}
	}
	// Invalid and duplicate submissions must not persist any values.
	if rec := submit(url.Values{"dns_max_inflight": {"12"}, "pprof": {"0.0.0.0:6060"}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid request accepted: %d", rec.Code)
	}
	if rec := submit(url.Values{"dns_max_inflight": {"12", "42"}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate accepted: %d", rec.Code)
	}
	stored, _ = readSettings(db)
	if stored["dns_max_inflight"] != "92" || a.livePerformance() != p {
		t.Fatal("invalid edit affected saved or active configuration")
	}
	// The actual settings page must include all controls and report effective values.
	rec := httptest.NewRecorder()
	a.handleSettingsPage(rec, httptest.NewRequest(http.MethodGet, "/settings", nil))
	html := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("render failed: %d %s", rec.Code, html)
	}
	for _, f := range performanceFields {
		if !strings.Contains(html, `name="`+f.Key+`"`) {
			t.Errorf("missing control %s", f.Key)
		}
	}
	if !strings.Contains(html, "Pending restart") || !strings.Contains(html, "CLI override") {
		t.Fatal("missing active status indicators")
	}
	// Partial edit retains everything else.
	if rec := submit(url.Values{"upstream_timeout": {"3s"}}); rec.Code != http.StatusSeeOther {
		t.Fatal(rec.Body.String())
	}
	after, err := loadConfigFromDB(db)
	if err != nil {
		t.Fatal(err)
	}
	restarted := mustPerformanceRuntime(t, after.performance, nil).active.Load()
	if restarted.dnsCacheLimit != 8192 || restarted.routeQueue != 23 || restarted.routeWorkers != 3 || !restarted.adaptive || restarted.upstreamTimeout != 3*time.Second || restarted.routeResync != 22*time.Second || restarted.pprof != "127.0.0.1:6060" {
		t.Fatalf("restart lost saved configuration: %+v", restarted)
	}
}

func TestPerformanceLiveAdmission(t *testing.T) {
	a := &App{performance: mustPerformanceRuntime(t, mustPerformance(t, map[string]string{"dns_max_forward_inflight": "0", "dns_max_routing_inflight": "0"}), nil), forwardGate: &admissionGate{}, routingGate: &admissionGate{}}
	for i := 0; i < 2; i++ {
		if !a.acquireForwardSlot() || !a.acquireRoutingSlot() {
			t.Fatal("unlimited gate denied")
		}
	}
	p := mustPerformance(t, map[string]string{"dns_max_forward_inflight": "1", "dns_max_routing_inflight": "1"})
	a.applyLivePerformance(p)
	if a.acquireForwardSlot() || a.acquireRoutingSlot() {
		t.Fatal("lowered limits ignored existing work")
	}
	for i := 0; i < 2; i++ {
		a.forwardGate.release()
		a.routingGate.release()
	}
	if !a.acquireForwardSlot() || !a.acquireRoutingSlot() {
		t.Fatal("new slots unavailable")
	}
	a.forwardGate.release()
	a.routingGate.release()
	// Race detector exercises publishing and reading settings concurrently.
	unlimited := mustPerformance(t, map[string]string{"dns_max_forward_inflight": "0", "dns_max_routing_inflight": "0"})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 1000; j++ {
				if a.acquireForwardSlot() {
					a.forwardGate.release()
				}
				if a.acquireRoutingSlot() {
					a.routingGate.release()
				}
			}
		}()
	}
	for i := 0; i < 100; i++ {
		a.applyLivePerformance(unlimited)
		a.applyLivePerformance(p)
	}
	wg.Wait()
	if a.forwardGate.active.Load() != 0 || a.routingGate.active.Load() != 0 {
		t.Fatal("admission slots leaked")
	}
}

func TestPerformanceSaveRollbackOnSQLiteError(t *testing.T) {
	db := openDNSRecordTestDB(t)
	cfg, err := loadConfigFromDB(db)
	if err != nil {
		t.Fatal(err)
	}
	a := &App{db: db, performance: mustPerformanceRuntime(t, cfg.performance, nil)}
	if _, err := db.Exec(`CREATE TRIGGER reject_performance_write BEFORE UPDATE ON settings WHEN NEW.key='upstream_timeout' BEGIN SELECT RAISE(ABORT,'test write failure'); END`); err != nil {
		t.Fatal(err)
	}
	previous := a.livePerformance()
	if _, err := a.savePerformanceSettings(context.Background(), map[string]string{"dns_max_inflight": "22", "upstream_timeout": "1s"}); err == nil {
		t.Fatal("failed transaction accepted")
	}
	values, err := readSettings(db)
	if err != nil {
		t.Fatal(err)
	}
	if values["dns_max_inflight"] != "4096" || a.livePerformance() != previous {
		t.Fatal("partial transaction applied")
	}
}

func TestPerformanceLiveCymruDeadline(t *testing.T) {
	a := &App{performance: mustPerformanceRuntime(t, mustPerformance(t, nil), nil)}
	seen := make(chan time.Duration, 2)
	resolver := NewCymruPrefixResolver(func(ctx context.Context, _ string) ([]string, error) {
		deadline, _ := ctx.Deadline()
		seen <- time.Until(deadline)
		return nil, context.DeadlineExceeded
	})
	_, _ = a.resolveCymru(context.Background(), resolver, netip.MustParseAddr("192.0.2.1"))
	if remaining := <-seen; remaining < 4*time.Second || remaining > 5*time.Second {
		t.Fatalf("default Cymru deadline: %v", remaining)
	}
	a.applyLivePerformance(mustPerformance(t, map[string]string{"cymru_timeout": "300ms"}))
	_, _ = a.resolveCymru(context.Background(), resolver, netip.MustParseAddr("192.0.2.2"))
	if remaining := <-seen; remaining <= 0 || remaining > 300*time.Millisecond {
		t.Fatalf("live Cymru deadline: %v", remaining)
	}
}

func TestPerformanceLiveUpstreamBudget(t *testing.T) {
	slow, stop := stage2UDPServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		time.Sleep(80 * time.Millisecond)
		resp := new(dns.Msg)
		resp.SetReply(req)
		_ = w.WriteMsg(resp)
	})
	defer stop()
	cfg := &Config{Upstreams: []string{slow}, UpstreamProto: map[string]string{slow: "udp"}}
	a := &App{cfg: cfg, performance: mustPerformanceRuntime(t, mustPerformance(t, nil), nil)}
	a.syncUpstreamCircuits(cfg)
	req := new(dns.Msg)
	req.SetQuestion("budget.test.", dns.TypeA)
	policy := buildForwardPolicy("test", "", []upstreamTarget{{Addr: slow, Proto: "udp", Priority: 1}})
	if _, err := a.forwardDNSWithPolicyContext(context.Background(), req, policy); err != nil {
		t.Fatalf("default upstream request: %v", err)
	}
	a.applyLivePerformance(mustPerformance(t, map[string]string{"upstream_timeout": "5ms"}))
	if _, err := a.forwardDNSWithPolicyContext(context.Background(), req, policy); err == nil {
		t.Fatal("live upstream budget ignored")
	}
}

func TestPerformanceLiveGlobalDNSAdmission(t *testing.T) {
	cfg := &Config{LocalA: map[string][]LocalRecord{"ordinary.test": {{IP: net.IPv4(192, 0, 2, 1), TTL: 60}}}}
	a := &App{cfg: cfg, performance: mustPerformanceRuntime(t, mustPerformance(t, nil), nil)}
	req := new(dns.Msg)
	req.SetQuestion("ordinary.test.", dns.TypeA)
	a.dnsInflight.Store(1)
	w := new(captureDNSResponseWriter)
	a.handleDNS(w, req)
	if w.msg.Rcode != dns.RcodeSuccess {
		t.Fatal("initial request rejected")
	}
	a.applyLivePerformance(mustPerformance(t, map[string]string{"dns_max_inflight": "1"}))
	w = new(captureDNSResponseWriter)
	a.handleDNS(w, req)
	if w.msg.Rcode != dns.RcodeServerFailure {
		t.Fatal("lowered global limit not enforced")
	}
	a.applyLivePerformance(mustPerformance(t, map[string]string{"dns_max_inflight": "0"}))
	w = new(captureDNSResponseWriter)
	a.handleDNS(w, req)
	if w.msg.Rcode != dns.RcodeSuccess {
		t.Fatal("unlimited global admission not restored")
	}
}
