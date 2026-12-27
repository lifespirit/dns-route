package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
)

type testPrefixResolver struct {
	prefix netip.Prefix
	calls  int
}

func (r *testPrefixResolver) Resolve(context.Context, netip.Addr) (PrefixResolution, error) {
	r.calls++
	return PrefixResolution{Prefix: r.prefix, Source: PrefixSourceCymru}, nil
}

func netSetPrefixes(t *testing.T, sets map[string]*netlink.IPSetResult, name string) map[netip.Prefix]bool {
	t.Helper()
	out := map[netip.Prefix]bool{}
	set := sets[name]
	if set == nil {
		t.Fatalf("missing set %s", name)
	}
	for _, entry := range set.Entries {
		p, ok := memberPrefix(entry, set.TypeName)
		if !ok {
			t.Fatalf("invalid entry %+v", entry)
		}
		out[p] = true
	}
	return out
}

func TestIPSetCymruHostNetworkAndPartialPriority(t *testing.T) {
	m, sets := fakeIPSets(t)
	cfg := &Config{DefaultIPSet: "zapret", RouteIPv4: true, RouteIPv6: true, IPSetLookupCIDR: true,
		SpecialDomains: map[string]struct{}{"example.test": {}},
		DomainPolicies: map[string]DomainPolicy{"example.test": {Type: domainIPSet}},
	}
	if err := m.reconcileConfig(cfg, true); err != nil {
		t.Fatal(err)
	}
	r := &testPrefixResolver{prefix: netip.MustParsePrefix("192.0.2.0/24")}
	app := &App{cfg: cfg, ipsetMgr: m, routeMgr: &RouteManager{prefixResolver: r}}
	addr := net.ParseIP("192.0.2.9")
	answer := []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeA, Ttl: 1800}, A: addr}}
	if err := app.applyIPSetAnswer("example.test", dns.TypeA, answer, cfg); err != nil {
		t.Fatal(err)
	}
	if r.calls != 1 || !netSetPrefixes(t, sets, "zapret")[r.prefix] {
		t.Fatal("Cymru aggregate not installed")
	}
	if err := m.syncRoutes(func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/26")} }); err != nil {
		t.Fatal(err)
	}
	got := netSetPrefixes(t, sets, "zapret")
	if len(got) != 2 || !got[netip.MustParsePrefix("192.0.2.64/26")] || !got[netip.MustParsePrefix("192.0.2.128/25")] {
		t.Fatalf("unexpected split: %v", got)
	}
	if err := m.syncRoutes(func() []netip.Prefix { return nil }); err != nil {
		t.Fatal(err)
	}
	if got := netSetPrefixes(t, sets, "zapret"); len(got) != 1 || !got[r.prefix] {
		t.Fatalf("aggregate not restored: %v", got)
	}
	// Checkbox off: single hosts are encoded as /32 and /128.
	cfg.IPSetLookupCIDR = false
	v6 := net.ParseIP("2001:db8::1")
	if err := m.Add("zapret", v6); err != nil {
		t.Fatal(err)
	}
	if !netSetPrefixes(t, sets, "zapret6")[netip.MustParsePrefix("2001:db8::1/128")] {
		t.Fatal("IPv6 host prefix missing")
	}
}

func TestIPSetManualRemovalClearsCachesAndDoesNotRestore(t *testing.T) {
	m, sets := fakeIPSets(t)
	cfg := &Config{DefaultIPSet: "zapret", RouteIPv4: true}
	app := &App{cfg: cfg, ipsetMgr: m}
	rm := &RouteManager{app: app, ipCache: map[string]routeCacheEntry{"x": {}}, cidrCache: map[string]routeCacheEntry{"x": {}}}
	app.routeMgr = rm
	app.cache = map[string]cacheEntry{"x": {}}
	addr := netip.MustParseAddr("192.0.2.1")
	p := netip.PrefixFrom(addr, 32)
	if _, err := m.AddAddress("zapret", addr, p); err != nil {
		t.Fatal(err)
	}
	app.rememberDomainBinding("example.test", addr, domainBinding{kind: domainIPSet, set: "zapret", prefix: p})
	sets["zapret"].Entries = nil // administrator deletes the kernel entry
	app.pollRoutingState()
	if len(app.cache) != 0 || len(rm.ipCache) != 0 || len(rm.cidrCache) != 0 || len(app.routeBindings()) != 0 || app.routingGeneration() == 0 {
		t.Fatal("manual deletion failed to invalidate all caches")
	}
	if len(sets["zapret"].Entries) != 0 {
		t.Fatal("manual deletion was undone")
	}
	if err := app.applyIPSetAnswerGeneration("example.test", dns.TypeA, nil, cfg, 0); err == nil {
		t.Fatal("stale DNS generation accepted")
	}
	// A fresh DNS answer may deliberately discover this address again.
	if _, err := m.AddAddress("zapret", addr, p); err != nil {
		t.Fatal(err)
	}
	if len(sets["zapret"].Entries) != 1 {
		t.Fatal("fresh answer could not install address")
	}
}

func TestSpecialDomainMigrationBothDirectionsAndSharedRoutes(t *testing.T) {
	m, sets := fakeIPSets(t)
	const domain = "example.test"
	routeCfg := &Config{DefaultIPSet: "zapret", RouteTable: 101, RouteIPv4: true,
		SpecialDomains: map[string]struct{}{domain: {}, "shared.test": {}},
		DomainPolicies: map[string]DomainPolicy{domain: {Type: domainRoute}, "shared.test": {Type: domainRoute}},
	}
	setCfg := *routeCfg
	setCfg.DomainPolicies = map[string]DomainPolicy{domain: {Type: domainIPSet}, "shared.test": {Type: domainRoute}}
	app := &App{cfg: routeCfg, ipsetMgr: m}
	b := NewKernelRouteBackendForConfig(app, routeCfg)
	addr := netip.MustParseAddr("192.0.2.1")
	p := netip.PrefixFrom(addr, 32)
	routes := []netlink.Route{{Dst: mustIPNet(t, p.String()), Table: 101, Protocol: dnsRouteProtocol}}
	b.ops = kernelRouteOperations{
		listRoutes: func(int) ([]netlink.Route, error) { return routes, nil },
		replaceRoute: func(cfg *Config, p netip.Prefix) error {
			routes = append(routes, netlink.Route{Dst: mustIPNet(t, p.String()), Table: cfg.RouteTable, Protocol: dnsRouteProtocol})
			return nil
		},
		deleteRoute: func(want *netlink.Route) error {
			for i, r := range routes {
				if r.Dst.String() == want.Dst.String() && r.Protocol == dnsRouteProtocol {
					routes = append(routes[:i], routes[i+1:]...)
					return nil
				}
			}
			return fmt.Errorf("route not found")
		},
	}
	rm := &RouteManager{app: app, backends: []RouteBackend{b}}
	app.routeMgr = rm
	if err := rm.ReloadBackends(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := m.reconcileConfig(routeCfg, true); err != nil {
		t.Fatal(err)
	}
	app.rememberDomainBinding(domain, addr, domainBinding{kind: domainRoute, table: 101})
	app.rememberDomainBinding("shared.test", addr, domainBinding{kind: domainRoute, table: 101})
	app.setConfig(&setCfg)
	app.migrateDomainBindings(context.Background(), routeCfg, &setCfg, rm.snapshotManagedRoutes())
	if len(routes) != 1 {
		t.Fatal("shared route was deleted")
	}
	wantIPSetMember(t, sets, "zapret", addr.String(), false)
	// Switch the remaining route owner; the final reference disappears.
	bothSet := setCfg
	bothSet.DomainPolicies = map[string]DomainPolicy{domain: {Type: domainIPSet}, "shared.test": {Type: domainIPSet}}
	app.setConfig(&bothSet)
	app.migrateDomainBindings(context.Background(), &setCfg, &bothSet, rm.snapshotManagedRoutes())
	if len(routes) != 0 {
		t.Fatalf("obsolete route not removed: %v", routes)
	}
	wantIPSetMember(t, sets, "zapret", addr.String(), true)
	// Reverse migration installs route first and suppresses/deletes IPSet.
	app.setConfig(routeCfg)
	app.migrateDomainBindings(context.Background(), &bothSet, routeCfg, rm.snapshotManagedRoutes())
	if len(routes) != 1 {
		t.Fatalf("reverse migration did not install route: %v", routes)
	}
	wantIPSetMember(t, sets, "zapret", addr.String(), false)
}

func TestQueuedGenerationCannotReinstallDeletedRoute(t *testing.T) {
	app := &App{cfg: &Config{RouteIPv4: true}}
	rm := &RouteManager{app: app, ipCache: map[string]routeCacheEntry{}, cidrCache: map[string]routeCacheEntry{}}
	app.routeMgr = rm
	rm.ResetCaches()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := rm.processIPGeneration(ctx, "192.0.2.1", 0); err != context.Canceled {
		t.Fatalf("stale work processed: %v", err)
	}
}
