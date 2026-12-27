package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// An in-memory netfilter substitute that rejects timeout attributes on plain
// sets and records the actual kernel-side membership.
func fakeIPSets(t *testing.T) (*IPSetManager, map[string]*netlink.IPSetResult) {
	t.Helper()
	m := NewIPSetManager()
	sets := map[string]*netlink.IPSetResult{}
	m.list = func(name string) (*netlink.IPSetResult, error) {
		if set := sets[name]; set != nil {
			return set, nil
		}
		return nil, fmt.Errorf("missing set %s", name)
	}
	m.create = func(name, kind string, opts netlink.IpsetCreateOptions) error {
		if kind != "hash:net" {
			t.Fatal("new sets must use hash:net")
		}
		if opts.Timeout != nil {
			t.Fatal("new sets must not support timeout")
		}
		sets[name] = &netlink.IPSetResult{TypeName: kind, Family: opts.Family}
		return nil
	}
	m.add = func(name string, entry *netlink.IPSetEntry) error {
		set := sets[name]
		if set == nil {
			return fmt.Errorf("missing set %s", name)
		}
		if set.Timeout == nil && entry.Timeout != nil {
			t.Fatal("timeout attribute on plain set")
		}
		if set.Timeout != nil && (entry.Timeout == nil || *entry.Timeout != 0) {
			t.Fatal("legacy set must use explicit timeout 0")
		}
		for i := range set.Entries {
			if set.Entries[i].IP.Equal(entry.IP) && set.Entries[i].CIDR == entry.CIDR {
				set.Entries[i] = *entry
				return nil
			}
		}
		set.Entries = append(set.Entries, *entry)
		return nil
	}
	m.del = func(name string, entry *netlink.IPSetEntry) error {
		set := sets[name]
		if set == nil {
			return fmt.Errorf("missing set %s", name)
		}
		if !entry.Replace {
			t.Fatal("delete must be idempotent")
		}
		for i := range set.Entries {
			if set.Entries[i].IP.Equal(entry.IP) && set.Entries[i].CIDR == entry.CIDR {
				set.Entries = append(set.Entries[:i], set.Entries[i+1:]...)
				break
			}
		}
		return nil
	}
	return m, sets
}

func wantIPSetMember(t *testing.T, sets map[string]*netlink.IPSetResult, name, address string, want bool) {
	t.Helper()
	if sets[name] == nil {
		t.Fatalf("missing set %s", name)
	}
	for _, entry := range sets[name].Entries {
		if entry.IP.Equal(net.ParseIP(address)) {
			if !want {
				t.Fatalf("unexpected %s in %s", address, name)
			}
			return
		}
	}
	if want {
		t.Fatalf("missing %s in %s", address, name)
	}
}

func TestIPSetPermanentDNSAnswersAndTimedHashNet(t *testing.T) {
	m, sets := fakeIPSets(t)
	legacyTimeout, remaining := uint32(900), uint32(120)
	sets["zapret"] = &netlink.IPSetResult{
		TypeName: "hash:net", Family: unix.AF_INET, Timeout: &legacyTimeout,
		Entries: []netlink.IPSetEntry{{IP: net.ParseIP("192.0.2.1"), CIDR: 32, Timeout: &remaining}},
	}
	cfg := &Config{
		DefaultIPSet: "zapret", RouteIPv4: true, RouteIPv6: true,
		SpecialDomains: map[string]struct{}{"example.test": {}},
		DomainPolicies: map[string]DomainPolicy{"example.test": {Type: domainIPSet}},
	}
	legacy := sets["zapret"]
	if err := m.reconcileConfig(cfg, true); err != nil {
		t.Fatal(err)
	}
	if sets["zapret"] != legacy || *legacy.Entries[0].Timeout != 0 {
		t.Fatal("legacy member was not made permanent in-place")
	}
	app := &App{cfg: cfg, ipsetMgr: m}
	for _, ttl := range []uint32{1800, 900, 0} {
		answers := []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "example.test.", Rrtype: dns.TypeA, Ttl: ttl},
			A:   net.ParseIP("192.0.2.2"),
		}}
		if err := app.applyIPSetAnswer("example.test", dns.TypeA, answers, cfg); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Add("zapret", net.ParseIP("2001:db8::1")); err != nil {
		t.Fatal(err)
	}
	if sets["zapret6"].Timeout != nil || sets["zapret6"].Entries[0].Timeout != nil {
		t.Fatal("new IPv6 set must have no timeout extension")
	}
	wantIPSetMember(t, sets, "zapret", "192.0.2.2", true)
}

func TestIPSetRoutePriorityAndRestoration(t *testing.T) {
	m, sets := fakeIPSets(t)
	cfg := &Config{
		DefaultIPSet: "zapret", RouteIPv4: true, RouteIPv6: true,
		DomainPolicies: map[string]DomainPolicy{"alt.test": {Type: domainIPSet, Target: "alt"}},
	}
	if err := m.reconcileConfig(cfg, true); err != nil {
		t.Fatal(err)
	}
	add := func(base, address string) {
		t.Helper()
		if err := m.Add(base, net.ParseIP(address)); err != nil {
			t.Fatal(err)
		}
	}
	syncRoutes := func(prefixes ...string) {
		t.Helper()
		if err := m.syncRoutes(func() []netip.Prefix {
			var out []netip.Prefix
			for _, prefix := range prefixes {
				out = append(out, netip.MustParsePrefix(prefix))
			}
			return out
		}); err != nil {
			t.Fatal(err)
		}
	}
	add("zapret", "192.0.2.10")
	add("alt", "192.0.2.11")
	add("zapret", "198.51.100.1")
	add("zapret", "2001:db8::1")
	syncRoutes("192.0.2.0/24", "2001:db8::/32", "0.0.0.0/0")
	wantIPSetMember(t, sets, "zapret", "192.0.2.10", false)
	wantIPSetMember(t, sets, "alt", "192.0.2.11", false)
	wantIPSetMember(t, sets, "zapret6", "2001:db8::1", false)
	wantIPSetMember(t, sets, "zapret", "198.51.100.1", true)
	// A route that was present before the DNS answer also wins.
	add("zapret", "192.0.2.12")
	wantIPSetMember(t, sets, "zapret", "192.0.2.12", false)
	// Removing a broad prefix must not restore entries still covered by
	// another installed route.
	syncRoutes("192.0.2.10/32")
	wantIPSetMember(t, sets, "zapret", "192.0.2.10", false)
	wantIPSetMember(t, sets, "alt", "192.0.2.11", true)
	wantIPSetMember(t, sets, "zapret", "192.0.2.12", true)
	wantIPSetMember(t, sets, "zapret6", "2001:db8::1", true)
	syncRoutes()
	wantIPSetMember(t, sets, "zapret", "192.0.2.10", true)
	// Disabled families are not reinserted on route removal.
	syncRoutes("2001:db8::/32")
	cfg.RouteIPv6 = false
	if err := m.reconcileConfig(cfg, true); err != nil {
		t.Fatal(err)
	}
	syncRoutes()
	wantIPSetMember(t, sets, "zapret6", "2001:db8::1", false)
}

func TestIPSetPriorityUsesDNSKernelRoutesOnly(t *testing.T) {
	m, sets := fakeIPSets(t)
	cfg := &Config{
		RouteTable: 101, DefaultIPSet: "zapret", RouteIPv4: true,
		DomainPolicies: map[string]DomainPolicy{"route.test": {Type: domainRoute, Target: "202"}},
	}
	app := &App{cfg: cfg, ipsetMgr: m}
	b := NewKernelRouteBackendForConfig(app, cfg)
	installed := map[int][]netlink.Route{
		101: {
			{Dst: mustIPNet(t, "192.0.2.0/24"), Protocol: unix.RTPROT_STATIC},
			{Dst: mustIPNet(t, "0.0.0.0/0"), Protocol: dnsRouteProtocol},
			{Dst: mustIPNet(t, "203.0.113.0/24"), Protocol: policyRouteProtocol},
		},
		202: {{Dst: mustIPNet(t, "198.51.100.0/24"), Protocol: dnsRouteProtocol}},
	}
	ops := kernelRouteOperations{
		listRoutes: func(table int) ([]netlink.Route, error) { return installed[table], nil },
		replaceRoute: func(c *Config, prefix netip.Prefix) error {
			table := effectiveRouteTable(c.RouteTable)
			installed[table] = append(installed[table], netlink.Route{
				Dst: mustIPNet(t, prefix.String()), Protocol: dnsRouteProtocol,
			})
			return nil
		},
	}
	b.ops = ops
	b.extra[202].ops = ops
	rm := &RouteManager{app: app, backends: []RouteBackend{b}}
	if err := rm.ReloadBackends(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := m.reconcileConfig(cfg, true); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"192.0.2.1", "203.0.113.1", "198.51.100.1", "10.1.1.1", "10.1.1.2"} {
		if err := m.Add("zapret", net.ParseIP(address)); err != nil {
			t.Fatal(err)
		}
	}
	wantIPSetMember(t, sets, "zapret", "192.0.2.1", true)
	wantIPSetMember(t, sets, "zapret", "203.0.113.1", true)
	wantIPSetMember(t, sets, "zapret", "198.51.100.1", false)
	wantIPSetMember(t, sets, "zapret", "10.1.1.1", true)
	// Route application in the second table suppresses all affected members.
	if _, err := rm.ensureBackends(context.Background(), RouteIntent{
		IP: netip.MustParseAddr("10.1.1.1"), Prefix: netip.MustParsePrefix("10.1.1.0/24"), Table: 202,
	}); err != nil {
		t.Fatal(err)
	}
	wantIPSetMember(t, sets, "zapret", "10.1.1.1", false)
	wantIPSetMember(t, sets, "zapret", "10.1.1.2", false)
	installed[202] = nil
	if err := rm.refreshObservedRoutes(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantIPSetMember(t, sets, "zapret", "10.1.1.1", false)
	wantIPSetMember(t, sets, "zapret", "198.51.100.1", false)
}

func TestIPSetRoutePriorityRetriesFailedDelete(t *testing.T) {
	m, sets := fakeIPSets(t)
	cfg := &Config{DefaultIPSet: "zapret", RouteIPv4: true}
	if err := m.reconcileConfig(cfg, true); err != nil {
		t.Fatal(err)
	}
	if err := m.Add("zapret", net.ParseIP("192.0.2.1")); err != nil {
		t.Fatal(err)
	}
	del := m.del
	m.del = func(string, *netlink.IPSetEntry) error { return fmt.Errorf("netfilter unavailable") }
	if err := m.syncRoutes(func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")} }); err == nil {
		t.Fatal("delete failure not reported")
	}
	wantIPSetMember(t, sets, "zapret", "192.0.2.1", true)
	m.del = del
	if err := m.reconcileConfig(cfg, false); err != nil {
		t.Fatal(err)
	}
	wantIPSetMember(t, sets, "zapret", "192.0.2.1", false)
}
