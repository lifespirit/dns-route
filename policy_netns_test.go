package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Run only in a freshly created network namespace. The explicit opt-in and
// namespace check prevent accidental changes to the host's network.
func TestPolicyNetNSRestore(t *testing.T) {
	if os.Getenv("DNS_ROUTE_POLICY_NETNS_TEST") != "1" {
		t.Skip("requires isolated network namespace (see docs/policy-routing.md)")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	init, err := os.Readlink("/proc/1/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if self == init {
		t.Fatal("refusing to alter the initial network namespace")
	}
	t.Run("IPSet", TestPolicyNetNSIPSet)
	link, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	spec := policyStaticRoute{Destination: "192.0.2.0/24", Table: 100, Device: "lo"}
	ruleSpec := policyRule{Family: 4, Priority: 1000, Table: 100}
	manager := newPolicyManager(policyConfig{
		Routes: []policyStaticRoute{spec},
		Rules:  []policyRule{ruleSpec},
	}, linuxPolicyOps())
	if err := manager.reconcileOnce(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		manager.run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	wantRoute, err := spec.netlinkRoute()
	if err != nil {
		t.Fatal(err)
	}
	wantRoute.LinkIndex = link.Attrs().Index
	wantRule, err := ruleSpec.netlinkRule()
	if err != nil {
		t.Fatal(err)
	}

	// Wait for the event subscriber to open. Even if the subscription is
	// slightly delayed, startup reconciliation must close that race.
	time.Sleep(500 * time.Millisecond)
	if err := netlink.RouteDel(&wantRoute); err != nil {
		t.Fatal(err)
	}
	if err := netlink.RuleDel(wantRule); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		routes, err := manager.ops.routes(wantRoute.Family, wantRoute.Table)
		if err != nil {
			t.Fatal(err)
		}
		rules, err := manager.ops.rules(wantRule.Family)
		if err != nil {
			t.Fatal(err)
		}
		routeCount, ruleCount := 0, 0
		for _, route := range routes {
			if policyRouteEqual(route, wantRoute) && route.Protocol == policyRouteProtocol {
				routeCount++
			}
		}
		for _, rule := range rules {
			if policyRuleEqual(rule, *wantRule) {
				ruleCount++
			}
		}
		if routeCount == 1 && ruleCount == 1 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("deleted route and rule were not restored within 12 seconds")
}

// Exercise real ipset Netlink creation, permanent insertion and recovery in the
// same isolated network namespace as the existing static-policy tests.
func TestPolicyNetNSIPSet(t *testing.T) {
	if os.Getenv("DNS_ROUTE_POLICY_NETNS_TEST") != "1" {
		t.Skip("requires isolated network namespace")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	init, err := os.Readlink("/proc/1/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if self == init {
		t.Fatal("refusing to alter the initial network namespace")
	}
	m := NewIPSetManager()
	cfg := &Config{DefaultIPSet: "dnsroute_test", RouteIPv4: true, RouteIPv6: true}
	defer netlink.IpsetDestroy("dnsroute_test")
	defer netlink.IpsetDestroy("dnsroute_test6")
	// The v4 set represents an existing /etc/ipset.conf with timeout 900;
	// the v6 set is created without a timeout by the new daemon.
	legacyTimeout := uint32(900)
	if err := netlink.IpsetCreate("dnsroute_test", "hash:net", netlink.IpsetCreateOptions{
		Family: unix.AF_INET, Timeout: &legacyTimeout,
	}); err != nil {
		t.Fatal(err)
	}
	m.reconcile(cfg)
	for _, entry := range []struct{ name, address string }{
		{"dnsroute_test", "192.0.2.10"},
		{"dnsroute_test6", "2001:db8::10"},
	} {
		ip := net.ParseIP(entry.address)
		if err := m.Add(cfg.DefaultIPSet, ip); err != nil {
			t.Fatal(err)
		}
		ok, err := netlink.IpsetTest(entry.name, &netlink.IPSetEntry{IP: ip})
		if err != nil || !ok {
			t.Fatalf("ipset %s address %s test=%t error=%v", entry.name, entry.address, ok, err)
		}
		set, err := netlink.IpsetList(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		if entry.name == "dnsroute_test" {
			if set.Timeout == nil || len(set.Entries) != 1 || set.Entries[0].Timeout == nil || *set.Entries[0].Timeout != 0 {
				t.Fatalf("legacy ipset member not permanent: %+v", set)
			}
		} else if set.Timeout != nil || set.TypeName != "hash:net" {
			t.Fatalf("new ipset has unexpected type or timeout: %+v", set)
		}
	}
	if err := m.syncRoutes(func() []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} }); err != nil {
		t.Fatal(err)
	}
	ok, err := netlink.IpsetTest("dnsroute_test", &netlink.IPSetEntry{IP: net.ParseIP("192.0.2.10")})
	if err != nil || ok {
		t.Fatalf("route did not suppress ipset: test=%t error=%v", ok, err)
	}
	if err := m.syncRoutes(func() []netip.Prefix { return nil }); err != nil {
		t.Fatal(err)
	}
	ok, err = netlink.IpsetTest("dnsroute_test", &netlink.IPSetEntry{IP: net.ParseIP("192.0.2.10")})
	if err != nil || !ok {
		t.Fatalf("route removal did not restore ipset: test=%t error=%v", ok, err)
	}
	if err := netlink.IpsetDestroy("dnsroute_test"); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(cfg.DefaultIPSet, net.ParseIP("192.0.2.20")); err != nil {
		t.Fatalf("recreate after deletion: %v", err)
	}
	ok, err = netlink.IpsetTest("dnsroute_test", &netlink.IPSetEntry{IP: net.ParseIP("192.0.2.20")})
	if err != nil || !ok {
		t.Fatalf("recreated ipset test=%t error=%v", ok, err)
	}
}

func TestPolicyNetNSBatchAndRouteNotifications(t *testing.T) {
	if os.Getenv("DNS_ROUTE_POLICY_NETNS_TEST") != "1" {
		t.Skip("requires isolated network namespace")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	init, err := os.Readlink("/proc/1/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	if self == init {
		t.Fatal("refusing to alter the initial network namespace")
	}
	t.Run("Batch", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			family   uint8
			prefixes []string
		}{
			{"dnsroute_batch", unix.AF_INET, []string{"192.0.2.1/32", "198.51.100.0/24"}},
			{"dnsroute_batch6", unix.AF_INET6, []string{"2001:db8::1/128", "2001:db8:1::/48"}},
		} {
			if err := netlink.IpsetCreate(tc.name, "hash:net", netlink.IpsetCreateOptions{Family: tc.family}); err != nil {
				t.Fatal(err)
			}
			defer netlink.IpsetDestroy(tc.name)
			var entries []*netlink.IPSetEntry
			for _, raw := range tc.prefixes {
				p := netip.MustParsePrefix(raw)
				entries = append(entries, &netlink.IPSetEntry{IP: net.IP(p.Addr().AsSlice()), CIDR: uint8(p.Bits()), Replace: true})
			}
			if err := linuxIPSetBatch(tc.name, entries, true); err != nil {
				t.Fatalf("real batch add failed: %v", err)
			}
			for _, e := range entries {
				ok, err := netlink.IpsetTest(tc.name, &netlink.IPSetEntry{IP: e.IP})
				if err != nil || !ok {
					t.Fatalf("batch add member %s missing: %v", e.IP, err)
				}
			}
			if err := linuxIPSetBatch(tc.name, entries, false); err != nil {
				t.Fatalf("real batch delete failed: %v", err)
			}
			result, err := netlink.IpsetList(tc.name)
			if err != nil || len(result.Entries) != 0 {
				t.Fatalf("batch delete did not empty set: %v", err)
			}
		}
	})
	t.Run("RouteEvents", func(t *testing.T) {
		link, err := netlink.LinkByName("lo")
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		a := &App{cfg: &Config{RouteMode: RouteModeKernel, RouteTable: 123, RouteIPv4: true}, ctx: ctx, routeEvents: newRouteEvents(time.Minute)}
		b := NewKernelRouteBackend(a)
		a.routeMgr = &RouteManager{app: a, backends: []RouteBackend{b}}
		a.startRouteEvents()
		defer func() { cancel(); a.routeEvents.wg.Wait() }()
		wait := func(what string, condition func() bool) {
			t.Helper()
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if condition() {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Fatalf("timeout waiting for %s", what)
		}
		wait("subscription initial refresh", func() bool {
			return a.routeEvents.isHealthy() && a.routeEvents.refreshes.Load() > 0 && !a.routeEvents.hasWork()
		})
		p := netip.MustParsePrefix("203.0.113.1/32")
		route := netlink.Route{Dst: mustIPNet(t, p.String()), Table: 123, LinkIndex: link.Attrs().Index, Protocol: dnsRouteProtocol}
		if err := netlink.RouteAdd(&route); err != nil {
			t.Fatal(err)
		}
		defer netlink.RouteDel(&route)
		wait("external route addition", func() bool { return b.CoversAddress(p.Addr()) })
		gen := a.routingGeneration()
		if err := netlink.RouteDel(&route); err != nil {
			t.Fatal(err)
		}
		wait("external route deletion and cache invalidation", func() bool { return !b.CoversAddress(p.Addr()) && a.routingGeneration() != gen })
	})
}
