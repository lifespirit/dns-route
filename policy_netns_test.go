package main

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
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
