package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestStage2RouteNotifications(t *testing.T) {
	cfg := &Config{RouteTable: 101, RouteMode: RouteModeKernel, RouteIPv4: true, DomainPolicies: map[string]DomainPolicy{"alt.test": {Type: domainRoute, Target: "102"}}}
	a := &App{cfg: cfg, routeEvents: newRouteEvents(time.Minute)}
	b := NewKernelRouteBackendForConfig(a, cfg)
	routes := map[int][]netlink.Route{}
	calls := map[int]int{}
	ops := kernelRouteOperations{
		listRoutes: func(table int) ([]netlink.Route, error) { calls[table]++; return routes[table], nil },
		replaceRoute: func(cfg *Config, p netip.Prefix) error {
			routes[cfg.RouteTable] = append(routes[cfg.RouteTable], netlink.Route{Dst: mustIPNet(t, p.String()), Table: cfg.RouteTable, Protocol: dnsRouteProtocol})
			return nil
		},
	}
	b.ops = ops
	for _, child := range b.extra {
		child.ops = ops
	}
	rm := &RouteManager{app: a, backends: []RouteBackend{b}}
	a.routeMgr = rm
	a.routeEvents.setHealthy(true)
	a.applyRouteEvents()
	baseline := calls[101]
	p := netip.MustParsePrefix("192.0.2.1/32")
	intent := RouteIntent{IP: p.Addr(), Prefix: p, Table: 101}
	if result, err := b.Ensure(context.Background(), intent); err != nil || !result.Changed {
		t.Fatalf("ensure=%+v %v", result, err)
	}
	if calls[101] != baseline {
		t.Fatal("unnecessary precheck dump")
	}
	// Record the actual addition for deletion tracking, as the normal DNS path does.
	rm.observedRoutes = routeIntentMap(b.ManagedRouteIntents())
	a.routeEvents.record(netlink.RouteUpdate{Type: unix.RTM_NEWROUTE, Route: routes[101][0]})
	a.applyRouteEvents()
	if calls[101] != baseline {
		t.Fatal("already indexed own notification caused a dump")
	}
	gen := a.routingGeneration()
	old := routes[101][0]
	routes[101] = nil
	a.routeEvents.record(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: old})
	beforeOther := calls[102]
	a.applyRouteEvents()
	if calls[101] != baseline+1 || calls[102] != beforeOther || b.CoversAddress(p.Addr()) || a.routingGeneration() == gen {
		t.Fatalf("deletion not reconciled selectively: calls=%v gen=%d", calls, a.routingGeneration())
	}
	a.routeEvents.setHealthy(false)
	if _, err := b.Ensure(context.Background(), intent); err != nil {
		t.Fatal(err)
	}
	if calls[101] != baseline+2 {
		t.Fatal("missing fallback live precheck")
	}
}

func TestStage2IPSetBatchAndDelta(t *testing.T) {
	m, sets := fakeIPSets(t)
	m.batch = func(name string, entries []*netlink.IPSetEntry, add bool) error {
		for _, e := range entries {
			var err error
			if add {
				err = m.add(name, e)
			} else {
				err = m.del(name, e)
			}
			if err != nil {
				return err
			}
		}
		return nil
	}
	cfg := &Config{DefaultIPSet: "test", RouteIPv4: true, RouteIPv6: true}
	if err := m.reconcileConfig(cfg, true); err != nil {
		t.Fatal(err)
	}
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.0.2.128/25"), netip.MustParsePrefix("192.0.2.5/32")}
	var addresses []netip.Addr
	for _, p := range prefixes {
		addresses = append(addresses, p.Addr())
	}
	if err := m.AddAddresses("test", addresses, prefixes); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadUint64(&m.batchSuccesses) == 0 {
		t.Fatal("answer did not batch")
	}
	cut := netip.MustParsePrefix("192.0.2.0/26")
	if err := m.syncRoutes(func() []netip.Prefix { return []netip.Prefix{cut} }); err != nil {
		t.Fatal(err)
	}
	got := netSetPrefixes(t, sets, "test")
	if len(got) != 2 || !got[netip.MustParsePrefix("192.0.2.64/26")] || !got[prefixes[1]] {
		t.Fatalf("wrong split: %v", got)
	}
	if err := m.RemovePrefix("test", prefixes[0]); err != nil {
		t.Fatal(err)
	}
	got = netSetPrefixes(t, sets, "test")
	if len(got) != 1 || !got[prefixes[1]] {
		t.Fatalf("lost shared fragment: %v", got)
	}
	if err := m.syncRoutes(func() []netip.Prefix { return nil }); err != nil {
		t.Fatal(err)
	}
	got = netSetPrefixes(t, sets, "test")
	if len(got) != 2 || !got[prefixes[1]] || !got[prefixes[2]] {
		t.Fatalf("incorrect restored fragments: %v", got)
	}
	// A failed bulk operation is replayed per member; it may already
	// have applied some entries before reporting an error.
	m.batch = func(name string, entries []*netlink.IPSetEntry, add bool) error {
		if add {
			_ = m.add(name, entries[0])
		}
		return fmt.Errorf("simulated partial batch failure")
	}
	p1, p2 := netip.MustParsePrefix("198.51.100.1/32"), netip.MustParsePrefix("198.51.100.2/32")
	if err := m.AddAddresses("test", []netip.Addr{p1.Addr(), p2.Addr()}, []netip.Prefix{p1, p2}); err != nil {
		t.Fatal(err)
	}
	got = netSetPrefixes(t, sets, "test")
	if !got[p1] || !got[p2] || atomic.LoadUint64(&m.batchFailures) == 0 {
		t.Fatal("partial failure was not replayed")
	}
}

func TestStage2PrefixSubtractionMatchesReference(t *testing.T) {
	for _, have := range []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/120")} {
		var cuts []netip.Prefix
		for i := 0; i < 256; i += 3 {
			var addr netip.Addr
			if have.Addr().Is4() {
				a := have.Addr().As4()
				a[3] = byte(i)
				addr = netip.AddrFrom4(a)
			} else {
				a := have.Addr().As16()
				a[15] = byte(i)
				addr = netip.AddrFrom16(a)
			}
			cuts = append(cuts, netip.PrefixFrom(addr, addr.BitLen()))
		}
		cuts = append(cuts, netip.PrefixFrom(have.Addr(), have.Bits()+1))
		old := []netip.Prefix{have}
		for _, cut := range cuts {
			var next []netip.Prefix
			for _, p := range old {
				next = append(next, subtractPrefix(p, cut)...)
			}
			old = next
		}
		index := newOverlapIndex(cuts)
		got := subtractSortedPrefixes(have, index.ordered, nil)
		want := indexPrefixes(old)
		if len(got) != len(want) {
			t.Fatalf("fragment count got=%d want=%d", len(got), len(want))
		}
		for _, p := range got {
			if _, ok := want[p]; !ok {
				t.Fatalf("unexpected %s", p)
			}
		}
	}
}

func TestStage2DNSOverloadIsolation(t *testing.T) {
	cfg := &Config{RouteIPv4: true, DefaultIPSet: "test",
		LocalA:         map[string][]LocalRecord{"ordinary.test": {{IP: net.IPv4(192, 0, 2, 1), TTL: 60}}, "special.test": {{IP: net.IPv4(192, 0, 2, 2), TTL: 60}}},
		SpecialDomains: map[string]struct{}{"special.test": {}},
		DomainPolicies: map[string]DomainPolicy{"special.test": {Type: domainIPSet}},
	}
	a := &App{cfg: cfg, forwardGate: newAdmissionGate(1), routingGate: newAdmissionGate(1), dnsMaxInflight: 8}
	if !a.forwardGate.acquire() || !a.routingGate.acquire() {
		t.Fatal("failed to acquire test slot")
	}
	query := func(name string) int {
		req := new(dns.Msg)
		req.SetQuestion(name+".", dns.TypeA)
		w := new(captureDNSResponseWriter)
		a.handleDNS(w, req)
		return w.msg.Rcode
	}
	if got := query("ordinary.test"); got != dns.RcodeSuccess {
		t.Fatal("local DNS blocked under slow-path overload")
	}
	if got := query("uncached.test"); got != dns.RcodeServerFailure || a.forwardOverloads != 1 {
		t.Fatal("forward admission not enforced")
	}
	if got := query("special.test"); got != dns.RcodeServerFailure || a.routingOverloads != 1 {
		t.Fatal("routing admission not enforced")
	}
	a.dnsInflight.Store(8)
	if got := query("ordinary.test"); got != dns.RcodeServerFailure || a.dnsOverloads != 1 {
		t.Fatal("global DNS admission not enforced")
	}
}

func stage2UDPServer(t *testing.T, handler dns.HandlerFunc) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	server := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { close(ready) }}
	go server.ActivateAndServe()
	<-ready
	return pc.LocalAddr().String(), func() { _ = server.Shutdown() }
}
func TestStage2HedgingSamePriorityOnly(t *testing.T) {
	var slowCount, fastCount atomic.Int64
	slow, closeSlow := stage2UDPServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		slowCount.Add(1)
		time.Sleep(100 * time.Millisecond)
		r := new(dns.Msg)
		r.SetReply(req)
		_ = w.WriteMsg(r)
	})
	defer closeSlow()
	fast, closeFast := stage2UDPServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		fastCount.Add(1)
		r := new(dns.Msg)
		r.SetReply(req)
		_ = w.WriteMsg(r)
	})
	defer closeFast()
	cfg := &Config{Upstreams: []string{slow, fast}, UpstreamProto: map[string]string{slow: "udp", fast: "udp"}}
	a := &App{cfg: cfg, upstreamHedgeDelay: 10 * time.Millisecond, hedgeSlots: makeSlots(1)}
	a.syncUpstreamCircuits(cfg)
	req := new(dns.Msg)
	req.SetQuestion("unseen.test.", dns.TypeA)
	slowTarget, fastTarget := upstreamTarget{Addr: slow, Proto: "udp", Priority: 1}, upstreamTarget{Addr: fast, Proto: "udp", Priority: 1}
	if !acquireSlot(a.hedgeSlots) {
		t.Fatal("no slot")
	}
	outcomes, consumed := a.raceUpstreams(context.Background(), req, slowTarget, fastTarget)
	if consumed != 2 || len(outcomes) == 0 || !outcomes[len(outcomes)-1].useful || a.hedgeWins.Load() != 1 || fastCount.Load() != 1 {
		t.Fatalf("equal-priority hedge failed: %+v", outcomes)
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(a.hedgeSlots) > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(a.hedgeSlots) != 0 {
		t.Fatal("hedge slot leaked")
	}
	fastTarget.Priority = 2
	if _, err := a.forwardDNSWithPolicyContext(context.Background(), req, buildForwardPolicy("test", "", []upstreamTarget{fastTarget, slowTarget})); err != nil {
		t.Fatal(err)
	}
	if fastCount.Load() != 1 || slowCount.Load() != 2 {
		t.Fatal("hedge violated upstream priority")
	}
}

func BenchmarkStage2KernelNewRoutes(b *testing.B) {
	for _, watched := range []bool{false, true} {
		name := "poll_precheck"
		if watched {
			name = "event_snapshot"
		}
		b.Run(name, func(b *testing.B) {
			cfg := &Config{RouteMode: RouteModeKernel, RouteTable: 101}
			a := &App{cfg: cfg}
			backend := NewKernelRouteBackend(a)
			routes := make([]netlink.Route, 100000)
			for i, p := range auditPrefixes(len(routes)) {
				routes[i] = netlink.Route{Dst: &net.IPNet{IP: net.IP(p.Addr().AsSlice()), Mask: net.CIDRMask(32, 32)}, Table: 101, Protocol: dnsRouteProtocol}
			}
			backend.ops = kernelRouteOperations{listRoutes: func(int) ([]netlink.Route, error) { return routes, nil }, replaceRoute: func(*Config, netip.Prefix) error { return nil }}
			if err := backend.Reload(context.Background()); err != nil {
				b.Fatal(err)
			}
			if watched {
				a.routeEvents = newRouteEvents(time.Minute)
				a.routeEvents.setHealthy(true)
				a.routeEvents.take()
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				addr := netip.AddrFrom4([4]byte{198, byte(i >> 16), byte(i >> 8), byte(i)})
				if _, err := backend.Ensure(context.Background(), RouteIntent{IP: addr, Prefix: netip.PrefixFrom(addr, 32)}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
