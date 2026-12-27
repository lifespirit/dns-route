package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func auditPrefixes(n int) []netip.Prefix {
	p := make([]netip.Prefix, n)
	for i := range p {
		p[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
	}
	return p
}

var auditBool bool

func BenchmarkPerformanceRouteCoverage(b *testing.B) {
	addr := netip.MustParseAddr("203.0.113.1")
	for _, n := range []int{1000, 10000, 100000} {
		p := auditPrefixes(n)
		backend := &KernelRouteBackend{snapshot: p, snapshotIndex: indexPrefixes(p)}
		b.Run(fmt.Sprintf("%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				auditBool = backend.CoversAddress(addr)
			}
		})

	}
}
func BenchmarkPerformanceIPSetReconcile(b *testing.B) {
	for _, n := range []int{1000, 10000, 100000} {
		m := NewIPSetManager()
		cfg := &Config{DefaultIPSet: "test", RouteIPv4: true}
		set := &netlink.IPSetResult{TypeName: "hash:net", Family: unix.AF_INET}
		set6 := &netlink.IPSetResult{TypeName: "hash:net", Family: unix.AF_INET6}
		for _, p := range auditPrefixes(n) {
			set.Entries = append(set.Entries, netlink.IPSetEntry{IP: net.IP(p.Addr().AsSlice()), CIDR: 32})
		}
		m.list = func(name string) (*netlink.IPSetResult, error) {
			if name == "test" {
				return set, nil
			}
			return set6, nil
		}
		m.add = func(string, *netlink.IPSetEntry) error { return nil }
		m.del = func(string, *netlink.IPSetEntry) error { return nil }
		if err := m.reconcileConfig(cfg, true); err != nil {
			b.Fatal(err)
		}
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if err := m.reconcileConfig(cfg, true); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
func TestPerformanceOrdinaryDNSDoesNotWaitForRoutingWriter(t *testing.T) {
	a := &App{cfg: &Config{LocalA: map[string][]LocalRecord{"ordinary.test": {{IP: net.ParseIP("192.0.2.1"), TTL: 60}}}}}
	req := new(dns.Msg)
	req.SetQuestion("ordinary.test.", dns.TypeA)
	a.routeConfigMu.Lock()
	done := make(chan struct{})
	go func() { a.handleDNS(&captureDNSResponseWriter{}, req); close(done) }()
	defer a.routeConfigMu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ordinary DNS blocked by routing writer")
	}
}

type auditCymru struct {
	calls atomic.Int64
	delay time.Duration
}

func (r *auditCymru) Resolve(_ context.Context, a netip.Addr) (PrefixResolution, error) {
	r.calls.Add(1)
	time.Sleep(r.delay)
	return PrefixResolution{Prefix: netip.PrefixFrom(a, 24).Masked(), Source: PrefixSourceCymru}, nil
}
func TestPerformanceCymruIPSetMisses(t *testing.T) {
	m, _ := fakeIPSets(t)
	cfg := &Config{DefaultIPSet: "test", IPSetLookupCIDR: true, RouteIPv4: true, SpecialDomains: map[string]struct{}{"example.test": {}}, DomainPolicies: map[string]DomainPolicy{"example.test": {Type: domainIPSet}}}
	resolver := &auditCymru{delay: 25 * time.Millisecond}
	a := &App{cfg: cfg, ipsetMgr: m, routeMgr: &RouteManager{prefixResolver: resolver}}
	ans := []dns.RR{}
	for i := 1; i <= 4; i++ {
		ans = append(ans, &dns.A{A: net.IPv4(192, 0, 2, byte(i))})
	}
	start := time.Now()
	if err := a.applyIPSetAnswer("example.test", dns.TypeA, ans, cfg); err != nil {
		t.Fatal(err)
	}
	t.Logf("4 addresses in one /24: %d resolver calls, elapsed %s (mock delay 25ms each)", resolver.calls.Load(), time.Since(start))
	// Different IP, parallel clients all encounter a previously unseen address.
	ans = []dns.RR{&dns.A{A: net.IPv4(192, 0, 2, 99)}}
	start = time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := a.applyIPSetAnswer("example.test", dns.TypeA, ans, cfg); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	t.Logf("16 simultaneous requests for same previously unseen IP: %d additional resolver calls, elapsed %s", resolver.calls.Load()-4, time.Since(start))
	if resolver.calls.Load() != 5 {
		t.Fatalf("expected 5 total Cymru calls, got %d", resolver.calls.Load())
	}
}
func BenchmarkPerformanceCacheKey(b *testing.B) {
	cfg := &Config{Upstreams: []string{"1.1.1.1", "8.8.8.8"}, UpstreamProto: map[string]string{"1.1.1.1": "udp", "8.8.8.8": "udp"}}
	req := new(dns.Msg)
	req.SetQuestion("www.example.test.", dns.TypeA)
	cfg.compileForwardPolicies()
	policy := forwardPolicyForName("www.example.test", cfg)
	b.Run("policyAndKey", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, _ = dnsCacheKey(forwardPolicyForName("www.example.test", cfg), req)
		}
	})
	b.Run("keyOnly", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, _ = dnsCacheKey(policy, req)
		}
	})
}
func TestPerformanceConcurrentDNSCacheMisses(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int64
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		requests.Add(1)
		time.Sleep(50 * time.Millisecond)
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 1)}}
		_ = w.WriteMsg(resp)
	})}
	ready := make(chan struct{})
	server.NotifyStartedFunc = func() { close(ready) }
	go server.ActivateAndServe()
	<-ready
	defer server.Shutdown()
	endpoint := pc.LocalAddr().String()
	cfg := &Config{Upstreams: []string{endpoint}, UpstreamProto: map[string]string{endpoint: "udp"}}
	a := &App{cfg: cfg}
	a.syncUpstreamCircuits(cfg)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			req := new(dns.Msg)
			req.SetQuestion("unseen.test.", dns.TypeA)
			req.Id = uint16(i + 1)
			if i%2 == 0 {
				req.Question[0].Name = "UNSEEN.test."
			}
			w := &captureDNSResponseWriter{}
			a.handleDNS(w, req)
			if w.msg == nil || w.msg.Rcode != dns.RcodeSuccess || w.msg.Id != req.Id || w.msg.Question[0].Name != req.Question[0].Name {
				t.Error("unsuccessful response or wrong ID/question")
			}
		}()
	}
	close(start)
	wg.Wait()
	t.Logf("32 simultaneous identical cold cache misses: %d upstream requests", requests.Load())
	if requests.Load() != 1 {
		t.Fatalf("want 1 upstream request, got %d", requests.Load())
	}
}

func TestPerformanceHashNetOnly(t *testing.T) {
	m, sets := fakeIPSets(t)
	old := &netlink.IPSetResult{TypeName: "hash:ip", Family: unix.AF_INET, Entries: []netlink.IPSetEntry{{IP: net.IPv4(192, 0, 2, 4)}}}
	sets["test"] = old
	cfg := &Config{DefaultIPSet: "test", RouteIPv4: true, RouteIPv6: true}
	if err := m.reconcileConfig(cfg, true); err == nil {
		t.Fatal("accepted hash:ip")
	}
	if err := m.Add("test", net.IPv4(192, 0, 2, 8)); err == nil {
		t.Fatal("added to hash:ip")
	}
	if sets["test"] != old || len(old.Entries) != 1 {
		t.Fatal("modified incompatible set")
	}
	delete(sets, "test")
	if err := m.reconcileConfig(cfg, true); err != nil {
		t.Fatal(err)
	}
	v4, v6 := sets["test"], sets["test6"]
	if err := m.Add("test", net.IPv4(192, 0, 2, 8)); err != nil {
		t.Fatal(err)
	}
	if err := m.Add("test", net.ParseIP("2001:db8::8")); err != nil {
		t.Fatal(err)
	}
	if v4.TypeName != "hash:net" || v6.TypeName != "hash:net" || v4.Entries[0].CIDR != 32 || v6.Entries[0].CIDR != 128 {
		t.Fatal("incorrect set type or host prefix")
	}
	cfg.IPSetLookupCIDR = true
	if err := m.reconcileConfig(cfg, true); err != nil {
		t.Fatal(err)
	}
	if sets["test"] != v4 || sets["test6"] != v6 {
		t.Fatal("Cymru change replaced sets")
	}
}

func TestPerformanceNegativeCacheAndClientOptions(t *testing.T) {
	for _, rcode := range []int{dns.RcodeNameError, dns.RcodeSuccess} {
		msg := &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: rcode}, Ns: []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Rrtype: dns.TypeSOA, Ttl: 600}, Minttl: 60}}}
		if ttl, ok := cacheResponseTTL(msg); !ok || ttl != 60 {
			t.Fatalf("negative TTL=%d %v", ttl, ok)
		}
		msg.Ns = nil
		if _, ok := cacheResponseTTL(msg); ok {
			t.Fatal("negative response without SOA cached")
		}
	}
	req := new(dns.Msg)
	req.SetQuestion("example.test.", dns.TypeA)
	req.SetEdns0(1232, true)
	if !shareableDNSRequest(req) {
		t.Fatal("bare EDNS excluded")
	}
	req.IsEdns0().Option = append(req.IsEdns0().Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0)})
	if shareableDNSRequest(req) {
		t.Fatal("ECS request must not be shared")
	}
	c := newResponseCache(128)
	now := time.Now()
	for i := 0; i < 10000; i++ {
		c.put(fmt.Sprint(i), cacheEntry{msg: new(dns.Msg), storedAt: now, expiration: now.Add(time.Hour)})
	}
	if c.len() > 128 {
		t.Fatal("cache exceeded memory bound")
	}
}

func TestPerformanceTCPConnectionReuse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	server := &dns.Server{Listener: listener, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) { r := new(dns.Msg); r.SetReply(req); _ = w.WriteMsg(r) })}
	go server.ActivateAndServe()
	<-ready
	defer server.Shutdown()
	a := new(App)
	defer a.upstreamPool.close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for i := 0; i < 2; i++ {
		req := new(dns.Msg)
		req.SetQuestion("example.test.", dns.TypeA)
		if _, err := a.exchangeClassic(ctx, req, "tcp", listener.Addr().String()); err != nil {
			t.Fatal(err)
		}
	}
	if a.upstreamPool.opened.Load() != 1 || a.upstreamPool.reused.Load() != 1 {
		t.Fatal("TCP connection not reused")
	}
}
