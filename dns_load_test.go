package main

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Opt-in local end-to-end DNS load test. Every request is a real UDP packet
// to the daemon handler; the upstream is an isolated local DNS stub.
// Run: DNS_ROUTE_LOAD_TEST=1 go test -run '^TestDNSLoopbackLoad$' -v -count=1
func TestDNSLoopbackLoad(t *testing.T) {
	if os.Getenv("DNS_ROUTE_LOAD_TEST") != "1" {
		t.Skip("opt-in loopback DNS load test")
	}
	n, workers := 12000, 32
	if v, err := strconv.Atoi(os.Getenv("DNS_ROUTE_LOAD_QUERIES")); err == nil && v > 0 {
		n = v
	}
	if v, err := strconv.Atoi(os.Getenv("DNS_ROUTE_LOAD_WORKERS")); err == nil && v > 0 {
		workers = v
	}
	// Use only loopback, never send synthetic names to the user's resolver.
	startServer := func(handler dns.HandlerFunc) (string, func()) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ready := make(chan struct{})
		s := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(ready) }, Handler: handler}
		go s.ActivateAndServe()
		<-ready
		return pc.LocalAddr().String(), func() { _ = s.Shutdown() }
	}
	var upstreamCalls atomic.Uint64
	upstream, stopUpstream := startServer(func(w dns.ResponseWriter, req *dns.Msg) {
		upstreamCalls.Add(1)
		r := new(dns.Msg)
		r.SetReply(req)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IPv4(192, 0, 2, 1)}}
		_ = w.WriteMsg(r)
	})
	defer stopUpstream()
	cfg := &Config{Upstreams: []string{upstream}, UpstreamProto: map[string]string{upstream: "udp"}}
	// The same harness is usable for the original branch, before compilation
	// of immutable forwarding policies was introduced.
	if c, ok := any(cfg).(interface{ compileForwardPolicies() }); ok {
		c.compileForwardPolicies()
	}
	values := map[string]string{}
	if os.Getenv("DNS_ROUTE_LOAD_UNLIMITED") == "1" {
		values["dns_max_inflight"] = "0"
		values["dns_max_forward_inflight"] = "0"
		values["dns_max_routing_inflight"] = "0"
	}
	a := &App{cfg: cfg, performance: mustPerformanceRuntime(t, mustPerformance(t, values), nil),
		forwardGate: &admissionGate{}, routingGate: &admissionGate{}}
	a.syncUpstreamCircuits(cfg)
	endpoint, stopDNS := startServer(a.handleDNS)
	defer stopDNS()
	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	exchange := func(conn *dns.Conn, name string) error {
		req := new(dns.Msg)
		req.SetQuestion(name, dns.TypeA)
		resp, _, err := c.ExchangeWithConn(req, conn)
		if err != nil {
			return err
		}
		if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || resp.Id != req.Id {
			return fmt.Errorf("invalid answer: %v", resp)
		}
		return nil
	}
	prewarm, err := c.Dial(endpoint)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 256; i++ {
		if err := exchange(prewarm, fmt.Sprintf("warm-%d.test.", i)); err != nil {
			t.Fatal(err)
		}
	}
	_ = prewarm.Close()
	run := func(label string, name func(int) string, locking bool) {
		latencies := make([]time.Duration, n)
		var failures atomic.Uint64
		var wg sync.WaitGroup
		var ready sync.WaitGroup
		start := make(chan struct{})
		done := make(chan struct{})
		var lockWG sync.WaitGroup
		if locking {
			lockWG.Add(1)
			go func() {
				defer lockWG.Done()
				ticker := time.NewTicker(50 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-done:
						return
					case <-ticker.C:
						a.routeConfigMu.Lock()
						time.Sleep(20 * time.Millisecond)
						a.routeConfigMu.Unlock()
					}
				}
			}()
		}
		ready.Add(workers)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				conn, err := c.Dial(endpoint)
				ready.Done()
				if err != nil {
					failures.Add(1)
					return
				}
				defer conn.Close()
				<-start
				for i := w; i < n; i += workers {
					begin := time.Now()
					if err := exchange(conn, name(i)); err != nil {
						failures.Add(1)
					}
					latencies[i] = time.Since(begin)
				}
			}(w)
		}
		ready.Wait()
		var before, after syscall.Rusage
		_ = syscall.Getrusage(syscall.RUSAGE_SELF, &before)
		observed := upstreamCalls.Load()
		begin := time.Now()
		close(start)
		wg.Wait()
		elapsed := time.Since(begin)
		_ = syscall.Getrusage(syscall.RUSAGE_SELF, &after)
		close(done)
		lockWG.Wait()
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		quantile := func(p float64) time.Duration { return latencies[int(float64(n-1)*p)] }
		cpu := time.Duration(after.Utime.Nano() + after.Stime.Nano() - before.Utime.Nano() - before.Stime.Nano())
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		t.Logf("LOAD %s n=%d workers=%d qps=%.0f p50=%s p95=%s p99=%s p999=%s max=%s failures=%d upstream=%d cpu=%s heap=%dKiB rss_peak=%dKiB",
			label, n, workers, float64(n)/elapsed.Seconds(), quantile(.50), quantile(.95), quantile(.99), quantile(.999), latencies[len(latencies)-1], failures.Load(), upstreamCalls.Load()-observed, cpu, mem.HeapAlloc/1024, after.Maxrss)
		if failures.Load() != 0 {
			t.Errorf("%s: %d DNS failures", label, failures.Load())
		}
	}
	run("warm", func(i int) string { return fmt.Sprintf("warm-%d.test.", i%256) }, false)
	run("cold", func(i int) string { return fmt.Sprintf("cold-%d.test.", i) }, false)
	run("warm_with_routing_writer", func(i int) string { return fmt.Sprintf("warm-%d.test.", i%256) }, true)
}
