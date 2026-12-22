package main

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
)

func TestIPSetHonorsRouteAddressFamilies(t *testing.T) {
	const domain = "example.test"
	v4 := net.ParseIP("192.0.2.10")
	v6 := net.ParseIP("2001:db8::10")
	answers := []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: domain + ".", Rrtype: dns.TypeA, Ttl: 60}, A: v4},
		&dns.AAAA{Hdr: dns.RR_Header{Name: domain + ".", Rrtype: dns.TypeAAAA, Ttl: 60}, AAAA: v6},
		// An IPv4-mapped AAAA record must not bypass the IPv4 flag.
		&dns.AAAA{Hdr: dns.RR_Header{Name: domain + ".", Rrtype: dns.TypeAAAA, Ttl: 60}, AAAA: net.ParseIP("::ffff:192.0.2.11")},
	}
	for _, tc := range []struct {
		name       string
		ipv4, ipv6 bool
	}{
		{"both", true, true},
		{"ipv4_only", true, false},
		{"ipv6_only", false, true},
		{"neither", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, target := range []string{"", "alternate"} {
				base := target
				if base == "" {
					base = "zapret"
				}
				cfg := &Config{
					DefaultIPSet:   "zapret",
					RouteIPv4:      tc.ipv4,
					RouteIPv6:      tc.ipv6,
					SpecialDomains: map[string]struct{}{domain: {}},
					DomainPolicies: map[string]DomainPolicy{domain: {Type: domainIPSet, Target: target}},
				}
				manager := NewIPSetManager()
				manager.ready[base] = true
				manager.ready[base+"6"] = true
				var added []string
				manager.add = func(name string, entry *netlink.IPSetEntry) error {
					added = append(added, name+"="+entry.IP.String())
					return nil
				}
				app := &App{cfg: cfg, ipsetMgr: manager}
				for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT} {
					added = nil
					if err := app.applyIPSetAnswer(domain, qtype, answers, cfg); err != nil {
						t.Fatal(err)
					}
					want := ""
					if qtype == dns.TypeA && tc.ipv4 {
						want = base + "=" + v4.String()
					} else if qtype == dns.TypeAAAA && tc.ipv6 {
						want = base + "6=" + v6.String()
					}
					if want == "" {
						if len(added) != 0 {
							t.Fatalf("qtype=%d target=%q: unexpected additions %v", qtype, target, added)
						}
					} else if len(added) != 1 || added[0] != want {
						t.Fatalf("qtype=%d target=%q: got %v, want only %s", qtype, target, added, want)
					}
				}
			}
		})
	}
}

func TestDisabledIPSetFamilyStillReturnsDNSAnswer(t *testing.T) {
	const domain = "example.test"
	ip := net.ParseIP("2001:db8::10")
	req := new(dns.Msg)
	req.SetQuestion(domain+".", dns.TypeAAAA)

	for _, source := range []string{"local", "cache"} {
		t.Run(source, func(t *testing.T) {
			cfg := &Config{
				DefaultIPSet:   "zapret",
				RouteIPv4:      true,
				RouteIPv6:      false,
				SpecialDomains: map[string]struct{}{domain: {}},
				DomainPolicies: map[string]DomainPolicy{domain: {Type: domainIPSet}},
			}
			// Deliberately omit the IPSet manager. The disabled family must
			// not require netfilter or turn a valid DNS response into SERVFAIL.
			app := &App{cfg: cfg}
			if source == "local" {
				cfg.LocalAAAA = map[string][]LocalRecord{domain: {{IP: ip, TTL: 60}}}
			} else {
				key, err := dnsCacheKey(forwardPolicyForName(domain, cfg), req)
				if err != nil {
					t.Fatal(err)
				}
				reply := new(dns.Msg)
				reply.SetReply(req)
				reply.Answer = []dns.RR{
					&dns.AAAA{Hdr: dns.RR_Header{Name: domain + ".", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: ip},
				}
				now := time.Now()
				app.cache = map[string]cacheEntry{key: {msg: reply, storedAt: now, expiration: now.Add(time.Minute)}}
			}
			writer := &captureDNSResponseWriter{}
			app.handleDNS(writer, req)
			if writer.msg == nil || writer.msg.Rcode != dns.RcodeSuccess || len(writer.msg.Answer) != 1 {
				t.Fatalf("unexpected DNS response: %v", writer.msg)
			}
			answer, ok := writer.msg.Answer[0].(*dns.AAAA)
			if !ok || !answer.AAAA.Equal(ip) {
				t.Fatalf("unexpected DNS answer: %v", writer.msg.Answer)
			}
			if app.servfailCount != 0 {
				t.Fatalf("unexpected SERVFAIL count: %d", app.servfailCount)
			}
		})
	}
}
