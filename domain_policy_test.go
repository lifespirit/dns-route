package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestDomainPolicyDefaultsAndOverrides(t *testing.T) {
	cfg := &Config{
		RouteTable: 101, DefaultIPSet: "zapret",
		SpecialDomains: map[string]struct{}{"example.com": {}, "video.example.com": {}, "*.custom.example": {}},
		DomainPolicies: map[string]DomainPolicy{
			"example.com": {Type: domainRoute},
			"video.example.com": {Type: domainIPSet},
			"*.custom.example": {Type: domainRoute, Target: "202"},
		},
	}
	p, ok := cfg.domainPolicy("www.example.com")
	if !ok || p.Type != domainRoute || p.table(cfg) != 101 { t.Fatalf("default route: %+v", p) }
	p, ok = cfg.domainPolicy("cdn.video.example.com")
	if !ok || p.Type != domainIPSet || p.ipset(cfg) != "zapret" { t.Fatalf("default ipset: %+v", p) }
	p, ok = cfg.domainPolicy("a.custom.example")
	if !ok || p.table(cfg) != 202 { t.Fatalf("override: %+v", p) }
	if _, ok := cfg.domainPolicy("custom.example"); ok { t.Fatal("wildcard matched apex") }
	p, err := parseDomainPolicy("route", "0")
	if err != nil || p.table(cfg) != 254 { t.Fatalf("explicit main table: %+v %v", p, err) }
	p, err = parseDomainPolicy("ipset", "alternate")
	if err != nil || p.ipset(cfg) != "alternate" { t.Fatalf("explicit ipset: %+v %v", p, err) }
}

func TestMigrateDomainPolicies(t *testing.T) {
	db := openDNSRecordTestDB(t)
	if _, err := db.Exec("INSERT INTO settings(key,value) VALUES('route_table','101')"); err != nil { t.Fatal(err) }
	if _, err := db.Exec("INSERT INTO special_domains(domain) VALUES('example.com')"); err != nil { t.Fatal(err) }
	if err := migrateDomainPolicies(db); err != nil { t.Fatal(err) }
	if err := migrateDomainPolicies(db); err != nil { t.Fatal(err) }
	var value, kind, target string
	if err := db.QueryRow("SELECT value FROM settings WHERE key='default_route_table'").Scan(&value); err != nil || value != "101" { t.Fatalf("default=%q error=%v", value, err) }
	if err := db.QueryRow("SELECT routing_type,routing_target FROM special_domains WHERE domain='example.com'").Scan(&kind,&target); err != nil || kind != "route" || target != "" { t.Fatalf("policy=%q %q error=%v", kind,target,err) }
	var old int
	if err := db.QueryRow("SELECT COUNT(*) FROM settings WHERE key='route_table'").Scan(&old); err != nil || old != 0 { t.Fatalf("old key count=%d error=%v", old,err) }
}

func TestDomainPoliciesCSVRoundTrip(t *testing.T) {
	db := openDNSRecordTestDB(t)
	csv := "example.com\nvideo.example.com,ipset,zapret\nother.example,route,202\n"
	parsed, err := parseSpecialDomainsCSV(strings.NewReader(csv))
	if err != nil { t.Fatal(err) }
	if err := importSpecialDomains(db, parsed); err != nil { t.Fatal(err) }
	var out bytes.Buffer
	if err := exportSpecialDomainsCSV(db, &out); err != nil { t.Fatal(err) }
	again, err := parseSpecialDomainsCSV(&out)
	if err != nil { t.Fatal(err) }
	if again.Policies["video.example.com"] != (DomainPolicy{Type: domainIPSet, Target:"zapret"}) ||
		again.Policies["other.example"] != (DomainPolicy{Type: domainRoute, Target:"202"}) { t.Fatalf("policies: %#v", again.Policies) }
}

func TestRouteTablesAreIndependent(t *testing.T) {
	cfg := &Config{RouteTable:101, DomainPolicies:map[string]DomainPolicy{"example.com": {Type:domainRoute,Target:"202"}}}
	app := &App{cfg:cfg}
	backend := NewKernelRouteBackendForConfig(app,cfg)
	installed := map[int][]netlink.Route{}
	ops := kernelRouteOperations{
		listRoutes:func(table int)([]netlink.Route,error){ return installed[table],nil },
		replaceRoute:func(cfg *Config,prefix netip.Prefix) error {
			table := effectiveRouteTable(cfg.RouteTable)
			installed[table] = append(installed[table], netlink.Route{Dst:mustIPNet(t,prefix.String()),Table:table, Protocol:dnsRouteProtocol})
			return nil
		},
	}
	backend.ops = ops
	backend.extra[202].ops = ops
	ip := netip.MustParseAddr("192.0.2.10")
	prefix := netip.PrefixFrom(ip,32)
	if _,err := backend.Ensure(context.Background(), RouteIntent{IP:ip,Prefix:prefix,Table:101}); err != nil { t.Fatal(err) }
	if backend.CoversAddressInTable(ip,202) { t.Fatal("route in table 101 must not cover table 202") }
	if _,err := backend.Ensure(context.Background(), RouteIntent{IP:ip,Prefix:prefix,Table:202}); err != nil { t.Fatal(err) }
	if len(installed[101]) != 1 || len(installed[202]) != 1 { t.Fatalf("installed=%v", installed) }
	if len(backend.SnapshotRoutes()) != 2 { t.Fatal("BGP snapshot must include both tables") }
	if routeTargetKey(ip.String(),101) == routeTargetKey(ip.String(),202) { t.Fatal("route cache keys collide") }
}

func TestIPSetRetryAndDNSAnswer(t *testing.T) {
	manager := NewIPSetManager()
	sets := map[string]*netlink.IPSetResult{}
	fail := true
	manager.list = func(name string)(*netlink.IPSetResult,error){
		set,ok := sets[name]; if !ok { return nil,fmt.Errorf("missing") }; return set,nil
	}
	manager.create = func(name,kind string, opts netlink.IpsetCreateOptions) error {
		if fail { return fmt.Errorf("netfilter not ready") }
		sets[name] = &netlink.IPSetResult{TypeName:kind,Family:opts.Family,Timeout:opts.Timeout}
		return nil
	}
	var addedName string
	var addedTTL *uint32
	manager.add = func(name string,entry *netlink.IPSetEntry)error { addedName=name; addedTTL=entry.Timeout; return nil }
	cfg := &Config{DefaultIPSet:"zapret",RouteIPv4:true,RouteIPv6:true,SpecialDomains:map[string]struct{}{"youtube.com":{}},DomainPolicies:map[string]DomainPolicy{"youtube.com":{Type:domainIPSet}}}
	manager.reconcile(cfg)
	if len(sets)!=0 { t.Fatal("created set while netfilter unavailable") }
	fail=false
	manager.reconcile(cfg)
	if sets["zapret"] == nil || sets["zapret"].Family != unix.AF_INET || sets["zapret6"] == nil || sets["zapret6"].Family != unix.AF_INET6 { t.Fatalf("sets=%#v",sets) }
	app:= &App{cfg:cfg,ipsetMgr:manager}
	answer:= []dns.RR{&dns.A{Hdr:dns.RR_Header{Name:"youtube.com.",Rrtype:dns.TypeA,Ttl:37},A:net.ParseIP("192.0.2.1")}}
	if err:= app.applyIPSetAnswer("youtube.com",dns.TypeA,answer,cfg); err!=nil { t.Fatal(err) }
	if addedName!="zapret" || addedTTL!=nil { t.Fatalf("add to %s timeout %v",addedName,addedTTL) }
	if ips:=app.routeIPsFromAnswers("youtube.com",dns.TypeA,answer,cfg); len(ips)!=0 { t.Fatalf("ipset domain unexpectedly routed: %v",ips) }
}

func TestPolicyRoutesExcludedFromMultipleDNSTables(t *testing.T) {
	cfg := &Config{RouteTable:101, DomainPolicies:map[string]DomainPolicy{
		"example.com": {Type:domainRoute,Target:"202"},
	}}
	app := &App{cfg:cfg}
	backend := NewKernelRouteBackendForConfig(app,cfg)
	// Both tables contain static policy routes. Additional table also
	// contains an unrelated foreign route that must not be sent to BGP.
	ops := kernelRouteOperations{
		listRoutes:func(table int)([]netlink.Route,error) {
			return []netlink.Route{
				{Dst:mustIPNet(t,"192.0.2.0/24"),Table:table,Protocol:policyRouteProtocol},
				{Dst:mustIPNet(t,"198.51.100.10/32"),Table:table,Protocol:dnsRouteProtocol},
				{Dst:mustIPNet(t,"203.0.113.0/24"),Table:table,Protocol:unix.RTPROT_STATIC},
			},nil
		},
		replaceRoute:func(*Config,netip.Prefix) error { return fmt.Errorf("EEXIST: foreign or policy route") },
	}
	backend.ops = ops
	backend.extra[202].ops = ops
	if err := backend.Reload(context.Background()); err != nil { t.Fatal(err) }
	static := netip.MustParseAddr("192.0.2.1")
	foreign := netip.MustParseAddr("203.0.113.1")
	if backend.CoversAddressInTable(static,101) || backend.CoversAddressInTable(static,202) { t.Fatal("policy route treated as DNS-owned") }
	if backend.CoversAddressInTable(foreign,202) { t.Fatal("foreign route treated as DNS-owned in extra table") }
	if !backend.CoversAddressInTable(foreign,101) { t.Fatal("default table legacy snapshot changed") }
	if len(backend.SnapshotRoutes())!=3 { t.Fatalf("BGP snapshot=%v",backend.SnapshotRoutes()) }
	// Exact collision must remain a failed DNS operation and never become
	// a successful dynamic BGP intent.
	intent := RouteIntent{IP:static,Prefix:netip.MustParsePrefix("192.0.2.0/24"),Table:202}
	result,err := backend.EnsureExact(context.Background(),intent)
	if err==nil||result.Ready { t.Fatalf("policy collision accepted: %+v %v",result,err) }
}

func TestDomainMigrationPreservesPolicyEntries(t *testing.T) {
	ctx := context.Background()
	db := newPolicyTestDB(t)
	route := policyEntry{Kind:"route",Enabled:true,Route:policyStaticRoute{Destination:"192.0.2.0/24",Table:100,Device:"wg0",AnnounceBGP:true}}
	if err:=savePolicyEntry(ctx,db,route,false);err!=nil { t.Fatal(err) }
	if _,err:=db.Exec("INSERT INTO settings(key,value) VALUES('route_table','101')");err!=nil {t.Fatal(err)}
	if err:=migrateDomainPolicies(db);err!=nil { t.Fatal(err) }
	if err:=initDB(db);err!=nil { t.Fatal(err) }
	entries,err:=readPolicyEntries(ctx,db)
	if err!=nil||len(entries)!=1||!entries[0].Route.AnnounceBGP { t.Fatalf("policy entries changed: %+v %v",entries,err) }
}
