package main

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestPolicyConfigValidation(t *testing.T) {
	valid := `{"routes":[{"destination":"0.0.0.0/0","table":100,"device":"wg0","gateway":"192.0.2.1"}],"rules":[{"family":4,"priority":1000,"table":101},{"family":4,"priority":1100,"table":100,"mark":768}]}`
	cfg, err := decodePolicyConfig(strings.NewReader(valid))
	if err != nil { t.Fatal(err) }
	r, _ := cfg.Rules[1].netlinkRule()
	if r.Mark != 768 || r.Mask == nil || *r.Mask != ^uint32(0) { t.Fatalf("unexpected mark: %+v", r) }
	for _, input := range []string{
		`{"rules":[{"family":4,"priority":0,"table":100}]}`,
		`{"rules":[{"family":4,"priority":1000,"table":100,"source":"2001:db8::/32"}]}`,
		`{"rules":[{"family":4,"priority":1000,"table":100},{"family":4,"priority":1000,"table":101}]}`,
		`{"routes":[{"destination":"0.0.0.0/0","table":100,"device":"wg0","gateway":"2001:db8::1"}]}`,
		`{"routes":[{"destination":"0.0.0.0/0","table":255,"device":"wg0"}]}`,
		`{"rules":[{"family":4,"priority":1000,"table":100,"mask":255}]}`,
		`{"unknown":true}`, `{} {}`,
	} {
		if _, err := decodePolicyConfig(strings.NewReader(input)); err == nil { t.Errorf("accepted invalid config %s", input) }
	}
}

func TestPolicyRestoreAndIdempotence(t *testing.T) {
	cfg := policyConfig{
		Routes: []policyStaticRoute{
			{Destination:"0.0.0.0/0", Table:100, Device:"wg0", Gateway:"192.0.2.1"},
			{Destination:"192.0.2.0/24", Table:100, Device:"wg0", Source:"192.0.2.2"},
			{Destination:"::/0", Table:254, Device:"wg0", Gateway:"2001:db8::1", Source:"2001:db8::2"},
		},
		Rules: []policyRule{{Family:4, Priority:1000, Table:101},{Family:6, Priority:1000, Table:100}},
	}
	var routes []netlink.Route
	var rules []netlink.Rule
	var order []string
	ops := policyOps{
		linkIndex: func(string)(int,error){return 9,nil},
		routes:func(family,table int)([]netlink.Route,error){
			var out []netlink.Route
			for _, r := range routes { if r.Family==family && r.Table==table { out=append(out,r) } }
			return out,nil
		},
		addRoute:func(r *netlink.Route)error{order=append(order,r.Dst.String());routes=append(routes,*r);return nil},
		replaceRoute:func(r *netlink.Route)error{t.Fatal("unexpected replacement");return nil},
		rules:func(family int)([]netlink.Rule,error){
			var out []netlink.Rule
			for _, r := range rules {if r.Family==family {out=append(out,r)}}
			return out,nil
		},
		addRule:func(r *netlink.Rule)error{rules=append(rules,*r);return nil},
	}
	m := newPolicyManager(cfg,ops)
	if err:=m.reconcileOnce();err!=nil{t.Fatal(err)}
	if len(routes)!=3 || len(rules)!=2 || order[0]!="192.0.2.0/24" {t.Fatalf("routes=%v rules=%v order=%v",routes,rules,order)}
	if err:=m.reconcileOnce();err!=nil{t.Fatal(err)}
	if len(routes)!=3 || len(rules)!=2 {t.Fatal("duplicates")}
	// Simulate kernel's nil destination for default and external deletion.
	routes[1].Dst=nil
	routes=routes[:2]
	rules=rules[:1]
	if err:=m.reconcileOnce();err!=nil{t.Fatal(err)}
	if len(routes)!=3 || len(rules)!=2 {t.Fatal("missing route or rule not restored")}
	stats:=m.metricsSnapshot()
	if stats.routesActive!=3 || stats.rulesActive!=2 || stats.routesRestored!=1 || stats.rulesRestored!=1 || stats.errors!=0 {t.Fatalf("incorrect recovery metrics: %+v",stats)}
	if routes[2].Priority!=1024 || !routes[2].Src.Equal(net.ParseIP("2001:db8::2")) {t.Fatal("IPv6 attributes lost")}
}

func TestPolicyPendingAndForeignConflict(t *testing.T) {
	spec:=policyStaticRoute{Destination:"192.0.2.0/24", Table:100, Device:"wg0"}
	cfg:=policyConfig{Routes:[]policyStaticRoute{spec},Rules:[]policyRule{{Family:4,Priority:1000,Table:100}}}
	available:=false
	var routes []netlink.Route
	var rules []netlink.Rule
	ops:=policyOps{
		linkIndex:func(string)(int,error){if !available{return 0,errors.New("missing link")};return 5,nil},
		routes:func(int,int)([]netlink.Route,error){return routes,nil},
		addRoute:func(r *netlink.Route)error{routes=append(routes,*r);return nil},
		replaceRoute:func(*netlink.Route)error{t.Fatal("must not overwrite foreign route");return nil},
		rules:func(int)([]netlink.Rule,error){return rules,nil},
		addRule:func(r *netlink.Rule)error{rules=append(rules,*r);return nil},
	}
	m:=newPolicyManager(cfg,ops)
	if err:=m.reconcileOnce();err==nil{t.Fatal("missing interface must report pending")}
	if stats:=m.metricsSnapshot();stats.routesActive!=0 || stats.rulesActive!=1 || stats.errors!=1 {t.Fatalf("incorrect pending metrics: %+v",stats)}
	available=true
	if err:=m.reconcileOnce();err!=nil{t.Fatal(err)}
	routes[0].Protocol=unix.RTPROT_KERNEL
	routes[0].LinkIndex=99
	rules[0].Table=101
	if err:=m.reconcileOnce();err==nil{t.Fatal("foreign conflicts must be reported")}
	if len(routes)!=1 || len(rules)!=1 {t.Fatal("foreign state changed")}
}

func TestPolicyAdoptsMatchingLegacyRoute(t *testing.T) {
	spec:=policyStaticRoute{Destination:"192.0.2.0/24",Table:100,Device:"wg0"}
	r,_:=spec.netlinkRoute()
	r.LinkIndex=5
	r.Protocol=unix.RTPROT_BOOT
	replaced:=0
	m:=newPolicyManager(policyConfig{},policyOps{
		linkIndex:func(string)(int,error){return 5,nil},
		routes:func(int,int)([]netlink.Route,error){return []netlink.Route{r},nil},
		addRoute:func(*netlink.Route)error{t.Fatal("duplicate route");return nil},
		replaceRoute:func(want *netlink.Route)error{replaced++;if want.Protocol!=policyRouteProtocol{t.Fatal("missing ownership tag")};return nil},
	})
	if changed,err:=m.ensureRoute(spec);err!=nil || !changed || replaced!=1{t.Fatalf("changed=%v replaced=%d err=%v",changed,replaced,err)}
}

func TestPolicyBGPOptInAndKernelReadiness(t *testing.T) {
	cfg, err := decodePolicyConfig(strings.NewReader(`{
		"routes":[
			{"destination":"192.0.2.0/24","table":100,"device":"wg0","announce_bgp":true},
			{"destination":"198.51.100.0/24","table":100,"device":"wg0"},
			{"destination":"0.0.0.0/0","table":100,"device":"wg0","announce_bgp":false},
			{"destination":"2001:db8::/32","table":254,"device":"wg1","announce_bgp":true}
		]
	}`))
	if err != nil { t.Fatal(err) }
	available := false
	var routes []netlink.Route
	m := newPolicyManager(cfg, policyOps{
		linkIndex: func(name string)(int,error) {
			if name=="wg1" && !available { return 0,errors.New("missing link") }
			return 5,nil
		},
		routes: func(family,table int)([]netlink.Route,error) {
			var out []netlink.Route
			for _,r:=range routes { if r.Family==family && r.Table==table { out=append(out,r) } }
			return out,nil
		},
		addRoute:func(r *netlink.Route)error{routes=append(routes,*r);return nil},
		replaceRoute:func(*netlink.Route)error{t.Fatal("unexpected replacement");return nil},
	})
	if err:=m.reconcileOnce();err==nil{t.Fatal("expected missing link")}
	if got:=m.bgpRoutes();len(got)!=1 || got[0].Prefix.String()!="192.0.2.0/24"{t.Fatalf("unexpected BGP routes: %v",got)}
	available=true
	if err:=m.reconcileOnce();err!=nil{t.Fatal(err)}
	if got:=m.bgpRoutes();len(got)!=2{t.Fatalf("unexpected BGP routes: %v",got)}
	available=false
	if err:=m.reconcileOnce();err==nil{t.Fatal("expected missing link")}
	if got:=m.bgpRoutes();len(got)!=1 || got[0].Prefix.String()!="192.0.2.0/24"{t.Fatalf("unavailable prefix still desired: %v",got)}
}
