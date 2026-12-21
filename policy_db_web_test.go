package main

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func newPolicyTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db,err:=sql.Open("sqlite",sqliteDSN(filepath.Join(t.TempDir(),"policy.db")))
	if err!=nil{t.Fatal(err)}
	t.Cleanup(func(){db.Close()})
	if err:=initDB(db);err!=nil{t.Fatal(err)}
	return db
}

func TestPolicySQLiteTransactions(t *testing.T){
	ctx:=context.Background()
	db:=newPolicyTestDB(t)
	r:=policyEntry{Kind:"route",Enabled:true,Route:policyStaticRoute{Destination:"192.0.2.0/24",Table:100,Device:"wg0"}}
	if err:=savePolicyEntry(ctx,db,r,false);err!=nil{t.Fatal(err)}
	if err:=savePolicyEntry(ctx,db,r,false);err==nil{t.Fatal("duplicate accepted")}
	entries,err:=readPolicyEntries(ctx,db)
	if err!=nil||len(entries)!=1{t.Fatalf("entries=%v err=%v",entries,err)}
	r.ID=entries[0].ID
	r.Route.AnnounceBGP=true
	if err:=savePolicyEntry(ctx,db,r,false);err!=nil{t.Fatal(err)}
	entries,err=readPolicyEntries(ctx,db)
	if err!=nil||len(entries)!=2||!entries[0].Route.AnnounceBGP||!entries[1].Retired{t.Fatalf("edit not persisted: %+v %v",entries,err)}
	cfg,err:=policyConfigFromEntries(entries)
	if err!=nil||len(cfg.Routes)!=1||!cfg.Routes[0].AnnounceBGP{t.Fatalf("bad active configuration: %+v %v",cfg,err)}
	// BGP-only edit must not delete the still-wanted kernel object.
	_,cleanup,err:=refreshPolicyDB(ctx,db,policyOps{})
	if err!=nil||cleanup!=nil{t.Fatalf("BGP-only cleanup touched kernel: %v %v",cleanup,err)}
	r.Enabled=false
	if err:=savePolicyEntry(ctx,db,r,false);err!=nil{t.Fatal(err)}
	entries,err=readPolicyEntries(ctx,db)
	if err!=nil||len(entries)!=2||entries[0].Enabled||!entries[1].Retired{t.Fatalf("disable journal: %v %v",entries,err)}
	cfg,err=policyConfigFromEntries(entries)
	if err!=nil||len(cfg.Routes)!=0{t.Fatal("disabled route still active")}
	r.Enabled=true
	if err:=savePolicyEntry(ctx,db,r,false);err!=nil{t.Fatal(err)}
	_,cleanup,err=refreshPolicyDB(ctx,db,policyOps{})
	if err!=nil||cleanup!=nil{t.Fatalf("re-enable touched kernel: %v %v",cleanup,err)}
	if err:=importPolicyEntries(ctx,db,policyConfig{
		Routes:[]policyStaticRoute{{Destination:"198.51.100.0/24",Table:100,Device:"wg0"},r.Route},
	});err==nil{t.Fatal("duplicate import accepted")}
	entries,err=readPolicyEntries(ctx,db)
	if err!=nil||len(entries)!=1{t.Fatalf("partial import committed: %v %v",entries,err)}
}

func TestPolicySQLiteOwnedCleanupAndRetry(t *testing.T){
	ctx:=context.Background()
	db:=newPolicyTestDB(t)
	route:=policyStaticRoute{Destination:"192.0.2.0/24",Table:100,Device:"wg0"}
	rule:=policyRule{Family:4,Priority:1000,Table:100}
	if err:=importPolicyEntries(ctx,db,policyConfig{Routes:[]policyStaticRoute{route},Rules:[]policyRule{rule}});err!=nil{t.Fatal(err)}
	entries,err:=readPolicyEntries(ctx,db)
	if err!=nil{t.Fatal(err)}
	for _,e:=range entries{
		if err:=savePolicyEntry(ctx,db,e,true);err!=nil{t.Fatal(err)}
	}
	owned,_:=route.netlinkRoute()
	owned.LinkIndex=5
	foreign:=owned
	foreign.Protocol=unix.RTPROT_BOOT
	ownedRule,_:=rule.netlinkRule()
	foreignRule:=*ownedRule
	foreignRule.Protocol=0
	var deleted []string
	fail:=true
	ops:=policyOps{
		linkIndex:func(string)(int,error){return 5,nil},
		routes:func(int,int)([]netlink.Route,error){return []netlink.Route{foreign,owned},nil},
		rules:func(int)([]netlink.Rule,error){return []netlink.Rule{foreignRule,*ownedRule},nil},
		deleteRoute:func(r *netlink.Route)error{
			if r.Protocol!=policyRouteProtocol{t.Fatal("foreign route deleted")}
			if fail{return errors.New("temporary")}
			deleted=append(deleted,"route");return nil
		},
		deleteRule:func(r *netlink.Rule)error{
			if r.Protocol!=uint8(policyRouteProtocol){t.Fatal("foreign rule deleted")}
			deleted=append(deleted,"rule");return nil
		},
	}
	_,cleanup,err:=refreshPolicyDB(ctx,db,ops)
	if err!=nil||cleanup==nil{t.Fatalf("cleanup=%v read=%v",cleanup,err)}
	entries,err=readPolicyEntries(ctx,db)
	if err!=nil||len(entries)!=1||entries[0].Kind!="route"||!entries[0].Retired{t.Fatalf("lost cleanup journal: %v %v",entries,err)}
	fail=false
	_,cleanup,err=refreshPolicyDB(ctx,db,ops)
	if err!=nil||cleanup!=nil{t.Fatalf("cleanup retry: %v %v",cleanup,err)}
	entries,err=readPolicyEntries(ctx,db)
	if err!=nil||len(entries)!=0||strings.Join(deleted,",")!="rule,route"{t.Fatalf("cleanup not finished: %v %v %v",entries,deleted,err)}
}

func policyRequest(path string,values url.Values)*http.Request{
	r:=httptest.NewRequest(http.MethodPost,path,strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type","application/x-www-form-urlencoded")
	return r
}

func TestPolicyWebCRUDAndValidation(t *testing.T){
	db:=newPolicyTestDB(t)
	a:=&App{db:db}
	values:=url.Values{"kind":{"route"},"id":{"0"},"destination":{"192.0.2.0/24"},"table":{"100"},"device":{"wg0"},"enabled":{"1"},"announce_bgp":{"1"}}
	w:=httptest.NewRecorder()
	a.handlePolicySave(w,policyRequest("/routing/save",values))
	if w.Code!=303||w.Header().Get("Location")!="/routing"{t.Fatalf("save: %d %s",w.Code,w.Body.String())}
	w=httptest.NewRecorder()
	a.handlePolicyPage(w,httptest.NewRequest("GET","/routing",nil))
	for _,part:=range []string{"Static routes","IP rules","Announce BGP","192.0.2.0/24","pending","Import JSON configuration"}{
		if w.Code!=200||!strings.Contains(w.Body.String(),part){t.Fatalf("missing %q, status %d: %s",part,w.Code,w.Body.String())}
	}
	entries,err:=readPolicyEntries(context.Background(),db)
	if err!=nil||len(entries)!=1||!entries[0].Route.AnnounceBGP{t.Fatalf("bad row: %v %v",entries,err)}
	values.Set("id","1")
	values.Del("announce_bgp")
	w=httptest.NewRecorder()
	a.handlePolicySave(w,policyRequest("/routing/save",values))
	if w.Code!=303{t.Fatalf("edit: %d %s",w.Code,w.Body.String())}
	values.Set("destination","not a CIDR")
	w=httptest.NewRecorder()
	a.handlePolicySave(w,policyRequest("/routing/save",values))
	if w.Code!=400{t.Fatalf("invalid edit accepted: %d",w.Code)}
	r:=policyRequest("/routing/delete",url.Values{"id":{"1"}})
	r.Header.Set("Origin","https://foreign.example")
	w=httptest.NewRecorder()
	a.handlePolicyDelete(w,r)
	if w.Code!=403{t.Fatalf("cross origin delete: %d",w.Code)}
	w=httptest.NewRecorder()
	a.handlePolicyDelete(w,policyRequest("/routing/delete",url.Values{"id":{"1"}}))
	if w.Code!=303{t.Fatalf("delete: %d %s",w.Code,w.Body.String())}
	a.policyFile="/etc/dns-route/policy.json"
	w=httptest.NewRecorder()
	a.handlePolicySave(w,policyRequest("/routing/save",values))
	if w.Code!=409{t.Fatalf("file mode write: %d",w.Code)}
}

func TestPolicyWebHexRule(t *testing.T){
	r:=policyRequest("/routing/save",url.Values{"kind":{"rule"},"family":{"4"},"table":{"101"},"priority":{"1000"},"mark":{"0x400"},"mask":{"0xffffffff"},"enabled":{"1"}})
	if err:=r.ParseForm();err!=nil{t.Fatal(err)}
	e,err:=parsePolicyForm(r)
	if err!=nil||e.Rule.Mark==nil||*e.Rule.Mark!=1024||e.Rule.Mask==nil||*e.Rule.Mask!=^uint32(0){t.Fatalf("parse hex: %+v %v",e,err)}
}

func TestPolicyNetNSSQLite(t *testing.T){
	if os.Getenv("DNS_ROUTE_POLICY_NETNS_TEST")!="1"{t.Skip("requires isolated network namespace")}
	self,err:=os.Readlink("/proc/self/ns/net")
	if err!=nil{t.Fatal(err)}
	init,err:=os.Readlink("/proc/1/ns/net")
	if err!=nil||self==init{t.Fatal("refusing to alter initial network namespace")}
	lo,err:=netlink.LinkByName("lo")
	if err!=nil{t.Fatal(err)}
	if err:=netlink.LinkSetUp(lo);err!=nil{t.Fatal(err)}
	db:=newPolicyTestDB(t)
	ctx:=context.Background()
	cfg:=policyConfig{
		Routes:[]policyStaticRoute{{Destination:"198.51.100.0/24",Table:102,Device:"lo",AnnounceBGP:true}},
		Rules:[]policyRule{{Family:4,Priority:1001,Table:102}},
	}
	if err:=importPolicyEntries(ctx,db,cfg);err!=nil{t.Fatal(err)}
	ops:=linuxPolicyOps()
	m:=newPolicyManager(policyConfig{},ops)
	m.refreshConfig=func()(policyConfig,error,error){return refreshPolicyDB(ctx,db,ops)}
	m.reconcile()
	if stats:=m.metricsSnapshot();stats.routesActive!=1||stats.rulesActive!=1||len(m.bgpRoutes())!=1{t.Fatalf("not installed: %+v",stats)}
	entries,err:=readPolicyEntries(ctx,db)
	if err!=nil{t.Fatal(err)}
	entries[0].Route.AnnounceBGP=false
	if err:=savePolicyEntry(ctx,db,entries[0],false);err!=nil{t.Fatal(err)}
	m.reconcile()
	if m.metricsSnapshot().routesActive!=1||len(m.bgpRoutes())!=0{t.Fatal("BGP flag not updated")}
	for _,e:=range entries{
		if err:=savePolicyEntry(ctx,db,e,true);err!=nil{t.Fatal(err)}
	}
	m.reconcile()
	routes,err:=ops.routes(netlink.FAMILY_V4,102)
	if err!=nil||len(routes)!=0{t.Fatalf("route not deleted: %v %v",routes,err)}
	rules,err:=ops.rules(netlink.FAMILY_V4)
	if err!=nil{t.Fatal(err)}
	for _,r:=range rules{if r.Priority==1001{t.Fatal("rule not deleted")}}
	entries,err=readPolicyEntries(ctx,db)
	if err!=nil||len(entries)!=0{t.Fatalf("cleanup journal not empty: %v %v",entries,err)}
}

func TestPolicyReloadInSharedMenu(t *testing.T) {
	var out strings.Builder
	data := policyPageData{Title: "Routing", Path: "/routing"}
	if err := templates.ExecuteTemplate(&out, "routing.html.tmpl", data); err != nil {
		t.Fatal(err)
	}
	html := out.String()
	action := `action="/routing/reconcile"`
	headerEnd := strings.Index(html, "</header>")
	pos := strings.Index(html, action)
	if pos < 0 || headerEnd < 0 || pos > headerEnd || strings.Count(html, action) != 1 || !strings.Contains(html, ">Reload routing</button>") || strings.Contains(html, "Reconcile now") {
		t.Fatal("routing reload must appear exactly once in the shared header")
	}

	a := &App{policyMgr: newPolicyManager(policyConfig{}, policyOps{})}
	for _, tc := range []struct{ ret, want string }{
		{"/settings", "/settings"},
		{"/routing", "/routing"},
		{"/statistics", "/statistics"},
		{"https://example.com", "/routing"},
		{"", "/routing"},
	} {
		w := httptest.NewRecorder()
		a.handlePolicyReconcile(w, policyRequest("/routing/reconcile", url.Values{"return": {tc.ret}}))
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != tc.want {
			t.Fatalf("return %q: status=%d location=%q", tc.ret, w.Code, w.Header().Get("Location"))
		}
		select {
		case <-a.policyMgr.wake:
		default:
			t.Fatal("routing reload did not wake the policy manager")
		}
	}
}
