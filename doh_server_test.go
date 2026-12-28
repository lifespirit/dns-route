package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
)

func dohQuery(t *testing.T, name string, qtype uint16, id uint16) (*dns.Msg, []byte) {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	q.Id = id
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return q, raw
}

func dohRequest(method, endpoint string, wire []byte) *http.Request {
	if method == http.MethodGet {
		return httptest.NewRequest(method, endpoint+"?dns="+base64.RawURLEncoding.EncodeToString(wire), nil)
	}
	req := httptest.NewRequest(method, endpoint, bytes.NewReader(wire))
	req.Header.Set("Content-Type", dohMediaType)
	return req
}

func checkDoHResponse(t *testing.T, status int, headers http.Header, wire []byte, id uint16, rcode int) *dns.Msg {
	t.Helper()
	if status != http.StatusOK || headers.Get("Content-Type") != dohMediaType || headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected HTTP response: status=%d headers=%v body=%q", status, headers, wire)
	}
	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	if msg.Id != id || msg.Rcode != rcode || !msg.Response {
		t.Fatalf("unexpected DNS response: %v", msg)
	}
	return msg
}

func TestDoHGETPOSTLocalAndFullResponse(t *testing.T) {
	records := make([]LocalRecord, 160)
	for i := range records {
		records[i] = LocalRecord{IP: net.IPv4(192, 0, 2, byte(i+1)), TTL: 60}
	}
	a := &App{cfg: &Config{LocalA: map[string][]LocalRecord{"large.test": records}}}
	for i, method := range []string{http.MethodGet, http.MethodPost} {
		id := uint16(1234 + i)
		_, wire := dohQuery(t, "large.test", dns.TypeA, id)
		rec := httptest.NewRecorder()
		a.handleDoH(rec, dohRequest(method, dohPath, wire))
		got := checkDoHResponse(t, rec.Code, rec.Header(), rec.Body.Bytes(), id, dns.RcodeSuccess)
		if got.Truncated || len(got.Answer) != len(records) || rec.Body.Len() <= maxUDPResponseSize {
			t.Fatalf("DNS response was truncated: %d bytes, %d answers, TC=%t", rec.Body.Len(), len(got.Answer), got.Truncated)
		}
	}
	if a.totalQueries != 2 || a.localAnswers != 2 {
		t.Fatalf("shared counters not updated: total=%d local=%d", a.totalQueries, a.localAnswers)
	}
}

func TestDoHMalformedHTTPAndDNS(t *testing.T) {
	_, wire := dohQuery(t, "local.test", dns.TypeA, 10)
	encoded := base64.RawURLEncoding.EncodeToString(wire)
	response := append([]byte(nil), wire...)
	response[2] |= 0x80 // QR
	a := &App{}
	for _, tc := range []struct {
		name, method, uri, media string
		body                     []byte
		status                   int
		unknownLength            bool
	}{
		{name: "admin unavailable", method: "GET", uri: "/settings", status: 404},
		{name: "metrics unavailable", method: "GET", uri: "/metrics", status: 404},
		{name: "wrong method", method: "PUT", uri: dohPath, status: 405},
		{name: "missing dns", method: "GET", uri: dohPath, status: 400},
		{name: "duplicate dns", method: "GET", uri: dohPath + "?dns=" + encoded + "&dns=" + encoded, status: 400},
		{name: "bad base64", method: "GET", uri: dohPath + "?dns=***", status: 400},
		{name: "padded base64", method: "GET", uri: dohPath + "?dns=" + encoded + "=", status: 400},
		{name: "too large GET", method: "GET", uri: dohPath + "?dns=" + strings.Repeat("a", base64.RawURLEncoding.EncodedLen(dns.MaxMsgSize)+1), status: 414},
		{name: "missing media type", method: "POST", uri: dohPath, body: wire, status: 415},
		{name: "wrong media type", method: "POST", uri: dohPath, media: "application/dns-json", body: wire, status: 415},
		{name: "empty POST", method: "POST", uri: dohPath, media: dohMediaType, status: 400},
		{name: "malformed wire", method: "POST", uri: dohPath, media: dohMediaType, body: []byte{1, 2}, status: 400},
		{name: "DNS reply as request", method: "POST", uri: dohPath, media: dohMediaType, body: response, status: 400},
		{name: "oversized POST", method: "POST", uri: dohPath, media: dohMediaType, body: make([]byte, dns.MaxMsgSize+1), status: 413},
		{name: "oversized streaming POST", method: "POST", uri: dohPath, media: dohMediaType, body: make([]byte, dns.MaxMsgSize+1), status: 413, unknownLength: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.uri, bytes.NewReader(tc.body))
			if tc.unknownLength {
				req.ContentLength = -1
			}
			req.Header.Set("Content-Type", tc.media)
			rec := httptest.NewRecorder()
			a.handleDoH(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status=%d, want %d", rec.Code, tc.status)
			}
			if tc.status == 405 && rec.Header().Get("Allow") != "GET, POST" {
				t.Fatal("missing Allow header")
			}
		})
	}
	if a.totalQueries != 0 {
		t.Fatal("invalid HTTP requests entered DNS handler")
	}
}

func TestDoHDNSFailureUsesHTTP200(t *testing.T) {
	a := &App{cfg: &Config{}}
	for _, tc := range []struct {
		msg   *dns.Msg
		rcode int
	}{
		{msg: &dns.Msg{MsgHdr: dns.MsgHdr{Id: 7}}, rcode: dns.RcodeFormatError},
		{msg: &dns.Msg{MsgHdr: dns.MsgHdr{Id: 8, Opcode: dns.OpcodeUpdate}}, rcode: dns.RcodeNotImplemented},
	} {
		wire, err := tc.msg.Pack()
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		a.handleDoH(rec, dohRequest("POST", dohPath, wire))
		checkDoHResponse(t, rec.Code, rec.Header(), rec.Body.Bytes(), tc.msg.Id, tc.rcode)
	}
	// The same global admission limit also applies to DoH.
	a.dnsMaxInflight = 1
	a.dnsInflight.Store(1)
	q, wire := dohQuery(t, "overload.test", dns.TypeA, 9)
	rec := httptest.NewRecorder()
	a.handleDoH(rec, dohRequest("POST", dohPath, wire))
	checkDoHResponse(t, rec.Code, rec.Header(), rec.Body.Bytes(), q.Id, dns.RcodeServerFailure)
	if a.dnsOverloads != 1 {
		t.Fatal("DoH bypassed DNS admission")
	}
}

func TestDoHSharedForwardCacheAndSpecialIPSet(t *testing.T) {
	var upstreamCalls atomic.Int64
	upstream, closeUpstream := stage2UDPServer(t, func(w dns.ResponseWriter, req *dns.Msg) {
		upstreamCalls.Add(1)
		resp := new(dns.Msg)
		resp.SetReply(req)
		if strings.HasPrefix(req.Question[0].Name, "missing.") {
			resp.Rcode = dns.RcodeNameError
			_ = w.WriteMsg(resp)
			return
		}
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
			A:   net.IPv4(192, 0, 2, 8),
		}}
		_ = w.WriteMsg(resp)
	})
	defer closeUpstream()
	m, sets := fakeIPSets(t)
	cfg := &Config{
		ForwardZones: []ForwardZone{{Domain: "special.test", Upstreams: []ForwardZoneUpstream{{Addr: upstream, Proto: "udp"}}}},
		RouteIPv4:    true, DefaultIPSet: "doh_test",
		SpecialDomains: map[string]struct{}{"special.test": {}},
		DomainPolicies: map[string]DomainPolicy{"special.test": {Type: domainIPSet}},
	}
	cfg.compileForwardPolicies()
	if err := m.reconcileConfig(cfg, true); err != nil {
		t.Fatal(err)
	}
	a := &App{cfg: cfg, ipsetMgr: m}
	a.syncUpstreamCircuits(cfg)
	defer a.upstreamPool.close()

	q, wire := dohQuery(t, "special.test", dns.TypeA, 101)
	rec := httptest.NewRecorder()
	a.handleDoH(rec, dohRequest("POST", dohPath, wire))
	got := checkDoHResponse(t, rec.Code, rec.Header(), rec.Body.Bytes(), q.Id, dns.RcodeSuccess)
	if len(got.Answer) != 1 {
		t.Fatal("missing forwarded answer")
	}
	wantIPSetMember(t, sets, "doh_test", "192.0.2.8", true)

	q.Id++
	classic := &captureDNSResponseWriter{}
	a.handleDNS(classic, q)
	if classic.msg == nil || classic.msg.Id != q.Id || classic.msg.Rcode != dns.RcodeSuccess {
		t.Fatalf("classic DNS cache response failed: %v", classic.msg)
	}
	_, wire = dohQuery(t, "special.test", dns.TypeA, 103)
	rec = httptest.NewRecorder()
	a.handleDoH(rec, dohRequest("GET", dohPath, wire))
	checkDoHResponse(t, rec.Code, rec.Header(), rec.Body.Bytes(), 103, dns.RcodeSuccess)
	if upstreamCalls.Load() != 1 || a.cacheHits != 2 || a.totalQueries != 3 {
		t.Fatalf("cache not shared: upstream=%d hits=%d total=%d", upstreamCalls.Load(), a.cacheHits, a.totalQueries)
	}
	_, wire = dohQuery(t, "missing.special.test", dns.TypeA, 104)
	rec = httptest.NewRecorder()
	a.handleDoH(rec, dohRequest("GET", dohPath, wire))
	checkDoHResponse(t, rec.Code, rec.Header(), rec.Body.Bytes(), 104, dns.RcodeNameError)
}

func TestDoHRouteBeforeReply(t *testing.T) {
	for _, result := range []struct {
		name  string
		err   error
		rcode int
	}{
		{name: "ready", rcode: dns.RcodeSuccess},
		{name: "failed", err: errors.New("route unavailable"), rcode: dns.RcodeServerFailure},
	} {
		t.Run(result.name, func(t *testing.T) {
			cfg := &Config{
				RouteIPv4:      true,
				SpecialDomains: map[string]struct{}{"route.test": {}},
				DomainPolicies: map[string]DomainPolicy{"route.test": {Type: domainRoute}},
				LocalA:         map[string][]LocalRecord{"route.test": {{IP: net.IPv4(192, 0, 2, 9), TTL: 60}}},
			}
			a := &App{cfg: cfg}
			b := &fakeRouteBackend{name: KernelRouteBackendName, result: ApplyResult{Ready: result.err == nil}, ensureErr: result.err}
			a.routeMgr = &RouteManager{app: a, ctx: context.Background(), backends: []RouteBackend{b},
				ipCache: make(map[string]routeCacheEntry), cidrCache: make(map[string]routeCacheEntry), resetAfterApply: make(map[string]bool)}
			q, wire := dohQuery(t, "route.test", dns.TypeA, 105)
			rec := httptest.NewRecorder()
			a.handleDoH(rec, dohRequest("POST", dohPath, wire))
			checkDoHResponse(t, rec.Code, rec.Header(), rec.Body.Bytes(), q.Id, result.rcode)
			if b.ensures != 1 {
				t.Fatal("DoH bypassed route backend")
			}
		})
	}
}

func TestDoHBehindTLSReverseProxy(t *testing.T) {
	a := &App{cfg: &Config{LocalAAAA: map[string][]LocalRecord{
		"ipv6.test": {{IP: net.ParseIP("2001:db8::42"), TTL: 60}},
	}}}
	backend := httptest.NewServer(http.HandlerFunc(a.handleDoH))
	defer backend.Close()
	target, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(target))
	defer proxy.Close()
	for _, method := range []string{"GET", "POST"} {
		q, wire := dohQuery(t, "ipv6.test", dns.TypeAAAA, 106)
		endpoint := proxy.URL + dohPath
		var body io.Reader
		if method == "GET" {
			endpoint += "?dns=" + base64.RawURLEncoding.EncodeToString(wire)
		} else {
			body = bytes.NewReader(wire)
		}
		req, err := http.NewRequest(method, endpoint, body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", dohMediaType)
		if method == "POST" {
			req.Header.Set("Content-Type", dohMediaType)
		}
		resp, err := proxy.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		msg := checkDoHResponse(t, resp.StatusCode, resp.Header, raw, q.Id, dns.RcodeSuccess)
		if len(msg.Answer) != 1 || !msg.Answer[0].(*dns.AAAA).AAAA.Equal(net.ParseIP("2001:db8::42")) {
			t.Fatalf("unexpected IPv6 reply: %v", msg)
		}
	}
}

func TestDoHSettingsAndListenerLifecycle(t *testing.T) {
	db := newPolicyTestDB(t)
	cfg, err := loadConfigFromDB(db)
	if err != nil || cfg.DoHListen != "" {
		t.Fatalf("DoH must default to disabled: %+v %v", cfg, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a := &App{db: db, cfg: cfg, ctx: ctx, cancel: cancel,
		servers: make(map[string]*managedListener), pendingListeners: make(map[string]*pendingListener)}
	a.routeMgr, err = NewRouteManager(a, 1)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	// Exercise actual config activation without requiring CAP_NET_ADMIN.
	kernel := a.routeMgr.backendByName(KernelRouteBackendName).(*KernelRouteBackend)
	kernel.ops.listRoutes = func(int) ([]netlink.Route, error) { return nil, nil }
	t.Cleanup(func() {
		if err := a.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})

	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	addr := occupied.Addr().String()

	save := func(address *string) *httptest.ResponseRecorder {
		form := url.Values{"route_mode": {"kernel"}, "route_ipv4": {"1"}, "route_ipv6": {"1"}, "lookup_cidr": {"1"}}
		if address != nil {
			form.Set("doh_listen", *address)
		}
		req := httptest.NewRequest("POST", "/settings/save", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		a.handleSettingsSave(rec, req)
		return rec
	}
	invalid := "localhost:8053"
	if rec := save(&invalid); rec.Code != 400 {
		t.Fatalf("bad address accepted: %d", rec.Code)
	}
	if rec := save(&addr); rec.Code != 303 {
		t.Fatalf("could not save DoH: %d %s", rec.Code, rec.Body)
	}
	if got := a.listenerViews(); len(got) != 1 || got[0].Net != "doh" || got[0].State != "pending" {
		t.Fatalf("occupied socket not pending: %+v", got)
	}
	if err := occupied.Close(); err != nil {
		t.Fatal(err)
	}
	a.reconcileListeners() // equivalent to the automatic retry tick
	if got := a.listenerViews(); len(got) != 1 || got[0].State != "active" {
		t.Fatalf("DoH listener did not recover: %+v", got)
	}
	if rec := save(nil); rec.Code != 303 || a.getConfig().DoHListen != addr {
		t.Fatalf("older settings form disabled DoH: %d", rec.Code)
	}
	reloaded, err := loadConfigFromDB(db)
	if err != nil || reloaded.DoHListen != addr {
		t.Fatalf("address not persisted: %+v %v", reloaded, err)
	}

	// Actual HTTP request through the managed socket; no upstream needed.
	client := &http.Client{Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	req := new(dns.Msg)
	req.Id = 55 // No question -> common DNS FORMERR path.
	wire, _ := req.Pack()
	resp, err := client.Post("http://"+addr+dohPath, dohMediaType, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	checkDoHResponse(t, resp.StatusCode, resp.Header, body, req.Id, dns.RcodeFormatError)
	page := httptest.NewRecorder()
	a.handleSettingsPage(page, httptest.NewRequest("GET", "/settings", nil))
	if page.Code != 200 || !strings.Contains(page.Body.String(), fmt.Sprintf("name=\"doh_listen\" value=\"%s\"", addr)) {
		t.Fatal("DoH address missing from settings page")
	}

	empty := ""
	if rec := save(&empty); rec.Code != 303 || len(a.listenerViews()) != 0 {
		t.Fatalf("DoH disable failed: %d, listeners=%+v", rec.Code, a.listenerViews())
	}
	if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		conn.Close()
		t.Fatal("disabled listener socket is still open")
	}
}

func TestParseDoHListen(t *testing.T) {
	for _, raw := range []string{"", "127.0.0.1:8053", "[::1]:8053", "192.0.2.1:53", "0.0.0.0:8053"} {
		if got, err := parseDoHListen(raw); err != nil || got != raw {
			t.Fatalf("parseDoHListen(%q) = %q, %v", raw, got, err)
		}
	}
	for _, raw := range []string{":8053", "localhost:8053", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:http", "http://127.0.0.1:8053"} {
		if got, err := parseDoHListen(raw); err == nil {
			t.Fatalf("invalid address %q accepted as %q", raw, got)
		}
	}
}
