package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// Reserved locally for policy routes. Do not use for other route producers.
const policyRouteProtocol netlink.RouteProtocol = 196

type policyConfig struct {
	Routes []policyStaticRoute `json:"routes"`
	Rules  []policyRule        `json:"rules"`
}

type policyStaticRoute struct {
	Destination string `json:"destination"`
	Table       int    `json:"table"`
	Device      string `json:"device"`
	Gateway     string `json:"gateway,omitempty"`
	Source      string `json:"source,omitempty"`
	Metric      int    `json:"metric,omitempty"`
	Scope       string `json:"scope,omitempty"`
	AnnounceBGP bool   `json:"announce_bgp,omitempty"`
}

type policyRule struct {
	Family      int     `json:"family"`
	Priority    int     `json:"priority"`
	Table       int     `json:"table"`
	Source      string  `json:"source,omitempty"`
	Destination string  `json:"destination,omitempty"`
	Mark        *uint32 `json:"mark,omitempty"`
	Mask        *uint32 `json:"mask,omitempty"`
	IIF         string  `json:"iif,omitempty"`
	OIF         string  `json:"oif,omitempty"`
}

func loadPolicyConfig(path string) (policyConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return policyConfig{}, err
	}
	defer f.Close()
	return decodePolicyConfig(f)
}

func decodePolicyConfig(r io.Reader) (policyConfig, error) {
	var cfg policyConfig
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(&cfg); err != nil {
		return cfg, err
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return cfg, fmt.Errorf("expected exactly one JSON object")
	}
	routeKeys := map[string]bool{}
	for i, spec := range cfg.Routes {
		route, err := spec.netlinkRoute()
		if err != nil {
			return cfg, fmt.Errorf("routes[%d]: %w", i, err)
		}
		key := fmt.Sprintf("%d/%s/%d", route.Table, route.Dst, route.Priority)
		if routeKeys[key] {
			return cfg, fmt.Errorf("duplicate route %s", key)
		}
		routeKeys[key] = true
	}
	ruleKeys := map[string]bool{}
	for i, spec := range cfg.Rules {
		_, err := spec.netlinkRule()
		if err != nil {
			return cfg, fmt.Errorf("rules[%d]: %w", i, err)
		}
		key := fmt.Sprintf("%d/%d", spec.Family, spec.Priority)
		if ruleKeys[key] {
			return cfg, fmt.Errorf("duplicate rule priority %s", key)
		}
		ruleKeys[key] = true
	}
	return cfg, nil
}

func policyTableValid(t int) bool {
	return t > 0 && t != unix.RT_TABLE_LOCAL && t != unix.RT_TABLE_DEFAULT && uint64(t) <= uint64(^uint32(0))
}

func policyFamily(ip net.IP) int {
	if ip.To4() != nil {
		return netlink.FAMILY_V4
	}
	return netlink.FAMILY_V6
}

func policyCIDR(s string, family int) (*net.IPNet, error) {
	if s == "" {
		return nil, nil
	}
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		return nil, err
	}
	if family != 0 && family != policyFamily(n.IP) {
		return nil, fmt.Errorf("CIDR %q has wrong family", s)
	}
	return n, nil
}

func policyIP(s string, family int) (net.IP, error) {
	if s == "" {
		return nil, nil
	}
	ip := net.ParseIP(s)
	if ip == nil || policyFamily(ip) != family {
		return nil, fmt.Errorf("invalid IP %q for family %d", s, family)
	}
	if family == netlink.FAMILY_V4 {
		return ip.To4(), nil
	}
	return ip.To16(), nil
}

func (s policyStaticRoute) netlinkRoute() (netlink.Route, error) {
	r := netlink.Route{}
	if !policyTableValid(s.Table) || s.Device == "" || s.Metric < 0 || uint64(s.Metric) > uint64(^uint32(0)) {
		return r, fmt.Errorf("explicit device, valid table and nonnegative metric required")
	}
	dst, err := policyCIDR(s.Destination, 0)
	if err != nil || dst == nil {
		return r, fmt.Errorf("destination must be a CIDR: %q", s.Destination)
	}
	family := policyFamily(dst.IP)
	gw, err := policyIP(s.Gateway, family)
	if err != nil {
		return r, err
	}
	src, err := policyIP(s.Source, family)
	if err != nil {
		return r, err
	}
	scope := netlink.SCOPE_UNIVERSE
	switch s.Scope {
	case "", "global":
		if s.Scope == "" && gw == nil && family == netlink.FAMILY_V4 {
			scope = netlink.SCOPE_LINK
		}
	case "link":
		if gw != nil {
			return r, fmt.Errorf("link scope cannot have gateway")
		}
		// IPv6 kernel routes are reported with universe scope.
		if family == netlink.FAMILY_V4 {
			scope = netlink.SCOPE_LINK
		}
	default:
		return r, fmt.Errorf("unknown scope %q", s.Scope)
	}
	metric := s.Metric
	if family == netlink.FAMILY_V6 && metric == 0 {
		metric = 1024
	}
	return netlink.Route{Dst: dst, Family: family, Table: s.Table, Gw: gw, Src: src,
		Priority: metric, Scope: scope, Type: unix.RTN_UNICAST, Protocol: policyRouteProtocol}, nil
}

func (s policyRule) netlinkRule() (*netlink.Rule, error) {
	if !policyTableValid(s.Table) || s.Priority <= 0 || uint64(s.Priority) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("valid table and explicit positive priority required")
	}
	r := netlink.NewRule()
	switch s.Family {
	case 4:
		r.Family = netlink.FAMILY_V4
	case 6:
		r.Family = netlink.FAMILY_V6
	default:
		return nil, fmt.Errorf("family must be 4 or 6")
	}
	r.Priority, r.Table, r.IifName, r.OifName = s.Priority, s.Table, s.IIF, s.OIF
	r.Protocol = uint8(policyRouteProtocol)
	r.Type = unix.RTN_UNICAST
	var err error
	r.Src, err = policyCIDR(s.Source, r.Family)
	if err != nil {
		return nil, err
	}
	r.Dst, err = policyCIDR(s.Destination, r.Family)
	if err != nil {
		return nil, err
	}
	if s.Mask != nil && s.Mark == nil {
		return nil, fmt.Errorf("mask requires mark")
	}
	if s.Mark != nil {
		r.Mark = *s.Mark
		mask := ^uint32(0)
		if s.Mask != nil {
			mask = *s.Mask
		}
		if r.Mark & ^mask != 0 {
			return nil, fmt.Errorf("mark contains bits outside mask")
		}
		r.Mask = &mask
	}
	return r, nil
}

type policyOps struct {
	linkIndex    func(string) (int, error)
	routes       func(int, int) ([]netlink.Route, error)
	addRoute     func(*netlink.Route) error
	replaceRoute func(*netlink.Route) error
	rules        func(int) ([]netlink.Rule, error)
	addRule      func(*netlink.Rule) error
	deleteRule   func(*netlink.Rule) error
	deleteRoute  func(*netlink.Route) error
}

func linuxPolicyOps() policyOps {
	return policyOps{
		linkIndex: func(name string) (int, error) {
			l, err := netlink.LinkByName(name)
			if err != nil {
				return 0, err
			}
			return l.Attrs().Index, nil
		},
		routes: func(family, table int) ([]netlink.Route, error) {
			return netlink.RouteListFiltered(family, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
		},
		addRoute:     netlink.RouteAdd,
		replaceRoute: netlink.RouteReplace,
		rules:        netlink.RuleList,
		addRule:      netlink.RuleAdd,
		deleteRule:   netlink.RuleDel,
		deleteRoute:  netlink.RouteDel,
	}
}

func policyPrefixKey(n *net.IPNet) string {
	if n == nil {
		return "default"
	}
	ones, _ := n.Mask.Size()
	if ones == 0 {
		return "default"
	}
	return n.String()
}

func policyRouteKeyEqual(a, b netlink.Route) bool {
	return a.Table == b.Table && a.Priority == b.Priority && policyPrefixKey(a.Dst) == policyPrefixKey(b.Dst)
}

func policyRouteEqual(a, b netlink.Route) bool {
	return policyRouteKeyEqual(a, b) && a.LinkIndex == b.LinkIndex &&
		a.Gw.Equal(b.Gw) && a.Src.Equal(b.Src) && a.Scope == b.Scope &&
		a.Type == b.Type && a.Tos == b.Tos && len(a.MultiPath) == 0 &&
		a.Encap == nil && a.NewDst == nil && a.Via == nil
}

func policyMask(r netlink.Rule) uint32 {
	if r.Mask != nil {
		return *r.Mask
	}
	if r.Mark != 0 {
		return ^uint32(0)
	}
	return 0
}

func policyRuleEqual(a, b netlink.Rule) bool {
	return a.Priority == b.Priority && a.Family == b.Family && a.Table == b.Table &&
		a.Mark == b.Mark && policyMask(a) == policyMask(b) &&
		policyPrefixKey(a.Src) == policyPrefixKey(b.Src) && policyPrefixKey(a.Dst) == policyPrefixKey(b.Dst) &&
		a.IifName == b.IifName && a.OifName == b.OifName && !a.Invert && !b.Invert &&
		a.Tos == b.Tos && a.TunID == b.TunID && a.Goto == b.Goto &&
		a.Flow == b.Flow && a.SuppressIfgroup == b.SuppressIfgroup &&
		a.SuppressPrefixlen == b.SuppressPrefixlen && a.IPProto == b.IPProto &&
		a.Dport == nil && b.Dport == nil && a.Sport == nil && b.Sport == nil &&
		a.UIDRange == nil && b.UIDRange == nil && (a.Type == 0 || a.Type == b.Type)
}

type policyMetrics struct {
	routesConfigured, routesActive        int
	rulesConfigured, rulesActive          int
	routesRestored, rulesRestored, errors uint64
}

type policyManager struct {
	cfg           policyConfig
	ops           policyOps
	lastError     string
	metricsMu     sync.RWMutex
	metrics       policyMetrics
	bgpReady      []RouteIntent
	syncBGP       func() error
	refreshConfig func() (policyConfig, error, error) // config, cleanup error, read error
	configMu      *sync.Mutex
	wake          chan struct{}
	status        map[string]string
	routeReady    map[int]bool
	ruleReady     map[int]bool
}

func newPolicyManager(cfg policyConfig, ops policyOps) *policyManager {
	return &policyManager{
		cfg: cfg, ops: ops,
		wake:       make(chan struct{}, 1),
		metrics:    policyMetrics{routesConfigured: len(cfg.Routes), rulesConfigured: len(cfg.Rules)},
		routeReady: make(map[int]bool),
		ruleReady:  make(map[int]bool),
	}
}

func (m *policyManager) metricsSnapshot() policyMetrics {
	m.metricsMu.RLock()
	defer m.metricsMu.RUnlock()
	return m.metrics
}

// bgpRoutes returns only opted-in routes confirmed in the last kernel pass.
func (m *policyManager) bgpRoutes() []RouteIntent {
	m.metricsMu.RLock()
	defer m.metricsMu.RUnlock()
	return append([]RouteIntent(nil), m.bgpReady...)
}

func (m *policyManager) statuses() map[string]string {
	m.metricsMu.RLock()
	defer m.metricsMu.RUnlock()
	result := make(map[string]string, len(m.status))
	for k, v := range m.status {
		result[k] = v
	}
	return result
}

func (m *policyManager) ensureRoute(spec policyStaticRoute) (bool, error) {
	return ensurePolicyRoute(spec, m.ops, nil)
}
func ensurePolicyRoute(spec policyStaticRoute, ops policyOps, snapshot *policyPassSnapshot) (bool, error) {
	want, err := spec.netlinkRoute()
	if err != nil {
		return false, err
	}
	if snapshot != nil {
		want.LinkIndex, err = snapshot.link(spec.Device)
	} else {
		want.LinkIndex, err = ops.linkIndex(spec.Device)
	}
	if err != nil {
		return false, err
	}
	var routes []netlink.Route
	if snapshot != nil {
		routes, err = snapshot.routes(want)
	} else {
		routes, err = ops.routes(want.Family, want.Table)
	}
	if err != nil {
		return false, err
	}
	for _, got := range routes {
		if !policyRouteKeyEqual(got, want) {
			continue
		}
		if policyRouteEqual(got, want) {
			if got.Protocol == policyRouteProtocol {
				return false, nil
			}
			// Adopt legacy ip-route entries (protocol boot/static) only if all
			// managed attributes already match. Do not claim DHCP/kernel routes.
			if got.Protocol != unix.RTPROT_BOOT && got.Protocol != unix.RTPROT_STATIC {
				return false, fmt.Errorf("matching route is owned by protocol %d", got.Protocol)
			}
			return true, ops.replaceRoute(&want)
		}
		if got.Protocol != policyRouteProtocol {
			return false, fmt.Errorf("conflicting foreign route %s", got.String())
		}
		return true, ops.replaceRoute(&want)
	}
	// Exclusive creation avoids replacing a foreign route which appeared
	// after the dump. A subsequent reconciliation checks EEXIST.
	return true, ops.addRoute(&want)
}

func (m *policyManager) ensureRule(spec policyRule) (bool, error) {
	return ensurePolicyRule(spec, m.ops, nil)
}
func ensurePolicyRule(spec policyRule, ops policyOps, snapshot *policyPassSnapshot) (bool, error) {
	want, err := spec.netlinkRule()
	if err != nil {
		return false, err
	}
	var rules []netlink.Rule
	if snapshot != nil {
		rules, err = snapshot.rules(*want)
	} else {
		rules, err = ops.rules(want.Family)
	}
	if err != nil {
		return false, err
	}
	found := false
	for _, got := range rules {
		if got.Priority != want.Priority {
			continue
		}
		if !policyRuleEqual(got, *want) {
			return false, fmt.Errorf("conflicting rule at priority %d", want.Priority)
		}
		found = true
	}
	if found {
		return false, nil
	}
	return true, ops.addRule(want)
}

// Install direct routes before gateway routes, then policy rules. A missing
// interface or address is retried rather than preventing DNS service startup.
func (m *policyManager) reconcileOnce() error {
	var errs []error
	stats := m.metricsSnapshot()
	stats.routesConfigured, stats.rulesConfigured = len(m.cfg.Routes), len(m.cfg.Rules)
	stats.routesActive, stats.rulesActive = 0, 0
	status := make(map[string]string)
	var bgpReady []RouteIntent
	snapshot := newPolicyPassSnapshot(m.ops)
	for _, gateway := range []bool{false, true} {
		for i, spec := range m.cfg.Routes {
			if (spec.Gateway != "") != gateway {
				continue
			}
			changed, err := ensurePolicyRoute(spec, m.ops, snapshot)
			if err != nil {
				stats.errors++
				status[policySpecKey(spec)] = err.Error()
				errs = append(errs, fmt.Errorf("route %s table %d: %w", spec.Destination, spec.Table, err))
				continue
			}
			status[policySpecKey(spec)] = ""
			stats.routesActive++
			if spec.AnnounceBGP {
				prefix, err := netip.ParsePrefix(spec.Destination)
				if err == nil {
					prefix = prefix.Masked()
					bgpReady = append(bgpReady, RouteIntent{IP: prefix.Addr(), Prefix: prefix, ResolvedBy: PrefixSourceKernel})
				}
			}
			if changed {
				if m.routeReady[i] {
					stats.routesRestored++
				}
				log.Printf("POLICY_ROUTE_ENSURED dst=%s table=%d", spec.Destination, spec.Table)
			}
			m.routeReady[i] = true
		}
	}
	for i, spec := range m.cfg.Rules {
		changed, err := ensurePolicyRule(spec, m.ops, snapshot)
		if err != nil {
			stats.errors++
			status[policySpecKey(spec)] = err.Error()
			errs = append(errs, fmt.Errorf("rule family %d priority %d: %w", spec.Family, spec.Priority, err))
			continue
		}
		status[policySpecKey(spec)] = ""
		stats.rulesActive++
		if changed {
			if m.ruleReady[i] {
				stats.rulesRestored++
			}
			log.Printf("POLICY_RULE_ENSURED family=%d priority=%d table=%d", spec.Family, spec.Priority, spec.Table)
		}
		m.ruleReady[i] = true
	}
	m.metricsMu.Lock()
	m.metrics = stats
	m.bgpReady = bgpReady
	m.status = status
	m.metricsMu.Unlock()
	return errors.Join(errs...)
}

func (m *policyManager) reconcile() {
	if m.configMu != nil {
		m.configMu.Lock()
		defer m.configMu.Unlock()
	}
	var cleanupErr error
	if m.refreshConfig != nil {
		cfg, cleanup, err := m.refreshConfig()
		if err != nil {
			m.lastError = err.Error()
			log.Printf("POLICY_CONFIG_READ_ERROR: %v", err)
			return
		}
		cleanupErr = cleanup
		if !reflect.DeepEqual(m.cfg, cfg) {
			m.cfg = cfg
			m.routeReady = make(map[int]bool)
			m.ruleReady = make(map[int]bool)
		}
	}
	err := errors.Join(cleanupErr, m.reconcileOnce())
	if m.syncBGP != nil {
		err = errors.Join(err, m.syncBGP())
	}
	message := ""
	if err != nil {
		message = err.Error()
	}
	if message != m.lastError {
		if err != nil {
			log.Printf("POLICY_PENDING %s", strings.ReplaceAll(message, "\n", "; "))
		} else {
			log.Printf("POLICY_READY")
		}
		m.lastError = message
	}
}

func policyWake(ch chan<- struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// A single multicast socket observes route, rule, link and address changes.
// The periodic safety pass covers lost notifications and missing interfaces.
func watchPolicyEvents(ctx context.Context, wake chan<- struct{}) {
	for ctx.Err() == nil {
		sock, err := nl.Subscribe(unix.NETLINK_ROUTE, unix.RTNLGRP_LINK,
			unix.RTNLGRP_IPV4_IFADDR, unix.RTNLGRP_IPV6_IFADDR,
			unix.RTNLGRP_IPV4_ROUTE, unix.RTNLGRP_IPV6_ROUTE,
			unix.RTNLGRP_IPV4_RULE, unix.RTNLGRP_IPV6_RULE)
		if err == nil {
			done := make(chan struct{})
			go func() {
				select {
				case <-ctx.Done():
					sock.Close()
				case <-done:
				}
			}()
			policyWake(wake)
			for ctx.Err() == nil {
				msgs, from, receiveErr := sock.Receive()
				if receiveErr != nil {
					err = receiveErr
					break
				}
				if from == nil || from.Pid != 0 {
					continue
				}
				for _, msg := range msgs {
					switch msg.Header.Type {
					case unix.RTM_DELROUTE, unix.RTM_NEWROUTE, unix.RTM_DELRULE, unix.RTM_NEWRULE,
						unix.RTM_NEWLINK, unix.RTM_DELLINK, unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.NLMSG_OVERRUN:
						policyWake(wake)
					}
				}
			}
			close(done)
			sock.Close()
		}
		if ctx.Err() != nil {
			return
		}
		log.Printf("POLICY_NETLINK_RETRY: %v", err)
		policyWake(wake)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func (m *policyManager) run(ctx context.Context) {
	if m.refreshConfig == nil && len(m.cfg.Routes) == 0 && len(m.cfg.Rules) == 0 {
		return
	}
	wake := m.wake
	go watchPolicyEvents(ctx, wake)
	// Coalesce storms; at most one reconciliation per two seconds.
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	safety := time.NewTicker(time.Minute)
	defer safety.Stop()
	dirty := true
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
			dirty = true
		case <-safety.C:
			dirty = true
		case <-tick.C:
			if dirty || m.lastError != "" {
				dirty = false
				m.reconcile()
			}
		}
	}
}
