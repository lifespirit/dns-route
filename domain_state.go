package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type domainAddress struct {
	name string
	addr netip.Addr
}
type domainBinding struct {
	kind   string
	table  int
	set    string
	prefix netip.Prefix
}

func answerAddresses(qtype uint16, answers []dns.RR) []netip.Addr {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, rr := range answers {
		var ip net.IP
		switch record := rr.(type) {
		case *dns.A:
			if qtype == dns.TypeA {
				ip = record.A.To4()
			}
		case *dns.AAAA:
			if qtype == dns.TypeAAAA && record.AAAA.To4() == nil {
				ip = record.AAAA.To16()
			}
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out
}

func (a *App) rememberDomainBinding(name string, addr netip.Addr, binding domainBinding) {
	a.domainMu.Lock()
	defer a.domainMu.Unlock()
	if a.domainBindings == nil {
		a.domainBindings = make(map[domainAddress]domainBinding)
	}
	a.domainBindings[domainAddress{normalizeName(name), addr.Unmap()}] = binding
}

func (a *App) routingGeneration() uint64 {
	if a.routeMgr == nil {
		return 0
	}
	return atomic.LoadUint64(&a.routeMgr.cacheGeneration)
}

func (a *App) rememberRouteAnswer(name string, cfg *Config, ips []net.IP, generation uint64) {
	if len(ips) == 0 {
		return
	}
	a.routeConfigMu.RLock()
	defer a.routeConfigMu.RUnlock()
	if generation != a.routingGeneration() {
		return
	}
	current := a.getConfig()
	if current != nil && current != cfg {
		return
	}
	table := a.routeTableForName(name, cfg)
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		a.rememberDomainBinding(name, addr.Unmap(), domainBinding{kind: domainRoute, table: table})
	}
}

func (a *App) clearRoutingCaches(removed []netip.Prefix) {
	if len(removed) == 0 {
		return
	}
	a.domainMu.Lock()
	for key, binding := range a.domainBindings {
		for _, p := range removed {
			if p.Contains(key.addr) || (binding.prefix.IsValid() && prefixesOverlap(binding.prefix, p)) {
				delete(a.domainBindings, key)
				break
			}
		}
	}
	a.domainMu.Unlock()
	a.cymruState().clear()
	if a.routeMgr != nil {
		a.routeMgr.ResetCaches()
	}
	a.clearDNSCache()
}

func (a *App) routeBindings() map[domainAddress]domainBinding {
	a.domainMu.Lock()
	defer a.domainMu.Unlock()
	out := make(map[domainAddress]domainBinding, len(a.domainBindings))
	for key, binding := range a.domainBindings {
		out[key] = binding
	}
	return out
}

// A successful migration first installs the new target, then releases the old
// one only if no other observed domain still needs its prefix. Kernel routes
// without known domain ownership are not arbitrarily deleted.
func (a *App) migrateDomainBindings(ctx context.Context, oldCfg, cfg *Config, oldRoutes []RouteIntent) {
	if oldCfg == nil || cfg == nil || a.routeMgr == nil || a.ipsetMgr == nil {
		return
	}
	a.cymruState().clear()
	bindings := a.routeBindings()
	var oldSets []domainBinding
	var release []RouteIntent
	for key, old := range bindings {
		p, ok := cfg.domainPolicy(key.name)
		if !ok || (!cfg.RouteIPv4 && key.addr.Is4()) || (!cfg.RouteIPv6 && key.addr.Is6()) {
			continue
		}
		if p.Type == old.kind {
			if p.Type == domainRoute && p.table(cfg) == old.table {
				continue
			}
			if p.Type == domainIPSet && p.ipset(cfg) == old.set && oldCfg.IPSetLookupCIDR == cfg.IPSetLookupCIDR {
				continue
			}
		}
		var next domainBinding
		var err error
		switch p.Type {
		case domainIPSet:
			prefix := a.resolveIPSetPrefix(ctx, cfg, key.addr)
			var actual netip.Prefix
			actual, err = a.ipsetMgr.AddAddress(p.ipset(cfg), key.addr, prefix)
			next = domainBinding{kind: domainIPSet, set: p.ipset(cfg), prefix: actual}
		case domainRoute:
			resolved := hostPrefixResolution(key.addr)
			if cfg.LookupCIDR && a.routeMgr.prefixResolver != nil {
				if candidate, e := a.resolveCymru(ctx, a.routeMgr.prefixResolver, key.addr); e == nil {
					resolved = candidate
				}
			}
			_, err = a.routeMgr.ensureBackends(ctx, RouteIntent{IP: key.addr, Prefix: resolved.Prefix, ResolvedBy: resolved.Source, Table: p.table(cfg)})
			next = domainBinding{kind: domainRoute, table: p.table(cfg), prefix: resolved.Prefix}
		}
		if err != nil {
			log.Printf("DOMAIN_MIGRATION_ERROR domain=%s ip=%s from=%s to=%s error=%v", key.name, key.addr, old.kind, p.Type, err)
			continue
		}
		a.rememberDomainBinding(key.name, key.addr, next)
		bindings[key] = next
		if old.kind == domainIPSet && old.prefix.IsValid() && (old.set != next.set || old.prefix != next.prefix || old.kind != next.kind) {
			oldSets = append(oldSets, old)
		}
		if old.kind == domainRoute {
			for _, route := range oldRoutes {
				if route.Table == old.table && route.Prefix.Contains(key.addr) {
					release = append(release, route)
				}
			}
		}
	}
	// Recheck references after all destination installations.
	for _, old := range oldSets {
		shared := false
		for _, other := range bindings {
			if other.kind == domainIPSet && other.set == old.set && other.prefix == old.prefix {
				shared = true
				break
			}
		}
		if !shared {
			if err := a.ipsetMgr.RemovePrefix(old.set, old.prefix); err != nil {
				log.Printf("DOMAIN_MIGRATION_IPSET_ERROR set=%s prefix=%s error=%v", old.set, old.prefix, err)
			}
		}
	}
	var remove []RouteIntent
	seen := map[string]bool{}
	for _, old := range release {
		key := routeTargetKey(old.Prefix.String(), old.Table)
		if seen[key] {
			continue
		}
		seen[key] = true
		shared := false
		for d, other := range bindings {
			if other.kind == domainRoute && (other.table == old.Table || cfg.RouteMode == RouteModeBGP) && old.Prefix.Contains(d.addr) {
				shared = true
				break
			}
		}
		if !shared {
			remove = append(remove, old)
		}
	}
	if len(remove) > 0 {
		if err := a.routeMgr.removeMigratedRoutes(ctx, remove); err != nil {
			log.Printf("DOMAIN_MIGRATION_ROUTE_ERROR error=%v", err)
		}
	}
}

func (a *App) pollRoutingState() {
	a.routeConfigMu.Lock()
	defer a.routeConfigMu.Unlock()
	ctx, cancel := context.WithTimeout(a.context(), routeOperationTimeout)
	defer cancel()
	if a.routeMgr != nil {
		start := time.Now()
		if err := a.routeMgr.refreshObservedRoutes(ctx); err != nil {
			log.Printf("ROUTING_STATE_REFRESH_ERROR error=%v", err)
		}
		a.kernelPollDuration.since(start)
	}
	if a.ipsetMgr != nil {
		start := time.Now()
		if err := a.ipsetMgr.reconcileConfig(a.getConfig(), true); err != nil {
			log.Printf("IPSET_RECONCILE_RETRY error=%v", err)
		}
		a.clearRoutingCaches(a.ipsetMgr.takeDeleted())
		a.ipsetPollDuration.since(start)
	}
}

func (rm *RouteManager) managedRouteIntentsLocked() []RouteIntent {
	if kernel, ok := rm.backendByName(KernelRouteBackendName).(*KernelRouteBackend); ok {
		return kernel.ManagedRouteIntents()
	}
	if bgp, ok := rm.backendByName(BGPRouteBackendName).(DesiredRouteSnapshotProvider); ok {
		routes := bgp.DesiredRoutes()
		for i := range routes {
			if routes[i].Table == 0 {
				routes[i].Table = effectiveRouteTable(rm.app.getConfig().RouteTable)
			}
		}
		return routes
	}
	return nil
}
func (rm *RouteManager) snapshotManagedRoutes() []RouteIntent {
	rm.backendMu.RLock()
	defer rm.backendMu.RUnlock()
	return rm.managedRouteIntentsLocked()
}

type observedRouteKey struct {
	table  int
	prefix netip.Prefix
}

func routeIntentMap(routes []RouteIntent) map[observedRouteKey]RouteIntent {
	out := make(map[observedRouteKey]RouteIntent, len(routes))
	for _, r := range routes {
		out[observedRouteKey{r.Table, r.Prefix.Masked()}] = r
	}
	return out
}

// The normal fast path may discover additional routes, but must never
// interpret a missing cached prefix as permission to restore suppressed sets.
// A live administrative refresh handles removals separately.
func (rm *RouteManager) rememberObservedRoutesLocked() []netip.Prefix {
	rm.observedMu.Lock()
	defer rm.observedMu.Unlock()
	if rm.observedRoutes == nil {
		rm.observedRoutes = make(map[observedRouteKey]RouteIntent)
	}
	if kernel, ok := rm.backendByName(KernelRouteBackendName).(*KernelRouteBackend); ok {
		for key, r := range routeIntentMap(kernel.ManagedRouteIntents()) {
			rm.observedRoutes[key] = r
		}
	}
	out := make([]netip.Prefix, 0, len(rm.observedRoutes))
	for _, r := range rm.observedRoutes {
		out = append(out, r.Prefix)
	}
	return out
}

// Must run under routeConfigMu exclusively. A successful live dump is the
// source of truth; deleted routes are forgotten rather than replayed.
func (rm *RouteManager) observedRouteMissing(addr netip.Addr, table int) bool {
	rm.backendMu.RLock()
	defer rm.backendMu.RUnlock()
	kernel, ok := rm.backendByName(KernelRouteBackendName).(*KernelRouteBackend)
	if !ok {
		return false
	}
	if table == 0 {
		table = effectiveRouteTable(rm.app.getConfig().RouteTable)
	}
	rm.observedMu.Lock()
	defer rm.observedMu.Unlock()
	known := false
	for bits := addr.BitLen(); bits > 0; bits-- {
		p := netip.PrefixFrom(addr, bits).Masked()
		if _, ok := rm.observedRoutes[observedRouteKey{table, p}]; ok {
			known = true
			if kernel.hasManaged(p, table) {
				return false
			}
		}
	}
	return known
}

// Only new covering DNS-owned prefixes need to affect the ipset hot path.
// Full reconciliation is still performed at startup/reload and every poll.
func (rm *RouteManager) syncIPSetRouteAdditionLocked(route RouteIntent) error {
	if rm.app == nil || rm.app.ipsetMgr == nil {
		return nil
	}
	rm.prioritySyncMu.Lock()
	defer rm.prioritySyncMu.Unlock()
	kernel, ok := rm.backendByName(KernelRouteBackendName).(*KernelRouteBackend)
	if !ok {
		return nil
	}
	table := route.Table
	if table == 0 {
		table = effectiveRouteTable(rm.app.getConfig().RouteTable)
	}
	prefixes := kernel.managedCovering(route.IP, table)
	rm.observedMu.Lock()
	if rm.observedRoutes == nil {
		rm.observedRoutes = make(map[observedRouteKey]RouteIntent)
	}
	var added []netip.Prefix
	for _, p := range prefixes {
		k := observedRouteKey{table, p}
		if _, known := rm.observedRoutes[k]; !known {
			rm.observedRoutes[k] = RouteIntent{IP: p.Addr(), Prefix: p, Table: table, ResolvedBy: PrefixSourceKernel}
			added = append(added, p)
		}
	}
	rm.observedMu.Unlock()
	return rm.app.ipsetMgr.addRoutePrefixes(added)
}
func (rm *RouteManager) refreshObservedRoutes(ctx context.Context) error {
	rm.backendMu.Lock()
	defer rm.backendMu.Unlock()
	kernel, ok := rm.backendByName(KernelRouteBackendName).(*KernelRouteBackend)
	if !ok {
		return nil
	}
	if err := kernel.Reload(ctx); err != nil {
		return err
	}
	next := routeIntentMap(kernel.ManagedRouteIntents())
	rm.observedMu.Lock()
	var lost []netip.Prefix
	for key, route := range rm.observedRoutes {
		if _, ok := next[key]; !ok {
			lost = append(lost, route.Prefix)
		}
	}
	rm.observedRoutes = next
	rm.observedMu.Unlock()
	if rm.app.ipsetMgr != nil {
		for _, p := range lost {
			rm.app.ipsetMgr.forgetCoverage(p)
		}
	}
	rm.app.clearRoutingCaches(lost)
	if len(lost) > 0 {
		bgp := rm.backendByName(BGPRouteBackendName)
		if b, ok := bgp.(DesiredRouteSetBackend); ok {
			if err := b.ReplaceDesired(ctx, kernel.SnapshotRoutes()); err != nil {
				return err
			}
		}
	}
	return rm.syncIPSetRoutesLocked()
}

func (rm *RouteManager) removeMigratedRoutes(ctx context.Context, remove []RouteIntent) error {
	rm.backendMu.Lock()
	defer rm.backendMu.Unlock()
	if kernel, ok := rm.backendByName(KernelRouteBackendName).(*KernelRouteBackend); ok {
		for _, route := range remove {
			if err := kernel.DeleteManaged(ctx, route); err != nil {
				return err
			}
		}
		if err := kernel.Reload(ctx); err != nil {
			return err
		}
		rm.observedMu.Lock()
		rm.observedRoutes = routeIntentMap(kernel.ManagedRouteIntents())
		rm.observedMu.Unlock()
		if bgp, ok := rm.backendByName(BGPRouteBackendName).(DesiredRouteSetBackend); ok {
			if err := bgp.ReplaceDesired(ctx, kernel.SnapshotRoutes()); err != nil {
				return err
			}
		}
		return rm.syncIPSetRoutesLocked()
	}
	bgp, ok := rm.backendByName(BGPRouteBackendName).(DesiredRouteSetBackend)
	if !ok {
		return nil
	}
	provider, ok := rm.backendByName(BGPRouteBackendName).(DesiredRouteSnapshotProvider)
	if !ok {
		return fmt.Errorf("BGP backend cannot list dynamic routes")
	}
	removed := map[netip.Prefix]bool{}
	for _, r := range remove {
		removed[r.Prefix] = true
	}
	var keep []RouteIntent
	for _, r := range provider.DesiredRoutes() {
		if !removed[r.Prefix] {
			keep = append(keep, r)
		}
	}
	return bgp.ReplaceDesired(ctx, keep)
}
