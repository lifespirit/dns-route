package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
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
	index := newOverlapIndex(removed)
	a.domainMu.Lock()
	for key, binding := range a.domainBindings {
		if index.exact.covers(netip.PrefixFrom(key.addr, key.addr.BitLen())) || index.overlaps(binding.prefix) {
			delete(a.domainBindings, key)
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
	// The shared resolver is valid across changes of target type. Only a
	// changed upstream configuration needs to discard its previous results.
	if oldCfg.defaultPolicy.CacheKey != cfg.defaultPolicy.CacheKey {
		a.cymruState().clear()
	}
	bindings := a.routeBindings()
	type migration struct {
		key    domainAddress
		old    domainBinding
		policy DomainPolicy
	}
	var moves []migration
	lookupIPs := make(map[netip.Addr]bool)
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
		moves = append(moves, migration{key, old, p})
		if (p.Type == domainIPSet && cfg.IPSetLookupCIDR) || (p.Type == domainRoute && cfg.LookupCIDR && a.routeMgr.prefixResolver != nil) {
			lookupIPs[key.addr] = true
		}
	}
	if len(moves) == 0 {
		return
	}
	// Bound parallel resolution by the same global Cymru limiter. Resolve each
	// distinct address once before touching the destination membership.
	resolved := a.resolveMigrationPrefixes(ctx, lookupIPs)
	oldRouteIndex := make(map[int]prefixIndex)
	for _, route := range oldRoutes {
		if oldRouteIndex[route.Table] == nil {
			oldRouteIndex[route.Table] = make(prefixIndex)
		}
		oldRouteIndex[route.Table][route.Prefix.Masked()] = struct{}{}
	}
	// Batch destination installs by set and family. Do not remove any
	// source until every attempted installation has a known result.
	type setFamily struct {
		set string
		v6  bool
	}
	groups := make(map[setFamily][]migration)
	for _, move := range moves {
		if move.policy.Type == domainIPSet {
			k := setFamily{move.policy.ipset(cfg), move.key.addr.Is6()}
			groups[k] = append(groups[k], move)
		}
	}
	installErrors := make(map[domainAddress]error)
	migrationPrefix := func(addr netip.Addr) netip.Prefix {
		if cfg.IPSetLookupCIDR {
			if r, ok := resolved[addr]; ok {
				return r.Prefix
			}
		}
		return hostPrefixResolution(addr).Prefix
	}
	for group, list := range groups {
		for len(list) > 0 {
			n := min(len(list), ipsetBatchSize)
			chunk := list[:n]
			list = list[n:]
			addresses := make([]netip.Addr, n)
			prefixes := make([]netip.Prefix, n)
			for i, move := range chunk {
				addresses[i] = move.key.addr
				prefixes[i] = migrationPrefix(move.key.addr)
			}
			if err := a.ipsetMgr.AddAddresses(group.set, addresses, prefixes); err != nil {
				// Recover attribution for each successful member, even if part of
				// the batch failed. A failed destination always retains its old owner.
				for i, move := range chunk {
					_, memberErr := a.ipsetMgr.AddAddress(group.set, addresses[i], prefixes[i])
					if memberErr != nil {
						installErrors[move.key] = memberErr
					}
				}
			}
		}
	}
	type setPrefix struct {
		set    string
		prefix netip.Prefix
	}
	oldSets := make(map[setPrefix]bool)
	release := make(map[observedRouteKey]RouteIntent)
	for _, move := range moves {
		key, old, p := move.key, move.old, move.policy
		var next domainBinding
		var err error
		switch p.Type {
		case domainIPSet:
			err = installErrors[key]
			next = domainBinding{kind: domainIPSet, set: p.ipset(cfg), prefix: migrationPrefix(key.addr)}
		case domainRoute:
			r := hostPrefixResolution(key.addr)
			if cfg.LookupCIDR {
				if candidate, ok := resolved[key.addr]; ok {
					r = candidate
				}
			}
			_, err = a.routeMgr.ensureBackends(ctx, RouteIntent{IP: key.addr, Prefix: r.Prefix, ResolvedBy: r.Source, Table: p.table(cfg)})
			next = domainBinding{kind: domainRoute, table: p.table(cfg), prefix: r.Prefix}
		}
		if err != nil {
			log.Printf("DOMAIN_MIGRATION_ERROR domain=%s ip=%s from=%s to=%s error=%v", key.name, key.addr, old.kind, p.Type, err)
			continue
		}
		a.rememberDomainBinding(key.name, key.addr, next)
		bindings[key] = next
		if old.kind == domainIPSet && old.prefix.IsValid() && (old.set != next.set || old.prefix != next.prefix || old.kind != next.kind) {
			oldSets[setPrefix{old.set, old.prefix}] = true
		}
		if old.kind == domainRoute {
			for _, p := range oldRouteIndex[old.table].covering(key.addr) {
				release[observedRouteKey{old.table, p}] = RouteIntent{IP: p.Addr(), Prefix: p, Table: old.table, ResolvedBy: PrefixSourceKernel}
			}
		}
	}
	// Index candidates, then do a single pass over remaining domain owners,
	// eliminating the previous O(moves*bindings) release scan.
	candidateIndex := make(map[int]prefixIndex)
	for key := range release {
		table := key.table
		if cfg.RouteMode == RouteModeBGP {
			table = 0
		}
		if candidateIndex[table] == nil {
			candidateIndex[table] = make(prefixIndex)
		}
		candidateIndex[table][key.prefix] = struct{}{}
	}
	keptRoutes := make(map[observedRouteKey]bool)
	for d, other := range bindings {
		if other.kind == domainIPSet {
			delete(oldSets, setPrefix{other.set, other.prefix})
		}
		if other.kind == domainRoute {
			table := other.table
			if cfg.RouteMode == RouteModeBGP {
				table = 0
			}
			for _, p := range candidateIndex[table].covering(d.addr) {
				keptRoutes[observedRouteKey{table, p}] = true
			}
		}
	}
	// Remove obsolete members in one reconciliation per destination set.
	obsolete := make(map[string][]netip.Prefix)
	for old := range oldSets {
		obsolete[old.set] = append(obsolete[old.set], old.prefix)
	}
	for set, prefixes := range obsolete {
		if err := a.ipsetMgr.RemovePrefixes(set, prefixes); err != nil {
			log.Printf("DOMAIN_MIGRATION_IPSET_ERROR set=%s count=%d error=%v", set, len(prefixes), err)
		}
	}
	var remove []RouteIntent
	for key, route := range release {
		if cfg.RouteMode == RouteModeBGP {
			key.table = 0
		}
		if !keptRoutes[key] {
			remove = append(remove, route)
		}
	}
	if len(remove) > 0 {
		if err := a.routeMgr.removeMigratedRoutes(ctx, remove); err != nil {
			log.Printf("DOMAIN_MIGRATION_ROUTE_ERROR error=%v", err)
		}
	}
}

func (a *App) resolveMigrationPrefixes(ctx context.Context, ips map[netip.Addr]bool) map[netip.Addr]PrefixResolution {
	results := make(map[netip.Addr]PrefixResolution, len(ips))
	if len(ips) == 0 {
		return results
	}
	workers := a.cymruWorkers
	if workers <= 0 {
		workers = 32
	}
	workers = min(workers, len(ips))
	resolver := PrefixResolver(NewCymruPrefixResolver(a.lookupCymruTXT))
	if a.routeMgr.prefixResolver != nil {
		resolver = a.routeMgr.prefixResolver
	}
	jobs := make(chan netip.Addr)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for addr := range jobs {
				if r, err := a.resolveCymru(ctx, resolver, addr); err == nil {
					mu.Lock()
					results[addr] = r
					mu.Unlock()
				}
			}
		}()
	}
send:
	for addr := range ips {
		select {
		case jobs <- addr:
		case <-ctx.Done():
			break send
		}
	}
	close(jobs)
	wg.Wait()
	return results
}

func (a *App) pollRoutingState() { a.pollRoutingStateWithKernel(true) }

func (a *App) pollRoutingStateWithKernel(refreshKernel bool) {
	a.routeConfigMu.Lock()
	defer a.routeConfigMu.Unlock()
	ctx, cancel := context.WithTimeout(a.context(), routeOperationTimeout)
	defer cancel()
	if refreshKernel && a.routeMgr != nil {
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
	return rm.refreshObservedRouteTables(ctx, nil)
}

// nil tables forces a complete snapshot; otherwise refresh just dirty tables.
func (rm *RouteManager) refreshObservedRouteTables(ctx context.Context, tables map[int]bool) error {
	rm.backendMu.Lock()
	defer rm.backendMu.Unlock()
	kernel, ok := rm.backendByName(KernelRouteBackendName).(*KernelRouteBackend)
	if !ok {
		return nil
	}
	if tables == nil {
		if err := kernel.Reload(ctx); err != nil {
			return err
		}
	} else {
		for table := range tables {
			if b := kernel.tableBackend(table); b != nil {
				b.updateMu.Lock()
				err := b.reloadSelf(ctx)
				b.updateMu.Unlock()
				if err != nil {
					return err
				}
			}
		}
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
		rm.app.ipsetMgr.forgetCoverages(lost)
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
		if err := kernel.DeleteManagedBatch(ctx, remove); err != nil {
			return err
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
