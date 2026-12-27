package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// desired contains the original host/network intents; actual contains the
// exact members currently installed, which can be fragments of those intents.
type IPSetManager struct {
	mu                            sync.Mutex
	ready                         map[string]bool
	timeout                       map[string]bool
	enabled                       map[string]bool
	desired                       map[string]map[netip.Prefix]struct{}
	actual                        map[string]map[netip.Prefix]bool // permanent?
	routePrefixes                 map[netip.Prefix]struct{}
	routeList                     []netip.Prefix
	routeListDirty                bool
	dirty                         map[string]bool
	pieces                        map[string]*ipsetPieces
	batch                         func(string, []*netlink.IPSetEntry, bool) error
	batchSuccesses, batchFailures uint64
	deleted                       []netip.Prefix
	create                        func(string, string, netlink.IpsetCreateOptions) error
	list                          func(string) (*netlink.IPSetResult, error)
	add                           func(string, *netlink.IPSetEntry) error
	del                           func(string, *netlink.IPSetEntry) error
}

func NewIPSetManager() *IPSetManager {
	return &IPSetManager{
		ready:   make(map[string]bool),
		timeout: make(map[string]bool), enabled: make(map[string]bool),
		desired:       make(map[string]map[netip.Prefix]struct{}),
		actual:        make(map[string]map[netip.Prefix]bool),
		routePrefixes: make(map[netip.Prefix]struct{}),
		dirty:         make(map[string]bool),
		pieces:        make(map[string]*ipsetPieces),
		create:        netlink.IpsetCreate, list: netlink.IpsetList,
		add: netlink.IpsetAdd, del: netlink.IpsetDel,
	}
}

func ipsetName(base string, ipv6 bool) string {
	if ipv6 {
		return base + "6"
	}
	return base
}

func (m *IPSetManager) desiredLocked(name string) map[netip.Prefix]struct{} {
	if m.desired[name] == nil {
		m.desired[name] = make(map[netip.Prefix]struct{})
	}
	return m.desired[name]
}
func (m *IPSetManager) actualLocked(name string) map[netip.Prefix]bool {
	if m.actual[name] == nil {
		m.actual[name] = make(map[netip.Prefix]bool)
	}
	return m.actual[name]
}

func memberPrefix(entry netlink.IPSetEntry) (netip.Prefix, bool) {
	addr, ok := netip.AddrFromSlice(entry.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	bits := addr.BitLen()
	if entry.CIDR != 0 {
		bits = int(entry.CIDR)
	}
	p := netip.PrefixFrom(addr, bits)
	return p.Masked(), p.IsValid()
}

func prefixesOverlap(a, b netip.Prefix) bool {
	return a.IsValid() && b.IsValid() && (prefixCovers(a, b) || prefixCovers(b, a))
}

// Return exactly have minus cut. CIDRs are nested or disjoint; at most one
// sibling is emitted for each bit in the cut. Never enumerate individual IPs.
func subtractPrefix(have, cut netip.Prefix) []netip.Prefix {
	have, cut = have.Masked(), cut.Masked()
	if !prefixesOverlap(have, cut) {
		return []netip.Prefix{have}
	}
	if prefixCovers(cut, have) {
		return nil
	}
	var out []netip.Prefix
	for have.Bits() < cut.Bits() {
		bit := have.Bits()
		addr := have.Addr()
		var sibling netip.Addr
		if addr.Is4() {
			bytes := addr.As4()
			bytes[bit/8] ^= 1 << (7 - uint(bit%8))
			sibling = netip.AddrFrom4(bytes)
		} else {
			bytes := addr.As16()
			bytes[bit/8] ^= 1 << (7 - uint(bit%8))
			sibling = netip.AddrFrom16(bytes)
		}
		left := netip.PrefixFrom(addr, bit+1).Masked()
		right := netip.PrefixFrom(sibling, bit+1).Masked()
		if left.Contains(cut.Addr()) {
			out = append(out, right)
			have = left
		} else {
			out = append(out, left)
			have = right
		}
	}
	return out
}

func subtractFromDesired(desired map[netip.Prefix]struct{}, cut netip.Prefix) {
	if cut.Bits() == cut.Addr().BitLen() {
		// Host deletion cannot contain any more specific prefix.
		for bits := cut.Bits(); bits > 0; bits-- {
			p := netip.PrefixFrom(cut.Addr(), bits).Masked()
			if _, ok := desired[p]; ok {
				delete(desired, p)
				for _, part := range subtractPrefix(p, cut) {
					desired[part] = struct{}{}
				}
			}
		}
		return
	}
	// Gather changes before mutating a map that is being iterated.
	var remove, add []netip.Prefix
	for p := range desired {
		if prefixesOverlap(p, cut) {
			remove = append(remove, p)
			add = append(add, subtractPrefix(p, cut)...)
		}
	}
	for _, p := range remove {
		delete(desired, p)
	}
	for _, p := range add {
		desired[p] = struct{}{}
	}
}

func (m *IPSetManager) ensureLocked(name string, family uint8, refresh bool) error {
	if m.ready[name] && !refresh {
		return nil
	}
	set, err := m.list(name)
	if err != nil || set == nil {
		m.ready[name] = false
		if err := m.create(name, "hash:net", netlink.IpsetCreateOptions{
			Family: family, Replace: true, MaxElements: 262144,
		}); err != nil {
			return fmt.Errorf("create ipset %s: %w", name, err)
		}
		set, err = m.list(name)
		if err != nil {
			return fmt.Errorf("inspect ipset %s: %w", name, err)
		}
	}
	if set == nil || set.TypeName != "hash:net" || set.Family != family {
		m.ready[name] = false
		return fmt.Errorf("ipset %s must be hash:net with the correct family; migrate /etc/ipset.conf and restart before using it", name)
	}
	desired := m.desiredLocked(name)
	previous := m.actualLocked(name)
	timed := set.Timeout != nil
	same := m.ready[name] && m.timeout[name] == timed && len(set.Entries) == len(previous)
	if same {
		for _, entry := range set.Entries {
			p, ok := memberPrefix(entry)
			permanent := !timed || (entry.Timeout != nil && *entry.Timeout == 0)
			old, exists := previous[p]
			if !ok || !exists || old != permanent {
				same = false
				break
			}
		}
	}
	if same {
		return nil
	}
	m.dirty[name] = true
	next := make(map[netip.Prefix]bool, len(set.Entries))
	for _, entry := range set.Entries {
		if p, ok := memberPrefix(entry); ok {
			next[p] = !timed || (entry.Timeout != nil && *entry.Timeout == 0)
		}
	}
	var lost []netip.Prefix
	for p := range previous {
		if _, ok := next[p]; !ok {
			lost = append(lost, p)
		}
	}
	m.deleted = append(m.deleted, lost...)
	subtractCoverageFromDesired(desired, lost)
	for p := range next {
		if _, known := previous[p]; !known {
			desired[p] = struct{}{}
		}
	}
	m.actual[name] = next
	m.timeout[name], m.ready[name] = timed, true
	return nil
}

func (m *IPSetManager) entryLocked(name string, p netip.Prefix, add bool) *netlink.IPSetEntry {
	entry := &netlink.IPSetEntry{IP: net.IP(p.Addr().AsSlice()), Replace: true}
	entry.CIDR = uint8(p.Bits())
	if add && m.timeout[name] {
		zero := uint32(0)
		entry.Timeout = &zero
	}
	return entry
}

func (m *IPSetManager) addLocked(name string, p netip.Prefix) error {
	if err := m.add(name, m.entryLocked(name, p, true)); err != nil {
		return fmt.Errorf("add %s to ipset %s: %w", p, name, err)
	}
	m.actualLocked(name)[p] = true
	return nil
}

func (m *IPSetManager) delLocked(name string, p netip.Prefix) error {
	if err := m.del(name, m.entryLocked(name, p, false)); err != nil {
		return fmt.Errorf("remove %s from ipset %s: %w", p, name, err)
	}
	delete(m.actualLocked(name), p)
	return nil
}

func (m *IPSetManager) allowedPiecesLocked(p netip.Prefix) []netip.Prefix {
	// Most IPSet answers are individual IPs; covering-prefix lookup needs
	// at most 32/128 hash lookups even with large routing tables.
	for bits := p.Bits(); bits > 0; bits-- {
		if _, ok := m.routePrefixes[netip.PrefixFrom(p.Addr(), bits).Masked()]; ok {
			return nil
		}
	}
	if p.Bits() == p.Addr().BitLen() {
		return []netip.Prefix{p}
	}
	if m.routeListDirty {
		m.routeList = m.routeList[:0]
		for cut := range m.routePrefixes {
			m.routeList = append(m.routeList, cut)
		}
		sort.Slice(m.routeList, func(i, j int) bool { return prefixSortLess(m.routeList[i], m.routeList[j]) })
		m.routeListDirty = false
	}
	return subtractSortedPrefixes(p, prefixDescendants(m.routeList, p), nil)
}

func (m *IPSetManager) reconcileMembersLocked(name string) error {
	if !m.ready[name] || !m.dirty[name] {
		return nil
	}
	return m.reconcileFullLocked(name)
}

func (m *IPSetManager) syncRoutes(snapshot func() []netip.Prefix) error {
	prefixes := snapshot()
	m.mu.Lock()
	defer m.mu.Unlock()
	next := make(map[netip.Prefix]struct{})
	for _, p := range prefixes {
		if p.IsValid() && p.Bits() > 0 {
			next[p.Masked()] = struct{}{}
		}
	}
	var changed []netip.Prefix
	for p := range next {
		if _, ok := m.routePrefixes[p]; !ok {
			changed = append(changed, p)
		}
	}
	for p := range m.routePrefixes {
		if _, ok := next[p]; !ok {
			changed = append(changed, p)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	m.routePrefixes = next
	m.routeListDirty = true
	return m.applyRouteChangesLocked(changed)
}
func (m *IPSetManager) addRoutePrefixes(prefixes []netip.Prefix) error {
	if len(prefixes) == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var changed []netip.Prefix
	for _, p := range prefixes {
		p = p.Masked()
		if !p.IsValid() || p.Bits() == 0 {
			continue
		}
		if _, ok := m.routePrefixes[p]; !ok {
			m.routePrefixes[p] = struct{}{}
			changed = append(changed, p)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	m.routeListDirty = true
	return m.applyRouteChangesLocked(changed)
}
func (m *IPSetManager) applyRouteChangesLocked(changed []netip.Prefix) error {
	var errs []error
	for name := range m.enabled {
		affected := affectedIPSetIntents(m.desired[name], changed)
		if len(affected) == 0 {
			continue
		}
		family := uint8(unix.AF_INET)
		for p := range affected {
			if p.Addr().Is6() {
				family = unix.AF_INET6
			}
			break
		}
		// Detect external removals before making changes. If membership changed
		// outside our process, rebuild the reference index from authoritative data.
		if err := m.ensureLocked(name, family, true); err != nil {
			errs = append(errs, err)
			continue
		}
		p := m.pieces[name]
		if m.dirty[name] || p == nil {
			m.dirty[name] = true
			errs = append(errs, m.reconcileMembersLocked(name))
			continue
		}
		touched := make(prefixIndex)
		for intent := range affected {
			p.replace(intent, m.allowedPiecesLocked(intent), touched)
		}
		errs = append(errs, m.reconcileTouchedLocked(name, touched))
	}
	return errors.Join(errs...)
}

// Forget manually removed coverage before route precedence is recomputed.
// Do not restore suppressed IPSet intents just because an admin deleted a route.
func (m *IPSetManager) forgetCoverage(p netip.Prefix) { m.forgetCoverages([]netip.Prefix{p}) }
func (m *IPSetManager) forgetCoverages(prefixes []netip.Prefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name, desired := range m.desired {
		if subtractCoverageFromDesired(desired, prefixes) {
			m.dirty[name] = true
		}
	}
}
func subtractCoverageFromDesired(desired map[netip.Prefix]struct{}, cuts []netip.Prefix) bool {
	if len(cuts) == 0 {
		return false
	}
	affected := affectedIPSetIntents(desired, cuts)
	if len(affected) == 0 {
		return false
	}
	index := newOverlapIndex(cuts)
	for p := range affected {
		delete(desired, p)
	}
	for p := range affected {
		if index.exact.covers(p) {
			continue
		}
		for _, piece := range subtractSortedPrefixes(p, prefixDescendants(index.ordered, p), nil) {
			desired[piece] = struct{}{}
		}
	}
	return true
}

func (m *IPSetManager) takeDeleted() []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.deleted
	m.deleted = nil
	return out
}

func (m *IPSetManager) reconcile(cfg *Config) {
	if err := m.reconcileConfig(cfg, false); err != nil {
		log.Printf("IPSET_RECONCILE_RETRY error=%v", err)
	}
}
func (m *IPSetManager) setConfiguredFamilies(cfg *Config) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setConfiguredFamiliesLocked(cfg)
}
func (m *IPSetManager) setConfiguredFamiliesLocked(cfg *Config) {
	next := make(map[string]bool)
	for _, base := range cfg.ipsetBases() {
		for _, v6 := range []bool{false, true} {
			name := ipsetName(base, v6)
			enabled := cfg.RouteIPv4
			if v6 {
				enabled = cfg.RouteIPv6
			}
			next[name] = enabled
			if old, ok := m.enabled[name]; !ok || old != enabled {
				m.dirty[name] = true
			}
		}
	}
	m.enabled = next
}
func (m *IPSetManager) reconcileConfig(cfg *Config, refresh bool) error {
	if cfg == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setConfiguredFamiliesLocked(cfg)
	var errs []error
	for _, base := range cfg.ipsetBases() {
		for _, v6 := range []bool{false, true} {
			family := uint8(unix.AF_INET)
			if v6 {
				family = unix.AF_INET6
			}
			name := ipsetName(base, v6)
			if err := m.ensureLocked(name, family, refresh); err != nil {
				errs = append(errs, err)
				continue
			}
			errs = append(errs, m.reconcileMembersLocked(name))
		}
	}
	// A move to a new target may need the old target for migration. It is
	// intentionally retained in memory but no longer automatically reconciled.
	return errors.Join(errs...)
}

func (m *IPSetManager) Add(base string, ip net.IP) error {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return fmt.Errorf("invalid ipset address")
	}
	addr = addr.Unmap()
	_, err := m.AddAddress(base, addr, netip.PrefixFrom(addr, addr.BitLen()))
	return err
}

func (m *IPSetManager) AddAddress(base string, addr netip.Addr, p netip.Prefix) (netip.Prefix, error) {
	addr = addr.Unmap()
	p = p.Masked()
	if !addr.IsValid() || !p.IsValid() || !p.Contains(addr) || p.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("invalid IPSet prefix %s for %s", p, addr)
	}
	family := uint8(unix.AF_INET)
	if addr.Is6() {
		family = unix.AF_INET6
	}
	name := ipsetName(base, addr.Is6())
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled[name] {
		m.dirty[name] = true
	}
	m.enabled[name] = true
	if err := m.ensureLocked(name, family, false); err != nil {
		return netip.Prefix{}, err
	}
	desired := m.desiredLocked(name)
	if _, ok := desired[p]; ok {
		// In particular, do not recreate an entry manually removed since the
		// last observation. The periodic refresh will forget it and purge caches.
		return p, nil
	}
	desired[p] = struct{}{}
	pieces := m.allowedPiecesLocked(p)
	for _, piece := range pieces {
		if permanent, ok := m.actualLocked(name)[piece]; ok && permanent {
			continue
		}
		if err := m.addLocked(name, piece); err != nil {
			// A set may have been destroyed/recreated by the administrator.
			delete(desired, p)
			m.dirty[name] = true
			if inspect := m.ensureLocked(name, family, true); inspect != nil {
				return netip.Prefix{}, errors.Join(err, inspect)
			}
			desired[p] = struct{}{}
			if retry := m.addLocked(name, piece); retry != nil {
				delete(desired, p)
				return netip.Prefix{}, retry
			}
		}
	}
	if !m.dirty[name] && m.pieces[name] != nil {
		m.pieces[name].add(p, pieces)
	}
	return p, nil
}

func (m *IPSetManager) RemovePrefix(base string, p netip.Prefix) error {
	return m.RemovePrefixes(base, []netip.Prefix{p})
}
func (m *IPSetManager) RemovePrefixes(base string, prefixes []netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	affected := map[string][]netip.Prefix{}
	for _, p := range prefixes {
		name := ipsetName(base, p.Addr().Is6())
		affected[name] = append(affected[name], p)
	}
	var errs []error
	for name, list := range affected {
		errs = append(errs, m.removeIPSetIntentsLocked(name, list))
	}
	return errors.Join(errs...)
}

func (a *App) startIPSetRetry() {
	a.ipsetMgr.reconcile(a.getConfig())
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-a.context().Done():
				return
			case <-ticker.C:
				a.pollRoutingStateWithKernel(a.routeEvents == nil || !a.routeEvents.isHealthy())
			}
		}
	}()
}

func (a *App) routeTableForName(name string, cfg *Config) int {
	if p, ok := cfg.domainPolicy(name); ok && p.Type == domainRoute {
		return p.table(cfg)
	}
	return effectiveRouteTable(cfg.RouteTable)
}

func (a *App) applyIPSetAnswer(name string, qtype uint16, answers []dns.RR, cfg *Config) error {
	return a.applyIPSetAnswerGeneration(name, qtype, answers, cfg, a.routingGeneration())
}

func (a *App) applyIPSetAnswerGeneration(name string, qtype uint16, answers []dns.RR, cfg *Config, generation uint64) error {
	a.routeConfigMu.RLock()
	if generation != a.routingGeneration() {
		a.routeConfigMu.RUnlock()
		return context.Canceled
	}
	if current := a.getConfig(); current != nil {
		cfg = current
	}
	p, ok := cfg.domainPolicy(name)
	if !ok || p.Type != domainIPSet || !a.routeEnabledForQuestion(qtype, cfg) {
		a.routeConfigMu.RUnlock()
		return nil
	}
	if a.ipsetMgr == nil {
		a.routeConfigMu.RUnlock()
		return fmt.Errorf("ipset manager not initialized")
	}
	a.routeConfigMu.RUnlock()
	addresses := answerAddresses(qtype, answers)
	prefixes := make([]netip.Prefix, len(addresses))
	if cfg.IPSetLookupCIDR && len(addresses) > 1 {
		// Global Cymru semaphore limits actual network concurrency across requests.
		ctx, cancel := context.WithTimeout(a.context(), routeOperationTimeout)
		defer cancel()
		var wg sync.WaitGroup
		for i, addr := range addresses {
			wg.Add(1)
			go func() { defer wg.Done(); prefixes[i] = a.resolveIPSetPrefix(ctx, cfg, addr) }()
		}
		wg.Wait()
	} else {
		for i, addr := range addresses {
			prefixes[i] = a.resolveIPSetPrefix(a.context(), cfg, addr)
		}
	}
	a.routeConfigMu.RLock()
	defer a.routeConfigMu.RUnlock()
	if generation != a.routingGeneration() || a.getConfig() != cfg {
		return context.Canceled
	}
	if err := a.ipsetMgr.AddAddresses(p.ipset(cfg), addresses, prefixes); err != nil {
		return err
	}
	for i, addr := range addresses {
		a.rememberDomainBinding(name, addr, domainBinding{kind: domainIPSet, set: p.ipset(cfg), prefix: prefixes[i].Masked()})
	}
	return nil
}

func (a *App) resolveIPSetPrefix(ctx context.Context, cfg *Config, addr netip.Addr) netip.Prefix {
	fallback := hostPrefixResolution(addr).Prefix
	if !cfg.IPSetLookupCIDR {
		return fallback
	}
	resolver := PrefixResolver(NewCymruPrefixResolver(a.lookupCymruTXT))
	if a.routeMgr != nil && a.routeMgr.prefixResolver != nil {
		resolver = a.routeMgr.prefixResolver
	}
	ctx, cancel := context.WithTimeout(ctx, routeOperationTimeout)
	defer cancel()
	resolved, err := a.resolveCymru(ctx, resolver, addr)
	if err != nil || !resolved.Prefix.IsValid() || resolved.Prefix.Bits() == 0 {
		return fallback
	}
	return resolved.Prefix.Masked()
}
