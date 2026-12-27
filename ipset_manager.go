package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// desired contains the original host/network intents; actual contains the
// exact members currently installed, which can be fragments of those intents.
type IPSetManager struct {
	mu            sync.Mutex
	ready         map[string]bool
	kind          map[string]string
	timeout       map[string]bool
	enabled       map[string]bool
	desired       map[string]map[netip.Prefix]struct{}
	actual        map[string]map[netip.Prefix]bool // permanent?
	routePrefixes map[netip.Prefix]struct{}
	routeList     []netip.Prefix
	deleted       []netip.Prefix
	create        func(string, string, netlink.IpsetCreateOptions) error
	list          func(string) (*netlink.IPSetResult, error)
	add           func(string, *netlink.IPSetEntry) error
	del           func(string, *netlink.IPSetEntry) error
	warnedLegacy  map[string]bool
}

func NewIPSetManager() *IPSetManager {
	return &IPSetManager{
		ready: make(map[string]bool), kind: make(map[string]string),
		timeout: make(map[string]bool), enabled: make(map[string]bool),
		desired:       make(map[string]map[netip.Prefix]struct{}),
		actual:        make(map[string]map[netip.Prefix]bool),
		routePrefixes: make(map[netip.Prefix]struct{}),
		create:        netlink.IpsetCreate, list: netlink.IpsetList,
		add: netlink.IpsetAdd, del: netlink.IpsetDel,
		warnedLegacy: make(map[string]bool),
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

func memberPrefix(entry netlink.IPSetEntry, kind string) (netip.Prefix, bool) {
	addr, ok := netip.AddrFromSlice(entry.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	bits := addr.BitLen()
	if kind == "hash:net" && entry.CIDR != 0 {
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
	if set == nil || (set.TypeName != "hash:ip" && set.TypeName != "hash:net") || set.Family != family {
		return fmt.Errorf("ipset %s must be hash:ip or hash:net with the correct family", name)
	}
	next := make(map[netip.Prefix]bool)
	for _, entry := range set.Entries {
		if p, ok := memberPrefix(entry, set.TypeName); ok {
			next[p] = set.Timeout == nil || (entry.Timeout != nil && *entry.Timeout == 0)
		}
	}
	desired := m.desiredLocked(name)
	previous := m.actualLocked(name)
	for p := range previous {
		if _, ok := next[p]; !ok {
			m.deleted = append(m.deleted, p)
			subtractFromDesired(desired, p)
		}
	}
	for p := range next {
		if _, known := previous[p]; !known {
			desired[p] = struct{}{}
		}
	}
	m.actual[name] = next
	m.kind[name], m.timeout[name], m.ready[name] = set.TypeName, set.Timeout != nil, true
	return nil
}

func (m *IPSetManager) entryLocked(name string, p netip.Prefix, add bool) *netlink.IPSetEntry {
	entry := &netlink.IPSetEntry{IP: net.IP(p.Addr().AsSlice()), Replace: true}
	if m.kind[name] == "hash:net" {
		entry.CIDR = uint8(p.Bits())
	}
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
	pieces := []netip.Prefix{p}
	for _, cut := range m.routeList {
		if !prefixCovers(p, cut) {
			continue
		}
		var next []netip.Prefix
		for _, piece := range pieces {
			next = append(next, subtractPrefix(piece, cut)...)
		}
		pieces = next
	}
	return pieces
}

func (m *IPSetManager) reconcileMembersLocked(name string) error {
	if !m.ready[name] {
		return nil
	}
	want := make(map[netip.Prefix]struct{})
	for p := range m.desiredLocked(name) {
		for _, piece := range m.allowedPiecesLocked(p) {
			want[piece] = struct{}{}
		}
	}
	actual := m.actualLocked(name)
	var errs []error
	for p := range actual {
		if _, ok := want[p]; !ok {
			errs = append(errs, m.delLocked(name, p))
		}
	}
	if m.enabled[name] {
		for p := range want {
			if permanent, ok := actual[p]; !ok || !permanent {
				errs = append(errs, m.addLocked(name, p))
			}
		}
	}
	return errors.Join(errs...)
}

func (m *IPSetManager) syncRoutes(snapshot func() []netip.Prefix) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := make(map[netip.Prefix]struct{})
	for _, p := range snapshot() {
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
	m.routeList = m.routeList[:0]
	for p := range next {
		m.routeList = append(m.routeList, p)
	}
	var errs []error
	for name := range m.enabled {
		desired := m.desired[name]
		affected := false
		family := uint8(unix.AF_INET)
		for _, cut := range changed {
			// A newly installed host route usually does not intersect the
			// IPSet. Check possible containing prefixes with direct lookups.
			for bits := cut.Bits(); bits > 0; bits-- {
				if _, ok := desired[netip.PrefixFrom(cut.Addr(), bits).Masked()]; ok {
					affected = true
					break
				}
			}
			if !affected && cut.Bits() < cut.Addr().BitLen() {
				for p := range desired {
					if prefixCovers(cut, p) {
						affected = true
						break
					}
				}
			}
			if affected {
				if cut.Addr().Is6() {
					family = unix.AF_INET6
				}
				break
			}
		}
		if affected {
			// Detect manual deletions before splitting/reinstating members.
			if err := m.ensureLocked(name, family, true); err != nil {
				errs = append(errs, err)
				continue
			}
			errs = append(errs, m.reconcileMembersLocked(name))
		}
	}
	return errors.Join(errs...)
}

// Forget manually removed coverage before route precedence is recomputed.
// Do not restore suppressed IPSet intents just because an admin deleted a route.
func (m *IPSetManager) forgetCoverage(p netip.Prefix) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, desired := range m.desired {
		subtractFromDesired(desired, p)
	}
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
	m.enabled = make(map[string]bool)
	for _, base := range cfg.ipsetBases() {
		m.enabled[ipsetName(base, false)] = cfg.RouteIPv4
		m.enabled[ipsetName(base, true)] = cfg.RouteIPv6
	}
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
	m.enabled[name] = true
	if err := m.ensureLocked(name, family, false); err != nil {
		return netip.Prefix{}, err
	}
	if m.kind[name] == "hash:ip" && p.Bits() != addr.BitLen() {
		if !m.warnedLegacy[name] {
			log.Printf("IPSET_CYMRU_LEGACY name=%s: using host addresses until this set is recreated as hash:net", name)
			m.warnedLegacy[name] = true
		}
		p = netip.PrefixFrom(addr, addr.BitLen())
	}
	desired := m.desiredLocked(name)
	if _, ok := desired[p]; ok {
		// In particular, do not recreate an entry manually removed since the
		// last observation. The periodic refresh will forget it and purge caches.
		return p, nil
	}
	desired[p] = struct{}{}
	for _, piece := range m.allowedPiecesLocked(p) {
		if permanent, ok := m.actualLocked(name)[piece]; ok && permanent {
			continue
		}
		if err := m.addLocked(name, piece); err != nil {
			// A set may have been destroyed/recreated by the administrator.
			delete(desired, p)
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
	return p, nil
}

func (m *IPSetManager) RemovePrefix(base string, p netip.Prefix) error {
	name := ipsetName(base, p.Addr().Is6())
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.desiredLocked(name), p.Masked())
	// Even a target removed from configuration must have its obsolete
	// member deleted, but must not receive new entries.
	return m.reconcileMembersLocked(name)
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
				a.pollRoutingState()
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
	defer a.routeConfigMu.RUnlock()
	if generation != a.routingGeneration() {
		return context.Canceled
	}
	if current := a.getConfig(); current != nil {
		cfg = current
	}
	p, ok := cfg.domainPolicy(name)
	if !ok || p.Type != domainIPSet || !a.routeEnabledForQuestion(qtype, cfg) {
		return nil
	}
	if a.ipsetMgr == nil {
		return fmt.Errorf("ipset manager not initialized")
	}
	for _, addr := range answerAddresses(qtype, answers) {
		prefix := a.resolveIPSetPrefix(a.context(), cfg, addr)
		actual, err := a.ipsetMgr.AddAddress(p.ipset(cfg), addr, prefix)
		if err != nil {
			return err
		}
		a.rememberDomainBinding(name, addr, domainBinding{kind: domainIPSet, set: p.ipset(cfg), prefix: actual})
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
	// Reuse existing prefix decisions for the same DNS host and setting.
	if binding, ok := a.lookupIPSetPrefix(addr); ok {
		return binding
	}
	resolved, err := resolver.Resolve(ctx, addr)
	if err != nil || !resolved.Prefix.IsValid() || resolved.Prefix.Bits() == 0 {
		a.rememberIPSetPrefix(addr, fallback)
		return fallback
	}
	prefix := resolved.Prefix.Masked()
	a.rememberIPSetPrefix(addr, prefix)
	return prefix
}
