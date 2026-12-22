package main

import (
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const maxIPSetTimeout = uint32(2147483)

type IPSetManager struct {
	mu sync.Mutex
	ready map[string]bool
	create func(string, string, netlink.IpsetCreateOptions) error
	list func(string) (*netlink.IPSetResult, error)
	add func(string, *netlink.IPSetEntry) error
}

func NewIPSetManager() *IPSetManager {
	return &IPSetManager{
		ready: make(map[string]bool),
		create: netlink.IpsetCreate,
		list: netlink.IpsetList,
		add: netlink.IpsetAdd,
	}
}

func ipsetName(base string, ipv6 bool) string {
	if ipv6 { return base+"6" }
	return base
}

func (m *IPSetManager) ensureLocked(name string, family uint8) error {
	if m.ready[name] { return nil }
	// Reuse existing compatible sets, even if they have a different size
	// or default timeout. Never destroy or flush a potentially shared set.
	set, err := m.list(name)
	if err != nil || set == nil {
		timeout := uint32(900)
		if err := m.create(name, "hash:ip", netlink.IpsetCreateOptions{
			Family: family, Timeout: &timeout, Replace: true, MaxElements: 262144,
		}); err != nil { return fmt.Errorf("create ipset %s: %w", name, err) }
		set, err = m.list(name)
		if err != nil { return fmt.Errorf("inspect ipset %s: %w", name, err) }
	}
	if set == nil || set.TypeName != "hash:ip" || set.Family != family || set.Timeout == nil {
		return fmt.Errorf("ipset %s must be hash:ip with the correct family and timeout enabled", name)
	}
	m.ready[name] = true
	return nil
}

func (m *IPSetManager) ensure(name string, family uint8) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ensureLocked(name, family)
}

func (m *IPSetManager) reconcile(cfg *Config) {
	if cfg == nil { return }
	// Keep both named sets available for firewall rules even when one
	// address family is disabled. Only DNS-driven insertions are gated.
	for _, base := range cfg.ipsetBases() {
		for _, v6 := range []bool{false,true} {
			family := uint8(unix.AF_INET)
			if v6 { family = unix.AF_INET6 }
			name := ipsetName(base, v6)
			if err := m.ensure(name, family); err != nil {
				log.Printf("IPSET_CREATE_RETRY name=%s error=%v", name, err)
			}
		}
	}
}

func (m *IPSetManager) Add(base string, ip net.IP, ttl uint32) error {
	ip = normalizeRouteIP(ip)
	if ip == nil { return fmt.Errorf("invalid ipset address") }
	v6 := ip.To4() == nil
	family := uint8(unix.AF_INET)
	if v6 { family = unix.AF_INET6 }
	name := ipsetName(base, v6)
	if ttl == 0 { ttl = 1 }
	if ttl > maxIPSetTimeout { ttl = maxIPSetTimeout }
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureLocked(name, family); err != nil { return err }
	entry := &netlink.IPSetEntry{IP: ip, Timeout: &ttl, Replace: true}
	if err := m.add(name, entry); err != nil {
		// If another service recreated or removed the set, recover on demand.
		delete(m.ready, name)
		if recreateErr := m.ensureLocked(name, family); recreateErr != nil { return recreateErr }
		if err = m.add(name, entry); err != nil { return fmt.Errorf("add %s to ipset %s: %w", ip, name, err) }
	}
	return nil
}

func (a *App) startIPSetRetry() {
	// No hard dependency on iptables.service: initial failure is retried
	// independently of listener startup, and DNS answers ensure the set.
	a.ipsetMgr.reconcile(a.getConfig())
	go func() {
		ticker := time.NewTicker(5*time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-a.context().Done(): return
			case <-ticker.C:
				a.ipsetMgr.reconcile(a.getConfig())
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

// Apply on all three DNS paths (local, cache, upstream), before sending a
// response regardless of reply_before_route. IPSet actions never install
// kernel routes or BGP announcements.
func (a *App) applyIPSetAnswer(name string, qtype uint16, answers []dns.RR, cfg *Config) error {
	p, ok := cfg.domainPolicy(name)
	if !ok || p.Type != domainIPSet { return nil }
	if !a.routeEnabledForQuestion(qtype, cfg) { return nil }
	if a.ipsetMgr == nil { return fmt.Errorf("ipset manager not initialized") }
	base := p.ipset(cfg)
	for _, rr := range answers {
		var ip net.IP
		switch record := rr.(type) {
		case *dns.A:
			if qtype == dns.TypeA { ip = record.A.To4() }
		case *dns.AAAA:
			if qtype == dns.TypeAAAA && record.AAAA.To4() == nil { ip = record.AAAA.To16() }
		}
		if ip == nil { continue }
		if err := a.ipsetMgr.Add(base, ip, rr.Header().Ttl); err != nil { return err }
	}
	return nil
}
