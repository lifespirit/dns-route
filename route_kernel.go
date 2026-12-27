package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
)

// Distinct from policyRouteProtocol (196). Never let the policy manager adopt
// dynamic DNS-created routes as its own static routes.
const dnsRouteProtocol netlink.RouteProtocol = 197

type kernelRouteOperations struct {
	listRoutes   func(table int) ([]netlink.Route, error)
	replaceRoute func(cfg *Config, prefix netip.Prefix) error
	deleteRoute  func(*netlink.Route) error
}

type KernelRouteBackend struct {
	lastEventVersion uint64 // protected by updateMu
	app              *App
	cfg              *Config
	ops              kernelRouteOperations

	updateMu        sync.Mutex // serialize each table live precheck and mutation
	lastReload      time.Time  // protected by updateMu
	snapshotMu      sync.RWMutex
	snapshotIndex   prefixIndex
	managedIndex    prefixIndex
	snapshot        []netip.Prefix
	managedSnapshot []netip.Prefix // only routes installed by dns-route (protocol 197)
	extra           map[int]*KernelRouteBackend
	dnsOnly         bool // extra tables may contain unrelated routes; only mirror DNS-owned entries
}

func NewKernelRouteBackend(app *App) *KernelRouteBackend {
	var cfg *Config
	if app != nil {
		cfg = app.getConfig()
	}
	return NewKernelRouteBackendForConfig(app, cfg)
}

func NewKernelRouteBackendForConfig(app *App, cfg *Config) *KernelRouteBackend {
	backend := &KernelRouteBackend{app: app, cfg: cfg}
	backend.ops = kernelRouteOperations{
		listRoutes:   listKernelRoutes,
		replaceRoute: replaceKernelRoute,
		deleteRoute:  netlink.RouteDel,
	}
	if cfg != nil {
		for _, table := range cfg.routeTables() {
			if table == effectiveRouteTable(cfg.RouteTable) {
				continue
			}
			childCfg := *cfg
			childCfg.RouteTable = table
			if backend.extra == nil {
				backend.extra = make(map[int]*KernelRouteBackend)
			}
			backend.extra[table] = &KernelRouteBackend{app: app, cfg: &childCfg, ops: backend.ops, dnsOnly: true}
		}
	}
	return backend
}

func (b *KernelRouteBackend) Name() string { return KernelRouteBackendName }

func (b *KernelRouteBackend) Close() error { return nil }

func (b *KernelRouteBackend) SnapshotSize() int {
	b.snapshotMu.RLock()
	defer b.snapshotMu.RUnlock()
	total := len(b.snapshot)
	for _, child := range b.extra {
		total += child.SnapshotSize()
	}
	return total
}

func (b *KernelRouteBackend) SnapshotRoutes() []RouteIntent {
	b.snapshotMu.RLock()
	defer b.snapshotMu.RUnlock()

	routes := make([]RouteIntent, 0, len(b.snapshot))
	for _, prefix := range b.snapshot {
		prefix = prefix.Masked()
		routes = append(routes, RouteIntent{
			IP:         prefix.Addr(),
			Prefix:     prefix,
			ResolvedBy: PrefixSourceKernel,
		})
	}
	for _, child := range b.extra {
		routes = append(routes, child.SnapshotRoutes()...)
	}
	return routes
}

func (b *KernelRouteBackend) Reload(ctx context.Context) error {
	b.updateMu.Lock()
	err := b.reloadSelf(ctx)
	b.updateMu.Unlock()
	if err != nil {
		return err
	}
	for _, child := range b.extra {
		if err := child.Reload(ctx); err != nil {
			return err
		}
	}
	return nil
}
func (b *KernelRouteBackend) reloadSelf(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if b == nil || b.app == nil {
		return fmt.Errorf("kernel route backend is not configured")
	}
	if b.ops.listRoutes == nil {
		return fmt.Errorf("kernel route listing is not configured")
	}

	cfg := b.cfg
	if cfg == nil {
		return fmt.Errorf("kernel route config is nil")
	}
	table := effectiveRouteTable(cfg.RouteTable)
	var eventVersion uint64
	if r := b.app.routeEvents; r != nil {
		eventVersion = r.tableVersion(table)
	}
	routes, err := b.ops.listRoutes(table)
	if err != nil {
		return fmt.Errorf("route list filtered: %w", err)
	}
	prefixes := make([]netip.Prefix, 0, len(routes))
	var managed []netip.Prefix
	for _, route := range routes {
		if route.Dst == nil || route.Protocol == policyRouteProtocol || (b.dnsOnly && route.Protocol != dnsRouteProtocol) {
			continue
		}
		prefix, parseErr := netip.ParsePrefix(route.Dst.String())
		if parseErr != nil {
			log.Printf("ROUTE_SNAPSHOT_SKIP backend=%s dst=%q error=%v", b.Name(), route.Dst.String(), parseErr)
			continue
		}
		prefixes = append(prefixes, prefix.Masked())
		if route.Protocol == dnsRouteProtocol && prefix.Bits() > 0 {
			managed = append(managed, prefix.Masked())
		}
	}

	b.snapshotMu.Lock()
	b.snapshot = prefixes
	b.managedSnapshot = managed
	b.snapshotIndex = indexPrefixes(prefixes)
	b.managedIndex = indexPrefixes(managed)
	b.snapshotMu.Unlock()
	b.lastReload = time.Now()
	b.lastEventVersion = eventVersion
	return nil
}

// The route manager must ask about the selected table, not a union of tables.
func (b *KernelRouteBackend) CoversAddressInTable(addr netip.Addr, table int) bool {
	if table == 0 || table == effectiveRouteTable(b.cfg.RouteTable) {
		return b.CoversAddress(addr)
	}
	child := b.extra[table]
	return child != nil && child.CoversAddress(addr)
}

func (b *KernelRouteBackend) CoversAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	return b.coversPrefix(netip.PrefixFrom(addr, addr.BitLen()))
}
func (b *KernelRouteBackend) coversPrefix(prefix netip.Prefix) bool {
	if !prefix.IsValid() {
		return false
	}
	b.snapshotMu.RLock()
	defer b.snapshotMu.RUnlock()
	return b.snapshotIndex.covers(prefix)
}
func (b *KernelRouteBackend) hasExactPrefix(prefix netip.Prefix) bool {
	if !prefix.IsValid() {
		return false
	}
	b.snapshotMu.RLock()
	defer b.snapshotMu.RUnlock()
	_, ok := b.snapshotIndex[prefix.Masked()]
	return ok
}
func (b *KernelRouteBackend) tableBackend(table int) *KernelRouteBackend {
	if table == 0 || table == effectiveRouteTable(b.cfg.RouteTable) {
		return b
	}
	return b.extra[table]
}
func (b *KernelRouteBackend) managedCovering(addr netip.Addr, table int) []netip.Prefix {
	child := b.tableBackend(table)
	if child == nil {
		return nil
	}
	child.snapshotMu.RLock()
	defer child.snapshotMu.RUnlock()
	return child.managedIndex.covering(addr)
}
func (b *KernelRouteBackend) hasManaged(prefix netip.Prefix, table int) bool {
	child := b.tableBackend(table)
	if child == nil {
		return false
	}
	child.snapshotMu.RLock()
	defer child.snapshotMu.RUnlock()
	_, ok := child.managedIndex[prefix.Masked()]
	return ok
}

// ManagedPrefixes is used only for the route-over-ipset policy. Unlike the
// legacy coverage snapshot, it excludes unrelated routes in the default table.
func (b *KernelRouteBackend) ManagedPrefixes() []netip.Prefix {
	b.snapshotMu.RLock()
	prefixes := append([]netip.Prefix(nil), b.managedSnapshot...)
	b.snapshotMu.RUnlock()
	for _, child := range b.extra {
		prefixes = append(prefixes, child.ManagedPrefixes()...)
	}
	return prefixes
}

func (b *KernelRouteBackend) ManagedRouteIntents() []RouteIntent {
	b.snapshotMu.RLock()
	routes := make([]RouteIntent, 0, len(b.managedSnapshot))
	for _, p := range b.managedSnapshot {
		routes = append(routes, RouteIntent{IP: p.Addr(), Prefix: p, ResolvedBy: PrefixSourceKernel, Table: effectiveRouteTable(b.cfg.RouteTable)})
	}
	b.snapshotMu.RUnlock()
	for _, child := range b.extra {
		routes = append(routes, child.ManagedRouteIntents()...)
	}
	return routes
}

// Delete only the exact live DNS-owned route; never delete a foreign route
// that happens to have the same destination.
func (b *KernelRouteBackend) DeleteManaged(ctx context.Context, intent RouteIntent) error {
	return b.DeleteManagedBatch(ctx, []RouteIntent{intent})
}
func (b *KernelRouteBackend) DeleteManagedBatch(ctx context.Context, intents []RouteIntent) error {
	byTable := make(map[int]prefixIndex)
	for _, intent := range intents {
		if byTable[intent.Table] == nil {
			byTable[intent.Table] = make(prefixIndex)
		}
		byTable[intent.Table][intent.Prefix.Masked()] = struct{}{}
	}
	for table, prefixes := range byTable {
		if err := ctx.Err(); err != nil {
			return err
		}
		ops := b.ops
		if child := b.extra[table]; child != nil {
			ops = child.ops
		}
		if ops.deleteRoute == nil {
			return fmt.Errorf("kernel route deletion is not configured")
		}
		routes, err := ops.listRoutes(table)
		if err != nil {
			return err
		}
		for _, route := range routes {
			if err := ctx.Err(); err != nil {
				return err
			}
			if route.Protocol != dnsRouteProtocol || route.Dst == nil {
				continue
			}
			p, err := netip.ParsePrefix(route.Dst.String())
			if err != nil {
				continue
			}
			if _, ok := prefixes[p.Masked()]; !ok {
				continue
			}
			if err := ops.deleteRoute(&route); err != nil {
				return fmt.Errorf("delete DNS route %s from table %d: %w", p, table, err)
			}
		}
	}
	return nil
}

func (b *KernelRouteBackend) addPrefixToSnapshot(prefix netip.Prefix) {
	if !prefix.IsValid() {
		return
	}
	prefix = prefix.Masked()

	b.snapshotMu.Lock()
	defer b.snapshotMu.Unlock()
	if b.snapshotIndex == nil {
		b.snapshotIndex = indexPrefixes(b.snapshot)
	}
	if b.managedIndex == nil {
		b.managedIndex = indexPrefixes(b.managedSnapshot)
	}
	if prefix.Bits() > 0 {
		if _, ok := b.managedIndex[prefix]; !ok {
			b.managedIndex[prefix] = struct{}{}
			b.managedSnapshot = append(b.managedSnapshot, prefix)
		}
	}
	if _, ok := b.snapshotIndex[prefix]; !ok {
		b.snapshotIndex[prefix] = struct{}{}
		b.snapshot = append(b.snapshot, prefix)
	}
}

func (b *KernelRouteBackend) Ensure(ctx context.Context, route RouteIntent) (ApplyResult, error) {
	return b.ensure(ctx, route, false)
}

// EnsureExact requires the precise prefix to exist in the configured kernel
// table. A broader covering route is not sufficient when the same prefix will
// be exported through BGP.
func (b *KernelRouteBackend) EnsureExact(ctx context.Context, route RouteIntent) (ApplyResult, error) {
	return b.ensure(ctx, route, true)
}

func (b *KernelRouteBackend) ensure(ctx context.Context, route RouteIntent, exact bool) (ApplyResult, error) {
	if err := ctx.Err(); err != nil {
		return ApplyResult{}, err
	}
	if b == nil || b.app == nil {
		return ApplyResult{}, fmt.Errorf("kernel route backend is not configured")
	}
	if b.ops.replaceRoute == nil {
		return ApplyResult{}, fmt.Errorf("kernel route replacement is not configured")
	}

	if route.Table != 0 && route.Table != effectiveRouteTable(b.cfg.RouteTable) {
		child := b.extra[route.Table]
		if child == nil {
			return ApplyResult{}, fmt.Errorf("route table %d is not configured", route.Table)
		}
		return child.ensure(ctx, route, exact)
	}
	b.updateMu.Lock()
	defer b.updateMu.Unlock()
	route, err := validateRouteIntent(route)
	if err != nil {
		return ApplyResult{}, err
	}
	present := b.coversPrefix
	if exact {
		present = b.hasExactPrefix
	}
	if present(route.Prefix) {
		return ApplyResult{Ready: true}, nil
	}

	// Refresh from the kernel immediately before RouteAdd. The in-memory
	// snapshot may not yet contain a route installed by another process. If the
	// required prefix is already present, no routing change is required and
	// existing conntrack state must be left untouched.
	routeAbsentConfirmed := false
	if events := b.app.routeEvents; events != nil && events.trusted(b) {
		events.skippedPrechecks.Add(1)
		routeAbsentConfirmed = true
	} else if reloadErr := b.reloadSelf(ctx); reloadErr != nil {
		// Continue trying to install the route, but suppress conntrack reset:
		// without a successful live precheck we cannot prove that the route did
		// not already exist.
		log.Printf("ROUTE_PRECHECK_RELOAD_ERROR backend=%s ip=%s cidr=%s exact=%t error=%v", b.Name(), route.IP, route.Prefix, exact, reloadErr)
	} else if present(route.Prefix) {
		return ApplyResult{Ready: true}, nil
	} else {
		routeAbsentConfirmed = true
	}

	cfg := b.cfg
	if err := b.ops.replaceRoute(cfg, route.Prefix); err != nil {
		atomic.AddUint64(&b.app.routeAddErrors, 1)
		reloadErr := b.reloadSelf(ctx)
		recovered := reloadErr == nil && present(route.Prefix)
		b.app.recordRouteAddErrorForConfig(b.cfg, route.IP.String(), route.Prefix.String(), err, reloadErr, recovered)
		if recovered {
			// The route appeared without a successful RouteAdd from this
			// operation. Do not disturb existing conntrack entries.
			return ApplyResult{Ready: true}, nil
		}
		return ApplyResult{}, err
	}

	atomic.AddUint64(&b.app.routeAdds, 1)
	b.addPrefixToSnapshot(route.Prefix)
	// Changed is intentionally conservative. A successful RouteAdd after a
	// failed live precheck is ready, but cannot safely trigger conntrack reset.
	return ApplyResult{Changed: routeAbsentConfirmed, Ready: true}, nil
}

func listKernelRoutes(table int) ([]netlink.Route, error) {
	filter := &netlink.Route{Table: table}
	return netlink.RouteListFiltered(netlink.FAMILY_ALL, filter, netlink.RT_FILTER_TABLE)
}

func replaceKernelRoute(cfg *Config, prefix netip.Prefix) error {
	if cfg == nil {
		return fmt.Errorf("route config is nil")
	}
	if cfg.WGInterface == "" {
		return fmt.Errorf("prepare route %s: wg_interface is empty", prefix)
	}
	if !prefix.IsValid() {
		return fmt.Errorf("invalid route prefix %q", prefix)
	}

	_, dst, err := net.ParseCIDR(prefix.Masked().String())
	if err != nil {
		return fmt.Errorf("parse route CIDR %q: %w", prefix, err)
	}
	link, err := netlink.LinkByName(cfg.WGInterface)
	if err != nil {
		return fmt.Errorf("lookup interface %q for route %s: %w", cfg.WGInterface, prefix, err)
	}
	table := effectiveRouteTable(cfg.RouteTable)
	route := netlink.Route{LinkIndex: link.Attrs().Index, Dst: dst, Table: table, Protocol: dnsRouteProtocol}
	if gateway, ok, err := routeGatewayForCIDR(cfg, dst); err != nil {
		return fmt.Errorf("select gateway for route %s table %d dev %s: %w", prefix, table, cfg.WGInterface, err)
	} else if ok {
		route.Gw = gateway
	}
	// Exclusive creation: a policy-owned or foreign route may have appeared
	// after the snapshot. Never replace such a route. The caller rechecks
	// the snapshot after EEXIST and accepts a concurrently added DNS route.
	if err := netlink.RouteAdd(&route); err != nil {
		return fmt.Errorf(
			"netlink RouteAdd dst=%s table=%d dev=%s(index=%d) gw=%s: %w",
			prefix, table, cfg.WGInterface, link.Attrs().Index, routeGatewayString(route.Gw), err,
		)
	}
	return nil
}

func routeGatewayString(gateway net.IP) string {
	if gateway == nil {
		return "<direct>"
	}
	return gateway.String()
}

func routeGatewayForCIDR(cfg *Config, dst *net.IPNet) (net.IP, bool, error) {
	if dst.IP.To4() != nil {
		gatewayValue := strings.TrimSpace(cfg.WGGatewayV4)
		if gatewayValue == "" {
			return nil, false, fmt.Errorf("wg_gateway_v4 is empty")
		}
		gateway := net.ParseIP(gatewayValue)
		if gateway == nil || gateway.To4() == nil {
			return nil, false, fmt.Errorf("gateway %q is not an IPv4 address for IPv4 route %s", gatewayValue, dst.String())
		}
		return gateway.To4(), true, nil
	}

	gatewayValue := strings.TrimSpace(cfg.WGGatewayV6)
	if gatewayValue == "" {
		return nil, false, nil
	}
	gateway := net.ParseIP(gatewayValue)
	if gateway == nil || gateway.To4() != nil {
		return nil, false, fmt.Errorf("gateway %q is not an IPv6 address for IPv6 route %s", gatewayValue, dst.String())
	}
	return gateway.To16(), true, nil
}
