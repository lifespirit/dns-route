package main

import (
	"context"
	"log"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const routeEventDebounce = 250 * time.Millisecond
const maxPendingRoutePrefixes = 256

// Notifications are invalidations, not a second source of truth. In
// particular, a DELROUTE may remove only one of several routes to a prefix,
// and a REPLACE can change ownership. Refresh only the affected tables from
// the kernel. Known additions of our own DNS-owned prefixes need no dump.
type routeEventTable struct {
	version uint64
	dirty   bool
	owned   prefixIndex
}
type routeEvents struct {
	serial                                          uint64
	wg                                              sync.WaitGroup
	mu                                              sync.Mutex
	healthy                                         bool
	force                                           bool
	pending                                         map[int]*routeEventTable
	resync                                          time.Duration
	received, refreshes, failures, skippedPrechecks atomic.Uint64
}

func newRouteEvents(interval time.Duration) *routeEvents {
	return &routeEvents{resync: interval, force: true, pending: make(map[int]*routeEventTable)}
}
func (r *routeEvents) setHealthy(ok bool) {
	r.mu.Lock()
	r.healthy = ok
	r.force = true
	r.mu.Unlock()
}
func (r *routeEvents) isHealthy() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.healthy
}
func (r *routeEvents) requestFull() {
	r.mu.Lock()
	r.force = true
	r.mu.Unlock()
}
func (r *routeEvents) record(update netlink.RouteUpdate) {
	if update.Type != unix.RTM_NEWROUTE && update.Type != unix.RTM_DELROUTE {
		return
	}
	r.received.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.pending[update.Table]
	if t == nil {
		t = &routeEventTable{}
		r.pending[update.Table] = t
	}
	r.serial++
	t.version = r.serial
	if t.dirty {
		return
	}
	// Replaces and deletes always require an authoritative live snapshot.
	if update.Type == unix.RTM_NEWROUTE && update.Protocol == dnsRouteProtocol && update.NlFlags&unix.NLM_F_REPLACE == 0 && update.Dst != nil {
		p, err := netip.ParsePrefix(update.Dst.String())
		if err == nil && p.Bits() > 0 {
			if t.owned == nil {
				t.owned = make(prefixIndex)
			}
			if len(t.owned) < maxPendingRoutePrefixes {
				t.owned[p.Masked()] = struct{}{}
				return
			}
		}
	}
	t.dirty = true
	t.owned = nil
}
func (t *routeEventTable) needsRefresh(b *KernelRouteBackend) bool {
	if t == nil {
		return false
	}
	if t.dirty {
		return true
	}
	b.snapshotMu.RLock()
	defer b.snapshotMu.RUnlock()
	for p := range t.owned {
		if _, ok := b.managedIndex[p]; !ok {
			return true
		}
	}
	return false
}

// Called under the backend's updateMu. Exclusive RouteAdd still protects
// against a foreign exact route appearing between the snapshot and the add.
// If the event stream is unavailable or has an unresolved change, keep the
// old live precheck. A periodic full dump bounds damage from missed events.
func (r *routeEvents) trusted(b *KernelRouteBackend) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.healthy || r.force || b.lastReload.IsZero() || time.Since(b.lastReload) >= r.resync {
		return false
	}
	table := effectiveRouteTable(b.cfg.RouteTable)
	t := r.pending[table]
	if t == nil || t.version <= b.lastEventVersion {
		return true
	}
	if t.needsRefresh(b) {
		return false
	}
	// A known addition does not invalidate this coverage snapshot. Keep the
	// notification pending until the lifecycle pass also verifies ownership.
	b.lastEventVersion = t.version
	return true
}

// Capture the notification generation *before* a live dump. Events that
// arrive during the dump remain pending and require another live check.
func (r *routeEvents) tableVersion(table int) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t := r.pending[table]; t != nil {
		return t.version
	}
	return r.serial
}

func (r *routeEvents) hasWork() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.force || len(r.pending) > 0
}
func (r *routeEvents) take() (bool, map[int]*routeEventTable) {
	r.mu.Lock()
	defer r.mu.Unlock()
	force, pending := r.force, r.pending
	r.force = false
	r.pending = make(map[int]*routeEventTable)
	return force, pending
}
func (a *App) startRouteEvents() {
	if a.routeEvents == nil {
		return
	}
	a.routeEvents.wg.Add(2)
	go func() { defer a.routeEvents.wg.Done(); a.receiveRouteEvents(a.context()) }()
	go func() { defer a.routeEvents.wg.Done(); a.reconcileRouteEvents(a.context()) }()
}
func (a *App) receiveRouteEvents(ctx context.Context) {
	r := a.routeEvents
	for ctx.Err() == nil {
		updates := make(chan netlink.RouteUpdate, 2048)
		done := make(chan struct{})
		failed := make(chan error, 1)
		err := netlink.RouteSubscribeWithOptions(updates, done, netlink.RouteSubscribeOptions{
			ReceiveBufferSize: 1 << 20,
			ErrorCallback: func(err error) {
				r.setHealthy(false)
				select {
				case failed <- err:
				default:
				}
			},
		})
		if err == nil {
			r.setHealthy(true)
		loop:
			for {
				select {
				case <-ctx.Done():
					break loop
				case err = <-failed:
					break loop
				case update, ok := <-updates:
					if !ok {
						break loop
					}
					// Only configured kernel tables can affect DNS routing. Reading an
					// immutable config here never blocks the event receiver on Netlink.
					cfg := a.getConfig()
					if cfg != nil && cfg.RouteMode != RouteModeBGP {
						for _, table := range cfg.routeTables() {
							if table == update.Table {
								r.record(update)
								break
							}
						}
					}
				}
			}
			close(done)
			// The library sender may have a buffered message after socket close.
			for range updates {
			}
		} else {
			close(done)
		}
		r.setHealthy(false)
		if ctx.Err() != nil {
			return
		}
		r.failures.Add(1)
		log.Printf("ROUTE_EVENT_SUBSCRIBE_RETRY error=%v; using periodic route snapshots", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}
func (a *App) reconcileRouteEvents(ctx context.Context) {
	r := a.routeEvents
	scan := time.NewTicker(routeEventDebounce)
	defer scan.Stop()
	full := time.NewTicker(r.resync)
	defer full.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-full.C:
			r.requestFull()
		case <-scan.C:
			if r.hasWork() && r.isHealthy() {
				a.applyRouteEvents()
			}
		}
	}
}
func (a *App) applyRouteEvents() {
	a.routeConfigMu.Lock()
	defer a.routeConfigMu.Unlock()
	r := a.routeEvents
	if r == nil || a.routeMgr == nil {
		return
	}
	force, pending := r.take()
	rm := a.routeMgr
	rm.backendMu.RLock()
	kernel, ok := rm.backendByName(KernelRouteBackendName).(*KernelRouteBackend)
	var tables map[int]bool
	if ok && !force {
		tables = make(map[int]bool)
		rm.observedMu.Lock()
		for table, changes := range pending {
			if b := kernel.tableBackend(table); b != nil {
				if changes.needsRefresh(b) {
					tables[table] = true
					continue
				}
				// A precheck may have seen an external addition before this pass.
				// It isn't enough for it to be in the kernel coverage snapshot: the
				// observed ownership index must also have recorded the prefix.
				for p := range changes.owned {
					if _, ok := rm.observedRoutes[observedRouteKey{table, p}]; !ok {
						tables[table] = true
						break
					}
				}
			}
		}
		rm.observedMu.Unlock()
	}
	rm.backendMu.RUnlock()
	if !ok || (!force && len(tables) == 0) {
		return
	}
	ctx, cancel := context.WithTimeout(a.context(), routeOperationTimeout)
	defer cancel()
	start := time.Now()
	defer a.kernelPollDuration.since(start)
	r.refreshes.Add(1)
	if err := rm.refreshObservedRouteTables(ctx, tables); err != nil {
		r.requestFull()
		log.Printf("ROUTE_EVENT_REFRESH_ERROR error=%v", err)
	}
}
