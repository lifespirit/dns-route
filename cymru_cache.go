package main

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"
)

const cymruPositiveTTL = 30 * time.Minute
const cymruNegativeTTL = 30 * time.Second

type cymruEntry struct {
	resolution PrefixResolution
	err        error
	expires    time.Time
}
type cymruCache struct {
	mu                                      sync.Mutex
	entries                                 map[netip.Addr]cymruEntry
	epoch                                   uint64
	maxEntries                              int
	slots                                   chan struct{}
	group                                   singleflight.Group
	hits, misses, shared, lookups, failures atomic.Uint64
}

func newCymruCache(limit, workers int) *cymruCache {
	if limit <= 0 {
		limit = 65536
	}
	if workers <= 0 {
		workers = 32
	}
	return &cymruCache{entries: make(map[netip.Addr]cymruEntry), maxEntries: limit, slots: make(chan struct{}, workers)}
}
func (a *App) cymruState() *cymruCache {
	a.cymruOnce.Do(func() { a.cymru = newCymruCache(a.cymruLimit, a.cymruWorkers) })
	return a.cymru
}
func (c *cymruCache) clear() {
	c.mu.Lock()
	c.epoch++
	c.entries = make(map[netip.Addr]cymruEntry)
	c.mu.Unlock()
}
func (c *cymruCache) cached(addr netip.Addr, now time.Time) (cymruEntry, bool, uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[addr]
	return e, ok && now.Before(e.expires), c.epoch
}
func (a *App) resolveCymru(ctx context.Context, resolver PrefixResolver, addr netip.Addr) (PrefixResolution, error) {
	addr = addr.Unmap()
	fallback := hostPrefixResolution(addr)
	if err := ctx.Err(); err != nil {
		return fallback, err
	}
	if resolver == nil || !addr.IsValid() {
		return fallback, fmt.Errorf("Cymru resolver unavailable")
	}
	c := a.cymruState()
	if e, ok, _ := c.cached(addr, time.Now()); ok {
		c.hits.Add(1)
		return e.resolution, e.err
	}
	c.misses.Add(1)
	_, _, epoch := c.cached(addr, time.Now())
	key := fmt.Sprintf("%d|%s", epoch, addr)
	ch := c.group.DoChan(key, func() (any, error) {
		if e, ok, eEpoch := c.cached(addr, time.Now()); ok && eEpoch == epoch {
			return e.resolution, e.err
		}
		// The shared lookup has its own deadline; one canceled caller cannot cancel
		// all other waiters. Queueing counts against the same budget.
		budget := a.cymruTimeout
		if p := a.livePerformance(); p != nil {
			budget = p.cymruTimeout
		}
		if budget <= 0 {
			budget = 5 * time.Second
		}
		work, cancel := context.WithTimeout(a.context(), budget)
		defer cancel()
		select {
		case c.slots <- struct{}{}:
			defer func() { <-c.slots }()
		case <-work.Done():
			return fallback, work.Err()
		}
		c.lookups.Add(1)
		started := time.Now()
		r, err := resolver.Resolve(work, addr)
		a.cymruDuration.since(started)
		ttl := cymruPositiveTTL
		if err != nil || r.Source != PrefixSourceCymru || !r.Prefix.IsValid() || r.Prefix.Bits() == 0 || !r.Prefix.Contains(addr) {
			if err == nil {
				err = ErrNoUsableCymruPrefix
			}
			r = fallback
			ttl = cymruNegativeTTL
			c.failures.Add(1)
		}
		c.mu.Lock()
		if c.epoch == epoch {
			if _, exists := c.entries[addr]; !exists && len(c.entries) >= c.maxEntries {
				for k := range c.entries {
					delete(c.entries, k)
					break
				}
			}
			c.entries[addr] = cymruEntry{r, err, time.Now().Add(ttl)}
		}
		c.mu.Unlock()
		return r, err
	})
	select {
	case <-ctx.Done():
		return fallback, ctx.Err()
	case r := <-ch:
		if r.Shared {
			c.shared.Add(1)
		}
		if v, ok := r.Val.(PrefixResolution); ok {
			return v, r.Err
		}
		return fallback, r.Err
	}
}
