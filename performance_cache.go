package main

import (
	"encoding/binary"
	"hash/maphash"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const defaultDNSCacheEntries = 65536
const cacheShardCount = 64

var dnsCacheSeed = maphash.MakeSeed()

type responseCacheShard struct {
	mu      sync.RWMutex
	entries map[string]cacheEntry
	limit   int
}
type responseCache struct {
	shards [cacheShardCount]responseCacheShard
}

func newResponseCache(limit int) *responseCache {
	if limit <= 0 {
		limit = defaultDNSCacheEntries
	}
	c := new(responseCache)
	for i := range c.shards {
		c.shards[i].limit = limit / cacheShardCount
		if i < limit%cacheShardCount {
			c.shards[i].limit++
		}
	}
	return c
}
func (c *responseCache) shard(key string) *responseCacheShard {
	return &c.shards[maphash.String(dnsCacheSeed, key)%cacheShardCount]
}
func (c *responseCache) get(key string, now time.Time) (cacheEntry, bool) {
	s := c.shard(key)
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	return e, ok && e.msg != nil && now.Before(e.expiration)
}
func (c *responseCache) put(key string, e cacheEntry) (evicted bool) {
	s := c.shard(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limit == 0 {
		return false
	}
	if s.entries == nil {
		s.entries = make(map[string]cacheEntry)
	}
	if _, ok := s.entries[key]; !ok && len(s.entries) >= s.limit {
		// Prefer an expired entry, but bound work and memory under a cache-miss flood.
		var victim string
		sampled := 0
		for k, v := range s.entries {
			if sampled == 0 {
				victim = k
			}
			if !e.storedAt.Before(v.expiration) {
				victim = k
				break
			}
			sampled++
			if sampled >= 8 {
				break
			}
		}
		delete(s.entries, victim)
		evicted = true
	}
	s.entries[key] = e
	return evicted
}
func (c *responseCache) len() int {
	n := 0
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.RLock()
		n += len(s.entries)
		s.mu.RUnlock()
	}
	return n
}
func (c *responseCache) expireShard(i int, now time.Time) {
	s := &c.shards[i%cacheShardCount]
	s.mu.Lock()
	for k, e := range s.entries {
		if !now.Before(e.expiration) {
			delete(s.entries, k)
		}
	}
	s.mu.Unlock()
}
func (a *App) responseCache() *responseCache {
	if c := a.responseCachePtr.Load(); c != nil {
		return c
	}
	c := newResponseCache(a.dnsCacheLimit)
	if a.responseCachePtr.CompareAndSwap(nil, c) {
		return c
	}
	return a.responseCachePtr.Load()
}
func (a *App) clearDNSCache() { a.responseCachePtr.Store(newResponseCache(a.dnsCacheLimit)) }
func (a *App) cacheResponse(key string, response *dns.Msg, generation uint64, now time.Time) {
	ttl, ok := cacheResponseTTL(response)
	if !ok || ttl == 0 {
		return
	}
	// Load the cache before checking the generation. A concurrent invalidation
	// swaps out the entire store rather than allowing obsolete entries to reappear.
	store := a.responseCache()
	if generation != a.routingGeneration() {
		return
	}
	msg := response.Copy()
	if len(msg.Answer) == 0 || msg.Rcode == dns.RcodeNameError {
		for _, rr := range msg.Ns {
			if soa, ok := rr.(*dns.SOA); ok && soa.Hdr.Ttl > ttl {
				soa.Hdr.Ttl = ttl
			}
		}
	}
	if store.put(key, cacheEntry{msg: msg, storedAt: now, expiration: now.Add(time.Duration(ttl) * time.Second)}) {
		atomic.AddUint64(&a.cacheEvictions, 1)
	}
}
func cacheResponseTTL(m *dns.Msg) (uint32, bool) {
	if m == nil || m.Truncated || (m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError) || m.IsTsig() != nil {
		return 0, false
	}
	if m.Rcode == dns.RcodeSuccess && len(m.Answer) > 0 {
		return minimumCacheTTL(m)
	}
	// RFC 2308: only authoritative negative answers containing an SOA; do
	// not cache referrals, SERVFAIL or REFUSED as a negative answer.
	var ttl uint32
	found := false
	for _, rr := range m.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			v := min(soa.Hdr.Ttl, soa.Minttl)
			if !found || v < ttl {
				ttl = v
				found = true
			}
		}
	}
	if !found {
		return 0, false
	}
	// A CNAME included with NXDOMAIN must not outlive any component either.
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range section {
			if rr == nil {
				continue
			}
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT || h.Rrtype == dns.TypeTKEY || h.Rrtype == dns.TypeTSIG {
				continue
			}
			ttl = min(ttl, h.Ttl)
		}
	}
	return ttl, true
}

// Only standard questions without client-specific options may be coalesced or
// cached. Cookie, ECS, TSIG and other EDNS options are still forwarded intact.
func shareableDNSRequest(req *dns.Msg) bool {
	if req == nil || req.Response || req.Opcode != dns.OpcodeQuery || req.Truncated || len(req.Question) != 1 || len(req.Answer) != 0 || len(req.Ns) != 0 {
		return false
	}
	switch req.Question[0].Qtype {
	case dns.TypeTKEY, dns.TypeTSIG, dns.TypeAXFR, dns.TypeIXFR:
		return false
	}
	if len(req.Extra) == 0 {
		return true
	}
	if len(req.Extra) != 1 {
		return false
	}
	opt, ok := req.Extra[0].(*dns.OPT)
	return ok && len(opt.Option) == 0
}

// A collision-free structural key for the common standard query (including
// bare EDNS). The fallback in dnsCacheKey retains complete wire semantics.
func fastDNSCacheKey(policy forwardPolicy, req *dns.Msg) (string, bool) {
	if !shareableDNSRequest(req) {
		return "", false
	}
	q := req.Question[0]
	var flags uint16
	if req.Authoritative {
		flags |= 1 << 10
	}
	if req.RecursionDesired {
		flags |= 1 << 8
	}
	if req.RecursionAvailable {
		flags |= 1 << 7
	}
	if req.Zero {
		flags |= 1 << 6
	}
	if req.AuthenticatedData {
		flags |= 1 << 5
	}
	if req.CheckingDisabled {
		flags |= 1 << 4
	}
	// Rcode is normally 0 for questions. Leave unusual values to Pack().
	if req.Rcode != 0 {
		return "", false
	}
	var hdr [13]byte
	binary.BigEndian.PutUint16(hdr[0:2], flags)
	binary.BigEndian.PutUint16(hdr[2:4], q.Qtype)
	binary.BigEndian.PutUint16(hdr[4:6], q.Qclass)
	if opt := req.IsEdns0(); opt != nil {
		if opt.Hdr.Name != "." {
			return "", false
		}
		hdr[6] = 1
		binary.BigEndian.PutUint16(hdr[7:9], opt.Hdr.Class)
		binary.BigEndian.PutUint32(hdr[9:13], opt.Hdr.Ttl)
	}
	// The fixed-size header and explicit key separator prevent overlap with the
	// legacy wire hash. Domain names are normalized as in the original key.
	return policy.CacheKey + "\x00F" + string(hdr[:]) + normalizeName(q.Name), true
}
