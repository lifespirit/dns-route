package main

import (
	"net/netip"
	"sort"
)

// Prefix masks are bounded by address width, not the number of routes.
// Callers use their existing snapshot lock when accessing these maps.
type prefixIndex map[netip.Prefix]struct{}

func indexPrefixes(prefixes []netip.Prefix) prefixIndex {
	idx := make(prefixIndex, len(prefixes))
	for _, p := range prefixes {
		if p.IsValid() {
			idx[p.Masked()] = struct{}{}
		}
	}
	return idx
}
func (idx prefixIndex) covers(p netip.Prefix) bool {
	if !p.IsValid() || len(idx) == 0 {
		return false
	}
	for bits := p.Bits(); bits >= 0; bits-- {
		if _, ok := idx[netip.PrefixFrom(p.Addr(), bits).Masked()]; ok {
			return true
		}
	}
	return false
}
func (idx prefixIndex) covering(addr netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	if !addr.IsValid() || len(idx) == 0 {
		return out
	}
	for bits := addr.BitLen(); bits >= 0; bits-- {
		p := netip.PrefixFrom(addr, bits).Masked()
		if _, ok := idx[p]; ok {
			out = append(out, p)
		}
	}
	return out
}

// Immutable index for nested or disjoint CIDRs. Covering prefixes use direct
// mask lookups; contained prefixes use a binary search by network address.
type overlapIndex struct {
	exact   prefixIndex
	ordered []netip.Prefix
}

func newOverlapIndex(prefixes []netip.Prefix) overlapIndex {
	idx := overlapIndex{exact: indexPrefixes(prefixes)}
	idx.ordered = make([]netip.Prefix, 0, len(idx.exact))
	for p := range idx.exact {
		idx.ordered = append(idx.ordered, p)
	}
	sort.Slice(idx.ordered, func(i, j int) bool { return prefixSortLess(idx.ordered[i], idx.ordered[j]) })
	return idx
}
func (i overlapIndex) overlaps(p netip.Prefix) bool {
	if !p.IsValid() || len(i.exact) == 0 {
		return false
	}
	p = p.Masked()
	if i.exact.covers(p) {
		return true
	}
	n := sort.Search(len(i.ordered), func(n int) bool { return i.ordered[n].Addr().Compare(p.Addr()) >= 0 })
	return n < len(i.ordered) && p.Contains(i.ordered[n].Addr())
}

func prefixSortLess(a, b netip.Prefix) bool {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c < 0
	}
	return a.Bits() < b.Bits()
}
func prefixDescendants(sorted []netip.Prefix, p netip.Prefix) []netip.Prefix {
	start := sort.Search(len(sorted), func(i int) bool { return sorted[i].Addr().Compare(p.Addr()) >= 0 })
	rest := sorted[start:]
	end := sort.Search(len(rest), func(i int) bool { return !p.Contains(rest[i].Addr()) })
	return rest[:end]
}

// cuts must be sorted by network address then ascending mask and all
// contained in have. Split only branches containing a cut: no quadratic
// repeated subtraction over the already emitted disjoint CIDRs.
func subtractSortedPrefixes(have netip.Prefix, cuts []netip.Prefix, out []netip.Prefix) []netip.Prefix {
	if len(cuts) == 0 {
		return append(out, have)
	}
	if prefixCovers(cuts[0], have) {
		return out
	}
	if have.Bits() >= have.Addr().BitLen() {
		return out
	}
	bit := have.Bits()
	var right netip.Addr
	if have.Addr().Is4() {
		a := have.Addr().As4()
		a[bit/8] |= 1 << (7 - uint(bit%8))
		right = netip.AddrFrom4(a)
	} else {
		a := have.Addr().As16()
		a[bit/8] |= 1 << (7 - uint(bit%8))
		right = netip.AddrFrom16(a)
	}
	n := sort.Search(len(cuts), func(i int) bool { return cuts[i].Addr().Compare(right) >= 0 })
	out = subtractSortedPrefixes(netip.PrefixFrom(have.Addr(), bit+1), cuts[:n], out)
	return subtractSortedPrefixes(netip.PrefixFrom(right, bit+1), cuts[n:], out)
}
