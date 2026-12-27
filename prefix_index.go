package main

import "net/netip"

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
	if !p.IsValid() {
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
	if !addr.IsValid() {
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
