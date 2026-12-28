package main

import (
	"net/netip"
)

// Track how many original desired prefixes contribute each exact kernel
// member. A desired prefix normally contributes itself; store exceptions
// only for suppressed or split prefixes. This preserves overlapping intents.
type ipsetPieces struct {
	refs       map[netip.Prefix]uint32
	exceptions map[netip.Prefix][]netip.Prefix
}

func newIPSetPieces() *ipsetPieces {
	return &ipsetPieces{refs: make(map[netip.Prefix]uint32), exceptions: make(map[netip.Prefix][]netip.Prefix)}
}
func (p *ipsetPieces) add(intent netip.Prefix, pieces []netip.Prefix) {
	if len(pieces) != 1 || pieces[0] != intent {
		p.exceptions[intent] = pieces
	}
	for _, piece := range pieces {
		p.refs[piece]++
	}
}
func (p *ipsetPieces) remove(intent netip.Prefix, touched prefixIndex) {
	pieces, ok := p.exceptions[intent]
	if !ok {
		pieces = []netip.Prefix{intent}
	}
	delete(p.exceptions, intent)
	for _, piece := range pieces {
		if p.refs[piece] <= 1 {
			delete(p.refs, piece)
		} else {
			p.refs[piece]--
		}
		touched[piece] = struct{}{}
	}
}
func (p *ipsetPieces) replace(intent netip.Prefix, pieces []netip.Prefix, touched prefixIndex) {
	p.remove(intent, touched)
	p.add(intent, pieces)
	for _, piece := range pieces {
		touched[piece] = struct{}{}
	}
}
func (m *IPSetManager) reconcileTouchedLocked(name string, touched prefixIndex) error {
	p := m.pieces[name]
	actual := m.actualLocked(name)
	var add, del []netip.Prefix
	for member := range touched {
		if p.refs[member] == 0 {
			if _, exists := actual[member]; exists {
				del = append(del, member)
			}
		} else if m.enabled[name] {
			if permanent, exists := actual[member]; !exists || !permanent {
				add = append(add, member)
			}
		}
	}
	// Remove obsolete coverage before allowing replacements.
	err := m.applyPiecesLocked(name, del, false)
	// Don't install a new member if a conflicting suppression failed.
	if err == nil {
		err = m.applyPiecesLocked(name, add, true)
	}
	m.dirty[name] = err != nil
	return err
}
func (m *IPSetManager) reconcileFullLocked(name string) error {
	p := newIPSetPieces()
	for intent := range m.desiredLocked(name) {
		p.add(intent, m.allowedPiecesLocked(intent))
	}
	m.pieces[name] = p
	actual := m.actualLocked(name)
	var add, del []netip.Prefix
	for member := range actual {
		if p.refs[member] == 0 {
			del = append(del, member)
		}
	}
	if m.enabled[name] {
		for member := range p.refs {
			if permanent, exists := actual[member]; !exists || !permanent {
				add = append(add, member)
			}
		}
	}
	err := m.applyPiecesLocked(name, del, false)
	if err == nil {
		err = m.applyPiecesLocked(name, add, true)
	}
	m.dirty[name] = err != nil
	return err
}

// Small host-route changes can locate all intersecting intents with at most
// the address width in map lookups. For many or broad changes, index cuts
// once and visit each desired intent once rather than O(routes*members).
func affectedIPSetIntents(desired map[netip.Prefix]struct{}, changed []netip.Prefix) prefixIndex {
	if len(desired) == 0 {
		return nil
	}
	direct := len(changed) <= 64
	for _, cut := range changed {
		if cut.Bits() < cut.Addr().BitLen() {
			direct = false
			break
		}
	}
	var affected prefixIndex
	record := func(p netip.Prefix) {
		if affected == nil {
			affected = make(prefixIndex)
		}
		affected[p] = struct{}{}
	}
	if direct {
		for _, cut := range changed {
			for bits := cut.Bits(); bits > 0; bits-- {
				p := netip.PrefixFrom(cut.Addr(), bits).Masked()
				if _, ok := desired[p]; ok {
					record(p)
				}
			}
		}
		return affected
	}
	cuts := newOverlapIndex(changed)
	for intent := range desired {
		if cuts.overlaps(intent) {
			record(intent)
		}
	}
	return affected
}

func (m *IPSetManager) removeIPSetIntentsLocked(name string, prefixes []netip.Prefix) error {
	p := m.pieces[name]
	incremental := m.ready[name] && !m.dirty[name] && p != nil
	touched := make(prefixIndex)
	desired := m.desiredLocked(name)
	for _, prefix := range prefixes {
		prefix = prefix.Masked()
		if _, ok := desired[prefix]; !ok {
			continue
		}
		delete(desired, prefix)
		if incremental {
			p.remove(prefix, touched)
		}
	}
	if incremental {
		return m.reconcileTouchedLocked(name, touched)
	}
	m.dirty[name] = true
	return m.reconcileMembersLocked(name)
}
