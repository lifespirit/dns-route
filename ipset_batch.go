package main

import (
	"fmt"
	"net/netip"
	"sync/atomic"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const ipsetBatchSize = 128

// Linux IPSET_ATTR_ADT is the same multi-entry operation used by ipset
// restore. Use only hash:net host/network entries. ACK covers the request;
// a failure can mean partial success, so the caller replays individual
// idempotent commands and tracks their actual outcomes.
func linuxIPSetBatch(name string, entries []*netlink.IPSetEntry, add bool) error {
	if len(entries) == 0 {
		return nil
	}
	cmd := nl.IPSET_CMD_DEL
	if add {
		cmd = nl.IPSET_CMD_ADD
	}
	req := nl.NewNetlinkRequest(cmd|(unix.NFNL_SUBSYS_IPSET<<8), nl.GetIpsetFlags(cmd))
	req.AddData(&nl.Nfgenmsg{NfgenFamily: unix.AF_NETLINK, Version: nl.NFNETLINK_V0})
	req.AddData(nl.NewRtAttr(nl.IPSET_ATTR_PROTOCOL, nl.Uint8Attr(nl.IPSET_PROTOCOL)))
	req.AddData(nl.NewRtAttr(nl.IPSET_ATTR_SETNAME, nl.ZeroTerminated(name)))
	req.AddData(&nl.Uint32Attribute{Type: nl.IPSET_ATTR_LINENO | nl.NLA_F_NET_BYTEORDER, Value: 0})
	adt := nl.NewRtAttr(nl.IPSET_ATTR_ADT|int(nl.NLA_F_NESTED), nil)
	for i, e := range entries {
		addr, ok := netip.AddrFromSlice(e.IP)
		if !ok || !e.Replace || e.CIDR == 0 {
			return fmt.Errorf("invalid hash:net batch entry")
		}
		addr = addr.Unmap()
		if int(e.CIDR) > addr.BitLen() {
			return fmt.Errorf("invalid CIDR")
		}
		data := nl.NewRtAttr(nl.IPSET_ATTR_DATA|int(nl.NLA_F_NESTED), nil)
		kind := int(nl.IPSET_ATTR_IPADDR_IPV6)
		if addr.Is4() {
			kind = nl.IPSET_ATTR_IPADDR_IPV4
		}
		ip := nl.NewRtAttr(nl.IPSET_ATTR_IP|int(nl.NLA_F_NESTED), nil)
		ip.AddChild(nl.NewRtAttr(kind|int(nl.NLA_F_NET_BYTEORDER), addr.AsSlice()))
		data.AddChild(ip)
		data.AddChild(nl.NewRtAttr(nl.IPSET_ATTR_CIDR, nl.Uint8Attr(e.CIDR)))
		if e.Timeout != nil {
			data.AddChild(&nl.Uint32Attribute{Type: nl.IPSET_ATTR_TIMEOUT | nl.NLA_F_NET_BYTEORDER, Value: *e.Timeout})
		}
		data.AddChild(&nl.Uint32Attribute{Type: nl.IPSET_ATTR_LINENO | nl.NLA_F_NET_BYTEORDER, Value: uint32(i + 1)})
		adt.AddChild(data)
	}
	req.AddData(adt)
	_, err := req.Execute(unix.NETLINK_NETFILTER, 0)
	return err
}
func (m *IPSetManager) applyPiecesLocked(name string, pieces []netip.Prefix, add bool) error {
	var first error
	for len(pieces) > 0 {
		n := min(len(pieces), ipsetBatchSize)
		chunk := pieces[:n]
		pieces = pieces[n:]
		if len(chunk) > 1 && m.batch != nil {
			entries := make([]*netlink.IPSetEntry, 0, len(chunk))
			for _, p := range chunk {
				entries = append(entries, m.entryLocked(name, p, add))
			}
			if err := m.batch(name, entries, add); err == nil {
				atomic.AddUint64(&m.batchSuccesses, 1)
				actual := m.actualLocked(name)
				for _, p := range chunk {
					if add {
						actual[p] = true
					} else {
						delete(actual, p)
					}
				}
				continue
			}
			atomic.AddUint64(&m.batchFailures, 1)
		}
		for _, p := range chunk {
			var err error
			if add {
				err = m.addLocked(name, p)
			} else {
				err = m.delLocked(name, p)
			}
			if err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}

// AddAddresses batches one DNS answer's same-family hash:net intents, while
// preserving the single-address path (including recovery from set deletion).
// On failure fall back to ordinary idempotent AddAddress calls.
func (m *IPSetManager) AddAddresses(base string, addresses []netip.Addr, prefixes []netip.Prefix) error {
	if len(addresses) != len(prefixes) {
		return fmt.Errorf("IPSet answer length mismatch")
	}
	if len(addresses) == 0 {
		return nil
	}
	single := func() error {
		for i, addr := range addresses {
			if _, err := m.AddAddress(base, addr, prefixes[i]); err != nil {
				return err
			}
		}
		return nil
	}
	if len(addresses) == 1 || m.batch == nil {
		return single()
	}
	v6 := addresses[0].Unmap().Is6()
	for i, addr := range addresses {
		addr = addr.Unmap()
		p := prefixes[i].Masked()
		if !addr.IsValid() || !p.IsValid() || !p.Contains(addr) || p.Bits() == 0 {
			return fmt.Errorf("invalid IPSet prefix %s for %s", p, addr)
		}
		if addr.Is6() != v6 {
			return single()
		}
	}
	name := ipsetName(base, v6)
	family := uint8(unix.AF_INET)
	if v6 {
		family = unix.AF_INET6
	}
	m.mu.Lock()
	err := m.addAnswerBatchLocked(name, family, prefixes)
	m.mu.Unlock()
	if err != nil {
		return single()
	}
	return nil
}
func (m *IPSetManager) addAnswerBatchLocked(name string, family uint8, prefixes []netip.Prefix) error {
	if !m.enabled[name] {
		m.dirty[name] = true
	}
	m.enabled[name] = true
	if err := m.ensureLocked(name, family, false); err != nil {
		return err
	}
	desired := m.desiredLocked(name)
	newIntents := make(map[netip.Prefix][]netip.Prefix)
	missing := make(prefixIndex)
	for _, p := range prefixes {
		p = p.Masked()
		if _, ok := desired[p]; ok {
			continue
		}
		desired[p] = struct{}{}
		pieces := m.allowedPiecesLocked(p)
		newIntents[p] = pieces
		for _, piece := range pieces {
			if permanent, ok := m.actualLocked(name)[piece]; !ok || !permanent {
				missing[piece] = struct{}{}
			}
		}
	}
	if len(newIntents) == 0 {
		return nil
	}
	list := make([]netip.Prefix, 0, len(missing))
	for p := range missing {
		list = append(list, p)
	}
	if err := m.applyPiecesLocked(name, list, true); err != nil {
		for p := range newIntents {
			delete(desired, p)
		}
		m.dirty[name] = true
		return err
	}
	if !m.dirty[name] && m.pieces[name] != nil {
		for p, pieces := range newIntents {
			m.pieces[name].add(p, pieces)
		}
	}
	return nil
}
