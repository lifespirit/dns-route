package main

import (
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type conntrackAddresses map[netip.Addr]struct{}

func (f conntrackAddresses) MatchConntrackFlow(flow *netlink.ConntrackFlow) bool {
	if flow == nil {
		return false
	}
	for _, ip := range []net.IP{flow.Forward.SrcIP, flow.Forward.DstIP, flow.Reverse.SrcIP, flow.Reverse.DstIP} {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			if _, exists := f[addr.Unmap()]; exists {
				return true
			}
		}
	}
	return false
}

type conntrackBatch struct {
	addresses conntrackAddresses
	done      chan struct{}
}
type conntrackBatcher struct {
	mu      sync.Mutex
	flushMu sync.Mutex
	pending *conntrackBatch
}

func (a *App) queueConntrackReset(addr netip.Addr) {
	b := &a.conntrackBatch
	b.mu.Lock()
	batch := b.pending
	if batch == nil {
		batch = &conntrackBatch{addresses: make(conntrackAddresses), done: make(chan struct{})}
		b.pending = batch
		time.AfterFunc(2*time.Millisecond, func() { a.flushConntrackBatch(batch) })
	}
	batch.addresses[addr] = struct{}{}
	b.mu.Unlock()
	// Like the original implementation, route completion waits for the reset;
	// callers that already received an early DNS reply share the table dump.
	<-batch.done
}
func (a *App) flushConntrackBatch(batch *conntrackBatch) {
	b := &a.conntrackBatch
	b.mu.Lock()
	if b.pending == batch {
		b.pending = nil
	}
	b.mu.Unlock()
	defer close(batch.done)
	b.flushMu.Lock()
	defer b.flushMu.Unlock()
	ipv4, ipv6 := make(conntrackAddresses), make(conntrackAddresses)
	for addr := range batch.addresses {
		if addr.Is4() {
			ipv4[addr] = struct{}{}
		} else {
			ipv6[addr] = struct{}{}
		}
	}
	for _, item := range []struct {
		family    netlink.InetFamily
		addresses conntrackAddresses
	}{{unix.AF_INET, ipv4}, {unix.AF_INET6, ipv6}} {
		if len(item.addresses) == 0 {
			continue
		}
		atomic.AddUint64(&a.conntrackBatches, 1)
		deleted, err := netlink.ConntrackDeleteFilters(netlink.ConntrackTable, item.family, item.addresses)
		if err != nil {
			atomic.AddUint64(&a.conntrackResetErrors, uint64(len(item.addresses)))
			log.Printf("CONNTRACK_RESET_ERROR addresses=%d family=%d error=%v", len(item.addresses), item.family, err)
		}
		atomic.AddUint64(&a.conntrackResetDeleted, uint64(deleted))
		if deleted > 0 {
			log.Printf("CONNTRACK_RESET addresses=%d family=%d deleted=%d", len(item.addresses), item.family, deleted)
		}
	}
}
