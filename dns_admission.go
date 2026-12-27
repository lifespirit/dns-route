package main

import (
	"errors"
	"sync/atomic"

	"github.com/miekg/dns"
)

var errDNSOverloaded = errors.New("DNS operation concurrency limit reached")

// A bounded counter avoids a contended channel mutex for fast DNS cache
// misses. Rejection is nonblocking and excess callers never take a slot.
type admissionGate struct {
	limit  int64
	active atomic.Int64
}

func newAdmissionGate(limit int) *admissionGate {
	if limit <= 0 {
		return nil
	}
	return &admissionGate{limit: int64(limit)}
}
func (g *admissionGate) acquire() bool {
	if g == nil {
		return true
	}
	return g.acquireWithLimit(g.limit)
}

func (g *admissionGate) acquireWithLimit(limit int64) bool {
	if g == nil {
		return true
	}
	if n := g.active.Add(1); limit <= 0 || n <= limit {
		return true
	}
	g.active.Add(-1)
	return false
}
func (g *admissionGate) release() {
	if g != nil {
		g.active.Add(-1)
	}
}

func makeSlots(limit int) chan struct{} {
	if limit <= 0 {
		return nil
	}
	return make(chan struct{}, limit)
}
func acquireSlot(slots chan struct{}) bool {
	if slots == nil {
		return true
	}
	select {
	case slots <- struct{}{}:
		return true
	default:
		return false
	}
}
func releaseSlot(slots chan struct{}) {
	if slots != nil {
		<-slots
	}
}
func (a *App) forwardClientDNS(req *dns.Msg, policy forwardPolicy) (*dns.Msg, error) {
	// Only a unique miss consumes a slot: equivalent singleflight waiters
	// do not occupy additional upstream capacity.
	if !a.acquireForwardSlot() {
		atomic.AddUint64(&a.forwardOverloads, 1)
		return nil, errDNSOverloaded
	}
	defer a.forwardGate.release()
	return a.forwardDNSWithPolicy(req, policy)
}
func (a *App) rejectDNSOverload(w dns.ResponseWriter, req *dns.Msg, counter *uint64) {
	atomic.AddUint64(counter, 1)
	atomic.AddUint64(&a.servfailCount, 1)
	respondSERVFAIL(w, req)
}

func hasRouteAnswer(qtype uint16, answers []dns.RR) bool {
	for _, rr := range answers {
		switch r := rr.(type) {
		case *dns.A:
			if qtype == dns.TypeA && r.A.To4() != nil {
				return true
			}
		case *dns.AAAA:
			if qtype == dns.TypeAAAA && r.AAAA.To4() == nil && r.AAAA.To16() != nil {
				return true
			}
		}
	}
	return false
}

func (a *App) acquireForwardSlot() bool {
	if p := a.livePerformance(); p != nil {
		return a.forwardGate.acquireWithLimit(p.forwardLimit)
	}
	return a.forwardGate.acquire()
}
func (a *App) acquireRoutingSlot() bool {
	if p := a.livePerformance(); p != nil {
		return a.routingGate.acquireWithLimit(p.routingLimit)
	}
	return a.routingGate.acquire()
}
