package main

import (
	"context"
	"fmt"
	"math/rand"
	"sort"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type upstreamOutcome struct {
	resp      *dns.Msg
	err       string
	attempted bool
	useful    bool
}

func (a *App) tryUpstream(ctx context.Context, req *dns.Msg, target upstreamTarget) upstreamOutcome {
	if err := ctx.Err(); err != nil {
		return upstreamOutcome{err: err.Error()}
	}
	configured := canonicalUpstreamProto(target.Proto)
	proto, endpoint, err := resolveUpstream(target.Addr, configured)
	if err != nil {
		return upstreamOutcome{err: fmt.Sprintf("%s: %v", target.Addr, err)}
	}
	attempt, allowed, remaining := a.beginUpstreamAttempt(target.Addr, configured, proto)
	if !allowed {
		if remaining > 0 {
			return upstreamOutcome{err: fmt.Sprintf("%s[%s]: circuit open for %s", endpoint, proto, remaining.Truncate(time.Millisecond))}
		}
		return upstreamOutcome{err: fmt.Sprintf("%s[%s]: half-open probe already in flight", endpoint, proto)}
	}
	started := time.Now()
	exchangeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var resp *dns.Msg
	if proto == "https" {
		query := req
		if shareableDNSRequest(req) {
			query = req.Copy()
			query.Id = 0
		}
		resp, err = a.exchangeDoH(exchangeCtx, query, endpoint)
		if err == nil && shareableDNSRequest(req) {
			err = validUpstreamAnswer(query, resp)
		}
	} else {
		resp, err = a.exchangeClassic(exchangeCtx, req, proto, endpoint)
	}
	if err == nil && resp == nil {
		err = fmt.Errorf("empty upstream DNS response")
	}
	if err != nil {
		if ctx.Err() != nil {
			a.abandonUpstreamAttempt(attempt)
			return upstreamOutcome{attempted: true, err: ctx.Err().Error()}
		}
		a.completeUpstreamFailure(attempt, err)
		return upstreamOutcome{attempted: true, err: fmt.Sprintf("%s[%s]: %v", endpoint, proto, err)}
	}
	resp.Id = req.Id
	if resp.Rcode == dns.RcodeServerFailure || resp.Rcode == dns.RcodeRefused {
		a.completeUpstreamDNSFailure(attempt)
		return upstreamOutcome{attempted: true, resp: resp, err: fmt.Sprintf("%s[%s]: DNS %s", endpoint, proto, dns.RcodeToString[resp.Rcode])}
	}
	a.completeUpstreamSuccess(attempt, time.Since(started))
	return upstreamOutcome{attempted: true, resp: resp, useful: true}
}

// Keep priorities strict. The optional selector ranks only equivalent
// priority entries. Periodic exploration and due half-open probes prevent
// a slow or previously unavailable server from being starved.
func (a *App) orderUpstreamTargets(targets []upstreamTarget, adaptive bool) []upstreamTarget {
	if len(targets) < 2 {
		return targets
	}
	out := orderedUpstreamTargets(targets)
	if !adaptive || len(out) < 2 {
		return out
	}
	type score struct {
		probe bool
		rtt   time.Duration
	}
	scores := make(map[upstreamTarget]score, len(out))
	now := time.Now()
	a.upstreamMu.Lock()
	for _, t := range out {
		if c := a.upstreamCircuits[upstreamCircuitKey(t.Addr, canonicalUpstreamProto(t.Proto))]; c != nil {
			scores[t] = score{probe: c.State == upstreamCircuitOpen && !now.Before(c.OpenUntil) || c.State == upstreamCircuitHalfOpen && !c.ProbeInFlight, rtt: c.RTT}
		}
	}
	a.upstreamMu.Unlock()
	for start := 0; start < len(out); {
		end := start + 1
		for end < len(out) && out[end].Priority == out[start].Priority {
			end++
		}
		group := out[start:end]
		explore := rand.Intn(16) == 0
		sort.SliceStable(group, func(i, j int) bool {
			x, y := scores[group[i]], scores[group[j]]
			if x.probe != y.probe {
				return x.probe
			}
			if explore {
				return false
			}
			if x.rtt == 0 {
				return false
			}
			if y.rtt == 0 {
				return true
			}
			return x.rtt < y.rtt
		})
		start = end
	}
	return out
}

type racedOutcome struct {
	outcome   upstreamOutcome
	secondary bool
}

// Race exactly two equal-priority, shareable queries. Start a backup only
// after the delay; a successful primary never pays for a second request.
// Keep the global slot until BOTH network goroutines exit, even if a losing
// transport doesn't observe cancellation immediately.
func (a *App) raceUpstreams(ctx context.Context, req *dns.Msg, first, second upstreamTarget) ([]upstreamOutcome, int) {
	return a.raceUpstreamsWithDelay(ctx, req, first, second, a.upstreamHedgeDelay)
}

func (a *App) raceUpstreamsWithDelay(ctx context.Context, req *dns.Msg, first, second upstreamTarget, delay time.Duration) ([]upstreamOutcome, int) {
	raceCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); go func() { wg.Wait(); releaseSlot(a.hedgeSlots) }() }()
	results := make(chan racedOutcome, 2)
	start := func(t upstreamTarget, secondary bool) {
		wg.Add(1)
		go func() { defer wg.Done(); results <- racedOutcome{a.tryUpstream(raceCtx, req, t), secondary} }()
	}
	start(first, false)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return []upstreamOutcome{{err: ctx.Err().Error()}}, 1
	case r := <-results:
		return []upstreamOutcome{r.outcome}, 1
	case <-timer.C:
		// Timer and result may both be ready. Prefer the already completed primary.
		select {
		case r := <-results:
			return []upstreamOutcome{r.outcome}, 1
		default:
		}
	}
	// No hedging across priority boundaries or for nonstandard/TSIG/ECS queries.
	a.hedgedRequests.Add(1)
	start(second, true)
	out := make([]upstreamOutcome, 0, 2)
	for len(out) < 2 {
		select {
		case <-ctx.Done():
			return append(out, upstreamOutcome{err: ctx.Err().Error()}), 2
		case r := <-results:
			out = append(out, r.outcome)
			if r.outcome.useful {
				if r.secondary {
					a.hedgeWins.Add(1)
				}
				return out, 2
			}
		}
	}
	return out, 2
}
