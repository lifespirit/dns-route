package main

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const upstreamPoolIdleTTL = 30 * time.Second
const upstreamPoolMaxIdle = 16

type upstreamPoolKey struct{ proto, endpoint string }
type pooledDNSConn struct {
	conn    *dns.Conn
	expires time.Time
}
type upstreamConnPool struct {
	mu             sync.Mutex
	closed         bool
	idle           map[upstreamPoolKey][]pooledDNSConn
	allowed        map[upstreamPoolKey]bool
	opened, reused atomic.Uint64
}

func (p *upstreamConnPool) take(k upstreamPoolKey) *dns.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.idle[k]
	now := time.Now()
	for len(list) > 0 {
		i := len(list) - 1
		e := list[i]
		list[i] = pooledDNSConn{}
		list = list[:i]
		p.idle[k] = list
		if now.Before(e.expires) {
			p.reused.Add(1)
			return e.conn
		}
		_ = e.conn.Close()
	}
	return nil
}
func (p *upstreamConnPool) put(k upstreamPoolKey, c *dns.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || (p.allowed != nil && !p.allowed[k]) || len(p.idle[k]) >= upstreamPoolMaxIdle {
		_ = c.Close()
		return
	}
	if p.idle == nil {
		p.idle = make(map[upstreamPoolKey][]pooledDNSConn)
	}
	p.idle[k] = append(p.idle[k], pooledDNSConn{c, time.Now().Add(upstreamPoolIdleTTL)})
}
func (p *upstreamConnPool) expire() {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for k, list := range p.idle {
		n := 0
		for _, e := range list {
			if now.Before(e.expires) {
				list[n] = e
				n++
			} else {
				_ = e.conn.Close()
			}
		}
		clear(list[n:])
		if n == 0 {
			delete(p.idle, k)
		} else {
			p.idle[k] = list[:n]
		}
	}
}
func (p *upstreamConnPool) configure(cfg *Config) {
	allowed := make(map[upstreamPoolKey]bool)
	for _, u := range allConfiguredUpstreamTargets(cfg) {
		proto, ep, err := resolveUpstream(u.Addr, u.Proto)
		if err == nil {
			if proto == "tcp" || proto == "tls" {
				allowed[upstreamPoolKey{proto, ep}] = true
			}
			if proto == "udp" {
				allowed[upstreamPoolKey{"tcp", ep}] = true
			}
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.allowed = allowed
	for k, list := range p.idle {
		if !allowed[k] {
			for _, e := range list {
				_ = e.conn.Close()
			}
			delete(p.idle, k)
		}
	}
}
func (p *upstreamConnPool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, list := range p.idle {
		for _, e := range list {
			_ = e.conn.Close()
		}
	}
	p.idle = nil
}
func validUpstreamAnswer(req, resp *dns.Msg) error {
	if resp == nil || !resp.Response || resp.Id != req.Id || resp.Opcode != req.Opcode {
		return fmt.Errorf("invalid upstream DNS response header")
	}
	if len(resp.Question) == 0 && resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return nil
	}
	if len(resp.Question) != len(req.Question) {
		return fmt.Errorf("upstream DNS response question count mismatch")
	}
	for i, q := range req.Question {
		r := resp.Question[i]
		if normalizeName(q.Name) != normalizeName(r.Name) || q.Qtype != r.Qtype || q.Qclass != r.Qclass {
			return fmt.Errorf("upstream DNS response question mismatch")
		}
	}
	return nil
}
func (a *App) exchangePooledStream(ctx context.Context, req *dns.Msg, proto, endpoint string) (*dns.Msg, error) {
	client := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
	if proto == "tls" {
		cfg, err := dotTLSConfig(endpoint)
		if err != nil {
			return nil, err
		}
		client.Net = "tcp-tls"
		client.TLSConfig = cfg
	}
	key := upstreamPoolKey{proto, endpoint}
	conn := a.upstreamPool.take(key)
	reused := conn != nil
	for {
		if conn == nil {
			var err error
			conn, err = client.DialContext(ctx, endpoint)
			if err != nil {
				return nil, err
			}
			a.upstreamPool.opened.Add(1)
		}
		resp, _, err := client.ExchangeWithConnContext(ctx, req, conn)
		if err == nil {
			err = validUpstreamAnswer(req, resp)
		}
		if err == nil {
			a.upstreamPool.put(key, conn)
			return resp, nil
		}
		_ = conn.Close()
		if !reused || ctx.Err() != nil {
			return nil, err
		}
		// Idle upstreams can close sockets without notice. Retry once with a
		// fresh connection within the original timeout.
		reused = false
		conn = nil
	}
}
func (a *App) exchangeClassic(ctx context.Context, req *dns.Msg, proto, endpoint string) (*dns.Msg, error) {
	if !shareableDNSRequest(req) {
		return exchangeClassicDNS(ctx, req, proto, endpoint)
	}
	query := req.Copy()
	query.Id = dns.Id()
	if proto == "tcp" || proto == "tls" {
		return a.exchangePooledStream(ctx, query, proto, endpoint)
	}
	// Preserve fresh random UDP source ports; pooling UDP sockets would
	// unnecessarily reduce off-path response spoofing resistance.
	client := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	resp, _, err := client.ExchangeContext(ctx, query, endpoint)
	if err != nil {
		return nil, err
	}
	if err = validUpstreamAnswer(query, resp); err != nil {
		return nil, err
	}
	if resp.Truncated {
		return a.exchangePooledStream(ctx, query, "tcp", endpoint)
	}
	return resp, nil
}
