package main

import (
	"fmt"
	"io"
	"sync/atomic"
	"time"
)

var latencyBuckets = [...]time.Duration{
	100 * time.Microsecond, 250 * time.Microsecond, 500 * time.Microsecond, time.Millisecond, 2500 * time.Microsecond,
	5 * time.Millisecond, 10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond,
	250 * time.Millisecond, 500 * time.Millisecond, time.Second, 2500 * time.Millisecond, 5 * time.Second, 10 * time.Second, 30 * time.Second,
}

type durationHistogram struct {
	buckets [len(latencyBuckets) + 1]atomic.Uint64
	totalNS atomic.Uint64
}

func (h *durationHistogram) observe(d time.Duration) {
	i := 0
	for i < len(latencyBuckets) && d > latencyBuckets[i] {
		i++
	}
	h.buckets[i].Add(1)
	h.totalNS.Add(uint64(d))
}
func (h *durationHistogram) since(t time.Time) { h.observe(time.Since(t)) }
func (h *durationHistogram) write(w io.Writer, name, help string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s histogram\n", name, help, name)
	var n uint64
	for i, v := range latencyBuckets {
		n += h.buckets[i].Load()
		fmt.Fprintf(w, "%s_bucket{le=\"%g\"} %d\n", name, v.Seconds(), n)
	}
	n += h.buckets[len(latencyBuckets)].Load()
	fmt.Fprintf(w, "%s_bucket{le=\"+Inf\"} %d\n%s_sum %g\n%s_count %d\n", name, n, name, float64(h.totalNS.Load())/float64(time.Second), name, n)
}
