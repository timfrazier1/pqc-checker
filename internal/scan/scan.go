// Package scan runs all probes for each selected host and assembles results.
package scan

import (
	"context"
	"net"
	"sort"
	"sync"
	"time"

	"pqc-checker/internal/classify"
	"pqc-checker/internal/history"
	"pqc-checker/internal/probe"
	"pqc-checker/internal/trust"
)

// Result is everything known about one host.
type Result struct {
	Host           string                       `json:"host"`
	Port           int                          `json:"port"`
	Visits         int                          `json:"visits"`
	LastVisit      time.Time                    `json:"lastVisit"`
	Sources        []string                     `json:"sources"`
	HTTPOnly       bool                         `json:"httpOnly"`
	Internal       bool                         `json:"internal"`
	InternalReason string                       `json:"internalReason,omitempty"`
	Probes         map[probe.Kind]*probe.Result `json:"probes"`
	Trust          trust.Verdict                `json:"trust"`
	Assessment     classify.Assessment          `json:"assessment"`
	Priority       float64                      `json:"priority"`
}

// Options control a scan.
type Options struct {
	Concurrency     int
	Timeout         time.Duration
	Policy          string
	InternalSuffix  []string
	Dialer          probe.Dialer
	Trust           *trust.Evaluator
	Resolver        *net.Resolver
	Now             time.Time
	Progress        func(done, total int, host string)
	SkipCNSA        bool
	ResolveInternal bool
}

// Run scans hosts concurrently and returns results in input order.
func Run(ctx context.Context, hosts []history.Host, o Options) []Result {
	if o.Concurrency <= 0 {
		o.Concurrency = 16
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	results := make([]Result, len(hosts))
	jobs := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for w := 0; w < o.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = one(ctx, hosts[i], o)
				mu.Lock()
				done++
				if o.Progress != nil {
					o.Progress(done, len(hosts), hosts[i].Host)
				}
				mu.Unlock()
			}
		}()
	}
	for i := range hosts {
		select {
		case jobs <- i:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	return results
}

func one(ctx context.Context, h history.Host, o Options) Result {
	r := Result{
		Host: h.Host, Port: h.Port, Visits: h.Visits, LastVisit: h.LastVisit,
		Sources: h.Sources, HTTPOnly: h.HTTPOnly,
		Probes: map[probe.Kind]*probe.Result{},
	}
	r.Internal, r.InternalReason = classify.InternalByName(h.Host, o.InternalSuffix)
	if !r.Internal && o.ResolveInternal {
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := o.Resolver.LookupIPAddr(rctx, h.Host)
		cancel()
		if err == nil {
			ips := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				ips = append(ips, a.IP)
			}
			r.Internal, r.InternalReason = classify.InternalByAddrs(ips)
		}
	}

	run := func(k probe.Kind) probe.Result {
		res := probe.Run(ctx, o.Dialer, h.Host, h.Port, k, o.Timeout)
		r.Probes[k] = &res
		return res
	}
	a := run(probe.KindBrowser)
	switch a.ErrorKind {
	case "dns", "proxy":
		// Nothing else can succeed; record the classical attempt for completeness.
	case "timeout", "refused", "not-tls":
		run(probe.KindClassical)
	default:
		run(probe.KindPQOnly)
		if !o.SkipCNSA {
			run(probe.KindCNSA)
		}
		run(probe.KindClassical)
	}

	// Trust: evaluate the first certificate chain we received.
	for _, k := range []probe.Kind{probe.KindBrowser, probe.KindClassical, probe.KindPQOnly} {
		if p := r.Probes[k]; p != nil && len(p.Certificates()) > 0 {
			r.Trust = o.Trust.Evaluate(h.Host, p.Certificates(), r.Internal)
			break
		}
	}
	if r.Trust.Status == "" {
		r.Trust.Status = trust.Unknown
	}

	flat := map[probe.Kind]probe.Result{}
	for k, v := range r.Probes {
		flat[k] = *v
	}
	r.Assessment = classify.Assess(flat, r.Trust.Status, o.Policy)
	r.Priority = classify.Priority(r.Assessment.Severity, r.Visits, r.LastVisit, o.Now)
	return r
}

// SortForReport orders results: highest priority first, then visits.
func SortForReport(rs []Result) {
	sort.SliceStable(rs, func(i, j int) bool {
		if rs[i].Priority != rs[j].Priority {
			return rs[i].Priority > rs[j].Priority
		}
		return rs[i].Visits > rs[j].Visits
	})
}
