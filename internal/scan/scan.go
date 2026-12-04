// Package scan runs the probes for each selected host and assembles results.
package scan

import (
	"context"
	"crypto/tls"
	"net"
	"sort"
	"sync"
	"time"

	"pqc-checker/internal/classify"
	"pqc-checker/internal/history"
	"pqc-checker/internal/pace"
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
	// Skipped is set when the host wasn't probed: SkipReason is
	// SkipInternal (-skip-internal) or SkipExternal (-internal-only).
	Skipped    bool   `json:"skipped,omitempty"`
	SkipReason string `json:"skipReason,omitempty"`
	SkipDetail string `json:"skipDetail,omitempty"`
}

// Skip reasons.
const (
	SkipInternal = "internal"
	SkipExternal = "external"
)

// Options control a scan.
type Options struct {
	// Pace sets parallelism, rate limits, per-domain spacing and whether all
	// probes run. The zero value means: only the needed probes, no limits.
	Pace pace.Profile
	// Concurrency overrides Pace.Concurrency when > 0.
	Concurrency    int
	Timeout        time.Duration
	Policy         string
	InternalSuffix []string
	Dialer         probe.Dialer
	Trust          *trust.Evaluator
	Resolver       *net.Resolver
	// Lookup overrides Resolver for the internal-address check (tests).
	Lookup          func(ctx context.Context, host string) ([]net.IPAddr, error)
	Now             time.Time
	Progress        func(done, total int, host string)
	ResolveInternal bool
	// SkipInternal leaves internal hosts (by name or, with ResolveInternal,
	// by resolved address) unprobed and marks them Skipped.
	SkipInternal bool
	// InternalOnly probes only internal hosts and marks the rest Skipped.
	// The caller must also pass a probe.GuardDialer as Dialer: that is what
	// guarantees no connection to a public address, even for a host that
	// is named like an internal one but resolves to a public address.
	InternalOnly bool
}

// Run scans hosts concurrently and returns results in input order.
//
// When the pace asks for one site per domain, a worker always takes the
// next host whose registrable domain has nothing in flight, so several
// subdomains of one vendor are never checked at the same time.
func Run(ctx context.Context, hosts []history.Host, o Options) []Result {
	conc := o.Concurrency
	if conc <= 0 {
		conc = o.Pace.Concurrency
	}
	if conc <= 0 {
		conc = 16
	}
	if o.Resolver == nil {
		o.Resolver = net.DefaultResolver
	}
	if o.Lookup == nil {
		o.Lookup = o.Resolver.LookupIPAddr
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	lim := pace.NewLimiter(o.Pace)
	q := newQueue(ctx, hosts, o.Pace.Exclusive)
	results := make([]Result, len(hosts))
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i, ok := q.take()
				if !ok {
					return
				}
				results[i] = one(ctx, hosts[i], o, lim)
				q.release(i)
				mu.Lock()
				done++
				if o.Progress != nil {
					o.Progress(done, len(hosts), hosts[i].Host)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	q.stop()
	// Hosts never started because the run was interrupted.
	for i := range results {
		if results[i].Host == "" {
			results[i] = notStarted(hosts[i])
		}
	}
	return results
}

func notStarted(h history.Host) Result {
	return Result{
		Host: h.Host, Port: h.Port, Visits: h.Visits, LastVisit: h.LastVisit, Sources: h.Sources, HTTPOnly: h.HTTPOnly,
		Probes:     map[probe.Kind]*probe.Result{},
		Trust:      trust.Verdict{Status: trust.Unknown},
		Assessment: classify.NotTestedAssessment("The scan was interrupted before this site was checked."),
	}
}

// queue hands out host indices in order, optionally keeping at most one
// host per registrable domain in flight.
type queue struct {
	mu        sync.Mutex
	cond      *sync.Cond
	pending   []int
	domains   []string
	busy      map[string]bool
	exclusive bool
	ctx       context.Context
	stopWatch chan struct{}
}

func newQueue(ctx context.Context, hosts []history.Host, exclusive bool) *queue {
	q := &queue{busy: map[string]bool{}, exclusive: exclusive, ctx: ctx, stopWatch: make(chan struct{})}
	q.cond = sync.NewCond(&q.mu)
	q.pending = make([]int, len(hosts))
	q.domains = make([]string, len(hosts))
	for i, h := range hosts {
		q.pending[i] = i
		q.domains[i] = pace.Domain(h.Host)
	}
	go func() {
		select {
		case <-ctx.Done():
			q.mu.Lock()
			q.cond.Broadcast()
			q.mu.Unlock()
		case <-q.stopWatch:
		}
	}()
	return q
}

func (q *queue) take() (int, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for {
		if q.ctx.Err() != nil || len(q.pending) == 0 {
			return -1, false
		}
		for j, i := range q.pending {
			d := q.domains[i]
			if q.exclusive && q.busy[d] {
				continue
			}
			q.pending = append(q.pending[:j], q.pending[j+1:]...)
			q.busy[d] = true
			return i, true
		}
		q.cond.Wait() // every pending host's domain is in flight
	}
}

func (q *queue) release(i int) {
	q.mu.Lock()
	delete(q.busy, q.domains[i])
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *queue) stop() { close(q.stopWatch) }

func one(ctx context.Context, h history.Host, o Options, lim *pace.Limiter) Result {
	r := Result{
		Host: h.Host, Port: h.Port, Visits: h.Visits, LastVisit: h.LastVisit,
		Sources: h.Sources, HTTPOnly: h.HTTPOnly,
		Probes: map[probe.Kind]*probe.Result{},
	}
	r.Internal, r.InternalReason = classify.InternalByName(h.Host, o.InternalSuffix)
	if !r.Internal && o.ResolveInternal {
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := o.Lookup(rctx, h.Host)
		cancel()
		if err == nil {
			ips := make([]net.IP, 0, len(addrs))
			for _, a := range addrs {
				ips = append(ips, a.IP)
			}
			r.Internal, r.InternalReason = classify.InternalByAddrs(ips)
		}
	}
	skip := func(reason, detail, hint string) Result {
		r.Skipped, r.SkipReason, r.SkipDetail = true, reason, detail
		r.Trust.Status = trust.Unknown
		r.Assessment = classify.NotTestedAssessment(hint)
		return r
	}
	if o.SkipInternal && r.Internal {
		return skip(SkipInternal, "", "Internal site skipped (-skip-internal).")
	}
	if o.InternalOnly && !r.Internal {
		return skip(SkipExternal, "", "External site not contacted (-internal-only).")
	}

	run := func(k probe.Kind) probe.Result {
		_ = lim.Wait(ctx, h.Host) // on cancellation probe.Run fails fast
		res := probe.Run(ctx, o.Dialer, h.Host, h.Port, k, o.Timeout)
		r.Probes[k] = &res
		return res
	}
	cnsaPolicy := o.Policy == classify.PolicyCNSA2
	a := run(probe.KindBrowser)
	if a.ErrorKind == "blocked" {
		// Named like an internal site, but the guard dialer found a public
		// address and refused to connect.
		r.Probes = map[probe.Kind]*probe.Result{}
		return skip(SkipExternal, a.Error, "Not contacted: the name looks internal but it resolves to a public address (-internal-only).")
	}
	switch a.ErrorKind {
	case "dns", "proxy":
		// Nothing else can succeed.
	case "timeout", "refused", "not-tls":
		run(probe.KindClassical) // is it reachable at all without PQ?
	default:
		switch {
		case !a.OK || o.Pace.FullProbes:
			// Full set, or A failed in the handshake: B and D tell
			// "PQ handshake breaks" apart from "unreachable".
			run(probe.KindPQOnly)
			if o.Pace.FullProbes || cnsaPolicy {
				run(probe.KindCNSA)
			}
			run(probe.KindClassical)
		default:
			// Only the probes the verdict needs (see classify.Assess):
			//  - A negotiated PQ: verdict is final; B can't change it.
			//  - A negotiated TLS <= 1.2: Legacy TLS; PQ needs TLS 1.3.
			//  - A classical TLS 1.3: B separates "supported, not
			//    preferred" from "classical only".
			//  - C only matters for the CNSA 2.0 policy, and not when A
			//    already negotiated an ML-KEM-1024 group.
			legacy := a.VersionNum != 0 && a.VersionNum < tls.VersionTLS13
			if !a.PQ && !legacy {
				run(probe.KindPQOnly)
			}
			if cnsaPolicy && !legacy && !a.CNSA2 {
				run(probe.KindCNSA)
			}
		}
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
