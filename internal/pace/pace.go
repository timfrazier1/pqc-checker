// Package pace controls how quickly and how widely PQC Checker connects.
//
// A pace profile sets how many sites are checked at once, a cap on new TLS
// handshakes per second across the whole run (with jitter so connections
// trickle out instead of arriving in lock-step), a minimum gap between
// handshakes to the same registrable domain, and whether every probe runs or
// only the ones needed for the verdict.
//
// The goal is to be polite to the network and the sites being checked and to
// avoid looking like a port sweep. It is not a way to hide from monitoring:
// the report and the console always say which pace was used.
package pace

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Profile names.
const (
	Low    = "low"
	Gentle = "gentle"
	Fast   = "fast"
)

// Default is the pace used when -pace isn't given.
const Default = Gentle

// Profile is one pace setting.
type Profile struct {
	Name        string        `json:"name"`
	Concurrency int           `json:"concurrency"`          // sites checked at once
	Rate        float64       `json:"rate"`                 // new handshakes per second, whole run; 0 = no cap
	Jitter      float64       `json:"jitter"`               // ± fraction applied to each interval
	DomainGap   time.Duration `json:"domainGapNs"`          // min gap between handshakes to one registrable domain; 0 = none
	Exclusive   bool          `json:"oneSitePerDomain"`     // at most one site per registrable domain in flight
	FullProbes  bool          `json:"fullProbes"`           // run all four probes instead of only the needed ones
	Custom      bool          `json:"customized,omitempty"` // a flag overrode part of the profile
}

var profiles = map[string]Profile{
	Low:    {Name: Low, Concurrency: 1, Rate: 1, Jitter: 0.3, DomainGap: 2 * time.Second, Exclusive: true},
	Gentle: {Name: Gentle, Concurrency: 4, Rate: 3, Jitter: 0.3, DomainGap: time.Second, Exclusive: true},
	Fast:   {Name: Fast, Concurrency: 16, FullProbes: true},
}

// Names lists the profiles from slowest to fastest.
func Names() []string { return []string{Low, Gentle, Fast} }

// Lookup returns the named profile.
func Lookup(name string) (Profile, error) {
	p, ok := profiles[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return Profile{}, fmt.Errorf("-pace must be one of %s", strings.Join(Names(), ", "))
	}
	return p, nil
}

// Override applies flag overrides. Zero values leave the profile unchanged.
func (p Profile) Override(concurrency int, rate float64, fullProbes bool) Profile {
	if concurrency > 0 && concurrency != p.Concurrency {
		p.Concurrency, p.Custom = concurrency, true
	}
	if rate > 0 && rate != p.Rate {
		p.Rate, p.Custom = rate, true
	}
	if fullProbes && !p.FullProbes {
		p.FullProbes, p.Custom = true, true
	}
	return p
}

// Describe is a one-line, human-readable summary.
func (p Profile) Describe() string {
	var b strings.Builder
	b.WriteString(p.Name)
	if p.Custom {
		b.WriteString(" (customized)")
	}
	fmt.Fprintf(&b, ": %d site", p.Concurrency)
	if p.Concurrency != 1 {
		b.WriteString("s")
	}
	b.WriteString(" at a time")
	if p.Rate > 0 {
		fmt.Fprintf(&b, ", up to %s new connections/s", trimFloat(p.Rate))
	} else {
		b.WriteString(", no rate cap")
	}
	if p.Exclusive {
		fmt.Fprintf(&b, ", one site per domain at a time (%s apart)", p.DomainGap)
	}
	if p.FullProbes {
		b.WriteString(", all four probes")
	} else {
		b.WriteString(", only the probes each verdict needs")
	}
	return b.String()
}

func trimFloat(f float64) string {
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", f), "0"), ".")
}

// Domain returns the grouping key for per-domain pacing: the registrable
// domain (eTLD+1, e.g. "microsoft.com" for "login.microsoftonline.microsoft.com"),
// or the host itself for IP addresses, single labels and public suffixes.
func Domain(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return host
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || d == "" {
		return host
	}
	return d
}

// Average handshakes per site, from the probe logic: with only the needed
// probes most sites take one handshake (PQC already used, or legacy TLS) and
// classical TLS 1.3 sites take two; failures take two or three.
const (
	avgProbesEssential = 1.6
	avgProbesFull      = 3.5
	avgHandshake       = 400 * time.Millisecond
)

// Estimate is a rough duration for checking the given hosts at this pace.
// It is the longest of: the global rate cap, the parallelism limit, and the
// longest chain of sites that share one registrable domain.
func (p Profile) Estimate(hosts []string) time.Duration {
	n := float64(len(hosts))
	if n == 0 {
		return 0
	}
	per := avgProbesEssential
	if p.FullProbes {
		per = avgProbesFull
	}
	handshakes := n * per
	conc := math.Max(1, float64(p.Concurrency))
	est := time.Duration(handshakes * float64(avgHandshake) / conc)
	if p.Rate > 0 {
		if r := time.Duration(handshakes / p.Rate * float64(time.Second)); r > est {
			est = r
		}
	}
	if p.Exclusive {
		counts := map[string]int{}
		top := 0
		for _, h := range hosts {
			d := Domain(h)
			counts[d]++
			if counts[d] > top {
				top = counts[d]
			}
		}
		gap := p.DomainGap
		if gap < avgHandshake {
			gap = avgHandshake
		}
		if c := time.Duration(float64(top) * per * float64(gap)); c > est {
			est = c
		}
	}
	return est
}

// FormatEstimate renders an estimate for people ("about 4 minutes").
func FormatEstimate(d time.Duration) string {
	switch {
	case d < 45*time.Second:
		return "under a minute"
	case d < 90*time.Second:
		return "about a minute"
	default:
		return fmt.Sprintf("about %d minutes", int(math.Round(d.Minutes())))
	}
}

// Limiter spaces out handshakes according to a profile. It is safe for
// concurrent use.
type Limiter struct {
	interval time.Duration
	jitter   float64
	gap      time.Duration

	mu         sync.Mutex
	nextGlobal time.Time
	lastDomain map[string]time.Time

	now   func() time.Time
	sleep func(context.Context, time.Duration) error
	rnd   func() float64
}

// NewLimiter returns a limiter for p, or nil when p sets no limits.
func NewLimiter(p Profile) *Limiter {
	if p.Rate <= 0 && p.DomainGap <= 0 {
		return nil
	}
	l := &Limiter{jitter: p.Jitter, gap: p.DomainGap, lastDomain: map[string]time.Time{},
		now: time.Now, sleep: sleepCtx, rnd: rand.Float64}
	if p.Rate > 0 {
		l.interval = time.Duration(float64(time.Second) / p.Rate)
	}
	return l
}

// Wait blocks until a new handshake to host may start, or ctx is done.
// A nil Limiter never waits.
func (l *Limiter) Wait(ctx context.Context, host string) error {
	if l == nil {
		return ctx.Err()
	}
	dom := Domain(host)

	// 1. Per-domain gap. Only one site per domain is in flight (the scan
	//    scheduler guarantees it when Exclusive is set), so this entry isn't
	//    contended and can be checked outside the global reservation.
	if l.gap > 0 {
		l.mu.Lock()
		last, ok := l.lastDomain[dom]
		now := l.now()
		l.mu.Unlock()
		if ok {
			if d := last.Add(l.gap).Sub(now); d > 0 {
				if err := l.sleep(ctx, d); err != nil {
					return err
				}
			}
		}
	}

	// 2. Reserve the next global slot.
	l.mu.Lock()
	now := l.now()
	at := now
	if l.interval > 0 {
		if l.nextGlobal.After(at) {
			at = l.nextGlobal
		}
		step := l.interval
		if l.jitter > 0 {
			step = time.Duration(float64(step) * (1 + l.jitter*(2*l.rnd()-1)))
		}
		l.nextGlobal = at.Add(step)
	}
	if l.gap > 0 {
		l.lastDomain[dom] = at
	}
	l.mu.Unlock()

	if d := at.Sub(now); d > 0 {
		return l.sleep(ctx, d)
	}
	return ctx.Err()
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TopDomains returns the registrable domains with the most hosts, for
// dry-run output.
func TopDomains(hosts []string, n int) []string {
	counts := map[string]int{}
	for _, h := range hosts {
		counts[Domain(h)]++
	}
	type kv struct {
		d string
		c int
	}
	var all []kv
	for d, c := range counts {
		if c > 1 {
			all = append(all, kv{d, c})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].c != all[j].c {
			return all[i].c > all[j].c
		}
		return all[i].d < all[j].d
	})
	var out []string
	for i := 0; i < len(all) && i < n; i++ {
		out = append(out, fmt.Sprintf("%s (%d)", all[i].d, all[i].c))
	}
	return out
}
