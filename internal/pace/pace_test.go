package pace

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProfilesAndOverrides(t *testing.T) {
	g, err := Lookup("GENTLE ")
	if err != nil || g.Name != Gentle || g.Concurrency != 4 || g.Rate != 3 || !g.Exclusive || g.FullProbes {
		t.Fatalf("gentle = %+v, %v", g, err)
	}
	if _, err := Lookup("turbo"); err == nil {
		t.Fatal("unknown pace accepted")
	}
	if Default != Gentle {
		t.Fatalf("default pace = %s", Default)
	}
	f, _ := Lookup(Fast)
	if !f.FullProbes || f.Rate != 0 || f.Exclusive || f.Concurrency != 16 {
		t.Fatalf("fast = %+v", f)
	}
	if o := g.Override(0, 0, false); o.Custom || o != g {
		t.Errorf("zero override changed the profile: %+v", o)
	}
	o := g.Override(2, 1.5, true)
	if o.Concurrency != 2 || o.Rate != 1.5 || !o.FullProbes || !o.Custom {
		t.Errorf("override = %+v", o)
	}
	if d := o.Describe(); !strings.Contains(d, "customized") || !strings.Contains(d, "1.5 new connections/s") {
		t.Errorf("describe = %q", d)
	}
}

func TestDomain(t *testing.T) {
	cases := map[string]string{
		"login.microsoftonline.com": "microsoftonline.com",
		"a.b.example.co.uk":         "example.co.uk",
		"WWW.Example.COM.":          "example.com",
		"intranet":                  "intranet",
		"10.1.2.3":                  "10.1.2.3",
		"2001:db8::1":               "2001:db8::1",
		"co.uk":                     "co.uk",
		"foo.github.io":             "foo.github.io", // github.io is a public suffix
	}
	for in, want := range cases {
		if got := Domain(in); got != want {
			t.Errorf("Domain(%q) = %q, want %q", in, got, want)
		}
	}
}

// fakeClock advances only when the limiter sleeps.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) Sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

func newTestLimiter(p Profile, c *fakeClock, r float64) *Limiter {
	l := NewLimiter(p)
	l.now, l.sleep, l.rnd = c.Now, c.Sleep, func() float64 { return r }
	return l
}

func TestLimiterGlobalRateAndJitterBounds(t *testing.T) {
	p, _ := Lookup(Gentle) // 3/s => 333 ms, ±30 %
	for _, r := range []float64{0, 0.5, 0.999} {
		c := &fakeClock{now: time.Unix(1000, 0)}
		l := newTestLimiter(p, c, r)
		start := c.Now()
		var times []time.Time
		for i := 0; i < 31; i++ {
			// Distinct domains: only the global rate applies.
			if err := l.Wait(context.Background(), fmt.Sprintf("www.site%d.com", i)); err != nil {
				t.Fatal(err)
			}
			times = append(times, c.Now())
		}
		for i := 1; i < len(times); i++ {
			gap := times[i].Sub(times[i-1])
			if gap < 233*time.Millisecond || gap > 434*time.Millisecond {
				t.Fatalf("r=%v: gap %d = %v, outside 333ms ±30%%", r, i, gap)
			}
		}
		total := times[len(times)-1].Sub(start)
		if r == 0.5 && (total < 9900*time.Millisecond || total > 10100*time.Millisecond) {
			t.Errorf("30 intervals at 3/s took %v, want ~10s", total)
		}
	}
}

func TestLimiterDomainGap(t *testing.T) {
	p := Profile{Name: "t", Rate: 100, DomainGap: time.Second, Exclusive: true}
	c := &fakeClock{now: time.Unix(1000, 0)}
	l := newTestLimiter(p, c, 0.5)
	var last time.Time
	for i := 0; i < 4; i++ {
		_ = l.Wait(context.Background(), "host"+string(rune('a'+i))+".example.com") // same eTLD+1
		if i > 0 && c.Now().Sub(last) < time.Second {
			t.Fatalf("handshake %d to the same domain only %v after the previous one", i, c.Now().Sub(last))
		}
		last = c.Now()
	}
	// A different domain isn't held back by the gap.
	before := c.Now()
	_ = l.Wait(context.Background(), "other.org")
	if d := c.Now().Sub(before); d > 20*time.Millisecond {
		t.Errorf("unrelated domain waited %v", d)
	}
}

func TestLimiterNilAndCancel(t *testing.T) {
	var l *Limiter
	if err := l.Wait(context.Background(), "x.com"); err != nil {
		t.Fatal(err)
	}
	f, _ := Lookup(Fast)
	if NewLimiter(f) != nil {
		t.Fatal("fast pace should have no limiter")
	}
	low, _ := Lookup(Low)
	real := NewLimiter(low)
	ctx, cancel := context.WithCancel(context.Background())
	_ = real.Wait(ctx, "a.com") // first is immediate
	cancel()
	start := time.Now()
	if err := real.Wait(ctx, "b.com"); err == nil {
		t.Fatal("expected cancellation error")
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("cancelled wait didn't return promptly")
	}
}

func TestLimiterConcurrentRealTime(t *testing.T) {
	// 20 handshakes at 50/s from 8 goroutines take at least 19 intervals.
	l := NewLimiter(Profile{Rate: 50})
	start := time.Now()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 20/8+1; i++ {
				if g*3+i < 20 {
					_ = l.Wait(context.Background(), "d.com")
				}
			}
		}(g)
	}
	wg.Wait()
	if el := time.Since(start); el < 19*20*time.Millisecond-20*time.Millisecond {
		t.Errorf("20 handshakes at 50/s finished in %v", el)
	}
}

func TestEstimate(t *testing.T) {
	hosts := make([]string, 300)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("h%d.example%d.com", i, i%120) // up to 3 sites per domain
	}
	g, _ := Lookup(Gentle)
	f, _ := Lookup(Fast)
	lo, _ := Lookup(Low)
	eg, ef, el := g.Estimate(hosts), f.Estimate(hosts), lo.Estimate(hosts)
	if !(ef < eg && eg < el) {
		t.Fatalf("estimates not ordered: fast %v, gentle %v, low %v", ef, eg, el)
	}
	if eg < 2*time.Minute || eg > 6*time.Minute {
		t.Errorf("gentle estimate for 300 sites = %v, want roughly 3-4 minutes", eg)
	}
	if el < 6*time.Minute || el > 15*time.Minute {
		t.Errorf("low estimate for 300 sites = %v", el)
	}
	// Many subdomains of one vendor are serialized.
	same := []string{}
	for i := 0; i < 60; i++ {
		same = append(same, fmt.Sprintf("s%d.vendor.com", i))
	}
	if g.Estimate(same) < 60*time.Second {
		t.Errorf("60 hosts of one domain at 1 s apart estimated %v", g.Estimate(same))
	}
	if FormatEstimate(30*time.Second) != "under a minute" || FormatEstimate(4*time.Minute) != "about 4 minutes" {
		t.Error("FormatEstimate")
	}
	if got := TopDomains([]string{"a.x.com", "b.x.com", "c.y.com", "z.org"}, 5); len(got) != 1 || got[0] != "x.com (2)" {
		t.Errorf("TopDomains = %v", got)
	}
}
