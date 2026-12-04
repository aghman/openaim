// Package metrics is the daemon's local metrics (design §9): counters,
// gauges and latency summaries in a registry the daemon owns, read as a
// snapshot through the local API and, only when an operator asks for it,
// served in the Prometheus text format on a loopback address.
//
// Nothing here is global and nothing is sent anywhere. Metrics never carry
// message content, identity keys or peer IDs: the only labels are a few
// fixed enums (Kind, Transport, Route, Result), and a label value outside
// its enum is recorded as Other.
package metrics

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// Type is a metric family's type.
type Type int

const (
	CounterType Type = iota + 1
	GaugeType
	SummaryType
)

func (t Type) String() string {
	switch t {
	case CounterType:
		return "counter"
	case GaugeType:
		return "gauge"
	case SummaryType:
		return "summary"
	}
	return "unknown"
}

// Other is recorded for a label value outside its enum.
const Other = "other"

// Label is a label name and the only values it may take.
type Label struct {
	Name   string
	Values []string
}

// The label names a metric may use. Each metric gives its own values, a
// fixed set; nothing derived from a peer, a buddy or a message can become
// a label value.
const (
	LabelKind      = "kind"      // frame kind
	LabelTransport = "transport" // ip, mesh, local
	LabelRoute     = "route"     // direct, relay, mesh, none
	LabelResult    = "result"    // the outcome of an operation
)

// Frame kinds, transports and routes.
var (
	Kind      = Label{LabelKind, []string{"data", "data_ip", "first_contact", "first_contact_ip"}}
	Transport = Label{LabelTransport, []string{"ip", "mesh", "local"}}
	// Route is how a buddy was reached: a direct connection, a relay
	// circuit, or no known route. Mesh and mailbox routes come in M2/M3.
	Route = Label{LabelRoute, []string{"direct", "relay", "mesh", "none"}}
)

// Result is the result label with the given values.
func Result(values ...string) Label { return Label{LabelResult, values} }

var allowedLabels = []string{LabelKind, LabelTransport, LabelRoute, LabelResult}

func (l Label) value(v string) string {
	if slices.Contains(l.Values, v) {
		return v
	}
	return Other
}

// Registry holds metric families. It is safe for concurrent use.
type Registry struct {
	mu   sync.Mutex
	fams map[string]*family
}

// New returns an empty registry.
func New() *Registry { return &Registry{fams: map[string]*family{}} }

type family struct {
	name, help string
	typ        Type
	labels     []Label
	buckets    []float64 // summaries

	mu     sync.Mutex
	series map[string]*series // by joined label values

	fn func() float64 // func-backed counters and gauges
}

type series struct {
	values []string
	c      atomic.Uint64 // counters
	g      atomic.Uint64 // gauges: float64 bits
	s      *summary
}

func (r *Registry) add(f *family) *family {
	if f.name == "" || strings.ContainsFunc(f.name, func(c rune) bool {
		return !(c == '_' || c == ':' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9')
	}) {
		panic(fmt.Sprintf("metrics: bad metric name %q", f.name))
	}
	seen := map[string]bool{}
	for _, l := range f.labels {
		if !slices.Contains(allowedLabels, l.Name) || seen[l.Name] || len(l.Values) == 0 {
			panic(fmt.Sprintf("metrics: %s: label %q is not allowed", f.name, l.Name))
		}
		seen[l.Name] = true
	}
	f.series = map[string]*series{}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.fams[f.name]; dup {
		panic(fmt.Sprintf("metrics: %s registered twice", f.name))
	}
	r.fams[f.name] = f
	return f
}

// with returns the series for the label values, creating it.
func (f *family) with(values []string) *series {
	if len(values) != len(f.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d label values, got %d", f.name, len(f.labels), len(values)))
	}
	vs := make([]string, len(values))
	for i, v := range values {
		vs[i] = f.labels[i].value(v)
	}
	key := strings.Join(vs, "\x00")
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.series[key]
	if s == nil {
		s = &series{values: vs}
		if f.typ == SummaryType {
			s.s = newSummary(f.buckets)
		}
		f.series[key] = s
	}
	return s
}

// ---- counters

// Counter only goes up.
type Counter struct{ s *series }

// Inc adds one.
func (c Counter) Inc() { c.s.c.Add(1) }

// Add adds n.
func (c Counter) Add(n uint64) { c.s.c.Add(n) }

// CounterVec is a counter with labels.
type CounterVec struct{ f *family }

// With is the counter for the label values, in the order the labels were
// registered.
func (v CounterVec) With(values ...string) Counter { return Counter{v.f.with(values)} }

// Counter registers a counter without labels.
func (r *Registry) Counter(name, help string) Counter {
	return Counter{r.add(&family{name: name, help: help, typ: CounterType}).with(nil)}
}

// CounterVec registers a counter with labels. Series appear on first use.
func (r *Registry) CounterVec(name, help string, labels ...Label) CounterVec {
	return CounterVec{r.add(&family{name: name, help: help, typ: CounterType, labels: labels})}
}

// CounterFunc registers a counter read from fn at snapshot time, for
// counters a package keeps itself.
func (r *Registry) CounterFunc(name, help string, fn func() uint64) {
	r.add(&family{name: name, help: help, typ: CounterType, fn: func() float64 { return float64(fn()) }})
}

// ---- gauges

// Gauge goes up and down.
type Gauge struct{ s *series }

// Set sets the value.
func (g Gauge) Set(v float64) { g.s.g.Store(math.Float64bits(v)) }

// Add adds d (which may be negative).
func (g Gauge) Add(d float64) {
	for {
		old := g.s.g.Load()
		if g.s.g.CompareAndSwap(old, math.Float64bits(math.Float64frombits(old)+d)) {
			return
		}
	}
}

// Gauge registers a gauge without labels.
func (r *Registry) Gauge(name, help string) Gauge {
	return Gauge{r.add(&family{name: name, help: help, typ: GaugeType}).with(nil)}
}

// GaugeFunc registers a gauge read from fn at snapshot time.
func (r *Registry) GaugeFunc(name, help string, fn func() float64) {
	r.add(&family{name: name, help: help, typ: GaugeType, fn: fn})
}

// ---- summaries

// Summary records observations: their count, sum, min and max, and how
// many fell at or below each bucket bound.
type Summary struct{ s *series }

// Observe records one value.
func (s Summary) Observe(v float64) { s.s.s.observe(v) }

// SummaryVec is a summary with labels.
type SummaryVec struct{ f *family }

// With is the summary for the label values.
func (v SummaryVec) With(values ...string) Summary { return Summary{v.f.with(values)} }

// Summary registers a summary without labels. buckets are upper bounds,
// in increasing order.
func (r *Registry) Summary(name, help string, buckets []float64) Summary {
	return Summary{r.add(&family{name: name, help: help, typ: SummaryType, buckets: checkBuckets(name, buckets)}).with(nil)}
}

// SummaryVec registers a summary with labels.
func (r *Registry) SummaryVec(name, help string, buckets []float64, labels ...Label) SummaryVec {
	return SummaryVec{r.add(&family{name: name, help: help, typ: SummaryType, buckets: checkBuckets(name, buckets), labels: labels})}
}

func checkBuckets(name string, b []float64) []float64 {
	for i := range b {
		if math.IsNaN(b[i]) || math.IsInf(b[i], 0) || i > 0 && b[i] <= b[i-1] {
			panic(fmt.Sprintf("metrics: %s: buckets must be finite and increasing", name))
		}
	}
	return slices.Clone(b)
}

type summary struct {
	mu       sync.Mutex
	bounds   []float64
	counts   []uint64 // per bucket, not cumulative
	count    uint64
	sum      float64
	min, max float64
}

func newSummary(bounds []float64) *summary {
	return &summary{bounds: bounds, counts: make([]uint64, len(bounds))}
}

func (s *summary) observe(v float64) {
	if math.IsNaN(v) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.count == 0 || v < s.min {
		s.min = v
	}
	if s.count == 0 || v > s.max {
		s.max = v
	}
	s.count++
	s.sum += v
	if i, _ := slices.BinarySearch(s.bounds, v); i < len(s.bounds) {
		s.counts[i]++
	}
}

func (s *summary) value() *SummaryValue {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := &SummaryValue{Count: s.count, Sum: s.sum, Min: s.min, Max: s.max}
	var cum uint64
	for i, b := range s.bounds {
		cum += s.counts[i]
		v.Buckets = append(v.Buckets, Bucket{UpperBound: b, Count: cum})
	}
	return v
}

// ---- snapshots

// Snapshot is every metric's value at one moment, families by name.
type Snapshot struct {
	Families []Family
}

// Family is one metric and its series, sorted by label values.
type Family struct {
	Name, Help string
	Type       Type
	Series     []Series
}

// Series is one combination of label values.
type Series struct {
	Labels []LabelPair
	// Value is a counter's or gauge's value.
	Value float64
	// Summary is set for summaries.
	Summary *SummaryValue
}

// LabelPair is a label and its value.
type LabelPair struct{ Name, Value string }

// SummaryValue is a summary's state. Buckets are cumulative: each counts
// the observations at or below its bound.
type SummaryValue struct {
	Count    uint64
	Sum      float64
	Min, Max float64 // zero while Count is zero
	Buckets  []Bucket
}

// Mean is Sum/Count, or 0.
func (s SummaryValue) Mean() float64 {
	if s.Count == 0 {
		return 0
	}
	return s.Sum / float64(s.Count)
}

// Bucket is a cumulative count of observations at or below UpperBound.
type Bucket struct {
	UpperBound float64
	Count      uint64
}

// Snapshot reads every metric.
func (r *Registry) Snapshot() Snapshot {
	r.mu.Lock()
	fams := make([]*family, 0, len(r.fams))
	for _, f := range r.fams {
		fams = append(fams, f)
	}
	r.mu.Unlock()
	slices.SortFunc(fams, func(a, b *family) int { return strings.Compare(a.name, b.name) })
	out := Snapshot{Families: make([]Family, 0, len(fams))}
	for _, f := range fams {
		out.Families = append(out.Families, f.snapshot())
	}
	return out
}

func (f *family) snapshot() Family {
	out := Family{Name: f.name, Help: f.help, Type: f.typ}
	if f.fn != nil {
		out.Series = []Series{{Value: f.fn()}}
		return out
	}
	f.mu.Lock()
	ss := make([]*series, 0, len(f.series))
	for _, s := range f.series {
		ss = append(ss, s)
	}
	f.mu.Unlock()
	slices.SortFunc(ss, func(a, b *series) int { return slices.Compare(a.values, b.values) })
	for _, s := range ss {
		sv := Series{}
		for i, v := range s.values {
			sv.Labels = append(sv.Labels, LabelPair{f.labels[i].Name, v})
		}
		switch f.typ {
		case CounterType:
			sv.Value = float64(s.c.Load())
		case GaugeType:
			sv.Value = math.Float64frombits(s.g.Load())
		case SummaryType:
			sv.Summary = s.s.value()
		}
		out.Series = append(out.Series, sv)
	}
	return out
}

// Family returns the named family, or nil.
func (s Snapshot) Family(name string) *Family {
	i, ok := slices.BinarySearchFunc(s.Families, name, func(f Family, n string) int { return strings.Compare(f.Name, n) })
	if !ok {
		return nil
	}
	return &s.Families[i]
}

// Value is the sum of the named counter's or gauge's series whose labels
// include all of match (name=value pairs, e.g. "route", "relay"); 0 if
// there are none.
func (s Snapshot) Value(name string, match ...string) float64 {
	f := s.Family(name)
	if f == nil {
		return 0
	}
	var total float64
	for _, sr := range f.Series {
		if sr.matches(match) {
			total += sr.Value
		}
	}
	return total
}

// SummaryOf merges the named summary's series whose labels include all of
// match: counts and sums add, min and max are over all of them.
func (s Snapshot) SummaryOf(name string, match ...string) SummaryValue {
	var out SummaryValue
	f := s.Family(name)
	if f == nil {
		return out
	}
	for _, sr := range f.Series {
		v := sr.Summary
		if v == nil || !sr.matches(match) || v.Count == 0 {
			continue
		}
		if out.Count == 0 || v.Min < out.Min {
			out.Min = v.Min
		}
		if out.Count == 0 || v.Max > out.Max {
			out.Max = v.Max
		}
		out.Count += v.Count
		out.Sum += v.Sum
		if out.Buckets == nil {
			out.Buckets = slices.Clone(v.Buckets)
		} else {
			for i := range out.Buckets {
				out.Buckets[i].Count += v.Buckets[i].Count
			}
		}
	}
	return out
}

// Label is the value of the series' label name, or "".
func (sr Series) Label(name string) string {
	for _, l := range sr.Labels {
		if l.Name == name {
			return l.Value
		}
	}
	return ""
}

func (sr Series) matches(match []string) bool {
	for i := 0; i+1 < len(match); i += 2 {
		if sr.Label(match[i]) != match[i+1] {
			return false
		}
	}
	return true
}
