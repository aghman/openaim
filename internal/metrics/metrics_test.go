package metrics

import (
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestCountersAndLabels(t *testing.T) {
	r := New()
	c := r.Counter("c_total", "a counter")
	v := r.CounterVec("frames_total", "frames", Kind, Transport)
	c.Inc()
	c.Add(2)
	v.With("data_ip", "ip").Inc()
	v.With("data_ip", "ip").Inc()
	v.With("data", "mesh").Inc()
	// Values outside the enum are recorded as Other, so nothing else can
	// become a label.
	v.With("12D3KooWsomepeer", "ip").Inc()
	v.With("data", "carrier pigeon").Inc()

	s := r.Snapshot()
	if got := s.Value("c_total"); got != 3 {
		t.Fatalf("c_total %v", got)
	}
	if got := s.Value("frames_total"); got != 5 {
		t.Fatalf("frames_total %v", got)
	}
	if got := s.Value("frames_total", "kind", "data_ip", "transport", "ip"); got != 2 {
		t.Fatalf("data_ip/ip %v", got)
	}
	if got := s.Value("frames_total", "kind", Other); got != 1 {
		t.Fatalf("other kind %v", got)
	}
	if got := s.Value("frames_total", "transport", Other); got != 1 {
		t.Fatalf("other transport %v", got)
	}
	for _, sr := range s.Family("frames_total").Series {
		if strings.Contains(sr.Label("kind"), "Koo") || strings.Contains(sr.Label("transport"), "pigeon") {
			t.Fatalf("free-form label value leaked: %+v", sr)
		}
	}
	if s.Family("nope") != nil || s.Value("nope") != 0 {
		t.Fatal("missing family")
	}
}

func TestGaugesAndFuncs(t *testing.T) {
	r := New()
	g := r.Gauge("g", "")
	g.Set(5)
	g.Add(-1.5)
	n := uint64(7)
	r.CounterFunc("f_total", "", func() uint64 { return n })
	r.GaugeFunc("gf", "", func() float64 { return 2.5 })
	n = 9
	s := r.Snapshot()
	if s.Value("g") != 3.5 || s.Value("f_total") != 9 || s.Value("gf") != 2.5 {
		t.Fatalf("%+v", s)
	}
	if f := s.Family("f_total"); f.Type != CounterType || len(f.Series) != 1 {
		t.Fatalf("%+v", f)
	}
}

func TestRegistrationChecks(t *testing.T) {
	mustPanic := func(what string, f func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s did not panic", what)
			}
		}()
		f()
	}
	r := New()
	r.Counter("x_total", "")
	mustPanic("duplicate", func() { r.Counter("x_total", "") })
	mustPanic("bad name", func() { r.Counter("x-y", "") })
	mustPanic("free-form label", func() { r.CounterVec("p_total", "", Label{"peer_id", []string{"a"}}) })
	mustPanic("repeated label", func() { r.CounterVec("q_total", "", Kind, Kind) })
	mustPanic("wrong arity", func() { r.CounterVec("w_total", "", Kind).With("data", "ip") })
	mustPanic("bad buckets", func() { r.Summary("s", "", []float64{1, 1}) })
}

func TestSummaryMath(t *testing.T) {
	r := New()
	s := r.Summary("lat_seconds", "", []float64{0.1, 1, 10})
	var sum float64
	for _, v := range []float64{0.05, 0.1, 0.5, 2, 30, math.NaN()} {
		s.Observe(v)
		if !math.IsNaN(v) {
			sum += v
		}
	}
	v := r.Snapshot().SummaryOf("lat_seconds")
	if v.Count != 5 || math.Abs(v.Sum-sum) > 1e-9 || v.Min != 0.05 || v.Max != 30 {
		t.Fatalf("%+v", v)
	}
	if m := v.Mean(); math.Abs(m-sum/5) > 1e-9 {
		t.Fatalf("mean %v", m)
	}
	want := []Bucket{{0.1, 2}, {1, 3}, {10, 4}} // cumulative; 30 is only in +Inf
	if len(v.Buckets) != len(want) {
		t.Fatalf("buckets %+v", v.Buckets)
	}
	for i := range want {
		if v.Buckets[i] != want[i] {
			t.Fatalf("bucket %d: %+v, want %+v", i, v.Buckets[i], want[i])
		}
	}
	if (SummaryValue{}).Mean() != 0 {
		t.Fatal("mean of nothing")
	}

	// Merging series: counts and sums add, min/max span them.
	sv := r.SummaryVec("att", "", []float64{1, 2}, Route)
	sv.With("relay").Observe(1)
	sv.With("relay").Observe(3)
	sv.With("direct").Observe(2)
	all := r.Snapshot().SummaryOf("att")
	if all.Count != 3 || all.Sum != 6 || all.Min != 1 || all.Max != 3 || all.Buckets[0].Count != 1 || all.Buckets[1].Count != 2 {
		t.Fatalf("merged %+v", all)
	}
	if rel := r.Snapshot().SummaryOf("att", "route", "relay"); rel.Count != 2 || rel.Max != 3 {
		t.Fatalf("relay %+v", rel)
	}
}

func TestConcurrentUse(t *testing.T) {
	r := New()
	c := r.CounterVec("c_total", "", Route)
	s := r.Summary("s", "", []float64{1})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 1000 {
				c.With("relay").Inc()
				s.Observe(0.5)
				r.Snapshot()
			}
		})
	}
	wg.Wait()
	snap := r.Snapshot()
	if snap.Value("c_total") != 8000 || snap.SummaryOf("s").Count != 8000 {
		t.Fatalf("lost updates: %v %v", snap.Value("c_total"), snap.SummaryOf("s").Count)
	}
}

const golden = `# HELP openaim_ack_latency_seconds Time from first send to full ACK.
# TYPE openaim_ack_latency_seconds histogram
openaim_ack_latency_seconds_bucket{route="relay",le="0.5"} 1
openaim_ack_latency_seconds_bucket{route="relay",le="2"} 2
openaim_ack_latency_seconds_bucket{route="relay",le="+Inf"} 3
openaim_ack_latency_seconds_sum{route="relay"} 6.75
openaim_ack_latency_seconds_count{route="relay"} 3
# HELP openaim_ack_latency_seconds_min Smallest observation of openaim_ack_latency_seconds.
# TYPE openaim_ack_latency_seconds_min gauge
openaim_ack_latency_seconds_min{route="relay"} 0.25
# HELP openaim_ack_latency_seconds_max Largest observation of openaim_ack_latency_seconds.
# TYPE openaim_ack_latency_seconds_max gauge
openaim_ack_latency_seconds_max{route="relay"} 5
# HELP openaim_frames_total Frames, with a "quoted" help\\backslash\nand a newline.
# TYPE openaim_frames_total counter
openaim_frames_total{kind="data_ip",transport="ip"} 2
openaim_frames_total{kind="other",transport="local"} 1
# TYPE openaim_queue gauge
openaim_queue -1.5
# HELP openaim_rotations_total Rotations.
# TYPE openaim_rotations_total counter
openaim_rotations_total 0
# HELP openaim_unused_seconds Never observed.
# TYPE openaim_unused_seconds histogram
openaim_unused_seconds_bucket{le="1"} 0
openaim_unused_seconds_bucket{le="+Inf"} 0
openaim_unused_seconds_sum 0
openaim_unused_seconds_count 0
`

func TestPrometheusGolden(t *testing.T) {
	r := New()
	f := r.CounterVec("openaim_frames_total", "Frames, with a \"quoted\" help\\backslash\nand a newline.", Kind, Transport)
	f.With("data_ip", "ip").Add(2)
	f.With("weird\"\n", "local").Inc()
	r.Gauge("openaim_queue", "").Set(-1.5)
	r.Counter("openaim_rotations_total", "Rotations.")
	lat := r.SummaryVec("openaim_ack_latency_seconds", "Time from first send to full ACK.", []float64{0.5, 2}, Route)
	for _, v := range []float64{0.25, 1.5, 5} {
		lat.With("relay").Observe(v)
	}
	r.Summary("openaim_unused_seconds", "Never observed.", []float64{1})
	var b strings.Builder
	if err := r.Snapshot().WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	if b.String() != golden {
		t.Fatalf("got:\n%s\nwant:\n%s", b.String(), golden)
	}
}

func TestEscapes(t *testing.T) {
	if got := escapeLabel("a\"b\\c\nd"); got != `a\"b\\c\nd` {
		t.Fatal(got)
	}
	for v, want := range map[float64]string{math.Inf(1): "+Inf", math.Inf(-1): "-Inf", math.NaN(): "NaN", 1e21: "1e+21", 0.1: "0.1"} {
		if got := formatFloat(v); got != want {
			t.Fatalf("%v: %s", v, got)
		}
	}
}

func TestHandler(t *testing.T) {
	r := New()
	r.Counter("x_total", "X.").Inc()
	srv := httptest.NewServer(Handler(r.Snapshot))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != ContentType || !strings.Contains(string(b), "x_total 1\n") {
		t.Fatalf("%d %q %s", resp.StatusCode, resp.Header.Get("Content-Type"), b)
	}
	if resp, err := http.Get(srv.URL + "/"); err != nil || resp.StatusCode != 404 {
		t.Fatalf("root: %v %v", resp, err)
	}
	if resp, err := http.Post(srv.URL+"/metrics", "text/plain", nil); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %v %v", resp, err)
	}
}

func TestCheckListen(t *testing.T) {
	for _, a := range []string{"127.0.0.1:9090", "[::1]:9090", "localhost:0", "127.0.0.2:1"} {
		if err := CheckListen(a, false); err != nil {
			t.Fatalf("%s: %v", a, err)
		}
	}
	for _, a := range []string{":9090", "0.0.0.0:9090", "[::]:9090", "192.168.1.5:9090", "example.com:9090"} {
		if err := CheckListen(a, false); !errors.Is(err, ErrNotLoopback) {
			t.Fatalf("%s: %v", a, err)
		}
		if err := CheckListen(a, true); err != nil {
			t.Fatalf("%s public: %v", a, err)
		}
	}
	for _, a := range []string{"127.0.0.1", "127.0.0.1:http", "127.0.0.1:70000", ""} {
		if err := CheckListen(a, true); err == nil || errors.Is(err, ErrNotLoopback) {
			t.Fatalf("%s: %v", a, err)
		}
	}
}
