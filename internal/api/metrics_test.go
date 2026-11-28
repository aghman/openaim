package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	pb "github.com/aghman/openaim/internal/apipb"
	"github.com/aghman/openaim/internal/metrics"
)

func TestGetMetrics(t *testing.T) {
	dir, _ := initDir(t)
	c := cfg(dir)
	c.MetricsListen = "127.0.0.1:0"
	d, err := Start(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Stop)
	conn, err := Dial(d.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	cl := pb.NewDaemonClient(conn)
	ctx := ctxT(t)

	// Two frames the frame layer can't parse.
	for range 2 {
		if _, err := d.Node().HandleFrameFrom(ctx, "ip", []byte{0xff}); err == nil {
			t.Fatal("garbage accepted")
		}
	}
	m, err := cl.GetMetrics(ctx, &pb.GetMetricsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if m.GetTakenAt() == nil || len(m.GetFamilies()) == 0 {
		t.Fatalf("metrics %v", m)
	}
	var found bool
	for _, f := range m.GetFamilies() {
		if f.GetName() != "openaim_frames_malformed_total" {
			continue
		}
		found = true
		if f.GetType() != pb.MetricType_METRIC_TYPE_COUNTER || len(f.GetSeries()) != 1 {
			t.Fatalf("family %v", f)
		}
		s := f.GetSeries()[0]
		if s.GetValue() != 2 || len(s.GetLabels()) != 2 || s.GetLabels()[0].GetName() != "kind" ||
			s.GetLabels()[0].GetValue() != "other" || s.GetLabels()[1].GetValue() != "ip" {
			t.Fatalf("series %v", s)
		}
	}
	if !found {
		t.Fatal("no openaim_frames_malformed_total")
	}

	// The Prometheus endpoint serves the same counters.
	resp, err := http.Get("http://" + d.MetricsAddr() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Header.Get("Content-Type") != metrics.ContentType ||
		!strings.Contains(string(b), `openaim_frames_malformed_total{kind="other",transport="ip"} 2`) {
		t.Fatalf("%s\n%s", resp.Header.Get("Content-Type"), b)
	}
	addr := d.MetricsAddr()
	d.Stop()
	if _, err := http.Get("http://" + addr + "/metrics"); err == nil {
		t.Fatal("metrics still served after stop")
	}
}

func TestMetricsListenRefusesNonLoopback(t *testing.T) {
	dir, _ := initDir(t)
	c := cfg(dir)
	c.MetricsListen = "0.0.0.0:0"
	if d, err := Start(context.Background(), c); !errors.Is(err, metrics.ErrNotLoopback) {
		if d != nil {
			d.Stop()
		}
		t.Fatalf("non-loopback metrics address: %v", err)
	}
	// The node was closed again: the data dir can be opened.
	d, _ := start(t, dir)
	if d.MetricsAddr() != "" {
		t.Fatal("metrics served without MetricsListen")
	}
}
