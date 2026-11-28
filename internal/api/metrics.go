package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/aghman/openaim/internal/apipb"
	"github.com/aghman/openaim/internal/metrics"
)

func (s *server) GetMetrics(context.Context, *pb.GetMetricsRequest) (*pb.Metrics, error) {
	return metricsPB(s.n.Metrics(), s.n.Now()), nil
}

var metricTypes = map[metrics.Type]pb.MetricType{
	metrics.CounterType: pb.MetricType_METRIC_TYPE_COUNTER,
	metrics.GaugeType:   pb.MetricType_METRIC_TYPE_GAUGE,
	metrics.SummaryType: pb.MetricType_METRIC_TYPE_SUMMARY,
}

func metricsPB(snap metrics.Snapshot, at time.Time) *pb.Metrics {
	out := &pb.Metrics{TakenAt: timestamppb.New(at), Families: make([]*pb.MetricFamily, 0, len(snap.Families))}
	for _, f := range snap.Families {
		pf := &pb.MetricFamily{Name: f.Name, Help: f.Help, Type: metricTypes[f.Type]}
		for _, sr := range f.Series {
			ps := &pb.MetricSeries{Value: sr.Value}
			for _, l := range sr.Labels {
				ps.Labels = append(ps.Labels, &pb.MetricLabel{Name: l.Name, Value: l.Value})
			}
			if v := sr.Summary; v != nil {
				ps.Summary = &pb.MetricSummary{Count: v.Count, Sum: v.Sum, Min: v.Min, Max: v.Max}
				for _, b := range v.Buckets {
					ps.Summary.Buckets = append(ps.Summary.Buckets, &pb.MetricBucket{UpperBound: b.UpperBound, Count: b.Count})
				}
			}
			pf.Series = append(pf.Series, ps)
		}
		out.Families = append(out.Families, pf)
	}
	return out
}

// metricsServer serves the Prometheus endpoint (Config.MetricsListen).
type metricsServer struct {
	srv *http.Server
	lis net.Listener
}

// startMetrics listens on addr and serves /metrics. Without public, addr
// must be, and must resolve to, a loopback address.
func startMetrics(addr string, public bool, snapshot func() metrics.Snapshot, log *slog.Logger) (*metricsServer, error) {
	if err := metrics.CheckListen(addr, public); err != nil {
		return nil, err
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("metrics: %w", err)
	}
	if ta, ok := lis.Addr().(*net.TCPAddr); !public && (!ok || !ta.IP.IsLoopback()) {
		lis.Close()
		return nil, fmt.Errorf("%w: %s", metrics.ErrNotLoopback, lis.Addr())
	}
	m := &metricsServer{lis: lis, srv: &http.Server{
		Handler:           metrics.Handler(snapshot),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}}
	go func() {
		if err := m.srv.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("metrics endpoint stopped; the daemon goes on without it", "err", err)
		}
	}()
	return m, nil
}

func (m *metricsServer) close() {
	if m == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := m.srv.Shutdown(ctx); err != nil {
		m.srv.Close()
	}
}
