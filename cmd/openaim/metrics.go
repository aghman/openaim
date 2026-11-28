package main

import (
	"context"
	"flag"
	"fmt"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/aghman/openaim/internal/apipb"
)

var rpcGetMetrics = func(c pb.DaemonClient, ctx context.Context, r *pb.GetMetricsRequest) (*pb.Metrics, error) {
	return c.GetMetrics(ctx, r)
}

// ---- metrics

var cmdMetrics = &command{
	name: "metrics", summary: "print the daemon's local metrics",
	help: `Prints every metric the daemon keeps (design §9, docs/metrics.md):
counters since it started, gauges, and summaries (count, mean, min, max).
Metrics stay on this machine; labels are fixed values (frame kind,
transport, route, result), never keys, peer IDs or message content.
--json prints the whole snapshot, buckets included.
`,
	setup: func(*flag.FlagSet) runFunc {
		return func(ctx context.Context, cl *cli, args []string) error {
			if err := nargs(args, 0, 0); err != nil {
				return err
			}
			m, err := unary(ctx, cl, rpcGetMetrics, &pb.GetMetricsRequest{})
			if err != nil {
				return err
			}
			if cl.g.json {
				return cl.emit(m)
			}
			t := &table{}
			t.row(cell{text: "METRIC", color: bold}, cell{text: "LABELS", color: bold}, cell{text: "VALUE", color: bold})
			for _, f := range m.GetFamilies() {
				for _, s := range f.GetSeries() {
					t.row(cell{text: clean(f.GetName())}, cell{text: labelText(s.GetLabels())}, cell{text: seriesText(f.GetType(), s)})
				}
			}
			t.write(cl.e.stdout, cl.style())
			return nil
		}
	},
}

func labelText(ls []*pb.MetricLabel) string {
	parts := make([]string, 0, len(ls))
	for _, l := range ls {
		parts = append(parts, clean(l.GetName())+"="+clean(l.GetValue()))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

func num(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// short rounds a summary statistic for display.
func short(v float64) string { return strconv.FormatFloat(v, 'g', 3, 64) }

func seriesText(t pb.MetricType, s *pb.MetricSeries) string {
	if t != pb.MetricType_METRIC_TYPE_SUMMARY {
		return num(s.GetValue())
	}
	v := s.GetSummary()
	if v.GetCount() == 0 {
		return "count 0"
	}
	return fmt.Sprintf("count %d, mean %s, min %s, max %s", v.GetCount(), short(v.GetSum()/float64(v.GetCount())),
		short(v.GetMin()), short(v.GetMax()))
}

// metricView reads values out of a snapshot.
type metricView map[string]*pb.MetricFamily

func viewOf(m *pb.Metrics) metricView {
	v := metricView{}
	for _, f := range m.GetFamilies() {
		v[f.GetName()] = f
	}
	return v
}

func (v metricView) has(name string) bool { return v[name] != nil }

// value sums the series of a counter or gauge whose labels include
// match (name, value pairs).
func (v metricView) value(name string, match ...string) float64 {
	var total float64
	for _, s := range v[name].GetSeries() {
		if seriesMatches(s, match) {
			total += s.GetValue()
		}
	}
	return total
}

// summary merges a summary's matching series.
func (v metricView) summary(name string, match ...string) (count uint64, sum, mx float64) {
	for _, s := range v[name].GetSeries() {
		if sv := s.GetSummary(); sv != nil && seriesMatches(s, match) && sv.GetCount() > 0 {
			count += sv.GetCount()
			sum += sv.GetSum()
			mx = max(mx, sv.GetMax())
		}
	}
	return count, sum, mx
}

func seriesMatches(s *pb.MetricSeries, match []string) bool {
	for i := 0; i+1 < len(match); i += 2 {
		found := false
		for _, l := range s.GetLabels() {
			if l.GetName() == match[i] && l.GetValue() == match[i+1] {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// metricsRows adds the compact metrics section to `status --verbose`. An
// older daemon without GetMetrics shows none.
func (cl *cli) metricsRows(ctx context.Context, t *table, label func(string) cell) error {
	c, err := cl.client()
	if err != nil {
		return err
	}
	cctx, cancel := cl.call(ctx)
	defer cancel()
	m, err := c.GetMetrics(cctx, &pb.GetMetricsRequest{})
	if status.Code(err) == codes.Unimplemented {
		return nil
	} else if err != nil {
		return cl.rpcErr(err)
	}
	v := viewOf(m)
	n := func(name string, match ...string) string { return num(v.value(name, match...)) }

	t.row(label("Inbound"), cell{text: fmt.Sprintf("%s frame(s), %s message(s); %s duplicate(s)",
		n("openaim_frames_received_total"), n("openaim_messages_reassembled_total"), n("openaim_frames_dedup_hits_total"))})
	rejects := cell{text: fmt.Sprintf("%s AEAD failure(s), %s replay(s), %s unknown tag(s), %s malformed",
		n("openaim_frames_aead_failures_total"), n("openaim_frames_replay_rejects_total"),
		n("openaim_frames_unknown_tag_total"), n("openaim_frames_malformed_total"))}
	if v.value("openaim_frames_aead_failures_total") > 0 || v.value("openaim_frames_replay_rejects_total") > 0 {
		rejects.color = yellow
	}
	t.row(label("Rejected"), rejects)
	t.row(label("Requests"), cell{text: fmt.Sprintf("%s received, %s rate-limited, %s dropped",
		n("openaim_first_contact_requests_total"), n("openaim_first_contact_rate_limited_total"), n("openaim_first_contact_dropped_total"))})
	handles := cell{text: fmt.Sprintf("%s re-check(s), %s warning(s), %s key-change warning(s)",
		n("openaim_handle_checks_total"), n("openaim_handle_warnings_total"), n("openaim_key_change_warnings_total"))}
	if v.value("openaim_key_change_warnings_total") > 0 {
		handles.color = yellow
	}
	t.row(label("Handles"), handles)
	if !v.has("openaim_acks_total") {
		return nil // offline
	}
	acked := fmt.Sprintf("%s acked (%s direct, %s relay)", n("openaim_acks_total"),
		n("openaim_acks_total", "route", "direct"), n("openaim_acks_total", "route", "relay"))
	if cnt, sum, mx := v.summary("openaim_ack_latency_seconds"); cnt > 0 {
		acked += fmt.Sprintf(", latency mean %ss max %ss", short(sum/float64(cnt)), short(mx))
	}
	acked += fmt.Sprintf(", %s retries, %s failed", n("openaim_router_retries_total"), n("openaim_delivery_failures_total"))
	t.row(label("Delivery"), cell{text: acked})
	t.row(label("Links"), cell{text: fmt.Sprintf("%s relay reset(s), %s move(s) to direct, %s/%s hole punch(es) ok, %s rotation(s)",
		n("openaim_ip_relay_resets_total"), n("openaim_ip_migrations_total"), n("openaim_ip_hole_punches_total", "result", "ok"),
		n("openaim_ip_hole_punches_total"), n("openaim_ip_rotations_total"))})
	t.row(label("Rendezvous"), cell{text: fmt.Sprintf("%s/%s published, %s/%s lookup(s) found, %s/%s reservation(s) ok",
		n("openaim_rendezvous_publishes_total", "result", "ok"), n("openaim_rendezvous_publishes_total"),
		n("openaim_rendezvous_lookups_total", "result", "ok"), n("openaim_rendezvous_lookups_total"),
		n("openaim_relay_reservations_total", "result", "ok"), n("openaim_relay_reservations_total"))})
	return nil
}
