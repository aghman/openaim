package airtime

import "github.com/aghman/openaim/internal/metrics"

// RegisterMetrics registers the governor's counters and gauges (design §9:
// airtime used vs. budget, radio channel utilization), read from Status
// when a snapshot is taken:
//
//	openaim_airtime_<class>_{sent,failed,stale,superseded,canceled}_total
//	openaim_airtime_<class>_queued
//	openaim_airtime_{budget,used,local_used}_seconds, openaim_airtime_busy
//	openaim_radio_channel_utilization_percent, openaim_radio_air_util_tx_percent,
//	openaim_radio_queue_free
//
// The class is in the name rather than a label, as metrics allows only a
// few fixed label names.
func (g *Governor) RegisterMetrics(r *metrics.Registry) {
	for c := range Class(NumClasses) {
		for _, m := range []struct {
			name, help string
			get        func(Counts) uint64
		}{
			{"sent", "frames handed to the radio", func(n Counts) uint64 { return n.Sent }},
			{"failed", "frames the radio refused or the link failed to take", func(n Counts) uint64 { return n.Failed }},
			{"stale", "frames dropped after going stale in the queue", func(n Counts) uint64 { return n.Stale }},
			{"superseded", "frames replaced in the queue by a newer one", func(n Counts) uint64 { return n.Superseded }},
			{"canceled", "frames canceled while queued", func(n Counts) uint64 { return n.Canceled }},
		} {
			r.CounterFunc("openaim_airtime_"+c.String()+"_"+m.name+"_total", "Airtime governor: "+c.String()+" "+m.help+".",
				func() uint64 { return m.get(g.Status().Counts[c]) })
		}
		r.GaugeFunc("openaim_airtime_"+c.String()+"_queued", "Airtime governor: "+c.String()+" frames waiting.",
			func() float64 { return float64(g.Status().Queued[c]) })
	}
	gauges := []struct {
		name, help string
		get        func(Status) float64
	}{
		{"openaim_airtime_budget_seconds", "Airtime budget per hour (the duty cycle).",
			func(s Status) float64 { return s.Budget.Seconds() }},
		{"openaim_airtime_used_seconds", "Airtime counted against the budget (the radio's air_util_tx when known).",
			func(s Status) float64 { return s.Used.Seconds() }},
		{"openaim_airtime_local_used_seconds", "Estimated airtime of our own frames in the last hour.",
			func(s Status) float64 { return s.LocalUsed.Seconds() }},
		{"openaim_airtime_busy", "1 while the channel is busy and only IMs and acks are sent.",
			func(s Status) float64 { return b2f(s.Busy) }},
		{"openaim_radio_channel_utilization_percent", "The radio's last reported channel utilization.",
			func(s Status) float64 { return s.ChannelUtil }},
		{"openaim_radio_air_util_tx_percent", "The radio's last reported share of the last hour spent transmitting.",
			func(s Status) float64 { return s.AirUtilTx }},
		{"openaim_radio_queue_free", "Free slots in the radio's TX queue (estimated since its last QueueStatus).",
			func(s Status) float64 { return float64(s.QueueFree) }},
	}
	for _, m := range gauges {
		r.GaugeFunc(m.name, m.help, func() float64 { return m.get(g.Status()) })
	}
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
