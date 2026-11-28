package metrics

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// ContentType is the Prometheus text exposition format, version 0.0.4.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// WritePrometheus writes the snapshot in the Prometheus text format.
// Summaries are written as histograms (_bucket, _sum, _count), with their
// min and max as two gauge families, <name>_min and <name>_max, for the
// series that have observations.
func (s Snapshot) WritePrometheus(w io.Writer) error {
	bw := bufio.NewWriter(w)
	for _, f := range s.Families {
		writeHeader(bw, f.Name, f.Help, promType(f.Type))
		if f.Type != SummaryType {
			for _, sr := range f.Series {
				writeSample(bw, f.Name, sr.Labels, "", sr.Value)
			}
			continue
		}
		for _, sr := range f.Series {
			v := sr.Summary
			if v == nil {
				continue
			}
			for _, b := range v.Buckets {
				writeSample(bw, f.Name+"_bucket", sr.Labels, formatFloat(b.UpperBound), float64(b.Count))
			}
			writeSample(bw, f.Name+"_bucket", sr.Labels, "+Inf", float64(v.Count))
			writeSample(bw, f.Name+"_sum", sr.Labels, "", v.Sum)
			writeSample(bw, f.Name+"_count", sr.Labels, "", float64(v.Count))
		}
		for _, ext := range []struct {
			suffix, help string
			get          func(*SummaryValue) float64
		}{
			{"_min", "Smallest observation of " + f.Name + ".", func(v *SummaryValue) float64 { return v.Min }},
			{"_max", "Largest observation of " + f.Name + ".", func(v *SummaryValue) float64 { return v.Max }},
		} {
			wrote := false
			for _, sr := range f.Series {
				if sr.Summary == nil || sr.Summary.Count == 0 {
					continue
				}
				if !wrote {
					writeHeader(bw, f.Name+ext.suffix, ext.help, "gauge")
					wrote = true
				}
				writeSample(bw, f.Name+ext.suffix, sr.Labels, "", ext.get(sr.Summary))
			}
		}
	}
	return bw.Flush()
}

func promType(t Type) string {
	switch t {
	case CounterType:
		return "counter"
	case GaugeType:
		return "gauge"
	case SummaryType:
		return "histogram"
	}
	return "untyped"
}

func writeHeader(w *bufio.Writer, name, help, typ string) {
	if help != "" {
		fmt.Fprintf(w, "# HELP %s %s\n", name, escapeHelp(help))
	}
	fmt.Fprintf(w, "# TYPE %s %s\n", name, typ)
}

func writeSample(w *bufio.Writer, name string, labels []LabelPair, le string, v float64) {
	w.WriteString(name)
	if len(labels) > 0 || le != "" {
		w.WriteByte('{')
		for i, l := range labels {
			if i > 0 {
				w.WriteByte(',')
			}
			fmt.Fprintf(w, "%s=\"%s\"", l.Name, escapeLabel(l.Value))
		}
		if le != "" {
			if len(labels) > 0 {
				w.WriteByte(',')
			}
			fmt.Fprintf(w, "le=\"%s\"", le)
		}
		w.WriteByte('}')
	}
	w.WriteByte(' ')
	w.WriteString(formatFloat(v))
	w.WriteByte('\n')
}

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

var (
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
	labelEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`, `"`, `\"`)
)

func escapeHelp(s string) string  { return helpEscaper.Replace(s) }
func escapeLabel(s string) string { return labelEscaper.Replace(s) }

// Handler serves GET /metrics in the Prometheus text format, reading a
// fresh snapshot for each request.
func Handler(snapshot func() Snapshot) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Cache-Control", "no-store")
		snapshot().WritePrometheus(w)
	})
	return mux
}

// ErrNotLoopback: a metrics listen address that isn't loopback, without
// the explicit permission to serve beyond this machine.
var ErrNotLoopback = errors.New("metrics: listen address is not loopback")

// CheckListen checks a metrics listen address (host:port). The host must be
// a loopback IP or "localhost" unless public is set; an empty host (every
// interface) counts as public.
func CheckListen(addr string, public bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("metrics: listen address %q: %w", addr, err)
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return fmt.Errorf("metrics: listen address %q: bad port", addr)
	}
	if public {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("%w: %q (use 127.0.0.1 or [::1], or run --public to serve beyond this machine)", ErrNotLoopback, addr)
}
