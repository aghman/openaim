package main

import (
	"context"
	"strings"
	"testing"
)

func TestMetricsCommand(t *testing.T) {
	t.Parallel()
	x := newH(t)
	bob := peer(t, 2)
	x.ok("add", bob.Public().String(), "--petname", "bob")
	ctx := context.Background()
	f := sealFrom(t, bob, x.me.Public(), 1, "hi")[0]
	for range 2 { // delivered, then a duplicate
		if _, err := x.d.Node().HandleFrame(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	tampered := []byte(string(f))
	tampered[len(tampered)-1] ^= 1
	if _, err := x.d.Node().HandleFrameFrom(ctx, "ip", tampered); err == nil {
		t.Fatal("tampered frame accepted")
	}

	// Human: one line per series, label values and numbers only.
	r := x.ok("metrics")
	for _, want := range []string{
		"METRIC", "LABELS", "VALUE",
		"openaim_frames_received_total",
		"kind=data,transport=local",
		"openaim_frames_dedup_hits_total",
		"openaim_frames_aead_failures_total",
		"kind=data,transport=ip",
		"openaim_uptime_seconds",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("metrics lacks %q:\n%s", want, r.stdout)
		}
	}
	line := func(prefix, labels string) string {
		for l := range strings.SplitSeq(r.stdout, "\n") {
			if strings.HasPrefix(l, prefix+" ") && strings.Contains(l, " "+labels+" ") {
				return l
			}
		}
		t.Fatalf("no line %q %q in:\n%s", prefix, labels, r.stdout)
		return ""
	}
	if l := line("openaim_frames_received_total", "kind=data,transport=local"); !strings.HasSuffix(l, " 2") {
		t.Fatalf("frames received: %q", l)
	}
	if strings.Contains(r.stdout, bob.Public().String()) || strings.Contains(r.stdout, bob.Public().KeyID()) {
		t.Fatalf("a key in the metrics:\n%s", r.stdout)
	}

	// JSON: the whole snapshot, one object.
	m := jsonObj(t, x.ok("--json", "metrics").stdout)
	fams, ok := m["families"].([]any)
	if !ok || len(fams) == 0 || m["taken_at"] == nil {
		t.Fatalf("metrics json %v", m)
	}
	var aead map[string]any
	for _, f := range fams {
		if fm := f.(map[string]any); fm["name"] == "openaim_frames_aead_failures_total" {
			aead = fm
		}
	}
	if aead == nil || aead["type"] != "METRIC_TYPE_COUNTER" {
		t.Fatalf("aead family %v", aead)
	}
	s := aead["series"].([]any)[0].(map[string]any)
	if s["value"] != 1.0 {
		t.Fatalf("aead series %v", s)
	}
	x.code(exitUsage, "metrics", "extra")

	// status --verbose has the compact section; plain status doesn't, and
	// --json status stays the status.
	r = x.ok("status", "--verbose")
	for _, want := range []string{"Inbound", "3 frame(s), 1 message(s); 1 duplicate(s)", "Rejected", "1 AEAD failure(s)", "Handles"} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("verbose status lacks %q:\n%s", want, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "Delivery") {
		t.Fatalf("an offline daemon shows delivery metrics:\n%s", r.stdout)
	}
	if r := x.ok("status"); strings.Contains(r.stdout, "Inbound") {
		t.Fatalf("terse status shows metrics:\n%s", r.stdout)
	}
	if m := jsonObj(t, x.ok("--json", "status", "--verbose").stdout); m["families"] != nil || m["identity_key"] == nil {
		t.Fatalf("status json %v", m)
	}
}
