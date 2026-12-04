package api

import (
	"testing"
	"time"

	"github.com/aghman/openaim/internal/airtime"
	"github.com/aghman/openaim/internal/daemon"
	"github.com/aghman/openaim/internal/transport/mesh"
)

func TestRadioPB(t *testing.T) {
	if radioPB(nil) != nil {
		t.Fatal("no radio, yet a radio status")
	}
	a := airtime.Status{DutyCycle: 10, Budget: 6 * time.Minute, Used: time.Minute}
	a.Queued[airtime.Ack] = 2
	a.Counts[airtime.IM].Sent = 5
	got := radioPB(&daemon.RadioStatus{Spec: "/dev/ttyUSB0", Connected: true, Node: 0xa1, Region: "EU_868",
		ModemPreset: "LONG_FAST", TelemetryAt: time.Now(), ChannelUtilization: 12.5, Channel: true, ChannelIndex: 2,
		Warnings: []mesh.Warning{{Code: mesh.WarnChannelUplink, Message: "uplink on"}}, Airtime: &a, FramesOut: 7})
	if got.GetNode() != 0xa1 || !got.GetHasTelemetry() || got.GetChannelUtilization() != 12.5 || got.GetChannelIndex() != 2 ||
		got.GetFramesOut() != 7 || len(got.GetWarnings()) != 1 || got.GetWarnings()[0].GetCode() != "channel-mqtt-uplink" {
		t.Fatalf("radio %v", got)
	}
	at := got.GetAirtime()
	if at.GetDutyCyclePercent() != 10 || at.GetUsed().AsDuration() != time.Minute || len(at.GetClasses()) != airtime.NumClasses ||
		at.GetClasses()[0].GetName() != "im" || at.GetClasses()[0].GetSent() != 5 || at.GetClasses()[1].GetQueued() != 2 {
		t.Fatalf("airtime %v", at)
	}
	if radioPB(&daemon.RadioStatus{Spec: "x"}).GetHasTelemetry() {
		t.Fatal("telemetry before any")
	}
}

func TestMessageRoutePB(t *testing.T) {
	m := messagePB(daemon.Message{Direction: daemon.Outgoing, Route: "mesh", IPOnly: true})
	if m.GetRoute() != "mesh" || !m.GetIpOnly() {
		t.Fatalf("message %v", m)
	}
	u := messageUpdatePB(daemon.MessageUpdate{Route: "mesh", Waiting: daemon.WaitingIPOnly})
	if u.GetRoute() != "mesh" || u.GetWaiting() != "ip-only" {
		t.Fatalf("update %v", u)
	}
}
