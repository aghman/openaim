package tui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	pb "github.com/aghman/openaim/internal/apipb"
)

// rings reports whether running cmd (and any batch it makes) rings the
// bell. Ticks must be short: they run.
func rings(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	switch msg := cmd().(type) {
	case tea.RawMsg:
		return msg.Msg == bel
	case tea.BatchMsg:
		for _, c := range msg {
			if rings(c) {
				return true
			}
		}
	}
	return false
}

func TestParseSounds(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]Sounds{"on": SoundsOn, "off": SoundsOff, "im-only": SoundsIMOnly} {
		if got, err := ParseSounds(in); err != nil || got != want || got.String() != in {
			t.Errorf("ParseSounds(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseSounds("loud"); err == nil {
		t.Error("ParseSounds accepted loud")
	}
}

func soundsHarness(t *testing.T, s Sounds) (*fake, *harness) {
	t.Helper()
	f := fourBuddies()
	opt := testOptions(f.connect)
	opt.Sounds = s
	opt.FlashFor = 50 * time.Millisecond
	h := start(t, opt)
	h.waitFor("connected", func() bool { return h.m.conn == connUp })
	return f, h
}

func TestIMBell(t *testing.T) {
	t.Parallel()
	_, h := soundsHarness(t, SoundsIMOnly)
	id := 0
	recv := func(key string) tea.Cmd {
		id++
		return h.m.event(ev(&pb.Event_MessageReceived{MessageReceived: incoming(string(rune('a'+id)), key, "hi")}))
	}

	h.keys("enter") // Alice, focused
	h.waitView("No messages yet with Alice")
	if rings(recv("kalice00")) {
		t.Error("bell for the focused conversation")
	}
	if !rings(recv("kbob0000")) {
		t.Error("no bell for another buddy")
	}
	dup := ev(&pb.Event_MessageReceived{MessageReceived: incoming("dup", "kbob0000", "hi")})
	h.m.event(dup)
	if rings(h.m.event(dup)) {
		t.Error("bell for a message we already had")
	}

	h.keys("tab") // the list has the focus; Alice is still open
	if !rings(recv("kalice00")) {
		t.Error("no bell for the open conversation without the focus")
	}
	h.keys("tab", "ctrl+n") // a dialog covers the conversation
	if !rings(recv("kalice00")) {
		t.Error("no bell under a dialog")
	}
	h.keys("esc")
	h.update(tea.BlurMsg{})
	if !rings(recv("kalice00")) {
		t.Error("no bell while the terminal is in the background")
	}
	h.update(tea.FocusMsg{})
	if rings(recv("kalice00")) {
		t.Error("bell after the terminal got the focus back")
	}

	// End to end: the bell reaches the terminal.
	f, h2 := soundsHarness(t, SoundsIMOnly)
	f.push(ev(&pb.Event_MessageReceived{MessageReceived: incoming("01", "kbob0000", "brb")}))
	h2.waitFor("bell", func() bool { return h2.bells == 1 })
}

func TestSoundsOff(t *testing.T) {
	t.Parallel()
	_, h := soundsHarness(t, SoundsOff)
	if rings(h.m.event(ev(&pb.Event_MessageReceived{MessageReceived: incoming("01", "kbob0000", "hi")}))) {
		t.Error("bell with sounds off")
	}
	dave := buddy("kdave000", "Dave", "Buddies", online, true)
	if rings(h.m.event(ev(&pb.Event_BuddyPresence{BuddyPresence: &pb.BuddyPresence{Buddy: dave, DoorOpen: true}}))) {
		t.Error("door bell with sounds off")
	}
	// The default model (no terminal) is silent.
	if New(Options{}).opt.Sounds != SoundsOff {
		t.Error("sounds on by default")
	}
}

func TestDoorFlash(t *testing.T) {
	t.Parallel()
	f, h := soundsHarness(t, SoundsIMOnly)
	dave := buddy("kdave000", "Dave", "Buddies", online, true)
	door := func(b *pb.Buddy, open bool) *pb.Event {
		return ev(&pb.Event_BuddyPresence{BuddyPresence: &pb.BuddyPresence{Buddy: b, DoorOpen: open, DoorClose: !open}})
	}
	if rings(h.m.event(door(dave, true))) {
		t.Error("door bell with im-only")
	}

	// The flash shows in the status bar, then goes.
	f.push(door(dave, true))
	h.waitView("Dave signed on")
	if l := h.line("Dave signed on"); !strings.Contains(l, "~me00 online") {
		t.Fatalf("flash not on the status bar: %q", l)
	}
	h.waitFor("flash to end", func() bool { return !strings.Contains(h.view(), "signed on") })
	if !strings.Contains(h.view(), "[Tab] switch") {
		t.Fatalf("hints not back after the flash:\n%s", h.view())
	}

	// A hostile name is cleaned; an error notice wins over a flash.
	evil := buddy("kcarol00", "Carol\x1b[2J", "Co-Workers", offline, true)
	f.push(door(evil, false))
	h.waitView("Carol�[2J signed off")
	h.m.setErr("not sent: boom")
	if v := h.view(); !strings.Contains(v, "not sent: boom") || strings.Contains(v, "signed off") {
		t.Fatalf("error notice hidden by the flash:\n%s", v)
	}

	// An unknown buddy doesn't flash.
	h.m.setNotice("")
	if h.m.event(door(buddy("kzed0000", "Zed", "Buddies", online, true), true)) != nil {
		t.Error("cue for a buddy not on the list")
	}

	// Sounds on: door events ring too.
	_, h2 := soundsHarness(t, SoundsOn)
	if !rings(h2.m.event(door(dave, true))) || !rings(h2.m.event(door(dave, false))) {
		t.Error("no door bell with sounds on")
	}
	if rings(h2.m.event(ev(&pb.Event_BuddyPresence{BuddyPresence: &pb.BuddyPresence{Buddy: dave}}))) {
		t.Error("bell for a presence change that isn't a door")
	}
}
