package tui

import (
	"fmt"
	"time"

	tea "charm.land/bubbletea/v2"

	pb "github.com/aghman/openaim/internal/apipb"
)

// Cues (design §11.2): the terminal bell for an incoming IM the user isn't
// looking at, and a status-bar flash when a buddy's door opens or closes
// (they come online or go offline). With Sounds set to SoundsOn the door
// events ring the bell as well.

// Sounds says when the TUI rings the terminal bell.
type Sounds int

const (
	// SoundsOff never rings the bell. It is the zero value, so a model
	// that isn't drawing on a terminal stays quiet.
	SoundsOff Sounds = iota
	// SoundsIMOnly rings it for incoming IMs outside the focused
	// conversation (openaim tui's default).
	SoundsIMOnly
	// SoundsOn rings it for those IMs and for door open/close.
	SoundsOn
)

// ParseSounds reads a --sounds value: on, off or im-only.
func ParseSounds(s string) (Sounds, error) {
	switch s {
	case "on":
		return SoundsOn, nil
	case "off":
		return SoundsOff, nil
	case "im-only":
		return SoundsIMOnly, nil
	}
	return SoundsOff, fmt.Errorf("--sounds must be on, off or im-only, not %q", s)
}

func (s Sounds) String() string {
	switch s {
	case SoundsOn:
		return "on"
	case SoundsIMOnly:
		return "im-only"
	}
	return "off"
}

const (
	bel             = "\a"
	defaultFlashFor = 5 * time.Second
)

type flashDoneMsg struct{ seq int }

func bell() tea.Cmd { return tea.Raw(bel) }

// imCue is the cue for a new incoming IM from key: the bell, unless that
// conversation is open, focused and in view on a focused terminal.
func (m *Model) imCue(key string) tea.Cmd {
	if m.opt.Sounds == SoundsOff {
		return nil
	}
	if key == m.open && m.focus == focusIM && m.dlg == nil && !m.blurred {
		return nil
	}
	return bell()
}

// doorCue flashes a buddy's door opening or closing in the status bar.
func (m *Model) doorCue(bp *pb.BuddyPresence) tea.Cmd {
	var text string
	switch {
	case bp.GetDoorOpen():
		text = displayName(bp.GetBuddy()) + " signed on"
	case bp.GetDoorClose():
		text = displayName(bp.GetBuddy()) + " signed off"
	default:
		return nil
	}
	m.flash, m.flashOpen = text, bp.GetDoorOpen()
	m.flashSeq++
	seq := m.flashSeq
	cmds := []tea.Cmd{tea.Tick(m.opt.FlashFor, func(time.Time) tea.Msg { return flashDoneMsg{seq} })}
	if m.opt.Sounds == SoundsOn {
		cmds = append(cmds, bell())
	}
	return tea.Batch(cmds...)
}

func (m *Model) flashDone(msg flashDoneMsg) {
	if msg.seq == m.flashSeq {
		m.flash = ""
	}
}
