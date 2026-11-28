package tui

import (
	"context"
	"time"

	tea "charm.land/bubbletea/v2"
)

// Idle detection (design §11.1): the daemon marks us idle after 10 minutes
// without activity, but only once a frontend has reported some. The TUI
// reports key presses and pastes through the Activity RPC, at most once per
// Options.ActivityEvery (30 s):
//
//   - the first key after a quiet spell of ActivityEvery or more (such as
//     the first key after being idle) is reported at once;
//   - keys within the spell are folded into one trailing report, sent when
//     the spell ends, carrying the time of the latest key;
//   - every new connection reports the latest activity we saw (the TUI
//     starting counts), so a restarted daemon starts idle detection.
//
// Failed reports are dropped silently: the next key tries again.

const defaultActivityEvery = 30 * time.Second

type (
	activityMsg     struct{ err error }
	activityTickMsg struct{ gen int }
)

// noteActivity records a key press or paste and returns the report to send
// now, or a tick for the trailing report, or nil.
func (m *Model) noteActivity() tea.Cmd {
	now := m.opt.Now()
	m.lastActive = now
	if m.conn != connUp || m.client == nil {
		return nil // reported when the connection comes up
	}
	every := m.opt.ActivityEvery
	if m.actSent.IsZero() || now.Sub(m.actSent) >= every || now.Before(m.actSent) {
		return m.reportActivity(now)
	}
	m.actPending = true
	if m.actTimer {
		return nil
	}
	m.actTimer = true
	gen := m.gen
	return tea.Tick(m.actSent.Add(every).Sub(now), func(time.Time) tea.Msg { return activityTickMsg{gen} })
}

// activityTick sends the trailing report, if keys came in since the last.
func (m *Model) activityTick(msg activityTickMsg) tea.Cmd {
	if msg.gen != m.gen {
		return nil // a new connection reset the reports
	}
	m.actTimer = false
	if !m.actPending || m.conn != connUp || m.client == nil {
		return nil
	}
	return m.reportActivity(m.lastActive)
}

// resetActivity starts over on a new connection and reports the latest
// activity to it.
func (m *Model) resetActivity() tea.Cmd {
	m.actSent, m.actPending, m.actTimer = time.Time{}, false, false
	return m.reportActivity(m.lastActive)
}

func (m *Model) reportActivity(at time.Time) tea.Cmd {
	m.actSent, m.actPending = m.opt.Now(), false
	cl := m.client
	return func() tea.Msg {
		ctx, cancel := withTimeout(context.Background())
		defer cancel()
		return activityMsg{cl.Activity(ctx, at)}
	}
}
