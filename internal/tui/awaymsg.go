package tui

import (
	"github.com/aghman/openaim/internal/awaymsg"
	"github.com/aghman/openaim/internal/termtext"
)

// awayText is a buddy's away message, expanded for us (internal/awaymsg)
// and cleaned for the screen. %n is the display name we offer buddies, else
// our key ID.
func (m *Model) awayText(msg string) string {
	name := awaymsg.ReaderName(m.status.GetDisplayName(), m.status.GetKeyId())
	return termtext.Clean(awaymsg.Expand(msg, name, m.opt.Now()))
}
