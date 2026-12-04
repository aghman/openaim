// Package awaymsg expands the AIM away-message variables, for the clients
// (TUI and CLI) that show a buddy's away message.
package awaymsg

import (
	"strings"
	"time"
)

// Expand fills in the AIM away-message variables of a buddy's away
// message, as the reader (us) sees it:
//
//	%n  name, the reader's name (ours)
//	%d  today's date, e.g. "Nov 28, 2026"
//	%t  the time now, e.g. "13:02" (local)
//	%%  a literal %
//
// Nothing else is evaluated: any other % sequence, and a % at the end, is
// kept as written. The name is inserted as text, never expanded itself.
// The result is raw text from another person and must be cleaned
// (internal/termtext) before it is printed.
func Expand(msg, name string, now time.Time) string {
	if !strings.Contains(msg, "%") {
		return msg
	}
	now = now.Local()
	var b strings.Builder
	for {
		i := strings.IndexByte(msg, '%')
		if i < 0 || i == len(msg)-1 {
			b.WriteString(msg)
			return b.String()
		}
		b.WriteString(msg[:i])
		switch msg[i+1] {
		case 'n':
			b.WriteString(name)
		case 'd':
			b.WriteString(now.Format("Jan 2, 2006"))
		case 't':
			b.WriteString(now.Format("15:04"))
		case '%':
			b.WriteByte('%')
		default:
			b.WriteString(msg[i : i+2])
		}
		msg = msg[i+2:]
	}
}

// ReaderName is the name %n stands for: the display name we offer buddies
// (Status.display_name), else our key ID.
func ReaderName(displayName, keyID string) string {
	if displayName != "" {
		return displayName
	}
	return keyID
}
