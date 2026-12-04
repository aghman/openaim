package awaymsg

import (
	"testing"
	"time"
)

func TestExpand(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 28, 9, 5, 0, 0, time.Local)
	for _, c := range []struct{ in, want string }{
		{"", ""},
		{"at class", "at class"},
		{"hi %n!", "hi ~me00!"},
		{"left %d at %t", "left Nov 28, 2026 at 09:05"},
		{"100%% sure", "100% sure"},
		{"%%n is literal", "%n is literal"},
		{"%x %s %1 %", "%x %s %1 %"},
		{"%%%n%", "%~me00%"},
		{"%é", "%é"},
		{"%n%n", "~me00~me00"},
	} {
		if got := Expand(c.in, "~me00", now); got != c.want {
			t.Errorf("Expand(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// The name is inserted as text: never expanded itself.
	if got := Expand("%n", "%t", now); got != "%t" {
		t.Errorf("name expanded twice: %q", got)
	}
}

func TestReaderName(t *testing.T) {
	t.Parallel()
	if got := ReaderName("Alice", "~me00"); got != "Alice" {
		t.Errorf("ReaderName with a display name = %q", got)
	}
	if got := ReaderName("", "~me00"); got != "~me00" {
		t.Errorf("ReaderName without one = %q", got)
	}
}
