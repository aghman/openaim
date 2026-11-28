package main

import (
	"regexp"
	"strings"
	"testing"

	"rsc.io/qr/coding"
)

// parseQR reads a plain (uncolored) drawing back into modules: dark[y][x].
// In the plain form blocks are light modules.
func parseQR(t *testing.T, lines []string) [][]bool {
	t.Helper()
	var grid [][]bool
	for i, l := range lines {
		rs := []rune(l)
		top, bottom := make([]bool, len(rs)), make([]bool, len(rs))
		for x, r := range rs {
			switch r {
			case '█':
			case '▀':
				bottom[x] = true
			case '▄':
				top[x] = true
			case ' ':
				top[x], bottom[x] = true, true
			default:
				t.Fatalf("line %d: unexpected %q", i, r)
			}
		}
		grid = append(grid, top, bottom)
	}
	return grid
}

// checkQR checks a drawing of text: the quiet zone, the symbol's fixed
// patterns and format information, and that its modules are the encoder's.
func checkQR(t *testing.T, text string, lines []string) {
	t.Helper()
	grid := parseQR(t, lines)
	want, err := qrEncode(text)
	if err != nil {
		t.Fatal(err)
	}
	n := want.Size
	total := n + 2*qrQuiet
	if len(lines) != (total+1)/2 {
		t.Fatalf("%d lines for a %d-module code", len(lines), n)
	}
	if (n-17)%4 != 0 || n < 21 {
		t.Fatalf("size %d is not a QR version", n)
	}
	for y := 0; y < total; y++ {
		if len(grid[y]) != total {
			t.Fatalf("row %d is %d wide, want %d", y, len(grid[y]), total)
		}
		for x := 0; x < total; x++ {
			in := x >= qrQuiet && x < qrQuiet+n && y >= qrQuiet && y < qrQuiet+n
			if !in && grid[y][x] {
				t.Fatalf("dark module in the quiet zone at %d,%d", x, y)
			}
		}
	}
	// The odd half row past the bottom is background (dark in plain form).
	if total%2 == 1 && len(grid) == total+1 {
		grid = grid[:total]
	}
	dark := func(x, y int) bool { return grid[y+qrQuiet][x+qrQuiet] }
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			if dark(x, y) != want.Black(x, y) {
				t.Fatalf("module %d,%d differs from the encoder's", x, y)
			}
		}
	}
	// Finder patterns in three corners: 7×7 dark ring, light ring, 3×3 core.
	for _, c := range [][2]int{{0, 0}, {n - 7, 0}, {0, n - 7}} {
		for dy := 0; dy < 7; dy++ {
			for dx := 0; dx < 7; dx++ {
				ring := max(abs(dx-3), abs(dy-3))
				if dark(c[0]+dx, c[1]+dy) != (ring != 2) {
					t.Fatalf("finder at %v broken at %d,%d", c, dx, dy)
				}
			}
		}
	}
	// Timing patterns alternate, and the dark module is dark.
	for i := 8; i < n-8; i++ {
		if dark(i, 6) != (i%2 == 0) || dark(6, i) != (i%2 == 0) {
			t.Fatalf("timing pattern broken at %d", i)
		}
	}
	if !dark(8, n-8) {
		t.Fatal("no dark module")
	}
	// Format information, both copies (read as ZXing does), must agree and
	// be a valid BCH(15,5) codeword for level L.
	bits := func(coords [][2]int) uint32 {
		var v uint32
		for _, c := range coords {
			v <<= 1
			if dark(c[0], c[1]) {
				v |= 1
			}
		}
		return v
	}
	var c1, c2 [][2]int
	for x := 0; x < 6; x++ {
		c1 = append(c1, [2]int{x, 8})
	}
	c1 = append(c1, [2]int{7, 8}, [2]int{8, 8}, [2]int{8, 7})
	for y := 5; y >= 0; y-- {
		c1 = append(c1, [2]int{8, y})
	}
	for y := n - 1; y >= n-7; y-- {
		c2 = append(c2, [2]int{8, y})
	}
	for x := n - 8; x < n; x++ {
		c2 = append(c2, [2]int{x, 8})
	}
	f1, f2 := bits(c1), bits(c2)
	if f1 != f2 {
		t.Fatalf("format copies differ: %015b %015b", f1, f2)
	}
	f := f1 ^ 0x5412
	rem := (f >> 10) << 10
	for i := 14; i >= 10; i-- {
		if rem&(1<<i) != 0 {
			rem ^= 0x537 << (i - 10)
		}
	}
	if rem != f&0x3ff {
		t.Fatalf("format bits %015b fail their BCH check", f1)
	}
	if level := f >> 13; level != 1 { // 01 is L
		t.Fatalf("error correction level bits %02b, want L", level)
	}
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*m")

func TestInviteQR(t *testing.T) {
	t.Parallel()
	x := newH(t)
	link := strings.TrimSpace(x.ok("invite").stdout)
	if strings.ContainsAny(link, "█▀▄") {
		t.Fatalf("plain invite drew a QR code: %q", link)
	}

	// Not a terminal, --qr explicit: the plain drawing, a blank line, the link.
	r := x.ok("invite", "--qr")
	lines := strings.Split(strings.TrimSuffix(r.stdout, "\n"), "\n")
	if len(lines) < 3 || lines[len(lines)-1] != link || lines[len(lines)-2] != "" || strings.Contains(r.stdout, "\x1b") {
		t.Fatalf("invite --qr:\n%s", r.stdout)
	}
	checkQR(t, link, lines[:len(lines)-2])
	if !strings.Contains(r.stderr, "no contact hint") {
		t.Fatalf("note: %q", r.stderr)
	}

	// A terminal with colors: black on white, the dark modules as blocks.
	r = x.cli(opts{tty: true}, "invite", "--qr")
	if r.code != 0 || !strings.Contains(r.stdout, "\x1b[30;107m") {
		t.Fatalf("tty invite --qr: %+v", r)
	}
	colored := strings.Split(strings.TrimSuffix(r.stdout, "\n"), "\n")
	colored = colored[:len(colored)-2]
	// Inverting the blocks gives the plain drawing back, but for the last
	// line: the code is an odd number of modules high, so its lower half is
	// past the bottom (white here, background in the plain form), and its
	// upper half is quiet zone. It is all white.
	if len(colored) != len(lines)-2 {
		t.Fatalf("colored drawing has %d lines, plain %d", len(colored), len(lines)-2)
	}
	inv := strings.NewReplacer("█", " ", " ", "█", "▀", "▄", "▄", "▀")
	for i, l := range colored {
		got := ansiRE.ReplaceAllString(l, "")
		if i == len(colored)-1 {
			if strings.Trim(got, " ") != "" {
				t.Fatalf("colored last line %q", got)
			}
			continue
		}
		if got = inv.Replace(got); got != lines[i] {
			t.Fatalf("colored line %d:\n%q\nplain:\n%q", i, got, lines[i])
		}
	}
	// NO_COLOR on a terminal: the plain drawing.
	r = x.cli(opts{tty: true, vars: map[string]string{"NO_COLOR": "1"}}, "invite", "--qr")
	if r.code != 0 || strings.Contains(r.stdout, "\x1b") || !strings.HasSuffix(r.stdout, "\n\n"+link+"\n") {
		t.Fatalf("NO_COLOR invite --qr: %+v", r)
	}

	// --json: the response, plus the plain drawing under "qr".
	m := jsonObj(t, x.ok("--json", "invite", "--qr", "--handle", "me.example.com").stdout)
	link2, _ := m["link"].(string)
	if !strings.Contains(link2, "?h=me.example.com") || m["identity_key"] != x.me.Public().String() {
		t.Fatalf("invite --qr json %v", m)
	}
	var qrLines []string
	for _, l := range m["qr"].([]any) {
		qrLines = append(qrLines, l.(string))
	}
	checkQR(t, link2, qrLines)
	if m := jsonObj(t, x.ok("--json", "invite").stdout); m["qr"] != nil {
		t.Fatalf("invite json has a qr without --qr: %v", m)
	}
}

func TestQREncode(t *testing.T) {
	// A long link with a relay-circuit contact hint still fits, and picks
	// the smallest version that holds it.
	long := "openaim:add/" + strings.Repeat("a", 52) + "?h=someone.example.com&c=" +
		"/dns4/relay.example.net/udp/4001/quic-v1/p2p/12D3KooWAbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGh/p2p-circuit"
	c, err := qrEncode(long)
	if err != nil {
		t.Fatal(err)
	}
	v := coding.Version((c.Size - 17) / 4)
	if coding.String(long).Bits(v) > v.DataBytes(coding.L)*8 || coding.String(long).Bits(v-1) <= (v-1).DataBytes(coding.L)*8 {
		t.Fatalf("version %d is not the smallest for %d bytes", v, len(long))
	}
	checkQR(t, long, strings.Split(strings.TrimSuffix(renderQR(c, false), "\n"), "\n"))
	if _, err := qrEncode(strings.Repeat("x", 3000)); err == nil {
		t.Fatal("encoded 3000 bytes")
	}
}
