package main

import (
	"errors"
	"strings"

	"rsc.io/qr/coding"
)

// QR codes for invite links (`openaim invite --qr`), drawn with Unicode
// half blocks: one character cell holds two modules, one above the other.

// qrQuiet is the light border around the code, in modules (ISO/IEC 18004
// asks for 4).
const qrQuiet = 4

// qrEncode encodes text in byte mode at error correction level L (a
// terminal shows a clean image, so the smallest code is the easiest to
// scan), in the smallest version that holds it, with the mask the standard's
// penalty rules prefer.
func qrEncode(text string) (*coding.Code, error) {
	enc := coding.String(text)
	v := coding.Version(coding.MinVersion)
	for ; enc.Bits(v) > v.DataBytes(coding.L)*8; v++ {
		if v == coding.MaxVersion {
			return nil, errors.New("too long for a QR code")
		}
	}
	var best *coding.Code
	bestScore := -1
	for m := coding.Mask(0); m < 8; m++ {
		p, err := coding.NewPlan(v, coding.L, m)
		if err != nil {
			return nil, err
		}
		c, err := p.Encode(enc)
		if err != nil {
			return nil, err
		}
		if s := qrPenalty(c); bestScore < 0 || s < bestScore {
			best, bestScore = c, s
		}
	}
	return best, nil
}

// qrPenalty scores a masked code by the four rules of ISO/IEC 18004 §7.8.3:
// long runs, 2×2 blocks, finder-like patterns and dark/light imbalance.
// Lower is better.
func qrPenalty(c *coding.Code) int {
	n := c.Size
	at := func(x, y int, transpose bool) bool {
		if transpose {
			return c.Black(y, x)
		}
		return c.Black(x, y)
	}
	score := 0
	// Rule 1 and 3, along rows and then columns.
	finderA := []bool{true, false, true, true, true, false, true, false, false, false, false}
	finderB := []bool{false, false, false, false, true, false, true, true, true, false, true}
	for _, tr := range []bool{false, true} {
		for y := 0; y < n; y++ {
			run := 1
			for x := 1; x <= n; x++ {
				if x < n && at(x, y, tr) == at(x-1, y, tr) {
					run++
					continue
				}
				if run >= 5 {
					score += 3 + run - 5
				}
				run = 1
			}
			for x := 0; x+len(finderA) <= n; x++ {
				a, b := true, true
				for i := range finderA {
					m := at(x+i, y, tr)
					a = a && m == finderA[i]
					b = b && m == finderB[i]
				}
				if a {
					score += 40
				}
				if b {
					score += 40
				}
			}
		}
	}
	// Rule 2: 2×2 blocks of one color.
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			m := c.Black(x, y)
			if m {
				dark++
			}
			if x+1 < n && y+1 < n && m == c.Black(x+1, y) && m == c.Black(x, y+1) && m == c.Black(x+1, y+1) {
				score += 3
			}
		}
	}
	// Rule 4: how far the dark share is from half, in steps of 5%.
	pct := dark * 100 / (n * n)
	dev := pct - 50
	if dev < 0 {
		dev = -dev
	}
	return score + dev/5*10
}

// renderQR draws c with a quiet zone. With color it paints black modules on
// a white background, which scans on any terminal theme. Without color it
// can't choose the background, so it draws the light modules (and the quiet
// zone) as blocks in the text color and leaves the dark ones as spaces: the
// usual convention for terminals with light text on a dark background.
func renderQR(c *coding.Code, color bool) string {
	total := c.Size + 2*qrQuiet
	// dark says whether a module is dark; past the bottom of an odd-height
	// image it is whatever the line's background is.
	dark := func(x, y int) bool {
		if y >= total {
			return !color
		}
		return c.Black(x-qrQuiet, y-qrQuiet)
	}
	var b strings.Builder
	for y := 0; y < total; y += 2 {
		if color {
			b.WriteString("\x1b[30;107m")
		}
		for x := 0; x < total; x++ {
			top, bottom := dark(x, y), dark(x, y+1)
			if !color {
				top, bottom = !top, !bottom // draw the light ones
			}
			switch {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteByte(' ')
			}
		}
		if color {
			b.WriteString("\x1b[0m")
		}
		b.WriteByte('\n')
	}
	return b.String()
}
