package airtime

import (
	"math"
	"testing"
	"time"
)

func ms(f float64) time.Duration { return time.Duration(math.Round(f * 1e6)) }

// A worked example of the Semtech formula for our canonical frame on
// LongFast: 200 B of frame + 22 B of Meshtastic overhead = 222 B.
//
//	Tsym      = 2^11 / 250 kHz                   = 8.192 ms (LDRO off: ≤ 16 ms)
//	Tpreamble = (16 + 4.25) · 8.192 ms            = 165.888 ms
//	num       = 8·222 − 4·11 + 28 + 16·1 − 0      = 1776
//	den       = 4 · (11 − 0)                      = 44
//	Npayload  = 8 + ceil(1776 / 44) · 5 = 8 + 41·5 = 213 symbols
//	Tpayload  = 213 · 8.192 ms                    = 1744.896 ms
//	ToA       = 165.888 + 1744.896                = 1910.784 ms
//
// That is design §6.2's "~2 s of airtime" for a 200 B frame.
func TestTimeOnAirLongFastWorkedExample(t *testing.T) {
	m, ok := LongFast.Modem()
	if !ok {
		t.Fatal("no LongFast")
	}
	if got := m.SymbolTime(); got != ms(8.192) {
		t.Fatalf("symbol time %v", got)
	}
	if m.ldro() {
		t.Fatal("LDRO on for LongFast")
	}
	if got := m.TimeOnAir(200 + DefaultOverhead); got != ms(1910.784) {
		t.Fatalf("LongFast 222 B: %v, want 1.910784s", got)
	}
	g, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if got := g.Airtime(200); got != ms(1910.784) {
		t.Fatalf("Governor.Airtime(200) = %v", got)
	}
	if got := g.Airtime(200); got < 1200*time.Millisecond || got > 2*time.Second {
		t.Fatalf("outside 1.2–2 s: %v", got)
	}
}

func TestTimeOnAirReferenceValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		m    Modem
		n    int
		want time.Duration
	}{
		// Semtech's LoRa calculator default case: SF7, 125 kHz, 4/5, 8-symbol
		// preamble, explicit header, CRC, 10 bytes: 12.544 + 28·1.024 ms.
		{"SF7BW125 10B", Modem{SpreadingFactor: 7, BandwidthHz: 125e3, CodingRate: 5, Preamble: 8}, 10, ms(41.216)},
		// LongSlow: Tsym = 32.768 ms, so LDRO is on (den = 4·10).
		// 8 + ceil((1776 − 48 + 44)/40)·8 = 8 + 45·8 = 368 symbols; + 20.25.
		{"LongSlow 222B", mustPreset(LongSlow), 222, ms(388.25 * 32.768)},
		// LongModerate: Tsym = 16.384 ms, LDRO on; 8 + ceil(1776/36)·8 = 408.
		{"LongModerate 222B", mustPreset(LongModerate), 222, ms(428.25 * 16.384)},
		// ShortTurbo: Tsym = 0.256 ms; 8 + ceil(1776/28)·5 = 328 symbols.
		{"ShortTurbo 222B", mustPreset(ShortTurbo), 222, ms(348.25 * 0.256)},
		// An empty payload: num = 0 − 44 + 28 + 16 = 0, so only the 8 header
		// symbols and the preamble.
		{"LongFast 0B", mustPreset(LongFast), 0, ms((20.25 + 8) * 8.192)},
	} {
		if got := tc.m.TimeOnAir(tc.n); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func mustPreset(p Preset) Modem {
	m, ok := p.Modem()
	if !ok {
		panic(p)
	}
	return m
}

// Slower presets take longer for the same packet; every preset is known.
func TestPresetsOrdered(t *testing.T) {
	order := []Preset{ShortTurbo, ShortFast, ShortSlow, MediumFast, MediumSlow, LongFast, LongModerate, LongSlow}
	var prev time.Duration
	for _, p := range order {
		got := mustPreset(p).TimeOnAir(222)
		if got <= prev {
			t.Errorf("%s: %v not slower than the preset before (%v)", p, got, prev)
		}
		prev = got
	}
	lt := mustPreset(LongTurbo).TimeOnAir(222)
	if lf := mustPreset(LongFast).TimeOnAir(222); lt >= lf {
		t.Errorf("LongTurbo %v not faster than LongFast %v", lt, lf)
	}
	if _, ok := Preset("VERY_FAST").Modem(); ok {
		t.Error("unknown preset accepted")
	}
}

func TestRegionDutyCycle(t *testing.T) {
	for _, tc := range []struct {
		region   string
		pct      float64
		enforced bool
	}{
		{"EU_868", 10, true},
		{"EU_433", 10, true},
		{"UA_868", 1, true},
		{"US", DefaultDutyCycle, false},
		{"", DefaultDutyCycle, false},
	} {
		pct, enf := RegionDutyCycle(tc.region)
		if pct != tc.pct || enf != tc.enforced {
			t.Errorf("%q: %v %v", tc.region, pct, enf)
		}
	}
	g, err := New(Config{Region: "UA_868"})
	if err != nil {
		t.Fatal(err)
	}
	if s := g.Status(); s.Budget != 36*time.Second {
		t.Errorf("UA_868 budget %v, want 36s", s.Budget)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	for _, cfg := range []Config{
		{Preset: "NOPE"},
		{DutyCycle: 150},
		{DutyCycle: -1},
		{LowClassShare: 2},
		{Modem: Modem{SpreadingFactor: 13, BandwidthHz: 125e3, CodingRate: 5}},
		{Modem: Modem{SpreadingFactor: 7, BandwidthHz: 125e3, CodingRate: 9}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%+v accepted", cfg)
		}
	}
}
