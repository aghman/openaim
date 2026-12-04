package airtime

import (
	"math"
	"time"
)

// Meshtastic packet sizes, from the firmware (src/mesh/RadioInterface.h and
// the generated meshtastic/mesh.pb.h, master and develop, December 2026).
const (
	// MaxLoRaPayload is the most a LoRa packet carries (MAX_LORA_PAYLOAD_LEN,
	// "max length of 255 per Semtech's datasheets on SX12xx").
	MaxLoRaPayload = 255

	// HeaderLen is Meshtastic's on-air PacketHeader (MESHTASTIC_HEADER_LENGTH):
	// to, from and id (4 bytes each), then flags, channel hash, next_hop and
	// relay_node (1 byte each). It is sent in the clear before the encrypted
	// payload.
	HeaderLen = 16

	// DataFramingLen is the protobuf framing of the meshtastic.Data message
	// around our bytes: a tag and a 2-byte varint for a private PortNum
	// (256–511), and a tag and a 2-byte length for a payload of 128 bytes or
	// more. It is also the firmware's own margin: 255 − 16 = 239 bytes of
	// encrypted Data, of which DATA_PAYLOAD_LEN = 233 may be payload.
	DataFramingLen = 6

	// DefaultOverhead is what Meshtastic puts on air on top of our frame for
	// a channel-encrypted packet (AES-CTR adds no bytes).
	DefaultOverhead = HeaderLen + DataFramingLen

	// PKCOverhead is what a Meshtastic PKC DM adds on top of that
	// (MESHTASTIC_PKC_OVERHEAD: an 8-byte tag and a 4-byte extra nonce). The
	// caller adds it to Item.Size for frames sent on the DM path.
	PKCOverhead = 12
)

// LDRO says whether the LoRa low data rate optimisation is on.
type LDRO int

const (
	// LDROAuto turns it on when a symbol lasts longer than 16 ms, as
	// Semtech recommends and as Meshtastic (through RadioLib) does.
	LDROAuto LDRO = iota
	LDROOn
	LDROOff
)

// Modem is a LoRa modulation: what time on air depends on.
type Modem struct {
	SpreadingFactor int     // 6–12
	BandwidthHz     float64 // e.g. 250e3
	CodingRate      int     // the denominator of 4/x: 5–8
	Preamble        int     // preamble symbols, not counting the 4.25 sync symbols
	ImplicitHeader  bool    // false: explicit header (Meshtastic)
	NoCRC           bool    // false: payload CRC on (Meshtastic)
	LowDataRate     LDRO
}

// Preset is a Meshtastic modem preset, named as in Config.LoRaConfig.ModemPreset.
type Preset string

const (
	ShortTurbo   Preset = "SHORT_TURBO"
	ShortFast    Preset = "SHORT_FAST"
	ShortSlow    Preset = "SHORT_SLOW"
	MediumFast   Preset = "MEDIUM_FAST"
	MediumSlow   Preset = "MEDIUM_SLOW"
	LongFast     Preset = "LONG_FAST"
	LongModerate Preset = "LONG_MODERATE"
	LongSlow     Preset = "LONG_SLOW"
	LongTurbo    Preset = "LONG_TURBO"
)

// MeshtasticPreamble is the preamble Meshtastic uses on sub-GHz regions
// (RadioInterface::preambleLengthDefault = 16; "8 is default, but we use
// longer to increase the amount of sleep time when receiving").
const MeshtasticPreamble = 16

// presets maps each preset to its spreading factor, bandwidth and coding
// rate, from modemPresetToParams in the Meshtastic firmware
// (src/mesh/MeshRadio.h; the same table is in the docs at
// meshtastic.org/docs/overview/radio-settings). These are the narrow
// (sub-GHz) bandwidths; the 2.4 GHz LORA_24 region widens them.
var presets = map[Preset]struct {
	sf int
	bw float64
	cr int
}{
	ShortTurbo:   {7, 500e3, 5},
	ShortFast:    {7, 250e3, 5},
	ShortSlow:    {8, 250e3, 5},
	MediumFast:   {9, 250e3, 5},
	MediumSlow:   {10, 250e3, 5},
	LongFast:     {11, 250e3, 5}, // the firmware's default branch
	LongModerate: {11, 125e3, 8},
	LongSlow:     {12, 125e3, 8},
	LongTurbo:    {11, 500e3, 8},
}

// Modem is the preset's modulation as Meshtastic uses it: 16-symbol
// preamble, explicit header, CRC on, LDRO when a symbol exceeds 16 ms.
func (p Preset) Modem() (Modem, bool) {
	v, ok := presets[p]
	if !ok {
		return Modem{}, false
	}
	return Modem{SpreadingFactor: v.sf, BandwidthHz: v.bw, CodingRate: v.cr, Preamble: MeshtasticPreamble}, true
}

// SymbolTime is how long one symbol lasts: 2^SF / BW.
func (m Modem) SymbolTime() time.Duration {
	return time.Duration(math.Round(float64(int64(1)<<m.SpreadingFactor) / m.BandwidthHz * 1e9))
}

// ldro reports whether the low data rate optimisation is on.
func (m Modem) ldro() bool {
	switch m.LowDataRate {
	case LDROOn:
		return true
	case LDROOff:
		return false
	}
	return float64(int64(1)<<m.SpreadingFactor)/m.BandwidthHz > 16e-3
}

// TimeOnAir is how long a LoRa packet with a payload of n bytes (everything
// after the PHY header: for Meshtastic, its 16-byte header and the
// encrypted Data) keeps the channel busy. It is the formula in Semtech's
// SX1276 datasheet §4.1.1.7 and AN1200.13, which the Meshtastic firmware
// also uses (RadioInterface::computeTimeOnAirMsec):
//
//	Tsym      = 2^SF / BW
//	Tpreamble = (Npreamble + 4.25) · Tsym
//	Npayload  = 8 + max(ceil((8·PL − 4·SF + 28 + 16·CRC − 20·IH) / (4·(SF − 2·DE))) · CR, 0)
//	ToA       = Tpreamble + Npayload · Tsym
//
// where CR is the coding rate's denominator (5 for 4/5), CRC is 1 when the
// payload CRC is on, IH is 1 for an implicit header and DE is 1 when the low
// data rate optimisation is on.
func (m Modem) TimeOnAir(n int) time.Duration {
	sf := m.SpreadingFactor
	tsym := float64(int64(1)<<sf) / m.BandwidthHz
	crc, ih, de := 0, 0, 0
	if !m.NoCRC {
		crc = 1
	}
	if m.ImplicitHeader {
		ih = 1
	}
	if m.ldro() {
		de = 1
	}
	num := 8*n - 4*sf + 28 + 16*crc - 20*ih
	den := 4 * (sf - 2*de)
	blocks := 0
	if num > 0 {
		blocks = (num + den - 1) / den
	}
	symbols := 8 + float64(blocks*m.CodingRate)
	secs := (float64(m.Preamble)+4.25)*tsym + symbols*tsym
	return time.Duration(math.Round(secs * 1e9))
}
