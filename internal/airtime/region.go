package airtime

// DefaultDutyCycle is the share of each hour, in percent, the governor
// allows itself to transmit in a region where the firmware sets no limit
// (its duty_cycle is 100). It is self-imposed: the mesh is shared, and
// LongFast's ~1 kbps doesn't need more than 6 minutes an hour for IM.
const DefaultDutyCycle = 10.0

// regionDutyCycle is the duty cycle, in percent of the last hour, the
// Meshtastic firmware enforces per region: the regions in its RDEF table
// (src/mesh/RadioInterface.cpp) with duty_cycle below 100. Master as of
// December 2026, plus EU_866 and EU_N_868 from develop. The firmware stops
// transmitting (Routing_Error DUTY_CYCLE_LIMIT) when its own air_util_tx
// passes the limit, so staying under it keeps our traffic from being
// refused.
//
// EU_868 is 10% because Meshtastic only uses 869.4–869.65 MHz there, the
// ETSI EN 300 220 sub-band where 10% is allowed; the rest of 868 MHz is 1%
// or less, which Meshtastic doesn't use (UA_868 is the 1% case).
var regionDutyCycle = map[string]float64{
	"EU_433":   10,
	"EU_868":   10,
	"EU_866":   2.5,
	"EU_N_868": 10,
	"TH":       10,
	"UA_433":   10,
	"UA_868":   1,
}

// RegionDutyCycle is the duty cycle, in percent, for a Meshtastic region
// (named as in Config.LoRaConfig.RegionCode, e.g. "EU_868"), and whether
// it is the firmware's legal limit (true) or DefaultDutyCycle (false).
func RegionDutyCycle(region string) (pct float64, enforced bool) {
	if v, ok := regionDutyCycle[region]; ok {
		return v, true
	}
	return DefaultDutyCycle, false
}
