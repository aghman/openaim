package mesh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Spec says how to reach a radio: a serial device or a TCP address.
type Spec struct {
	Serial string // device path, e.g. /dev/ttyUSB0 or COM3
	TCP    string // host[:port]; the port defaults to 4403
}

func (s Spec) String() string {
	if s.TCP != "" {
		return "tcp:" + s.TCP
	}
	return s.Serial
}

// ParseSpec parses a radio spec:
//
//	/dev/ttyUSB0, COM3, serial:/dev/cu.usbmodem1   a serial device
//	tcp:192.168.1.5, tcp:radio.local:4403          the TCP client API
func ParseSpec(s string) (Spec, error) {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return Spec{}, errors.New("mesh: empty radio spec")
	case strings.HasPrefix(s, "tcp:"):
		addr := strings.TrimPrefix(s, "tcp:")
		addr = strings.TrimPrefix(addr, "//")
		if addr == "" {
			return Spec{}, fmt.Errorf("mesh: radio spec %q has no address", s)
		}
		return Spec{TCP: addr}, nil
	case strings.HasPrefix(s, "serial:"):
		dev := strings.TrimPrefix(s, "serial:")
		if dev == "" {
			return Spec{}, fmt.Errorf("mesh: radio spec %q has no device", s)
		}
		return Spec{Serial: dev}, nil
	case strings.Contains(s, "/") || strings.Contains(s, `\`) || strings.HasPrefix(strings.ToUpper(s), "COM"):
		return Spec{Serial: s}, nil
	default:
		return Spec{}, fmt.Errorf("mesh: radio spec %q: want a serial device path or tcp:HOST[:PORT]", s)
	}
}

// Dial opens the connection a spec names.
func (s Spec) Dial(ctx context.Context) (io.ReadWriteCloser, error) {
	if s.TCP != "" {
		return DialTCP(ctx, s.TCP)
	}
	if s.Serial != "" {
		return OpenSerial(s.Serial)
	}
	return nil, errors.New("mesh: empty radio spec")
}

// StartRadio runs the client handshake on an open connection and wraps it in
// a Radio. The connection is closed if that fails.
func StartRadio(ctx context.Context, rw io.ReadWriteCloser, cfg RadioConfig) (*Radio, error) {
	c := NewClient(rw)
	if err := c.Start(ctx); err != nil {
		c.Close()
		return nil, err
	}
	r, err := NewRadio(c, cfg)
	if err != nil {
		c.Close()
		return nil, err
	}
	return r, nil
}

// OpenRadio connects to the radio a spec string names (see ParseSpec) and
// starts a Radio on it. Call it again to reconnect after the Radio's Done
// fires (connection lost or radio rebooted).
func OpenRadio(ctx context.Context, spec string, cfg RadioConfig) (*Radio, error) {
	s, err := ParseSpec(spec)
	if err != nil {
		return nil, err
	}
	rw, err := s.Dial(ctx)
	if err != nil {
		return nil, err
	}
	r, err := StartRadio(ctx, rw, cfg)
	if err != nil {
		return nil, fmt.Errorf("radio %s: %w", s, err)
	}
	return r, nil
}
