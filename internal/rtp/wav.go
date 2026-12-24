package rtp

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// WAV format codes (RFC 2361 appendix A).
const (
	wavPCM  = 1
	wavALaw = 6
	wavULaw = 7
)

// ParseWAV returns the samples of a WAV file (RIFF WAVE) of 8 kHz mono
// audio: 16-bit PCM, A-law or mu-law. Its chunks are padded to an even
// size.
func ParseWAV(data []byte) ([]int16, error) {
	if len(data) < 12 || string(data[:4]) != "RIFF" || string(data[8:12]) != "WAVE" {
		return nil, errors.New("not a WAV file: no RIFF WAVE header")
	}
	var format, channels, bits uint16
	var rate uint32
	hasFormat := false
	for rest := data[12:]; len(rest) >= 8; {
		id, size := string(rest[:4]), int(binary.LittleEndian.Uint32(rest[4:]))
		rest = rest[8:]
		if size > len(rest) {
			return nil, fmt.Errorf("the %q chunk is cut short", id)
		}
		body := rest[:size]
		rest = rest[min(len(rest), size+size%2):]
		switch id {
		case "fmt ":
			if len(body) < 16 {
				return nil, errors.New("the fmt chunk is cut short")
			}
			format, channels = binary.LittleEndian.Uint16(body), binary.LittleEndian.Uint16(body[2:])
			rate, bits = binary.LittleEndian.Uint32(body[4:]), binary.LittleEndian.Uint16(body[14:])
			hasFormat = true
		case "data":
			if !hasFormat {
				return nil, errors.New("the data chunk comes before the fmt chunk")
			}
			supported := (format == wavPCM && bits == 16) || ((format == wavALaw || format == wavULaw) && bits == 8)
			if !supported || channels != 1 || rate != 8000 {
				return nil, fmt.Errorf("format %d, %d bits, %d channels, %d Hz: want 8000 Hz mono 16-bit PCM, A-law or mu-law",
					format, bits, channels, rate)
			}
			return wavSamples(format, body), nil
		}
	}
	return nil, errors.New("no data chunk")
}

// wavSamples decodes the data chunk of a supported WAV file.
func wavSamples(format uint16, data []byte) []int16 {
	if format == wavPCM {
		samples := make([]int16, len(data)/2)
		for i := range samples {
			samples[i] = int16(binary.LittleEndian.Uint16(data[2*i:])) // #nosec G115 -- two's complement samples
		}
		return samples
	}
	samples := make([]int16, len(data))
	for i, code := range data {
		if format == wavALaw {
			samples[i] = decodeALaw(code)
		} else {
			samples[i] = decodeULaw(code)
		}
	}
	return samples
}
