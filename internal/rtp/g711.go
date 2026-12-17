package rtp

import "bytes"

const samplesPerPacket = 160 // 20 ms at 8 kHz

var (
	// G.711 encodings of a zero sample.
	silencePCMU = bytes.Repeat([]byte{0xff}, samplesPerPacket)
	silencePCMA = bytes.Repeat([]byte{0xd5}, samplesPerPacket)

	// At 8 kHz, a 1 kHz sine wave has eight samples per cycle.
	// Each sequence encodes one cycle with a peak PCM amplitude of 8000.
	tonePCMU = bytes.Repeat([]byte{0xff, 0xa9, 0xa0, 0xa9, 0xff, 0x29, 0x20, 0x29}, samplesPerPacket/8)
	tonePCMA = bytes.Repeat([]byte{0xd5, 0x83, 0x8a, 0x83, 0xd5, 0x03, 0x0a, 0x03}, samplesPerPacket/8)
)

// payload returns 20 ms of silence or tone for payload type pt.
func payload(mode Mode, pt uint8) []byte {
	switch {
	case mode == Tone && pt == PCMA:
		return tonePCMA
	case mode == Tone:
		return tonePCMU
	case pt == PCMA:
		return silencePCMA
	default:
		return silencePCMU
	}
}
