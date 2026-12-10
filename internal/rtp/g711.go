package rtp

import (
	"bytes"
	"math"
)

const samplesPerPacket = 160 // 20 ms at 8 kHz

// Payloads are computed once: a 1 kHz tone has exactly 20 periods in
// 160 samples, so every packet carries the same bytes.
var (
	silencePCMU = fill(encodeULaw(0))
	silencePCMA = fill(encodeALaw(0))
	tonePCMU    = tone(encodeULaw)
	tonePCMA    = tone(encodeALaw)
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

func fill(b byte) []byte {
	return bytes.Repeat([]byte{b}, samplesPerPacket)
}

func tone(encode func(int16) byte) []byte {
	out := make([]byte, samplesPerPacket)
	for i := range out {
		sample := 8000 * math.Sin(2*math.Pi*1000*float64(i)/8000) // about -12 dBFS
		out[i] = encode(int16(sample))
	}
	return out
}

// encodeULaw and encodeALaw follow the G.711 reference code (Sun
// Microsystems' g711.c).

func encodeULaw(sample int16) byte {
	pcm := int(sample) >> 2
	mask := byte(0xFF)
	if pcm < 0 {
		pcm, mask = -pcm, 0x7F
	}
	pcm = min(pcm, 8159) + 33 // clip, then add the bias
	seg := segment(pcm, []int{0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF, 0x1FFF})
	if seg >= 8 {
		return 0x7F ^ mask
	}
	return byte(seg<<4|(pcm>>(seg+1))&0x0F) ^ mask // #nosec G115 -- seg < 8, so at most 0x7F
}

func encodeALaw(sample int16) byte {
	pcm := int(sample) >> 3
	mask := byte(0xD5)
	if pcm < 0 {
		pcm, mask = -pcm-1, 0x55
	}
	seg := segment(pcm, []int{0x1F, 0x3F, 0x7F, 0xFF, 0x1FF, 0x3FF, 0x7FF, 0xFFF})
	if seg >= 8 {
		return 0x7F ^ mask
	}
	value := seg << 4
	if seg < 2 {
		value |= (pcm >> 1) & 0x0F
	} else {
		value |= (pcm >> seg) & 0x0F
	}
	return byte(value) ^ mask // #nosec G115 -- seg < 8, so at most 0x7F
}

// segment returns the index of the first segment end that value fits in.
func segment(value int, ends []int) int {
	for i, end := range ends {
		if value <= end {
			return i
		}
	}
	return len(ends)
}
