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

// encode returns 20 ms of samples in G.711 for payload type pt (PCMU or
// PCMA). Missing samples at the end are silence.
func encode(samples []int16, pt uint8) []byte {
	b := make([]byte, samplesPerPacket)
	for i := range b {
		var sample int16
		if i < len(samples) {
			sample = samples[i]
		}
		if pt == PCMA {
			b[i] = encodeALaw(sample)
		} else {
			b[i] = encodeULaw(sample)
		}
	}
	return b
}

// The G.711 conversions follow the reference code of Sun Microsystems
// (g711.c), with 16-bit linear samples. A code holds a sign bit, a
// 3-bit segment and a 4-bit step within the segment.

// encodeULaw returns the mu-law code of a sample.
func encodeULaw(sample int16) byte {
	const bias, clip = 0x84, 32635
	v, sign := int(sample), 0
	if v < 0 {
		v, sign = -v, 0x80
	}
	v = min(v, clip) + bias
	segment := 7
	for mask := 0x4000; v&mask == 0 && segment > 0; mask >>= 1 {
		segment--
	}
	step := (v >> (segment + 3)) & 0x0F
	return ^byte(sign | (segment << 4) | step) // #nosec G115 -- the fields fill one octet
}

// encodeALaw returns the A-law code of a sample.
func encodeALaw(sample int16) byte {
	v, mask := int(sample)>>3, 0xD5
	if v < 0 {
		v, mask = -v-1, 0x55
	}
	segment := 0
	for end := 0x1F; v > end; end = (end << 1) | 1 {
		segment++
	}
	step := (v >> max(segment, 1)) & 0x0F
	return byte(((segment << 4) | step) ^ mask) // #nosec G115 -- the fields fill one octet
}

// decodeULaw returns the sample of a mu-law code.
func decodeULaw(code byte) int16 {
	u := int(^code)
	segment, step := (u&0x70)>>4, u&0x0F
	v := ((step << 3) + 0x84) << segment
	if u&0x80 != 0 {
		return int16(0x84 - v) // #nosec G115 -- G.711 samples fit in 16 bits
	}
	return int16(v - 0x84) // #nosec G115 -- G.711 samples fit in 16 bits
}

// decodeALaw returns the sample of an A-law code.
func decodeALaw(code byte) int16 {
	a := int(code ^ 0x55)
	segment, step := (a&0x70)>>4, a&0x0F
	v := (step << 4) + 8
	if segment > 0 {
		v = ((step << 4) + 0x108) << (segment - 1)
	}
	if a&0x80 == 0 {
		v = -v
	}
	return int16(v)
}

// audibleLevel is the level above which a packet is not silence or faint
// noise: 50 dB below the maximum, as the root mean square of its samples.
const audibleLevel = 100

// audible reports whether a packet carries sound. Only PCMU and PCMA are
// decoded: another payload type is not audible.
func audible(p packet) bool {
	var decode func(byte) int16
	switch p.pt {
	case PCMU:
		decode = decodeULaw
	case PCMA:
		decode = decodeALaw
	default:
		return false
	}
	energy := 0
	for _, code := range p.payload {
		sample := int(decode(code))
		energy += sample * sample
	}
	return energy > audibleLevel*audibleLevel*len(p.payload)
}
