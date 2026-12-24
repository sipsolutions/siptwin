package rtp

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestG711 encodes one cycle of the 1 kHz tone, whose codes the tone
// payloads list, and checks that every code decodes to a sample that
// encodes to it again. mu-law has two codes for zero, 0x7F and 0xFF.
func TestG711(t *testing.T) {
	cycle := []int16{0, 5657, 8000, 5657, 0, -5657, -8000, -5657}
	if got := encode(cycle, PCMU)[:8]; !bytes.Equal(got, tonePCMU[:8]) {
		t.Errorf("PCMU % x, want % x", got, tonePCMU[:8])
	}
	if got := encode(cycle, PCMA)[:8]; !bytes.Equal(got, tonePCMA[:8]) {
		t.Errorf("PCMA % x, want % x", got, tonePCMA[:8])
	}
	if got := encode(cycle, PCMA)[8:]; !bytes.Equal(got, silencePCMA[8:]) {
		t.Errorf("padding % x, want silence", got)
	}
	for code := range 256 {
		c := byte(code)
		if got := encodeALaw(decodeALaw(c)); got != c {
			t.Errorf("A-law %#x decodes to %d, which encodes to %#x", c, decodeALaw(c), got)
		}
		if got := encodeULaw(decodeULaw(c)); got != c && c != 0x7F {
			t.Errorf("mu-law %#x decodes to %d, which encodes to %#x", c, decodeULaw(c), got)
		}
	}
}

// wav returns a WAV file with the given format fields and data, after a
// LIST chunk of odd size, which takes a pad byte.
func wav(format, channels uint16, rate uint32, bits uint16, data []byte) []byte {
	le16 := binary.LittleEndian.AppendUint16
	le32 := binary.LittleEndian.AppendUint32
	b := []byte("WAVE")
	b = append(b, "LIST"...)
	b = append(le32(b, 3), "abc\x00"...)
	b = append(b, "fmt "...)
	b = le16(le16(le32(b, 16), format), channels)
	b = le32(le32(b, rate), rate*uint32(bits)/8)
	b = le16(le16(b, bits/8), bits)
	b = append(b, "data"...)
	b = append(le32(b, uint32(len(data))), data...)
	return append(le32([]byte("RIFF"), uint32(len(b))), b...)
}

func TestParseWAV(t *testing.T) {
	want := []int16{0, 5657, -8000}
	for _, c := range []struct {
		name string
		file []byte
	}{
		{"16-bit PCM", wav(wavPCM, 1, 8000, 16, []byte{0, 0, 0x19, 0x16, 0xc0, 0xe0})},
		{"A-law", wav(wavALaw, 1, 8000, 8, encode(want, PCMA)[:3])},
		{"mu-law", wav(wavULaw, 1, 8000, 8, encode(want, PCMU)[:3])},
	} {
		got, err := ParseWAV(c.file)
		if err != nil || len(got) != len(want) {
			t.Errorf("%s: samples %v, %v", c.name, got, err)
			continue
		}
		for i := range want {
			if d := int(got[i]) - int(want[i]); d < -256 || d > 256 {
				t.Errorf("%s: samples %v, want about %v", c.name, got, want)
				break
			}
		}
	}

	pcm := []byte{0, 0}
	for _, c := range []struct {
		name, want string
		file       []byte
	}{
		{"not RIFF", "no RIFF WAVE header", []byte("RIFX")},
		{"stereo", "2 channels", wav(wavPCM, 2, 8000, 16, pcm)},
		{"16 kHz", "16000 Hz", wav(wavPCM, 1, 16000, 16, pcm)},
		{"8-bit PCM", "format 1, 8 bits", wav(wavPCM, 1, 8000, 8, pcm)},
		{"float", "format 3", wav(3, 1, 8000, 32, pcm)},
		{"no data", "no data chunk", wav(wavPCM, 1, 8000, 16, pcm)[:48]},
		{"cut short", `"data" chunk is cut short`, wav(wavPCM, 1, 8000, 16, pcm)[:len(wav(wavPCM, 1, 8000, 16, pcm))-1]},
	} {
		if _, err := ParseWAV(c.file); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
	}
}

// frames returns a file of n frames of 20 ms, frame k holding the sample
// 1000 * (k + 1), and the index of the frame a PCMU payload carries, or
// -1.
func frames(n int) (file []int16, index func(payload []byte) int) {
	for k := range n {
		file = append(file, slices.Repeat([]int16{int16(1000 * (k + 1))}, samplesPerPacket)...)
	}
	return file, func(payload []byte) int {
		for k := range n {
			if bytes.Equal(payload, encode(file[k*samplesPerPacket:], PCMU)) {
				return k
			}
		}
		return -1
	}
}

// TestPlay checks the packets of a file: its frames of 20 ms, the last
// one padded with silence, then silence. The file keeps its clock while
// the session is stopped: playing it again resumes at the current time,
// and another file starts from its beginning.
func TestPlay(t *testing.T) {
	a := newSession(t)
	dst, receive := receiver(t)
	file, index := frames(20)
	file = append(file, 8000, 8000)
	a.Play(dst, PCMU, 0, "a.wav", file)
	if p := receive(); index(p[12:]) != 0 || p[1]&0x80 == 0 {
		t.Fatalf("the first packet must carry frame 0 and the marker bit: % x...", p[1:20])
	}
	a.Stop()
	time.Sleep(200 * time.Millisecond)
	a.Play(dst, PCMU, 0, "a.wav", file)
	resumed := index(receive()[12:])
	if resumed < 4 {
		t.Fatalf("resumed at frame %d after 200 ms stopped, want the frame due then", resumed)
	}
	for k := resumed + 1; k < 20; k++ {
		if got := index(receive()[12:]); got != k {
			t.Fatalf("frame %d after %d", got, k-1)
		}
	}
	if got := receive()[12:]; !bytes.Equal(got, encode(file[20*samplesPerPacket:], PCMU)) {
		t.Errorf("last frame % x..., want 2 samples and silence", got[:8])
	}
	if got := receive()[12:]; !bytes.Equal(got, silencePCMU) {
		t.Errorf("after the file % x..., want silence", got[:8])
	}
	other, otherIndex := frames(1)
	a.Play(dst, PCMU, 0, "b.wav", other)
	if got := otherIndex(receive()[12:]); got != 0 {
		t.Errorf("another file starts at frame %d, want 0", got)
	}
}

// TestPlayDTMF checks that events replace the frames of a file due during
// a digit: each audio packet carries the frame of its RTP timestamp.
func TestPlayDTMF(t *testing.T) {
	a := newSession(t)
	dst, receive := receiver(t)
	file, index := frames(12)
	a.Play(dst, PCMU, 101, "a.wav", file)
	done, err := a.DTMF("1", 40*time.Millisecond, 40*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	first := receive()
	start, events := binary.BigEndian.Uint32(first[4:]), 0
	for p := first; ; p = receive() {
		if p[1]&0x7f == 101 {
			events++
			continue
		}
		due := int(binary.BigEndian.Uint32(p[4:])-start) / samplesPerPacket
		if got := index(p[12:]); got != due {
			t.Fatalf("audio packet of frame %d carries frame %d", due, got)
		}
		if due == 11 {
			break
		}
	}
	if events != 4 {
		t.Errorf("%d event packets, want 4", events)
	}
}
