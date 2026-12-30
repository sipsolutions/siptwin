package capture

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

var (
	alice = netip.MustParseAddrPort("10.0.0.1:5060")
	bob   = netip.MustParseAddrPort("10.0.0.2:5080")
	t0    = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
)

// ipUDP builds an IPv4 packet carrying one UDP datagram.
func ipUDP(t *testing.T, payload []byte) []byte {
	t.Helper()
	frame, err := udpFrame(alice, bob, payload)
	if err != nil {
		t.Fatal(err)
	}
	return frame[14:] // drop the Ethernet header
}

func writePcap(t *testing.T, link layers.LinkType, frames ...[]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "in.pcap")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, link); err != nil {
		t.Fatal(err)
	}
	for i, frame := range frames {
		ci := gopacket.CaptureInfo{Timestamp: t0.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(frame), Length: len(frame)}
		if err := w.WritePacket(ci, frame); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func readOne(t *testing.T, path string) Datagram {
	t.Helper()
	got, err := ReadUDP(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d datagrams, want 1", len(got))
	}
	if got[0].Src != alice || got[0].Dst != bob {
		t.Errorf("addresses %s -> %s", got[0].Src, got[0].Dst)
	}
	return got[0]
}

// TestTapTCP checks that the sequence numbers let a reader put both
// directions of a connection together, a message in two segments included.
func TestTapTCP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.pcap")
	w, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	invite := bytes.Repeat([]byte("0123456789"), 7000)
	w.TapTCP(t0, alice, bob, invite)
	w.TapTCP(t0, bob, alice, []byte("200"))
	w.TapTCP(t0, alice, bob, []byte("ACK"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	got := map[layers.TCPPort][]byte{}
	for frame := 1; frame <= 4; frame++ {
		data, _, err := r.ReadPacketData()
		if err != nil {
			t.Fatal(err)
		}
		tcp, ok := gopacket.NewPacket(data, r.LinkType(), gopacket.Default).Layer(layers.LayerTypeTCP).(*layers.TCP)
		if !ok {
			t.Fatalf("frame %d is not TCP", frame)
		}
		if seq, ack := len(got[tcp.SrcPort])+1, len(got[tcp.DstPort])+1; tcp.Seq != uint32(seq) || tcp.Ack != uint32(ack) {
			t.Errorf("frame %d: seq %d ack %d, want %d and %d", frame, tcp.Seq, tcp.Ack, seq, ack)
		}
		got[tcp.SrcPort] = append(got[tcp.SrcPort], tcp.Payload...)
	}
	if want := append(invite, "ACK"...); !bytes.Equal(got[5060], want) || string(got[5080]) != "200" {
		t.Errorf("read %d and %d bytes, want %d and 3", len(got[5060]), len(got[5080]), len(want))
	}
}

func TestReadLinuxCookedPcapng(t *testing.T) {
	path := filepath.Join(t.TempDir(), "in.pcapng")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w, err := pcapgo.NewNgWriter(f, layers.LinkTypeLinuxSLL2)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, 20)                     // tcpdump -i any
	binary.BigEndian.PutUint16(header[0:], 0x0800) // IPv4
	binary.BigEndian.PutUint16(header[8:], 1)      // ARPHRD_ETHER
	header[11] = 6                                 // address length
	frame := append(header, ipUDP(t, []byte("INVITE"))...)
	ci := gopacket.CaptureInfo{Timestamp: t0, CaptureLength: len(frame), Length: len(frame)}
	if err := w.WritePacket(ci, frame); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := readOne(t, path); string(got.Payload) != "INVITE" || !got.Time.Equal(t0) {
		t.Errorf("payload %q at %s, want INVITE at %s", got.Payload, got.Time, t0)
	}
}

func TestFragmentedDatagram(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789"), 300) // a 3000-byte INVITE
	whole := ipUDP(t, payload)
	udpPart := whole[20:] // UDP header and payload

	fragment := func(offset int, data []byte, more bool) []byte {
		ip := &layers.IPv4{
			Version: 4, TTL: 64, Id: 7, Protocol: layers.IPProtocolUDP,
			SrcIP: alice.Addr().AsSlice(), DstIP: bob.Addr().AsSlice(),
			FragOffset: uint16(offset / 8),
		}
		if more {
			ip.Flags = layers.IPv4MoreFragments
		}
		eth := &layers.Ethernet{SrcMAC: []byte{2, 0, 0, 0, 0, 1}, DstMAC: []byte{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, gopacket.Payload(data)); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	path := writePcap(t, layers.LinkTypeEthernet,
		fragment(0, udpPart[:1480], true),
		fragment(1480, udpPart[1480:], false),
	)
	got := readOne(t, path)
	if !bytes.Equal(got.Payload, payload) || got.Frame != 2 {
		t.Errorf("reassembled %d bytes at frame %d, want %d bytes at frame 2", len(got.Payload), got.Frame, len(payload))
	}
}
