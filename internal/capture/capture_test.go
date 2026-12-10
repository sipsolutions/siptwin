package capture

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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

func TestWriteThenRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run.pcap")
	w, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w.Tap(t0, alice, bob, []byte("INVITE"))
	w.Tap(t0.Add(time.Millisecond), bob, alice, []byte("SIP/2.0 200 OK"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	got, err := ReadUDP(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].Frame != 2 || got[1].Src != bob || got[1].Dst != alice ||
		string(got[1].Payload) != "SIP/2.0 200 OK" || !got[1].Time.Equal(t0.Add(time.Millisecond)) {
		t.Errorf("read back %+v", got)
	}

	if _, err := exec.LookPath("tshark"); err != nil {
		t.Log("tshark not installed: skipping the Wireshark check")
		return
	}
	out, err := exec.Command("tshark", "-r", path, "-T", "fields", "-e", "udp.dstport").Output()
	if err != nil || strings.Fields(string(out))[0] != "5080" {
		t.Errorf("tshark: %q, %v", out, err)
	}
}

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
	f, _ := os.Create(path)
	defer f.Close()
	w := pcapgo.NewWriter(f)
	w.WriteFileHeader(65536, link)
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

func TestPcapng(t *testing.T) {
	path := filepath.Join(t.TempDir(), "in.pcapng")
	f, _ := os.Create(path)
	w, err := pcapgo.NewNgWriter(f, layers.LinkTypeEthernet)
	if err != nil {
		t.Fatal(err)
	}
	frame, _ := udpFrame(alice, bob, []byte("hello"))
	w.WritePacket(gopacket.CaptureInfo{Timestamp: t0, CaptureLength: len(frame), Length: len(frame)}, frame)
	w.Flush()
	f.Close()
	if got := readOne(t, path); string(got.Payload) != "hello" {
		t.Errorf("payload %q", got.Payload)
	}
}

func TestLinuxSLL2(t *testing.T) {
	header := make([]byte, 20)                     // tcpdump -i any
	binary.BigEndian.PutUint16(header[0:], 0x0800) // IPv4
	binary.BigEndian.PutUint16(header[8:], 1)      // ARPHRD_ETHER
	header[11] = 6                                 // address length
	path := writePcap(t, layers.LinkTypeLinuxSLL2, append(header, ipUDP(t, []byte("sll2"))...))
	if got := readOne(t, path); string(got.Payload) != "sll2" {
		t.Errorf("payload %q", got.Payload)
	}
}

func TestNullLoopback(t *testing.T) {
	family := []byte{2, 0, 0, 0} // AF_INET, host byte order (macOS lo0)
	path := writePcap(t, layers.LinkTypeNull, append(family, ipUDP(t, []byte("lo0"))...))
	if got := readOne(t, path); string(got.Payload) != "lo0" {
		t.Errorf("payload %q", got.Payload)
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
		gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, gopacket.Payload(data))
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
