package capture

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/ip4defrag"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// Datagram is one UDP datagram of a capture.
type Datagram struct {
	Frame   int // frame number, from 1, as Wireshark shows it
	Time    time.Time
	Src     netip.AddrPort
	Dst     netip.AddrPort
	Payload []byte
}

// packetSource is what pcapgo's pcap and pcapng readers have in common.
type packetSource interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	LinkType() layers.LinkType
}

// ReadUDP returns the IPv4 UDP datagrams of a pcap or pcapng file, in
// order. It understands Ethernet, VLAN, Linux SLL/SLL2 ("tcpdump -i any")
// and NULL (macOS lo0) captures, and reassembles fragmented IPv4.
// Other packets are skipped.
func ReadUDP(path string) ([]Datagram, error) {
	f, err := os.Open(path) // #nosec G304 -- the path is the user's capture argument
	if err != nil {
		return nil, err
	}
	defer f.Close()
	source, err := open(bufio.NewReader(f))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	defrag := ip4defrag.NewIPv4Defragmenter()
	var out []Datagram
	for frame := 1; ; frame++ {
		data, ci, err := source.ReadPacketData()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("%s: frame %d: %w", path, frame, err)
		}
		if d, ok := decodeUDP(data, source.LinkType(), ci.Timestamp, defrag); ok {
			d.Frame, d.Time = frame, ci.Timestamp
			out = append(out, d)
		}
	}
}

// open picks the pcap or pcapng reader from the file's magic number.
func open(r *bufio.Reader) (packetSource, error) {
	magic, err := r.Peek(4)
	if err != nil {
		return nil, fmt.Errorf("not a capture file: %w", err)
	}
	if binary.BigEndian.Uint32(magic) == 0x0A0D0D0A { // pcapng section header block
		return pcapgo.NewNgReader(r, pcapgo.DefaultNgReaderOptions)
	}
	return pcapgo.NewReader(r)
}

// decodeUDP returns the UDP datagram in a frame. A fragment completes a
// datagram only when its last piece arrives.
func decodeUDP(data []byte, link layers.LinkType, at time.Time, defrag *ip4defrag.IPv4Defragmenter) (Datagram, bool) {
	packet := gopacket.NewPacket(data, link, gopacket.Default)
	ip, ok := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	if !ok || ip.Protocol != layers.IPProtocolUDP {
		return Datagram{}, false
	}
	// Unfragmented packets come back unchanged; fragments come back as nil
	// until the datagram is complete.
	whole, err := defrag.DefragIPv4WithTimestamp(ip, at)
	if err != nil || whole == nil {
		return Datagram{}, false
	}
	udp, ok := gopacket.NewPacket(whole.Payload, layers.LayerTypeUDP, gopacket.Default).Layer(layers.LayerTypeUDP).(*layers.UDP)
	if !ok {
		return Datagram{}, false
	}
	src, _ := netip.AddrFromSlice(whole.SrcIP.To4())
	dst, _ := netip.AddrFromSlice(whole.DstIP.To4())
	return Datagram{
		Src:     netip.AddrPortFrom(src, uint16(udp.SrcPort)),
		Dst:     netip.AddrPortFrom(dst, uint16(udp.DstPort)),
		Payload: bytes.Clone(udp.Payload),
	}, true
}
