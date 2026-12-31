// Package capture writes the traffic of a run to a pcap file, and reads
// the UDP datagrams of a capture for gen.
package capture

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// Writer writes packets to a pcap file, wrapped in synthetic Ethernet and
// IPv4 headers. It is safe for concurrent use: UAs' reader goroutines, RTP
// streams and the script goroutine all write to it.
type Writer struct {
	mu   sync.Mutex
	f    *os.File
	w    *pcapgo.Writer
	sent map[flow]uint32 // bytes written in each direction of a TCP connection
	err  error           // the first write error, returned by Close
}

type flow struct{ src, dst netip.AddrPort }

func Create(path string) (*Writer, error) {
	f, err := os.Create(path) // #nosec G304 -- the path is the user's --pcap or gen -m argument
	if err != nil {
		return nil, err
	}
	w := pcapgo.NewWriterNanos(f)
	if err := w.WriteFileHeader(262144, layers.LinkTypeEthernet); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return &Writer{f: f, w: w, sent: make(map[flow]uint32)}, nil
}

// Write writes datagrams to a new pcap file at path.
func Write(path string, datagrams []Datagram) error {
	w, err := Create(path)
	if err != nil {
		return err
	}
	for _, d := range datagrams {
		w.TapUDP(d.Time, d.Src, d.Dst, d.Payload)
	}
	return w.Close()
}

// TapUDP writes one datagram. Its signature matches the Tap option of UAs
// and RTP sessions.
func (w *Writer) TapUDP(at time.Time, src, dst netip.AddrPort, payload []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	frame, err := udpFrame(src, dst, payload)
	w.write(at, frame, err)
}

// maxSegment is the most TCP data an IPv4 packet holds.
const maxSegment = 65535 - 20 - 20

// TapTCP writes a message of a TCP connection, as TapUDP writes a datagram.
// The connection has no SYN or FIN in the file, only the sequence numbers
// that let Wireshark follow it.
func (w *Writer) TapTCP(at time.Time, src, dst netip.AddrPort, payload []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	out, back := flow{src, dst}, flow{dst, src}
	for data := range slices.Chunk(payload, maxSegment) {
		frame, err := tcpFrame(src, dst, w.sent[out]+1, w.sent[back]+1, data)
		w.write(at, frame, err)
		w.sent[out] += uint32(len(data)) // #nosec G115 -- a segment holds at most 65495 bytes
	}
}

// write writes a frame, or keeps the first error. The caller holds w.mu.
func (w *Writer) write(at time.Time, frame []byte, err error) {
	if w.err != nil {
		return
	}
	if err == nil {
		err = w.w.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}, frame)
	}
	w.err = err
}

// Close closes the file and returns the first error met while writing.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.f.Close(); w.err == nil {
		w.err = err
	}
	return w.err
}

// udpFrame wraps a UDP payload in Ethernet, IPv4 and UDP headers.
func udpFrame(src, dst netip.AddrPort, payload []byte) ([]byte, error) {
	udp := &layers.UDP{SrcPort: layers.UDPPort(src.Port()), DstPort: layers.UDPPort(dst.Port())}
	return ipFrame(src, dst, layers.IPProtocolUDP, udp, payload)
}

// tcpFrame wraps data in Ethernet, IPv4 and TCP headers.
func tcpFrame(src, dst netip.AddrPort, seq, ack uint32, data []byte) ([]byte, error) {
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(src.Port()), DstPort: layers.TCPPort(dst.Port()),
		Seq: seq, Ack: ack, ACK: true, PSH: true, Window: 65535,
	}
	return ipFrame(src, dst, layers.IPProtocolTCP, tcp, data)
}

// transportLayer is what layers.UDP and layers.TCP have in common.
type transportLayer interface {
	gopacket.SerializableLayer
	SetNetworkLayerForChecksum(gopacket.NetworkLayer) error
}

func ipFrame(src, dst netip.AddrPort, protocol layers.IPProtocol, transport transportLayer, payload []byte) ([]byte, error) {
	if !src.Addr().Is4() || !dst.Addr().Is4() {
		return nil, fmt.Errorf("capture: %s -> %s is not IPv4", src, dst)
	}
	eth := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
		DstMAC:       net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: protocol,
		SrcIP:    src.Addr().AsSlice(),
		DstIP:    dst.Addr().AsSlice(),
	}
	if err := transport.SetNetworkLayerForChecksum(ip); err != nil {
		return nil, err
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, transport, gopacket.Payload(payload)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
