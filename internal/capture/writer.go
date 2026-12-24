// Package capture writes the traffic of a run to a pcap file, and reads
// the UDP datagrams of a capture for gen.
package capture

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
)

// Writer writes datagrams to a pcap file, wrapped in synthetic Ethernet,
// IPv4 and UDP headers. It is safe for concurrent use: UAs' reader
// goroutines, RTP streams and the script goroutine all write to it.
type Writer struct {
	mu  sync.Mutex
	f   *os.File
	w   *pcapgo.Writer
	err error // the first write error, returned by Close
}

func Create(path string) (*Writer, error) {
	f, err := os.Create(path) // #nosec G304 -- the path is the user's --pcap or gen -m argument
	if err != nil {
		return nil, err
	}
	w := pcapgo.NewWriterNanos(f)
	if err := w.WriteFileHeader(262144, layers.LinkTypeEthernet); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return &Writer{f: f, w: w}, nil
}

// Write writes datagrams to a new pcap file at path.
func Write(path string, datagrams []Datagram) error {
	w, err := Create(path)
	if err != nil {
		return err
	}
	for _, d := range datagrams {
		w.Tap(d.Time, d.Src, d.Dst, d.Payload)
	}
	return w.Close()
}

// Tap writes one datagram. Its signature matches the Tap option of UAs
// and RTP sessions.
func (w *Writer) Tap(at time.Time, src, dst netip.AddrPort, payload []byte) {
	frame, err := udpFrame(src, dst, payload)
	w.mu.Lock()
	defer w.mu.Unlock()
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
		Protocol: layers.IPProtocolUDP,
		SrcIP:    src.Addr().AsSlice(),
		DstIP:    dst.Addr().AsSlice(),
	}
	udp := &layers.UDP{SrcPort: layers.UDPPort(src.Port()), DstPort: layers.UDPPort(dst.Port())}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		return nil, err
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload(payload)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
