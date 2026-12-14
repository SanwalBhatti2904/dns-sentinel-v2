package testutil

import (
	"bytes"
	"encoding/binary"
	"net"

	"github.com/miekg/dns"
)

// PCAPFile returns a classic little-endian, microsecond PCAP (Ethernet link
// type) containing the given raw frames, one second apart.
func PCAPFile(frames ...[]byte) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, uint32(0xa1b2c3d4))
	binary.Write(&b, binary.LittleEndian, uint16(2))
	binary.Write(&b, binary.LittleEndian, uint16(4))
	binary.Write(&b, binary.LittleEndian, uint32(0))
	binary.Write(&b, binary.LittleEndian, uint32(0))
	binary.Write(&b, binary.LittleEndian, uint32(65535))
	binary.Write(&b, binary.LittleEndian, uint32(1))
	for i, f := range frames {
		binary.Write(&b, binary.LittleEndian, uint32(1700000000+i))
		binary.Write(&b, binary.LittleEndian, uint32(0))
		binary.Write(&b, binary.LittleEndian, uint32(len(f)))
		binary.Write(&b, binary.LittleEndian, uint32(len(f)))
		b.Write(f)
	}
	return b.Bytes()
}

// DNSFrame builds an Ethernet/IPv4/UDP frame carrying a DNS message.
func DNSFrame(id uint16, name string, qtype uint16, response bool, rcode int, src, dst string, sport, dport uint16) []byte {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.Id = id
	m.Response = response
	m.Rcode = rcode
	payload, _ := m.Pack()
	return udpFrame(payload, src, dst, sport, dport)
}

// UDPFrame builds a frame with an arbitrary (possibly non-DNS) UDP payload.
func UDPFrame(payload []byte, src, dst string, sport, dport uint16) []byte {
	return udpFrame(payload, src, dst, sport, dport)
}

func udpFrame(payload []byte, src, dst string, sport, dport uint16) []byte {
	var f bytes.Buffer
	f.Write(make([]byte, 12)) // MAC addresses
	f.Write([]byte{0x08, 0x00})
	udpLen := 8 + len(payload)
	f.Write([]byte{0x45, 0})
	binary.Write(&f, binary.BigEndian, uint16(20+udpLen))
	f.Write([]byte{0, 0, 0, 0, 64, 17, 0, 0})
	f.Write(net.ParseIP(src).To4())
	f.Write(net.ParseIP(dst).To4())
	binary.Write(&f, binary.BigEndian, sport)
	binary.Write(&f, binary.BigEndian, dport)
	binary.Write(&f, binary.BigEndian, uint16(udpLen))
	f.Write([]byte{0, 0})
	f.Write(payload)
	return f.Bytes()
}
