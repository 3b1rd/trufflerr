package app

import (
	"encoding/binary"
	"net"
	"strings"
)

var dnsTypeNames = map[uint16]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
	16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 41: "OPT",
	43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 65: "HTTPS",
}

var dhcpMessageNames = map[byte]string{
	1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE",
	5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM",
}

func decodeDNS(p *PacketInfo, message []byte) {
	if len(message) < 12 {
		return
	}
	p.DNSID = binary.BigEndian.Uint16(message[0:2])
	flags := binary.BigEndian.Uint16(message[2:4])
	p.DNSIsResponse = flags&0x8000 != 0
	p.DNSResponseCode = dnsResponseCode(flags & 0x000f)
	qd := int(binary.BigEndian.Uint16(message[4:6]))
	an := int(binary.BigEndian.Uint16(message[6:8]))
	if qd > 32 || an > 256 {
		return
	}
	offset := 12
	for i := 0; i < qd; i++ {
		name, next, ok := readDNSName(message, offset)
		if !ok || next+4 > len(message) {
			return
		}
		if p.DNSDomain == "" {
			p.DNSDomain = name
			p.DNSQueryType = dnsTypeName(binary.BigEndian.Uint16(message[next : next+2]))
		}
		offset = next + 4
	}
	answers := make([]string, 0, minInt(an, 8))
	for i := 0; i < an; i++ {
		owner, next, ok := readDNSName(message, offset)
		if !ok || next+10 > len(message) {
			break
		}
		typ := binary.BigEndian.Uint16(message[next : next+2])
		class := binary.BigEndian.Uint16(message[next+2:next+4]) & 0x7fff
		rdlen := int(binary.BigEndian.Uint16(message[next+8 : next+10]))
		rdata := next + 10
		if rdlen > len(message)-rdata {
			break
		}
		if p.DNSDomain == "" {
			p.DNSDomain = owner
			p.DNSQueryType = dnsTypeName(typ)
		}
		if class == 1 {
			switch typ {
			case 1:
				if rdlen == 4 {
					answers = append(answers, net.IP(message[rdata:rdata+4]).String())
				}
			case 28:
				if rdlen == 16 {
					answers = append(answers, net.IP(message[rdata:rdata+16]).String())
				}
			case 2, 5, 12:
				if name, _, valid := readDNSName(message, rdata); valid {
					answers = append(answers, name)
				}
			case 15:
				if rdlen >= 3 {
					if name, _, valid := readDNSName(message, rdata+2); valid {
						answers = append(answers, name)
					}
				}
			case 16:
				if value, valid := decodeDNSText(message[rdata : rdata+rdlen]); valid {
					answers = append(answers, value)
				}
			case 33:
				if rdlen >= 7 {
					if name, _, valid := readDNSName(message, rdata+6); valid {
						answers = append(answers, name)
					}
				}
			}
		}
		offset = rdata + rdlen
	}
	if len(answers) > 8 {
		answers = answers[:8]
	}
	p.DNSAnswers = answers
	if p.DNSQueryType == "" {
		p.DNSQueryType = "UNKNOWN"
	}
}

func decodeDNSText(data []byte) (string, bool) {
	parts := make([]string, 0, 4)
	for offset := 0; offset < len(data); {
		length := int(data[offset])
		offset++
		if length > len(data)-offset {
			return "", false
		}
		parts = append(parts, string(data[offset:offset+length]))
		offset += length
	}
	return strings.Join(parts, " "), true
}

func readDNSName(message []byte, offset int) (string, int, bool) {
	if offset < 0 || offset >= len(message) {
		return "", 0, false
	}
	labels := make([]string, 0, 8)
	visited := make(map[int]struct{}, 8)
	position := offset
	nextOffset := -1
	for steps := 0; steps < 128; steps++ {
		if position >= len(message) {
			return "", 0, false
		}
		length := int(message[position])
		switch length & 0xc0 {
		case 0xc0:
			if position+1 >= len(message) {
				return "", 0, false
			}
			pointer := ((length & 0x3f) << 8) | int(message[position+1])
			if pointer >= len(message) {
				return "", 0, false
			}
			if nextOffset < 0 {
				nextOffset = position + 2
			}
			if _, ok := visited[pointer]; ok {
				return "", 0, false
			}
			visited[pointer] = struct{}{}
			position = pointer
		case 0x00:
			position++
			if length == 0 {
				if nextOffset < 0 {
					nextOffset = position
				}
				return strings.Join(labels, "."), nextOffset, true
			}
			if length > 63 || position+length > len(message) {
				return "", 0, false
			}
			labels = append(labels, string(message[position:position+length]))
			position += length
		default:
			return "", 0, false
		}
	}
	return "", 0, false
}

func dnsTypeName(kind uint16) string {
	if name, ok := dnsTypeNames[kind]; ok {
		return name
	}
	return "TYPE" + itoa(int(kind))
}

func dnsResponseCode(code uint16) string {
	switch code {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return "RCODE" + itoa(int(code))
	}
}

func decodeDHCP(p *PacketInfo, message []byte) {
	if len(message) < 240 || message[236] != 99 || message[237] != 130 || message[238] != 83 || message[239] != 99 {
		return
	}
	hlen := int(message[2])
	if message[1] != 1 || hlen != 6 || len(message) < 34 {
		return
	}
	p.DHCPClientMAC = formatMACBytes(message[28:34])
	clientIP := net.IP(message[12:16])
	offeredIP := net.IP(message[16:20])
	serverIP := net.IP(message[20:24])
	if !offeredIP.Equal(net.IPv4zero) {
		p.DHCPClientIP = offeredIP.String()
	} else if !clientIP.Equal(net.IPv4zero) {
		p.DHCPClientIP = clientIP.String()
	}
	if !serverIP.Equal(net.IPv4zero) {
		p.DHCPServerIP = serverIP.String()
	}
	for offset := 240; offset < len(message); {
		code := message[offset]
		offset++
		if code == 0 {
			continue
		}
		if code == 255 {
			break
		}
		if offset >= len(message) {
			return
		}
		length := int(message[offset])
		offset++
		if length > len(message)-offset {
			return
		}
		option := message[offset : offset+length]
		switch code {
		case 12:
			if length > 0 && length <= 255 {
				p.DHCPHostname = strings.TrimSpace(string(option))
			}
		case 50:
			if length == 4 {
				p.DHCPRequestedIP = net.IP(option).String()
			}
		case 51:
			if length == 4 {
				p.DHCPLeaseSeconds = binary.BigEndian.Uint32(option)
			}
		case 53:
			if length == 1 {
				p.DHCPMessage = dhcpMessageNames[option[0]]
				if p.DHCPMessage == "" {
					p.DHCPMessage = "TYPE" + itoa(int(option[0]))
				}
			}
		case 54:
			if length == 4 {
				p.DHCPServerIP = net.IP(option).String()
			}
		}
		offset += length
	}
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	negative := value < 0
	if negative {
		value = -value
	}
	for value > 0 {
		i--
		buf[i] = byte('0' + value%10)
		value /= 10
	}
	if negative {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
