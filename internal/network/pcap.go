// Package network creates the local, synthetic network evidence used by the
// CodeCure NETWORK mission. It never captures or transmits real traffic.
package network

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"
)

type packetWriter struct {
	out bytes.Buffer
	ts  time.Time
}

// BuildAuditPCAP returns a PCAPNG capture with several ordinary HTTP flows and
// one executable download. TCP sequence numbers and checksums are valid so
// Wireshark can reassemble the response and export the HTTP object.
func BuildAuditPCAP(executable []byte, downloadName string, started time.Time) ([]byte, error) {
	if len(executable) == 0 || len(executable) > 4<<20 {
		return nil, fmt.Errorf("invalid executable size: %d", len(executable))
	}
	w := &packetWriter{ts: started}
	w.sectionHeader()
	w.interfaceDescription()
	w.httpFlow(51021, "/api/health", "application/json", "health.json", []byte(`{"status":"ok","region":"local"}`))
	w.httpFlow(51027, "/assets/brand-mark.svg", "image/svg+xml", "brand-mark.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64"><rect width="64" height="64" rx="12" fill="#143d34"/><text x="14" y="41" fill="#49e6b1" font-size="24">CC</text></svg>`))
	w.httpFlow(51033, "/api/inventory/sync", "application/json", "sync.json", []byte(`{"accepted":18,"deferred":2}`))
	w.httpFlow(51039, "/api/cases/CC-317/context", "application/json", "case-context.json", []byte(`{"case_id":"CC-317","subject_employee":"E-0001","workflow":"device-enrollment","next_action":"diagnostic-download"}`))
	w.httpFlow(51044, "/updates/channel/stable/9f71c2", "application/octet-stream", downloadName, executable)
	w.httpFlow(51052, "/api/audit/complete", "application/json", "complete.json", []byte(`{"audit":"recorded","case_id":"CC-317","subject_employee":"E-0001"}`))
	return w.out.Bytes(), nil
}

func (w *packetWriter) sectionHeader() {
	w.block(0x0a0d0d0a, func(b *bytes.Buffer) {
		binary.Write(b, binary.LittleEndian, uint32(0x1a2b3c4d))
		binary.Write(b, binary.LittleEndian, uint16(1))
		binary.Write(b, binary.LittleEndian, uint16(0))
		binary.Write(b, binary.LittleEndian, uint64(0xffffffffffffffff))
	})
}

func (w *packetWriter) interfaceDescription() {
	w.block(1, func(b *bytes.Buffer) {
		binary.Write(b, binary.LittleEndian, uint16(1)) // Ethernet
		binary.Write(b, binary.LittleEndian, uint16(0))
		binary.Write(b, binary.LittleEndian, uint32(65535))
	})
}

func (w *packetWriter) block(kind uint32, body func(*bytes.Buffer)) {
	var content bytes.Buffer
	body(&content)
	for content.Len()%4 != 0 {
		content.WriteByte(0)
	}
	total := uint32(content.Len() + 12)
	binary.Write(&w.out, binary.LittleEndian, kind)
	binary.Write(&w.out, binary.LittleEndian, total)
	w.out.Write(content.Bytes())
	binary.Write(&w.out, binary.LittleEndian, total)
}

func (w *packetWriter) httpFlow(port uint16, path, contentType, filename string, body []byte) {
	client := netip.MustParseAddr("10.17.3.24").As4()
	server := netip.MustParseAddr("10.17.8.10").As4()
	cseq := uint32(100000 + int(port)*17)
	sseq := uint32(700000 + int(port)*29)
	w.packet(client, server, port, 80, cseq, 0, 0x02, nil) // SYN
	w.packet(server, client, 80, port, sseq, cseq+1, 0x12, nil)
	cseq++
	sseq++
	w.packet(client, server, port, 80, cseq, sseq, 0x10, nil)
	req := []byte(fmt.Sprintf("GET %s HTTP/1.1\r\nHost: updates.codecure.test\r\nUser-Agent: CodeCure-Inventory/2.4\r\nAccept: */*\r\nConnection: close\r\n\r\n", path))
	w.packet(client, server, port, 80, cseq, sseq, 0x18, req)
	cseq += uint32(len(req))
	w.packet(server, client, 80, port, sseq, cseq, 0x10, nil)
	header := []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nServer: CodeCure-UpdateMirror\r\nContent-Type: %s\r\nContent-Length: %d\r\nContent-Disposition: attachment; filename=\"%s\"\r\nConnection: close\r\n\r\n", contentType, len(body), filename))
	response := append(header, body...)
	for len(response) > 0 {
		n := 1200
		if len(response) < n {
			n = len(response)
		}
		w.packet(server, client, 80, port, sseq, cseq, 0x18, response[:n])
		sseq += uint32(n)
		response = response[n:]
	}
	w.packet(client, server, port, 80, cseq, sseq, 0x10, nil)
	w.packet(server, client, 80, port, sseq, cseq, 0x11, nil)
	sseq++
	w.packet(client, server, port, 80, cseq, sseq, 0x10, nil)
}

func (w *packetWriter) packet(src, dst [4]byte, sport, dport uint16, seq, ack uint32, flags byte, payload []byte) {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 64240)
	copy(tcp[20:], payload)
	pseudo := make([]byte, 12+len(tcp))
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))
	copy(pseudo[12:], tcp)
	binary.BigEndian.PutUint16(tcp[16:18], checksum(pseudo))
	ip := make([]byte, 20+len(tcp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[4:6], uint16(w.ts.UnixNano()))
	ip[6] = 0x40
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip[:20]))
	copy(ip[20:], tcp)
	frame := make([]byte, 14+len(ip))
	copy(frame[0:6], []byte{0x02, 0xcc, 0x08, 0x10, 0x00, 0x01})
	copy(frame[6:12], []byte{0x02, 0xcc, 0x03, 0x24, 0x00, 0x01})
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	copy(frame[14:], ip)
	w.enhancedPacket(frame)
	w.ts = w.ts.Add(13 * time.Millisecond)
}

func (w *packetWriter) enhancedPacket(frame []byte) {
	micros := uint64(w.ts.UnixNano() / 1000)
	w.block(6, func(b *bytes.Buffer) {
		binary.Write(b, binary.LittleEndian, uint32(0))
		binary.Write(b, binary.LittleEndian, uint32(micros>>32))
		binary.Write(b, binary.LittleEndian, uint32(micros))
		binary.Write(b, binary.LittleEndian, uint32(len(frame)))
		binary.Write(b, binary.LittleEndian, uint32(len(frame)))
		b.Write(frame)
	})
}

func checksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
