package network

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"
)

func TestBuildAuditPCAPReassemblesExecutable(t *testing.T) {
	want := bytes.Repeat([]byte("MZ-CODECURE-OBJECT-"), 500)
	pcap, err := BuildAuditPCAP(want, "hidden-update.exe", time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(pcap[:4]); got != 0x0a0d0d0a {
		t.Fatalf("bad PCAPNG magic: %x", got)
	}
	streams := reassembleServerStreams(t, pcap)
	found, foundCaseContext := false, false
	for _, stream := range streams {
		if bytes.Contains(stream, []byte(`"case_id":"CC-317"`)) && bytes.Contains(stream, []byte(`"subject_employee":"E-0001"`)) {
			foundCaseContext = true
		}
		marker := []byte("\r\n\r\n")
		at := bytes.Index(stream, marker)
		if at < 0 || !bytes.Contains(stream[:at], []byte(`filename="hidden-update.exe"`)) {
			continue
		}
		got := stream[at+len(marker):]
		if sha256.Sum256(got) != sha256.Sum256(want) {
			t.Fatalf("exported object hash mismatch: %d bytes", len(got))
		}
		found = true
	}
	if !found {
		t.Fatal("download object not found in reassembled HTTP streams")
	}
	if !foundCaseContext {
		t.Fatal("CC-317 case context did not lead into the executable download")
	}
}

func reassembleServerStreams(t *testing.T, p []byte) map[uint16][]byte {
	t.Helper()
	out := map[uint16][]byte{}
	for off := 0; off+12 <= len(p); {
		kind := binary.LittleEndian.Uint32(p[off:])
		size := int(binary.LittleEndian.Uint32(p[off+4:]))
		if size < 12 || off+size > len(p) {
			t.Fatalf("invalid block at %d size %d", off, size)
		}
		if kind == 6 {
			caplen := int(binary.LittleEndian.Uint32(p[off+20:]))
			frame := p[off+28 : off+28+caplen]
			if len(frame) >= 54 && binary.BigEndian.Uint16(frame[34:36]) == 80 {
				port := binary.BigEndian.Uint16(frame[36:38])
				hlen := int(frame[46]>>4) * 4
				payload := frame[34+hlen:]
				out[port] = append(out[port], payload...)
			}
		}
		off += size
	}
	return out
}
