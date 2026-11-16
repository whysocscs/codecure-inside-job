package dfir

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"codecure-inside-job/internal/game"
)

func TestEvidenceChainIsConsistent(t *testing.T) {
	st := game.State{Seed: "00112233445566778899aabbccddeeff", CrashPID: 4321, CrashPort: 50123, CrashTime: time.Unix(1700000000, 0)}
	b, err := BuildEvidence(st)
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.File) != 6 {
		t.Fatalf("files=%d", len(r.File))
	}
	v := game.ValuesFor(st)
	foundEvent, foundRegistry, foundCaseContext := false, false, false
	for _, f := range r.File {
		rc, _ := f.Open()
		var buf bytes.Buffer
		buf.ReadFrom(rc)
		rc.Close()
		if f.Name == "crash-evidence/event_logs.csv" && bytes.Contains(buf.Bytes(), []byte(v.RegistryID)) {
			foundEvent = true
		}
		if f.Name == "crash-evidence/crash_report.json" && bytes.Contains(buf.Bytes(), []byte(`"case_id": "CC-317"`)) && bytes.Contains(buf.Bytes(), []byte(`"subject_employee": "E-0001"`)) {
			foundCaseContext = true
		}
		if f.Name == "crash-evidence/device_registry.json" {
			var doc struct {
				Records []Device `json:"records"`
			}
			if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if len(doc.Records) != 20 {
				t.Fatalf("records=%d", len(doc.Records))
			}
			for _, d := range doc.Records {
				if d.RegistrationID == v.RegistryID && d.Owner == "상호" && d.Model == v.FinalModel {
					foundRegistry = true
				}
			}
		}
	}
	if !foundEvent || !foundRegistry || !foundCaseContext {
		t.Fatalf("event=%v registry=%v case_context=%v", foundEvent, foundRegistry, foundCaseContext)
	}
}
