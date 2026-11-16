package game

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOpenMigratesLegacyWebMissions(t *testing.T) {
	dir := t.TempDir()
	legacy := State{
		Version: 2, CreatedAt: time.Now().UTC(), StartedAt: time.Now().UTC(),
		Completed: map[string]bool{"m0_login": true, "m1_admin": true, "m2_xss": true, "m3_network": true},
		HintsUsed: map[string]bool{"m1-1": true, "m2-2": true},
		Evidence:  []string{"관리자 브라우저 JavaScript 실행", "관리자 브라우저 Reflected XSS", "alert(document.cookie) 실행", "가상 관리자 세션 획득", "담당자 관리자 세션 검증 및 재사용", "/admin 접근", "PCAP: it_audit.pcapng"},
		Seed:      "legacy-seed",
	}
	b, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "progress.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}

	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := store.Snapshot()
	if got.Version != CurrentVersion || got.Completed["m1_admin"] || got.Completed["m2_xss"] {
		t.Fatalf("legacy web state was not migrated: %+v", got.Completed)
	}
	if !got.Completed["m3_network"] {
		t.Fatal("unrelated later mission progress was lost")
	}
	if len(got.Messages) < 2 || got.Messages[1].ID != "m-session" {
		t.Fatalf("new opening clue missing: %+v", got.Messages)
	}
	for _, item := range got.Evidence {
		if item != "PCAP: it_audit.pcapng" {
			t.Fatalf("legacy web evidence survived migration: %q", item)
		}
	}
}

func TestFinalDeviceIsSamsungGalaxyS26(t *testing.T) {
	store, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	values := ValuesFor(store.Snapshot())
	if values.FinalMaker != "Samsung" || values.FinalModel != "Galaxy S26" {
		t.Fatalf("final device=%s %s", values.FinalMaker, values.FinalModel)
	}
}
