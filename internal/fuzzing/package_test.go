package fuzzing

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"testing"
)

func TestCrashValidation(t *testing.T) {
	seed := Seed()
	if ok, _ := IsCrashInput(seed); ok {
		t.Fatal("seed must not be a crash")
	}
	crash := append([]byte(nil), seed...)
	binary.LittleEndian.PutUint16(crash[6:8], 64)
	if ok, _ := IsCrashInput(crash); !ok {
		t.Fatal("overflowing length should validate")
	}
}

func TestPackageContainsInstrumentedTargetAndSeed(t *testing.T) {
	b, err := BuildPackage()
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"codecure-fuzz/device_parser": false, "codecure-fuzz/tools/afl-fuzz": false, "codecure-fuzz/seeds/seed.bin": false, "codecure-fuzz/run_afl.sh": false}
	for _, f := range r.File {
		if _, ok := want[f.Name]; ok {
			want[f.Name] = true
		}
	}
	for name, ok := range want {
		if !ok {
			t.Fatalf("missing %s", name)
		}
	}
}
