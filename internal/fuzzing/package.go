package fuzzing

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io/fs"
	"time"

	"codecure-inside-job/internal/game"
)

func Seed() []byte {
	b := make([]byte, 8+14)
	copy(b[:4], "CCDR")
	b[4], b[5] = 1, 0x42
	binary.LittleEndian.PutUint16(b[6:8], 14)
	copy(b[8:], "SANGHO-LAB-001")
	return b
}

func IsCrashInput(b []byte) (bool, string) {
	if len(b) < 8 {
		return false, "헤더가 8바이트보다 짧습니다"
	}
	if string(b[:4]) != "CCDR" || b[4] != 1 || b[5] != 0x42 {
		return false, "CCDR v1 DEVICE 레코드가 아닙니다"
	}
	n := binary.LittleEndian.Uint16(b[6:8])
	if n <= 32 || n > 4096 {
		return false, fmt.Sprintf("길이 필드 %d는 재현 가능한 취약 범위가 아닙니다", n)
	}
	return true, fmt.Sprintf("payload_length=%d가 32바이트 대상 버퍼를 초과합니다", n)
}

func BuildPackage() ([]byte, error) {
	target, err := game.Artifact("device_parser_afl")
	if err != nil {
		return nil, err
	}
	afl, err := game.Artifact("afl-fuzz")
	if err != nil {
		return nil, err
	}
	license, err := game.Artifact("AFLplusplus-COPYRIGHT")
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	files := []struct {
		name string
		data []byte
		mode uint32
	}{
		{"codecure-fuzz/device_parser", target, 0o755},
		{"codecure-fuzz/tools/afl-fuzz", afl, 0o755},
		{"codecure-fuzz/tools/AFLplusplus-COPYRIGHT", license, 0o644},
		{"codecure-fuzz/seeds/seed.bin", Seed(), 0o644},
		{"codecure-fuzz/run_afl.sh", []byte(runScript), 0o755},
		{"codecure-fuzz/reproduce.sh", []byte(reproduceScript), 0o755},
		{"codecure-fuzz/README_KO.txt", []byte(readme), 0o644},
	}
	for _, f := range files {
		h := &zip.FileHeader{Name: f.name, Method: zip.Deflate}
		h.SetMode(fs.FileMode(f.mode))
		h.SetModTime(time.Unix(1700000000, 0))
		w, e := zw.CreateHeader(h)
		if e != nil {
			return nil, e
		}
		if _, e = w.Write(f.data); e != nil {
			return nil, e
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

const runScript = `#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
chmod +x device_parser tools/afl-fuzz
mkdir -p findings
if command -v afl-fuzz >/dev/null 2>&1; then
  AFL_BIN=$(command -v afl-fuzz)
else
  AFL_BIN=./tools/afl-fuzz
fi
echo "[CodeCure] AFL++ target: device_parser"
echo "[CodeCure] Crash files: findings/default/crashes/"
AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 "$AFL_BIN" \
  -V 90 -m none -i seeds -o findings -- ./device_parser @@
`

const reproduceScript = `#!/usr/bin/env bash
set -u
cd "$(dirname "$0")"
if [ "$#" -ne 1 ]; then echo "usage: ./reproduce.sh <crash-file>"; exit 64; fi
chmod +x device_parser
set +e
./device_parser "$1"
STATUS=$?
set -e
echo "device_parser exit status: $STATUS"
if [ "$STATUS" -eq 139 ]; then
  echo "SIGSEGV reproduced. Upload this crash file to the CodeCure portal."
  exit 0
fi
echo "This input did not reproduce SIGSEGV."
exit 1
`

const readme = `CODECURE: INSIDE JOB / AFL++ 실습
=======================================

사건 연결
- 이 패키지는 진단 프로그램 unlock_debug 코드로 해제한 CC-317 기기 등록 파서 자료입니다.
- seed payload의 SANGHO-LAB-001은 E-0001 등록 건의 익명화된 테스트 태그입니다.
- 발견한 충돌 입력을 포털에 제출하면 같은 등록 처리 시점의 DFIR 증거가 복구됩니다.

지원 환경
- Windows 11: WSL2 Ubuntu 24.04 x86-64에서 실행
- Linux: x86-64, glibc 2.38+ 권장
- macOS 네이티브: 지원/검증하지 않음

실행
1. ZIP을 WSL2 안의 Linux 홈 디렉터리에 풉니다.
2. cd codecure-fuzz
3. ./run_afl.sh
4. findings/default/crashes/에 id:... 파일이 생겼는지 확인합니다.
5. ./reproduce.sh 'findings/default/crashes/id:...'
6. SIGSEGV가 재현된 파일을 웹 포털에 업로드합니다.

run_afl.sh는 시스템 AFL++가 있으면 우선 사용하고, 없으면 함께 제공된
AFL++ 4.09c 실행 파일을 사용합니다. 함께 제공된 바이너리는 Ubuntu 24.04
x86-64에서 검증했습니다. 다른 배포판에서는 sudo apt install afl++ 후
다시 실행하세요.

입력 형식
offset  size  description
0       4     ASCII magic: CCDR
4       1     version
5       1     record type
6       2     payload length, little endian
8       ...   payload

이 프로그램은 교육용 격리 대상이며 외부 네트워크/명령 실행 기능이 없습니다.
`
