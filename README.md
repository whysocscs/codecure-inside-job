# CODECURE: INSIDE JOB

가상의 보안 회사 CodeCure를 배경으로 한 로컬 스토리형 보안 교육 CTF입니다. 정답 입력 퀴즈가 아니라 실제 Reflected XSS, 경로 제한 담당자 세션 재사용, PCAP HTTP 객체 추출, 입문형 Stack BOF, AFL++ 퍼징, DFIR 상관분석을 순서대로 수행합니다.

## Windows 11 빠른 시작

1. Release의 Windows ZIP을 풉니다.
2. `start.bat`을 실행합니다.
3. 기본 브라우저에서 `http://127.0.0.1:8087/login`을 엽니다.

교육용 계정:

- ID: `newhire01`
- Password: `Welcome!2026`

서버는 IPv4 loopback인 `127.0.0.1`에만 바인딩됩니다. 외부 대회 서버, Docker, 클라우드, 실제 계정은 사용하지 않습니다. 진행 상태는 실행 폴더의 `data/progress.json`에 저장됩니다.

## 수업 전 준비 도구

게임 엔진과 모든 증거는 오프라인으로 동작합니다. 다만 실제 분석 실습을 위해 다음 도구를 수업 전에 준비해야 합니다.

- Edge 또는 Chrome: 로컬 UI와 Reflected XSS 실행
- Wireshark: PCAPNG의 HTTP 객체 내보내기
- 선택 사항인 Windows x64 디버거 또는 WSL2의 GDB: BOF 심화 분석
- Windows 11의 WSL2 Ubuntu 24.04 x86-64: AFL++ 단계

AFL++ 4.09c 실행 파일과 계측 대상은 퍼징 자료 ZIP에 포함됩니다. Ubuntu 24.04 x86-64에서는 AFL++를 별도로 설치하지 않아도 됩니다. 다른 Linux 배포판은 시스템 AFL++가 필요할 수 있습니다.

## 플랫폼 지원 범위

| 플랫폼 | 게임 서버/UI | Reflected XSS | BOF | AFL++ | 완료 검증 |
|---|---|---|---|---|---|
| Windows 11 x64 | 지원 | Edge로 검증 | Windows PE Stack BOF 검증 | WSL2 Ubuntu 24.04 | 전체 검증 |
| Linux x86-64 | 지원 | Edge/Chrome/Chromium 필요 | Linux ELF Stack BOF 검증 | 지원 | 개발 환경 서버 테스트 |
| macOS | 서버 빌드 제공 | Edge/Chrome 탐색 구현 | 네이티브 미검증 | 네이티브 미지원 | 전체 완료를 주장하지 않음 |

Windows PE에는 이 교육용 파일에만 ASLR/stack protector가 비활성화되어 있고 NX는 켜져 있습니다. 운영체제 전역 보안 설정을 변경하지 마세요.

## 미션 연결

1. 메신저의 `CC-317`을 검색해 권한 검사가 빠진 레거시 관리자 검토 페이지 발견
2. 권한 검사가 빠진 검토 화면이 발급한 경로 제한 담당자 세션을 실제 Reflected XSS로 노출
3. 같은 화면의 `alert(document.cookie)`에서 실행별 `cc_review_session` 획득. 대화상자를 닫으면 화면에 복사용 입력칸이 나타남
4. 문의 검토 화면의 담당자 세션 확인란에 획득한 값을 제출하고 서버의 실제 관리자 세션 검증 통과
5. 실제 관리자 세션으로 `CC-317 / E-0001` 감사 PCAP을 내려받고 사건 문맥 뒤의 Windows 진단 실행 파일 추출
6. 진단 프로그램의 내장 스택 관찰 화면으로 버퍼 크기와 남은 거리를 확인하고, 입력을 단계적으로 늘려 인접 무결성 마커를 덮어 실행별 해제 코드 획득
7. 코드로 AFL++ 자료를 열고 실제 SIGSEGV 입력을 탐색·재현해 충돌 시점 증거 복구
8. 충돌 PID → 네트워크 게이트웨이 → Event 4107 → 등록 ID를 연결하고 기기 관리 시스템에서 제조사와 정확한 모델명 제출

앞 단계의 동적 결과가 다음 단계 입력으로 사용됩니다. 대시보드의 `증거 연결선`과 각 미션의 `EVIDENCE HANDOFF` 패널에서 현재 단서가 다음 분석으로 이어지는 이유를 확인할 수 있습니다. 진행 완료 버튼만으로 건너뛰는 구조가 아닙니다.

## 운영자 구제 기능

서버 콘솔에 실행별 `운영자 구제 코드`가 표시됩니다. 운영자는 `/operator`에서 해당 코드를 사용해 막힌 팀을 다음 분석 단계로 이동시킬 수 있습니다. 사용 사실은 로컬 진행 증거에 기록됩니다.

## 안전 및 개인정보

- 가상 직원·가상 세션·더미 장치만 사용합니다.
- 직원의 기본 `cc_session`은 `HttpOnly`로 보호됩니다. 취약한 레거시 검토 화면에서만 경로 제한 `cc_review_session`을 의도적으로 JavaScript에서 읽을 수 있습니다.
- 담당자 세션은 실행마다 암호학적 난수로 생성되며 로컬 가상 계정에만 적용됩니다. 검토 경로 밖에서는 자동 인증 쿠키로 전송되지 않습니다.
- Content Security Policy로 스크립트의 연결 대상을 같은 로컬 origin으로 제한합니다.
- 서버는 `127.0.0.1`에만 바인딩하며 실습 중 외부 주소를 열지 않습니다.
- 개인 파일, Docker 소켓, 관리자 권한을 사용하지 않습니다.

## 개발 빌드

Go 1.22 이상:

```bash
go test ./...
go run ./cmd/codecure -data-dir data
```

릴리스 빌드:

```bash
./scripts/build_release.sh
```

공개 배포물은 `dist/`에 생성되며 Go/C 원본, 테스트, `organizer/` 풀이 문서를 포함하지 않습니다.
