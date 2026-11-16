# 검증 기록

검증 환경: Windows 11 호스트 + WSL2 Linux x86-64, 2026-11-16.

## 실제 실행한 검증

- 이전 Windows 배포본에서 로그인 → 관리자 세션 재사용 → 관리자 PCAP → HTTP 객체 추출 → PWNABLE → 번들 AFL++ 90초 → SIGSEGV 139 재현 → DFIR → `Samsung / Galaxy S26` 최종 제출까지 단일 실행에서 8/8 통합 완주. 웹 및 입문형 BOF 개편 후에는 각 변경 단계의 실제 실행 검증과 전체 자동 회귀 테스트를 다시 수행함
- 통합 완주에서 동적 값이 실제로 이어짐을 확인: `ccdiag-ddc36fbc.exe`, `CC-c21dfd4dad`, PID `4595`, 등록 ID `DEV-a8a3d1ec7fa2`
- 통합 완주 후 서버를 재시작해 진행 상태 8/8 유지와 이전 관리자 세션 무효화 확인
- `go test ./...`: portal/auth, PCAP TCP 재조립 및 객체 해시, fuzz package/조건, DFIR 20개 레코드 연결 테스트 통과
- Linux 및 Windows amd64 Go 서버 빌드 성공
- Windows 네이티브 `codecure.exe` 실행, `127.0.0.1` 로그인 응답 확인
- 일반 직원 `cc_session`으로 `/admin` 및 PCAP 접근 403, 임의 64자 토큰으로 관리자 접근 실패 확인
- 일반 IT 검색은 HTML 이스케이프, 권한 검사가 빠진 `/helpdesk/review` 검색은 payload가 raw HTML sink에 반사됨을 확인
- 폐기한 검토 알림 API가 동작하지 않고, 인증 없이 보낸 XSS 대화상자 증명이 거부됨을 자동 검증
- `/helpdesk/review` 응답에서 `<script>alert(document.cookie)</script>`가 raw sink에 반사되고, 실행별 `cc_review_session`이 `Path=/helpdesk/review; SameSite=Strict`로 발급되며 `HttpOnly`가 아닌 것을 자동 검증
- Windows Edge 157의 독립 QA 프로필에서 위 payload를 실제 실행해 `cc_review_session=<64자리 토큰>` 대화상자를 확인하고, 같은 값을 세션 확인란에 제출해 `/admin` 진입 성공. 대화상자에 `cc_lab_context`가 없음을 확인
- 담당자 세션 확인란에 실제 `cc_review_session`을 제출했을 때 `/dashboard` 관리자 문맥 전환, `/admin` 200, PCAP 200 확인
- 직원 로그인 `cc_session` 응답에 `HttpOnly; SameSite=Strict`가 적용되고, 검토 경로의 실습용 `cc_review_session`에만 `HttpOnly`가 빠지는지 확인
- 이전 구현의 `cc_auth`, `cc_admin_lab` 쿠키가 로그인 화면과 로그인 처리에서 만료되어 참가자 `document.cookie` 혼동을 만들지 않는지 확인
- `cc_lab_context`는 로그인 시 만료되고 새 XSS 흐름의 `document.cookie`에는 실제 `cc_review_session`만 나타나도록 구현 및 자동 검증
- 담당자 세션 확인란의 임의값은 401, 현재 실행에서 발급된 담당자 세션은 303 및 관리자 대시보드 전환 확인
- 생성 PCAPNG를 OS `file`이 pcapng 1.0으로 인식; 자체 TCP 재조립 테스트에서 PE SHA-256 일치
- 개편한 Windows PE와 Linux ELF 양쪽에서 메뉴 1의 실제 필드 오프셋(+0/+64), 메뉴 2의 16→32→48바이트 점유도와 남은 거리(48→32→16)를 확인. 관찰 결과로 64바이트 경계를 넘겨 무결성 마커를 실제 덮고, `unlock_debug()`가 같은 실행별 코드 `CC-270b3f554c`를 출력하는 것까지 확인
- Windows PE: NX 유지, DYNAMIC_BASE/stack protector는 해당 파일 빌드에서만 비활성화
- AFL++ 4.09c 15초 실행: 14,822 executions, unique crash 1, 재현 종료 상태 139
- 배포 ZIP의 번들 AFL++로 5초 실행: 4,792 executions, unique crash 1, 재현 종료 상태 139
- seed 제출 422, AFL++ crash 제출 303
- DFIR PID → process → network → event → registry → owner/model 연결 확인
- 최종 오답 422, 정답 303, 완료 화면 8/8 확인
- PCAP의 `CC-317 / E-0001 / device-enrollment` 문맥이 실행 파일 다운로드 흐름으로 이어지고, DFIR crash report에도 같은 사건/직원 문맥이 유지되는지 자동 검증
- 대시보드 증거 연결선에서 DFIR 전 최종 모델이 노출되지 않고, 올바른 동적 등록 ID를 조회한 뒤에만 `Samsung / Galaxy S26`이 표시되는지 자동 검증
- `go vet ./...` 및 `go test -race ./...` 통과
- 재시작 후 진행 상태/최종 결과 유지 및 관리자 세션 토큰 회전 확인
- SIGINT 종료 시 서버 graceful shutdown 확인

## 검증하지 않았거나 보장하지 않는 범위

- macOS 네이티브 BOF/AFL++: 미검증, 전체 완주 보장 안 함
- Windows 네이티브 AFL++: 사용하지 않음. Windows 11에서는 WSL2 Ubuntu 24.04 경로만 검증
- 교실 2~3명 실제 사용자 90~120분 플레이테스트: 아직 수행하지 않음. 아래 절차로 별도 시험 필요
- Wireshark GUI 자체의 Export Objects 클릭: 이 환경에 Wireshark가 없어 실행하지 않음. 통합 완주에서는 PCAPNG/TCP를 독립 재조립하여 6개 HTTP 객체를 실제 파일로 추출하고 포털 해시 검증까지 수행

## 수업 파일럿 절차

2~3명의 초보 수강생에게 새 데이터 폴더를 각각 제공하고 화면 녹화 없이 관찰합니다. 미션별 시작/완료 시각, 사용 힌트, 막힌 지점, 운영자 구제 여부를 기록합니다. 목표 중앙값은 Phase 1 25분, NETWORK 15분, PWNABLE 25분, AFL++ 10분, DFIR/FINAL 25분입니다. 종료 후 정답 노출 경로와 도구 설치 문제를 인터뷰하고 다음 릴리스에 반영합니다.
