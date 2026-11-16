# CODECURE: INSIDE JOB 운영자 풀이

이 문서는 개발 저장소 전용이며 공개 ZIP에 포함되지 않습니다. 최종 정답은 `Samsung / Galaxy S26`으로 고정됩니다. 관리자 세션, 감사 ID, 파일명, 해제 코드, 등록 ID는 실행 seed마다 달라집니다.

## Phase 1

웹 입문부는 Reflected XSS로 실제 관리자 세션을 획득하고 문의 검토 워크플로에서 재사용하는 두 미션으로 나뉩니다.

### Mission 01 · 관리자 Reflected XSS

`newhire01 / Welcome!2026`로 로그인하고 메신저의 `CC-317`을 IT 지원센터에서 검색합니다. 결과에 노출된 `/helpdesk/review` 라우트는 관리자용이지만 서버 역할 검사가 빠져 있습니다. 일반 검색은 이스케이프되지만 검토 검색의 `q`는 raw HTML로 반사됩니다.

권장 확인 순서:

1. `<b>TEST</b>`
2. `<script>alert('XSS 성공')</script>`
3. `<script>alert(document.cookie)</script>`

최종 payload:

```html
<script>alert(document.cookie)</script>
```

별도의 검토 알림이나 URL 전달은 없습니다. 취약한 레거시 라우트가 역할을 확인하지 않고 `/helpdesk/review` 경로에만 적용되는 `cc_review_session`을 발급합니다. 따라서 학생이 검토 검색에 payload를 넣고 검색하는 즉시, 현재 페이지에서 실행된 실제 대화상자에 동적 담당자 세션이 표시됩니다. 학생 payload에 `fetch`는 필요하지 않습니다.

일반 직원의 기본 `cc_session`은 `HttpOnly`이므로 `document.cookie`에 나타나지 않습니다. 대화상자에는 `cc_review_session=<실행별 64자리 토큰>`이 표시되어야 합니다. 브라우저 기본 alert에서 텍스트 선택이 안 되는 경우를 위해 대화상자를 닫은 뒤 담당자 세션 패널에 읽기 전용 값과 `값 복사` 버튼이 나타납니다. 이 쿠키는 Path가 `/helpdesk/review`로 제한되어 있어 그 자체로 `/admin`에 자동 전송되지는 않지만, 실제 `it_admin` 세션 토큰과 동일한 값을 가집니다.

### Mission 02 · 담당자 세션 재사용

1. XSS 대화상자의 `cc_review_session=...` 값을 복사합니다.
2. `/helpdesk/review`의 `담당자 세션 확인` 입력란에 전체 쿠키 또는 토큰 값만 붙여 넣습니다.
3. `담당자 세션으로 계속`을 누릅니다.
4. 서버가 입력값을 현재 실행의 `it_admin` 토큰과 상수 시간 비교합니다.
5. 일치할 때만 관리자 세션 쿠키를 적용하고 `/dashboard`로 이동합니다.

관리자 홈의 보안 감사 기록에서만 PCAP을 내려받을 수 있습니다. 일반 세션, 임의 토큰, 만료된 실행의 토큰은 모두 거부됩니다.

## NETWORK

`it_audit.pcapng`를 Wireshark에서 열고 File → Export Objects → HTTP를 사용합니다. `case-context.json`의 `CC-317 / E-0001 / device-enrollment / diagnostic-download` 문맥 바로 뒤에 나타나는 임의 이름 `.exe`가 대상입니다. 포털은 추출 파일의 SHA-256을 embedded Windows PE와 비교합니다.

## PWNABLE

현재 기본 문제는 관찰형 입문 Stack BOF입니다. 메뉴 1은 실제 컴파일된 `description[64]`과 8바이트 무결성 마커의 오프셋을 표시하고, 메뉴 2는 입력할 때마다 런타임 주소·버퍼 점유도·마커까지 남은 거리를 출력합니다. 프로그램은 성공 전까지 메뉴로 돌아옵니다.

권장 풀이:

1. 메뉴 `1`에서 `description`이 64바이트이고 마커가 오프셋 64에 있음을 확인
2. 메뉴 `2`에서 `A` 16개, 32개, 48개처럼 점진적으로 입력
3. 실시간 지도와 `Distance to marker boundary`가 줄어드는 것을 관찰
4. 관찰 결과에 따라 `A` 64개를 입력해 `integrity_marker[OVERWRITTEN]` 확인
5. `unlock_debug()`가 `127.0.0.1:8087/api/pwn/unlock`에 `stack-overflow-v1` 증명을 전송
6. 실행별 `DIAGNOSTIC MATERIAL CODE: CC-...` 획득

주소 계산과 saved RIP 덮어쓰기는 기본 성공 조건이 아닙니다. 함수 심볼과 스택 보호기 비활성 빌드는 유지되므로 고급 수업에서는 별도의 ret2win 확장 분석을 진행할 수 있습니다.

## AFL++ FUZZING

Stack BOF로 얻은 코드로 ZIP을 받습니다. `run_afl.sh`는 시스템 AFL++ 또는 번들된 AFL++ 4.09c를 실행합니다. seed의 6~7번 바이트가 little-endian length입니다. 32보다 크고 4096 이하인 값은 32바이트 버퍼 뒤 guard page를 침범해 SIGSEGV가 납니다. 테스트에서는 첫 충돌이 보통 1초 안에 발견됐습니다.

## DFIR

1. `crash_report.json`: PID와 시각
2. `pslist.txt`: `device_parser.exe`
3. `netscan.txt`: 같은 PID의 `10.17.8.25:8443`
4. `event_logs.csv`: 같은 시각, gateway, parser_pid가 일치하는 Event 4107
5. 이벤트의 동적 `DEV-...` ID
6. `device_registry.json`: 해당 ID의 소유자가 상호인지 확인
7. 포털 기기 관리에 ID를 입력하고 표시된 제조사/모델을 최종 제출

동적 등록 ID가 가리키는 최종 레코드는 `E-0001 / 상호 / Samsung / Galaxy S26`입니다.

단순히 가장 마지막 이벤트나 같은 제조사의 비슷한 모델을 선택하면 오답입니다.

## 운영자 구제

서버 콘솔의 실행별 코드로 `/operator`를 엽니다. 구제 사용은 evidence 목록에 기록됩니다. PWN/DFIR 구제 시 필요한 동적 코드 또는 등록 ID가 구제 결과 화면에 표시됩니다.

