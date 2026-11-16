# CodeCure Diagnostic Utility (developer source)

의도적으로 `enter_description()`에 스택 버퍼 오버플로가 포함된 입문용 대상입니다. 64바이트 버퍼 뒤의 무결성 마커가 긴 입력으로 덮이면 숨겨진 `unlock_debug()`가 실행됩니다. 주소 계산과 little-endian payload 생성은 기본 성공 조건에서 제외하고, 실제 인접 스택 데이터 덮어쓰기에 집중합니다.

- 셸코드나 명령 실행 기능은 없습니다.
- `unlock_debug()`은 오직 `127.0.0.1:8087`의 게임 서버에 해제 코드를 요청합니다.
- Linux: `-fno-stack-protector -fno-omit-frame-pointer -no-pie`
- Windows x64: `-fno-stack-protector -fno-omit-frame-pointer -Wl,--disable-dynamicbase`
- 기본 풀이: 메뉴 2에서 64바이트보다 긴 설명을 입력해 무결성 마커를 변경
- 선택 심화: `unlock_debug()`를 대상으로 기존 ret2win 분석 가능

운영체제별 스택 프레임과 오프셋이 다르므로 각 빌드를 따로 검증해야 합니다.
