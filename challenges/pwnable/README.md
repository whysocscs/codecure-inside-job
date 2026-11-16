# CodeCure Diagnostic Utility (developer source)

의도적으로 `enter_description()`에 스택 버퍼 오버플로가 포함된 입문용 대상입니다. 메뉴 1은 바이너리에 컴파일된 필드 오프셋을, 메뉴 2는 입력 후 실제 런타임 주소·채워진 버퍼 칸·마커까지 남은 거리를 보여줍니다. 참가자는 짧은 입력부터 길이를 늘려 64바이트 버퍼 뒤의 무결성 마커가 바뀌는 경계를 직접 찾습니다.

- 셸코드나 명령 실행 기능은 없습니다.
- `unlock_debug()`은 오직 `127.0.0.1:8087`의 게임 서버에 해제 코드를 요청합니다.
- Linux: `-fno-stack-protector -fno-omit-frame-pointer -no-pie`
- Windows x64: `-fno-stack-protector -fno-omit-frame-pointer -Wl,--disable-dynamicbase`
- 기본 풀이: 메뉴 1로 구조 확인 → 메뉴 2에서 16바이트 단위로 입력 증가 → 실시간 스택 지도로 경계 발견
- 선택 심화: `unlock_debug()`를 대상으로 기존 ret2win 분석 가능

운영체제별 스택 프레임과 오프셋이 다르므로 각 빌드를 따로 검증해야 합니다.
