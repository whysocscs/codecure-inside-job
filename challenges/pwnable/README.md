# CodeCure Diagnostic Utility (developer source)

의도적으로 `enter_description()`에 스택 버퍼 오버플로가 포함된 교육용 ret2win 대상입니다.

- 셸코드나 명령 실행 기능은 없습니다.
- `unlock_debug()`은 오직 `127.0.0.1:8087`의 게임 서버에 해제 코드를 요청합니다.
- Linux: `-fno-stack-protector -fno-omit-frame-pointer -no-pie`
- Windows x64: `-fno-stack-protector -fno-omit-frame-pointer -Wl,--disable-dynamicbase`

운영체제별 스택 프레임과 오프셋이 다르므로 각 빌드를 따로 검증해야 합니다.
