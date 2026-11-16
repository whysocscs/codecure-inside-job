# AFL++ target (developer source)

`device_parser.c`는 길이 필드를 실제 payload 크기 및 32바이트 목적 버퍼와 비교하지 않는 교육용 취약 파서입니다. 대상 버퍼 바로 뒤를 `PROT_NONE` guard page로 구성하여 퍼저 자식 프로세스만 결정적으로 SIGSEGV가 나고 게임 서버는 영향을 받지 않습니다.

배포 ZIP에는 AFL++로 계측한 정적 Linux x86-64 바이너리, seed, 사전 및 실행 스크립트만 포함합니다. Windows 11 참가자는 WSL2 Ubuntu 24.04에서 실행합니다.
