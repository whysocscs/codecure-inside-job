# CODECURE: INSIDE JOB — macOS 서버 빌드

이 패키지는 Apple Silicon(`arm64`)과 Intel(`x86_64`) Mac용 로컬 게임 서버를 함께 제공합니다. `start.command`가 현재 Mac의 아키텍처를 확인해 알맞은 실행 파일을 선택합니다.

## 실행

1. ZIP 전체를 한 폴더에 풉니다.
2. 터미널에서 압축을 푼 폴더로 이동합니다.
3. 다음 명령을 실행합니다.

```bash
chmod +x start.command codecure-darwin-arm64 codecure-darwin-amd64
./start.command
```

서버는 `127.0.0.1:8087`에만 바인딩되며 기본 브라우저에서 로그인 화면을 엽니다. 진행 상태는 선택된 실행 파일 옆의 `data/progress.json`에 저장됩니다.

교육용 계정:

- ID: `newhire01`
- Password: `Welcome!2026`

## 중요: 지원 범위

이 빌드는 실제 Mac 하드웨어에서 아직 실행 검증하지 않았습니다. 다음 범위를 넘어 전체 완주를 보장하지 않습니다.

| 단계 | macOS 상태 |
|---|---|
| 로컬 서버와 웹 UI | `arm64`/`x86_64` Mach-O 교차 빌드 완료, 실제 Mac 미검증 |
| Reflected XSS와 세션 재사용 | 서버 기능 포함, 실제 Mac 브라우저 미검증 |
| PCAP 분석 | 파일 생성 기능 포함, macOS Wireshark GUI 미검증 |
| PWNABLE | 현재 대상이 Windows PE와 Linux ELF이므로 Mac 네이티브 미지원 |
| AFL++ FUZZING | 번들 실행 파일이 Ubuntu 24.04 x86-64용이므로 Mac 네이티브 미지원 |
| DFIR와 최종 제출 | 웹 기능 포함. 앞의 미지원 단계를 운영자 구제로 건너뛴 경우 확인 가능 |

따라서 이 패키지는 Mac에서 웹 단계와 운영 화면을 확인하는 서버 빌드이며, 교육 과정 전체는 Windows 11 + WSL2 Ubuntu 24.04 환경을 사용해야 합니다.

## 서명 상태

실행 파일은 교차 빌드된 미서명·미공증 바이너리입니다. 실제 수업 배포 전에 Mac에서 실행 검증하고, Apple Developer ID로 서명 및 공증하는 절차가 필요합니다. 시스템 보안 기능을 전역적으로 끄지 마세요.

