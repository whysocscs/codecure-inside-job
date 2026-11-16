/*
 * CodeCure Diagnostic Utility - intentionally vulnerable classroom target.
 *
 * This program is ONLY a localhost CTF artifact.  The oversized read in
 * enter_description() is intentional: learners overwrite an integrity marker
 * placed directly after a fixed stack buffer.  The marker check calls the
 * hidden unlock_debug() function, which only asks the local CodeCure game
 * server for the per-game material code and exits.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <io.h>
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#define socket_close closesocket
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#define socket_close close
#endif

#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

static void local_unlock_request(void) {
    const char request[] =
        "GET /api/pwn/unlock HTTP/1.1\r\n"
        "Host: 127.0.0.1:8087\r\n"
        "X-CodeCure-Proof: stack-overflow-v1\r\n"
        "Connection: close\r\n\r\n";
    char response[4096];
    int used = 0;
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        puts("[!] Local training service is unavailable.");
        ExitProcess(2);
    }
#endif
    int fd = (int)socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(8087);
    address.sin_addr.s_addr = htonl(0x7f000001UL);
    if (fd < 0 || connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        puts("[!] Start CODECURE on 127.0.0.1:8087 before running this utility.");
#ifdef _WIN32
        ExitProcess(3);
#else
        _exit(3);
#endif
    }
    send(fd, request, (int)strlen(request), 0);
    while (used < (int)sizeof(response) - 1) {
        int got = (int)recv(fd, response + used, (int)sizeof(response) - 1 - used, 0);
        if (got <= 0) break;
        used += got;
    }
    response[used] = '\0';
    socket_close(fd);
    char *body = strstr(response, "\r\n\r\n");
    puts("\n[+] Hidden diagnostic channel unlocked.");
    if (body != NULL) puts(body + 4);
    else puts("[!] The local game server returned an invalid response.");
#ifdef _WIN32
    WSACleanup();
    ExitProcess(0);
#else
    _exit(0);
#endif
}

#if defined(_WIN32) && defined(__GNUC__)
/*
 * Keep this tiny no-return trampoline usable both from the beginner integrity
 * marker path and as an optional advanced RET-to-function exercise.  It restores
 * 16-byte alignment and the 32-byte Win64 shadow space before the local request.
 */
__attribute__((naked, noinline)) void unlock_debug(void) {
    __asm__("andq $-16, %rsp\n\t"
            "subq $32, %rsp\n\t"
            "call local_unlock_request\n\t"
            "int3\n\t");
}
#else
NOINLINE void unlock_debug(void) {
    local_unlock_request();
}
#endif

#define DESCRIPTION_MARKER UINT64_C(0x434F444543555245)

struct description_frame {
    char description[64];
    volatile uint64_t integrity_marker;
};

NOINLINE static void enter_description(void) {
    struct description_frame frame;
    frame.integrity_marker = DESCRIPTION_MARKER;
    puts("Device description (max 64 bytes):");
    /* INTENTIONAL CWE-121: 512 bytes are read into a 64-byte stack buffer. */
    if (fgets(frame.description, 512, stdin) == NULL) {
        puts("Input error.");
        return;
    }
    if (frame.integrity_marker != DESCRIPTION_MARKER) {
        puts("[!] Stack buffer integrity marker overwritten.");
        unlock_debug();
    }
    puts("Description saved for the diagnostic run.");
}

static void banner(void) {
    puts("====================================");
    puts(" CodeCure Diagnostic Utility 1.8");
    puts("====================================");
    puts("1. Check diagnostic status");
    puts("2. Enter device description");
    puts("3. Exit");
    fputs("> ", stdout);
}

int main(void) {
    char choice[8];
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    banner();
    if (fgets(choice, sizeof(choice), stdin) == NULL) return 1;
    switch (atoi(choice)) {
        case 1:
            puts("Status: diagnostics ready; debug channel locked.");
            break;
        case 2:
            enter_description();
            break;
        default:
            puts("Goodbye.");
            break;
    }
    return 0;
}

