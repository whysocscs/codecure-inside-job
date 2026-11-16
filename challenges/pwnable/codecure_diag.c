/*
 * CodeCure Diagnostic Utility - intentionally vulnerable classroom target.
 *
 * This program is ONLY a localhost CTF artifact.  The incorrect write limit in
 * enter_description() is intentional: learners overwrite an integrity marker
 * placed directly after a fixed stack buffer.  The program visualizes that
 * frame before the marker check calls the localhost-only unlock_debug().
 */
#include <stddef.h>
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

static void print_compiled_layout(void) {
    puts("\n[Stack layout compiled into this binary]");
    puts("  lower field offset");
    printf("  +0x%02zx  description[64]  (%zu bytes)\n",
           offsetof(struct description_frame, description),
           sizeof(((struct description_frame *)0)->description));
    printf("  +0x%02zx  integrity_marker (%zu bytes)\n",
           offsetof(struct description_frame, integrity_marker),
           sizeof(((struct description_frame *)0)->integrity_marker));
    printf("  frame size: %zu bytes\n", sizeof(struct description_frame));
    puts("  higher field offset");
    puts("  Try option 2 with a short pattern, then increase it gradually.");
}

static size_t read_description_line(char *buffer, size_t incorrect_limit) {
    size_t length = 0;
    int ch;
    /*
     * INTENTIONAL CWE-121: the loop uses the size of the whole stack frame as
     * its write limit instead of the 64-byte destination.  This keeps the lab
     * stable while still allowing real writes into the adjacent marker.
     */
    while ((ch = getchar()) != '\n' && ch != EOF) {
        if (length < incorrect_limit) buffer[length] = (char)ch;
        length++;
    }
    if (length < incorrect_limit) buffer[length] = '\0';
    return length;
}

static void print_live_stack(const struct description_frame *frame, size_t input_length) {
    size_t filled = input_length < sizeof(frame->description)
                        ? input_length
                        : sizeof(frame->description);
    size_t offset = (size_t)((const unsigned char *)&frame->integrity_marker -
                             (const unsigned char *)&frame->description[0]);

    puts("\n[Live stack frame after input]");
    printf("  description     @ %p  offset +0\n", (const void *)&frame->description[0]);
    printf("  integrity_marker@ %p  offset +%zu\n", (const void *)&frame->integrity_marker, offset);
    fputs("  description     ", stdout);
    for (size_t i = 0; i < sizeof(frame->description); i++) {
        if (i % 8 == 0) putchar('[');
        putchar(i < filled ? '#' : '.');
        if (i % 8 == 7) putchar(']');
    }
    printf(" %zu/64\n", filled);

    if (frame->integrity_marker == DESCRIPTION_MARKER) {
        printf("  integrity_marker[INTACT]  0x%016llx\n",
               (unsigned long long)frame->integrity_marker);
        printf("  Distance to marker boundary: %zu byte(s)\n",
               sizeof(frame->description) - filled);
        puts("  Increase the input and observe where the next bytes will go.");
    } else {
        puts("  integrity_marker[OVERWRITTEN]");
        puts("  The input crossed the 64-byte description boundary.");
    }
}

NOINLINE static void enter_description(void) {
    struct description_frame frame;
    frame.integrity_marker = DESCRIPTION_MARKER;
    puts("Device description (max 64 bytes):");
    size_t input_length = read_description_line(frame.description, sizeof(frame));
    print_live_stack(&frame, input_length);
    if (frame.integrity_marker != DESCRIPTION_MARKER) {
        puts("[!] Stack buffer integrity marker overwritten.");
        unlock_debug();
    }
    puts("Description saved for the diagnostic run.");
}

static void banner(void) {
    puts("====================================");
    puts(" CodeCure Diagnostic Utility 1.9");
    puts("====================================");
    puts("1. Inspect diagnostic stack layout");
    puts("2. Enter device description");
    puts("3. Exit");
    fputs("> ", stdout);
}

int main(void) {
    char choice[8];
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    for (;;) {
        banner();
        if (fgets(choice, sizeof(choice), stdin) == NULL) return 1;
        switch (atoi(choice)) {
            case 1:
                puts("Status: diagnostics ready; debug channel locked.");
                print_compiled_layout();
                break;
            case 2:
                enter_description();
                break;
            case 3:
                puts("Goodbye.");
                return 0;
            default:
                puts("Choose 1, 2, or 3.");
                break;
        }
        putchar('\n');
    }
}

