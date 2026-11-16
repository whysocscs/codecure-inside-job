/*
 * CodeCure device registration parser - intentionally vulnerable AFL++ target.
 * File format: "CCDR" | version:u8 | type:u8 | payload_length:u16le | payload.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static int parse_record(const uint8_t *data, size_t size) {
    if (size < 8 || memcmp(data, "CCDR", 4) != 0) return 2;
    if (data[4] != 1 || data[5] != 0x42) return 3;
    uint16_t declared = (uint16_t)data[6] | ((uint16_t)data[7] << 8);
    if (declared == 0 || declared > 4096) return 4;

    long page = sysconf(_SC_PAGESIZE);
    uint8_t *region = mmap(NULL, (size_t)page * 2, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) return 5;
    if (mprotect(region + page, (size_t)page, PROT_NONE) != 0) return 6;

    /*
     * INTENTIONAL CWE-787: device_name is the final 32 bytes before a guard
     * page, but the untrusted length field controls the copy. The parser also
     * fails to compare declared with the real input payload length. Lengths
     * above 32 therefore cause a deterministic, isolated SIGSEGV.
     */
    uint8_t *device_name = region + page - 32;
    memcpy(device_name, data + 8, declared);
    volatile uint8_t keep = device_name[0];
    (void)keep;
    munmap(region, (size_t)page * 2);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <record>\n", argv[0]);
        return 64;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 65;
    uint8_t *data = calloc(1, 65536);
    if (!data) return 66;
    size_t size = fread(data, 1, 65535, f);
    fclose(f);
    int result = parse_record(data, size);
    free(data);
    return result;
}

