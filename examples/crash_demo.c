#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define OK 0
#define ERR_NULL -1

typedef struct {
    uint16_t size;
    uint8_t flags;
    uint8_t reserved;
} hdr_t;

typedef struct {
    uint8_t *buf;
    uint8_t *payload;
} pkt_t;

int parse_frame(pkt_t *pkt, uint8_t *out) {
    hdr_t *hdr = (hdr_t *)pkt->buf;
    if (!hdr) return ERR_NULL;
    uint16_t len = hdr->size - 4; // BUG: underflows to 0xFFFE when hdr->size < 4
    memcpy(out, pkt->payload, len);
    return OK;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--sleep") == 0) {
        printf("[demo] sleeping...\n");
        fflush(stdout);
        sleep(30);
        return 0;
    }

    // Allocate 2 pages: first page writable, second page PROT_NONE guard page.
    // Place `out` 64 bytes before the guard page so valid packets succeed,
    // while an underflowed `len = 65534` deterministically triggers SIGSEGV in memcpy().
    long page_size = sysconf(_SC_PAGESIZE);
    uint8_t *region = mmap(NULL, (size_t)(page_size * 2),
                           PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    if (mprotect(region + page_size, (size_t)page_size, PROT_NONE) != 0) {
        perror("mprotect");
        return 1;
    }
    uint8_t *out = region + page_size - 64;

    uint8_t payload_buf[64];
    memset(payload_buf, 'A', sizeof(payload_buf));

    // Packet #1: valid frame (size = 16 -> len = 12)
    hdr_t good_hdr = { .size = 16, .flags = 0x01, .reserved = 0 };
    pkt_t good_pkt = { .buf = (uint8_t *)&good_hdr, .payload = payload_buf };
    printf("[recv] pkt #1: size=%u flags=0x%02x\n", good_hdr.size, good_hdr.flags);
    fflush(stdout);
    parse_frame(&good_pkt, out);

    // Packet #49: truncated header (size = 2 -> uint16_t underflow to 65534)
    hdr_t bad_hdr = { .size = 2, .flags = 0x04, .reserved = 0 };
    pkt_t bad_pkt = { .buf = (uint8_t *)&bad_hdr, .payload = payload_buf };
    printf("[recv] pkt #49: size=%u flags=0x%02x\n", bad_hdr.size, bad_hdr.flags);
    fflush(stdout);
    parse_frame(&bad_pkt, out);

    printf("[done] all frames parsed\n");
    fflush(stdout);
    munmap(region, (size_t)(page_size * 2));
    return 0;
}
