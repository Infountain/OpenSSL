// Training format: command (1 byte), length (2 bytes, big endian), payload.
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

static bool valid(const uint8_t *data, size_t size) {
    if (!data || size < 3 || data[0] != 1) return false;
    size_t length = ((size_t)data[1] << 8) | data[2];
    return length > 0 && length <= 32 && length == size - 3;
}

int main(void) {
    const struct {
        const char *name;
        uint8_t bytes[36];
        size_t size;
        bool expected;
    } cases[] = {
        {"one byte", {1,0,1,42}, 4, true},
        {"maximum payload", {1,0,32}, 35, true},
        {"short header", {1,0}, 2, false},
        {"unknown command", {2,0,1,42}, 4, false},
        {"empty payload", {1,0,0}, 3, false},
        {"missing byte", {1,0,2,42}, 4, false},
        {"trailing byte", {1,0,1,42,43}, 5, false},
        {"over capacity", {1,0,33}, 36, false},
        {"reversed length", {1,1,0,42}, 4, false},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        bool ok = valid(cases[i].bytes, cases[i].size);
        printf("%s  %s\n", ok ? "ACCEPT" : "REJECT", cases[i].name);
        if (ok != cases[i].expected) return 1;
    }
    return 0;
}
