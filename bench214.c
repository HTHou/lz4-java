#include "lz4.h"
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

enum { N = 65536, B = 64 };
static char raw[B][N], compressed[B][LZ4_COMPRESSBOUND(N)], out[N];
static int size[B];
static void put64(char *p, uint64_t v) {
    for (int i = 7; i >= 0; --i, v >>= 8) p[i] = (char)v;
}
int main(int argc, char **argv) {
    assert(argc == 3);
    void *h = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    void *g = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    assert(h && g);
    int (*compress)(const char *, char *, int, int) =
        dlsym(h, "LZ4_compress_default");
    typedef int (*decoder)(const char *, char *, int, int);
    decoder decode[] = {dlsym(h, "LZ4_decompress_safe"),
                        dlsym(g, "LZ4_decompress_safe")};
    assert(compress && decode[0] && decode[1] && decode[0] != decode[1]);
    uint32_t seed = 42;
    for (int i = 0; i < B; i++) {
        for (int j = 0; j < N; j += 16) {
            seed = seed * 1664525u + 1013904223u;
            put64(raw[i]+j, 1700000000000ULL + 1000ULL*((i*N+j)/16));
            put64(raw[i]+j+8, 1000 + (seed >> 8) % 100);
        }
        size[i] = compress(raw[i], compressed[i], N, sizeof compressed[i]);
        assert(size[i] > 0);
        for (int k = 0; k < 2; k++) {
            memset(out, 0, N);
            int n = decode[k](compressed[i], out, size[i], N);
            assert(n == N && !memcmp(raw[i], out, N));
        }
    }
    for (int r = 0; r < 10; r++) {
        for (int t = 0; t < 2; t++) {
            int k = t ^ (r & 1);
            double start = (double)clock();
            for (int rep = 0; rep < 128; rep++)
                for (int i = 0; i < B; i++)
                    decode[k](compressed[i], out, size[i], N);
            double sec = (clock() - start) / CLOCKS_PER_SEC;
            if (r) printf("%s %.0f MiB/s\n", argv[k+1], 512.0 / sec);
        }
    }
}
