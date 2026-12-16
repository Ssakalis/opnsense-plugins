// SPDX-License-Identifier: BSD-2-Clause
#include <stdlib.h>
#include "randombytes.h"

// PQClean ignores randombytes' return code. Use the system CSPRNG API
// that fills the entire buffer or aborts (FreeBSD, macOS, glibc >= 2.36).
int PQCLEAN_randombytes(uint8_t *output, size_t n) {
    arc4random_buf(output, n);
    return 0;
}
