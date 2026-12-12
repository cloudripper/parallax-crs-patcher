#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* "PX" <len> <payload...>: copies len bytes into an 8-byte buffer. */
static int parse(const uint8_t *d, size_t n) {
  if (n < 4 || d[0] != 'P' || d[1] != 'X')
    return 0;
  char *b = malloc(8);
  size_t len = d[2];
  size_t avail = n - 3;
  memcpy(b, d + 3, len > avail ? avail : len);
  int r = b[0];
  free(b);
  return r;
}

void *volatile leak_sink;

/* What libFuzzer also saves as crash-*: "EX" calls exit(), "LK" leaks. */
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
  if (n >= 2 && d[0] == 'E' && d[1] == 'X')
    exit(0);
  if (n >= 2 && d[0] == 'L' && d[1] == 'K')
    leak_sink = malloc(64), leak_sink = 0;
  parse(d, n);
  return 0;
}
