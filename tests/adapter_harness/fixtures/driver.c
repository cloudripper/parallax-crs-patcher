/* Stand-in for the libFuzzer driver: run each file argument once. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
/* libFuzzer's exit callback: the target calling exit() is reported, exit 77 */
static int in_target;
static void on_exit_cb(void) {
  if (in_target) {
    fprintf(stderr, "==%d== ERROR: libFuzzer: fuzz target exited\n", (int)getpid());
    _Exit(77);
  }
}
int main(int argc, char **argv) {
  static uint8_t buf[1 << 20];
  atexit(on_exit_cb);
  for (int i = 1; i < argc; i++) {
    if (argv[i][0] == '-')
      continue;
    FILE *f = fopen(argv[i], "rb");
    if (!f)
      return 1;
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    in_target = 1;
    LLVMFuzzerTestOneInput(buf, n);
    in_target = 0;
  }
  return 0;
}
