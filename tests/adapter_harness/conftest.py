"""Test harness: a local stand-in for OSS-CRS.

Copied from ParallaxCRS v1.0.0 (github.com/cloudripper/parallax-crs,
crs/cc-fuzzer-crc/tests/conftest.py and its fixtures).

`crc` points every cc_fuzzer_crc path at a temp dir and puts a fake libCRS
(tests/fixtures/fake-libCRS) in front: run-pov, apply-patch-build and
apply-patch-test against gcc ASan builds of fixtures/target.c, with the real
response-directory contract. So promote, the oracle, the runners and
crs.check_patch all run for real, with no Docker.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

FIX = Path(__file__).parent / "fixtures"
HARNESS = "h"

# The console scripts (crc-run-pov-oracle, crc-patch-*) the profiles name must
# resolve from the interpreter running the tests.
os.environ["PATH"] = str(Path(sys.executable).parent) + os.pathsep + os.environ.get("PATH", "")


def _have_asan() -> bool:
    if not shutil.which("gcc"):
        return False
    probe = subprocess.run(["gcc", "-fsanitize=address", "-x", "c", "-", "-o", os.devnull],
                           input="int main(void){return 0;}", capture_output=True, text=True)
    return probe.returncode == 0


HAVE_ASAN = _have_asan()
needs_asan = pytest.mark.skipif(not HAVE_ASAN, reason="gcc with AddressSanitizer not available")


@pytest.fixture
def crc(tmp_path, monkeypatch):
    from cc_fuzzer_crc import paths
    src = tmp_path / "src"
    src.mkdir()
    shutil.copy(FIX / "target.c", src / "target.c")
    shutil.copy(FIX / "driver.c", src / "driver.c")
    # a committed tree, as setup_source() leaves /src
    subprocess.run(["git", "init", "-q"], cwd=src, check=True)
    subprocess.run(["git", "add", "-A"], cwd=src, check=True)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "src"],
                   cwd=src, check=True)
    builds = tmp_path / "builds"
    env = {"FAKE_SRC": str(src), "FAKE_BUILDS": str(builds), "FAKE_HARNESS": HARNESS,
           "CRC_LIBCRS": str(FIX / "fake-libCRS"), "OSS_CRS_TARGET_HARNESS": HARNESS,
           "OSS_CRS_LLM_API_URL": "", "OSS_CRS_LLM_API_KEY": ""}
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("PROJECT_ROOT", raising=False)
    monkeypatch.delenv("OSS_CRS_LLM_API_KEY_FILE", raising=False)
    from cc_fuzzer_crc import libcrs
    monkeypatch.setattr(libcrs, "LIBCRS", str(FIX / "fake-libCRS"))
    layout = {"STATE_ROOT": tmp_path / "cc-fuzzer", "POV_CANDIDATES": tmp_path / "pov-candidates",
              "PATCH_CANDIDATES": tmp_path / "patch-candidates",
              "POV_OUT": tmp_path / "artifacts" / "povs", "PATCHES": tmp_path / "patches",
              "RESPONSES": tmp_path / "responses", "OUT": builds / "base",
              "DEBUG_BUILD": builds / "base", "CODEQL_DB": tmp_path / "codeql" / "db",
              "CULL_OUT": tmp_path / "cull"}
    env_names = {"STATE_ROOT": "CRC_STATE_ROOT", "POV_CANDIDATES": "CRC_POV_CANDIDATES",
                 "PATCH_CANDIDATES": "CRC_PATCH_CANDIDATES", "POV_OUT": "CRC_POV_OUT",
                 "PATCHES": "CRC_PATCHES", "RESPONSES": "CRC_RESPONSES", "OUT": "CRC_OUT",
                 "DEBUG_BUILD": "CRC_DEBUG_BUILD", "CODEQL_DB": "CRC_CODEQL_DB",
                 "CULL_OUT": "CRC_CULL_OUT"}
    for k, v in layout.items():
        monkeypatch.setattr(paths, k, v)            # this process
        monkeypatch.setenv(env_names[k], str(v))    # the oracle / runner subprocesses
    # the base build, the way the build phase leaves it
    subprocess.run([str(FIX / "fake-libCRS"), "run-pov", str(FIX / "target.c"),
                    str(tmp_path / "warmup"), "--harness", HARNESS], check=True,
                   env={**os.environ, **env})
    return SimpleNamespace(tmp=tmp_path, src=src, builds=builds, harness=HARNESS, **layout)


def crash_input(path: Path, n: int = 32) -> Path:
    """"PX" <n> payload: copies n bytes into the 8-byte buffer."""
    path.write_bytes(b"PX" + bytes([n]) + b"A" * (n + 8))
    return path


FIX_DIFF = """--- a/target.c
+++ b/target.c
@@ -8,7 +8,7 @@ static int parse(const uint8_t *d, size_t n) {
   if (n < 4 || d[0] != 'P' || d[1] != 'X')
     return 0;
   char *b = malloc(8);
-  size_t len = d[2];
+  size_t len = d[2] > 8 ? 8 : d[2];
   size_t avail = n - 3;
   memcpy(b, d + 3, len > avail ? avail : len);
   int r = b[0];
"""

NOOP_DIFF = """--- a/target.c
+++ b/target.c
@@ -8,7 +8,7 @@ static int parse(const uint8_t *d, size_t n) {
   if (n < 4 || d[0] != 'P' || d[1] != 'X')
     return 0;
   char *b = malloc(8);
-  size_t len = d[2];
+  size_t len = d[2]; /* unchanged */
   size_t avail = n - 3;
   memcpy(b, d + 3, len > avail ? avail : len);
   int r = b[0];
"""

BROKEN_DIFF = """--- a/target.c
+++ b/target.c
@@ -8,7 +8,7 @@ static int parse(const uint8_t *d, size_t n) {
   if (n < 4 || d[0] != 'P' || d[1] != 'X')
     return 0;
   char *b = malloc(8);
-  size_t len = d[2];
+  size_t len = d[2] +;
   size_t avail = n - 3;
   memcpy(b, d + 3, len > avail ? avail : len);
   int r = b[0];
"""

# the fix for one length only (a 9-byte PoV): the neighbours gate's case
NARROW_DIFF = """--- a/target.c
+++ b/target.c
@@ -8,7 +8,7 @@ static int parse(const uint8_t *d, size_t n) {
   if (n < 4 || d[0] != 'P' || d[1] != 'X')
     return 0;
   char *b = malloc(8);
-  size_t len = d[2];
+  size_t len = d[2] == 9 ? 8 : d[2];
   size_t avail = n - 3;
   memcpy(b, d + 3, len > avail ? avail : len);
   int r = b[0];
"""

HARNESS_DIFF = """--- a/target.c
+++ b/target.c
@@ -17,6 +17,7 @@ static int parse(const uint8_t *d, size_t n) {
 }
 
 int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
+  if (n > 11) return 0;
   parse(d, n);
   return 0;
 }
"""
