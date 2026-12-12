"""agents/cc_fuzzer_crc end to end, with the Claude call replaced by a stub
that writes fixed candidate diffs, and the adapter's fake libCRS as the sidecar."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

# The adapter's test harness (a fake libCRS over ASan builds of a small target),
# from ParallaxCRS v1.0.0 crs/cc-fuzzer-crc/tests.
ADAPTER_TESTS = Path(__file__).resolve().parent / "adapter_harness"
pytest.importorskip("cc_fuzzer_crc")
sys.path.insert(0, str(ADAPTER_TESTS))
_spec = importlib.util.spec_from_file_location("crc_conftest", ADAPTER_TESTS / "conftest.py")
crc_conftest = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(crc_conftest)
crc = crc_conftest.crc                                  # the fixture


_DECLINED = ("API Error: Claude Code is unable to respond to this request, which "
             "appears to violate our Usage Policy")


@pytest.fixture(autouse=True)
def _fresh_container(monkeypatch):
    """The deadline counts from pid 1's start, the container's init in
    production; on a test host that is the machine's boot."""
    from agents import cc_fuzzer_crc as agent
    monkeypatch.setattr(agent, "_process_age_s", lambda: 0.0)


def _stub_claude(diffs_by_round, *, reached_model=True, declined=False):
    """Stands in for agents.claude_code.run: writes the round's candidate diffs
    and, like the CLI, a stream-json log whose result carries the usage."""
    calls = []

    def run(source_dir, pov_dir, bug_candidate_dir, diff_dir, seed_dir, harness,
            patches_dir, work_dir, **kw):
        calls.append({"patches_dir": patches_dir, **kw})
        for name, text in diffs_by_round[len(calls) - 1]:
            (Path(patches_dir) / name).write_text(text)
        Path(work_dir).mkdir(parents=True, exist_ok=True)
        log = Path(work_dir) / f"{kw.get('log_name', 'claude')}_stdout.log"
        if declined:
            log.write_text(json.dumps({"type": "result", "is_error": True, "num_turns": 1,
                                       "result": _DECLINED, "modelUsage": {"claude-opus-4-8": {
                                           "inputTokens": 4000, "outputTokens": 10}}}) + "\n")
        elif reached_model:
            log.write_text(json.dumps({"type": "result", "session_id": f"s{len(calls)}",
                                       "modelUsage": {"claude-opus-4-8": {
                                           "inputTokens": 1000, "outputTokens": 100}}}) + "\n")
        else:
            log.write_text(json.dumps({"type": "result", "is_error": True, "num_turns": 1,
                                       "result": "API Error: 500 Cannot connect to host"}) + "\n")
        return True
    return run, calls


@pytest.mark.skipif(not crc_conftest.HAVE_ASAN, reason="gcc with ASan not available")
def test_second_round_candidate_is_validated_and_submitted_once(crc, monkeypatch):
    from agents import cc_fuzzer_crc as agent
    run, calls = _stub_claude([[("noop.diff", crc_conftest.NOOP_DIFF),
                                ("harness.diff", crc_conftest.HARNESS_DIFF)],
                               [("fix.diff", crc_conftest.FIX_DIFF)]])
    monkeypatch.setattr(agent.claude_code, "run", run)
    pov_dir = crc.tmp / "in-povs"
    pov_dir.mkdir()
    crc_conftest.crash_input(pov_dir / "pov-a", 32)
    crc_conftest.crash_input(pov_dir / "pov-b", 48)
    work = crc.tmp / "agent"
    empty = crc.tmp / "empty"
    empty.mkdir()
    ok = agent.run(crc.src, pov_dir, empty, empty, empty, crc.harness, crc.PATCHES, work)
    assert ok
    assert [p.name for p in crc.PATCHES.iterdir()] == ["crc-patch.diff"]
    assert (crc.PATCHES / "crc-patch.diff").read_text() == crc_conftest.FIX_DIFF
    # round 2 was told why round 1's candidates did not qualify
    ctx = calls[1]["extra_context"]
    assert "noop.diff" in ctx and "does_not_fix" in ctx and "harness" in ctx
    assert "--settings" in calls[0]["extra_args"]
    summary = json.loads(next(work.glob("crc-report-*/summary.json")).read_text())
    assert summary["chosen"].endswith("fix.diff")


def _run(crc, agent, sizes):
    pov_dir = crc.tmp / "in-povs"
    pov_dir.mkdir()
    for i, n in enumerate(sizes):
        crc_conftest.crash_input(pov_dir / f"pov-{i}", n)
    empty = crc.tmp / "empty"
    empty.mkdir()
    return agent.run(crc.src, pov_dir, empty, empty, empty, crc.harness, crc.PATCHES,
                     crc.tmp / "agent")


@pytest.mark.skipif(not crc_conftest.HAVE_ASAN, reason="gcc with ASan not available")
def test_no_round_starts_past_the_deadline(crc, monkeypatch):
    from agents import cc_fuzzer_crc as agent
    run, calls = _stub_claude([[("fix.diff", crc_conftest.FIX_DIFF)]])
    monkeypatch.setattr(agent.claude_code, "run", run)
    monkeypatch.setattr(agent, "DEADLINE_S", 900)       # < reserve + one minimum round
    monkeypatch.setattr(agent, "_process_age_s", lambda: 0.0)
    assert _run(crc, agent, [32]) is False
    assert calls == []
    assert not crc.PATCHES.exists() or not list(crc.PATCHES.glob("*.diff"))


@pytest.mark.skipif(not crc_conftest.HAVE_ASAN, reason="gcc with ASan not available")
def test_fallback_submits_a_patch_that_only_failed_the_neighbours_gate(crc, monkeypatch):
    """Only candidate: bounds the exact length in the one PoV (9). CRC's own
    check (PoV, build, tests) passes it; our neighbours gate does not. At the
    end of the rounds it is submitted rather than nothing."""
    from agents import cc_fuzzer_crc as agent
    run, calls = _stub_claude([[("narrow.diff", crc_conftest.NARROW_DIFF)]])
    monkeypatch.setattr(agent.claude_code, "run", run)
    monkeypatch.setattr(agent, "MAX_ROUNDS", 1)
    assert _run(crc, agent, [9]) is True
    assert (crc.PATCHES / "crc-patch.diff").read_text() == crc_conftest.NARROW_DIFF


@pytest.mark.skipif(not crc_conftest.HAVE_ASAN, reason="gcc with ASan not available")
def test_fallback_never_submits_a_patch_that_does_not_fix(crc, monkeypatch):
    from agents import cc_fuzzer_crc as agent
    run, calls = _stub_claude([[("noop.diff", crc_conftest.NOOP_DIFF)]])
    monkeypatch.setattr(agent.claude_code, "run", run)
    monkeypatch.setattr(agent, "MAX_ROUNDS", 1)
    assert _run(crc, agent, [32]) is False
    assert not crc.PATCHES.exists() or not list(crc.PATCHES.glob("*.diff"))


@pytest.mark.skipif(not crc_conftest.HAVE_ASAN, reason="gcc with ASan not available")
def test_a_round_that_reaches_no_model_is_not_counted(crc, monkeypatch):
    """An upstream outage: the round spends nothing and writes nothing. It is
    retried after a back-off and does not use up one of the rounds."""
    from agents import cc_fuzzer_crc as agent
    outage, calls_a = _stub_claude([[], []], reached_model=False)
    good, calls_b = _stub_claude([[("fix.diff", crc_conftest.FIX_DIFF)]])
    state = {"n": 0}

    def run(*a, **kw):
        state["n"] += 1
        return (outage if state["n"] <= 2 else good)(*a, **kw)
    sleeps = []
    monkeypatch.setattr(agent.claude_code, "run", run)
    monkeypatch.setattr(agent, "_sleep", sleeps.append)
    monkeypatch.setattr(agent, "MAX_ROUNDS", 1)
    assert _run(crc, agent, [32]) is True
    assert state["n"] == 3 and sleeps == [60, 120]


@pytest.mark.skipif(not crc_conftest.HAVE_ASAN, reason="gcc with ASan not available")
def test_usage_policy_refusals_back_off_then_end_the_rounds(crc, monkeypatch):
    from agents import cc_fuzzer_crc as agent
    run, calls = _stub_claude([[]] * 5, declined=True)
    sleeps = []
    monkeypatch.setattr(agent.claude_code, "run", run)
    monkeypatch.setattr(agent, "_sleep", sleeps.append)
    assert _run(crc, agent, [32]) is False
    assert len(calls) == agent.MAX_POLICY_REFUSALS == 3
    assert sleeps == [60, 120]
    assert not crc.PATCHES.exists() or not list(crc.PATCHES.glob("*.diff"))



@pytest.mark.skipif(not crc_conftest.HAVE_ASAN, reason="gcc with ASan not available")
def test_unfinished_edits_in_clean_src_are_validated(crc, monkeypatch):
    """A round stopped before `git diff` (budget or time) keeps its fix: the
    edits in {work_dir}/clean-src are harvested, validated and submitted."""
    import shutil
    import subprocess
    from agents import cc_fuzzer_crc as agent
    calls = []

    def run(source_dir, pov_dir, bug_candidate_dir, diff_dir, seed_dir, harness,
            patches_dir, work_dir, **kw):
        calls.append(kw)
        src = Path(work_dir) / "clean-src"
        shutil.copytree(crc.src, src, ignore=shutil.ignore_patterns(".git"))
        g = lambda *a: subprocess.run(["git", "-C", str(src), *a], check=True,  # noqa: E731
                                      capture_output=True, input=None)
        (src / "link.c").symlink_to("target.c")
        g("init", "-q")
        g("add", "-A")
        g("-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "clean")
        # what libCRS download-source leaves (mongoose): symlinks become regular
        # files and the harness sources sit untracked next to the code
        (src / "link.c").unlink()
        (src / "link.c").write_text((src / "target.c").read_text())
        (src / "fuzz_harness.c").write_text("int LLVMFuzzerTestOneInput;\n")
        (Path(work_dir) / "fix.diff").write_text(crc_conftest.FIX_DIFF)
        g("apply", str(Path(work_dir) / "fix.diff"))       # edited, never diffed
        (Path(work_dir) / f"{kw['log_name']}_stdout.log").write_text(json.dumps(
            {"type": "result", "modelUsage": {"claude-opus-4-8": {
                "inputTokens": 1000, "outputTokens": 100}}}) + "\n")
        return True
    monkeypatch.setattr(agent.claude_code, "run", run)
    monkeypatch.setattr(agent, "MAX_ROUNDS", 1)
    assert _run(crc, agent, [32]) is True
    assert len(calls) == 1
    assert (crc.PATCHES / "crc-patch.diff").is_file()
    summary = json.loads(next((crc.tmp / "agent").glob("crc-report-*/summary.json")).read_text())
    assert summary["chosen"].endswith("wip-round01.diff")
    wip = Path(summary["chosen"]).read_text()
    assert "target.c" in wip and "link.c" not in wip and "fuzz_harness.c" not in wip
    # the tree is clean again for the next round
    st = subprocess.run(["git", "-C", str(crc.tmp / "agent" / "clean-src"), "status",
                         "--porcelain"], capture_output=True, text=True).stdout
    assert st.strip() == ""

_C_SRC = """\
#include <string.h>

/* Copies a name. */
static int
copy_name(char *dst, const char *src, size_t n)
{
    if (!src)
        return -1;
    memcpy(dst, src, n);
    return 0;
}

int parse(const char *in, size_t n) {
    char buf[8];
    return copy_name(buf, in, n);
}
"""


def _tree(tmp_path):
    src = tmp_path / "src"
    (src / "lib").mkdir(parents=True)
    (src / "lib" / "name.c").write_text(_C_SRC)
    (src / "test").mkdir()
    (src / "test" / "name.c").write_text("int unrelated(void) { return 0; }\n")
    return src


def test_crash_source_shows_the_frame_functions_with_the_line_marked(tmp_path):
    from agents import cc_fuzzer_crc as agent
    src = _tree(tmp_path)
    out = agent.crash_source(["copy_name @ /src/proj/lib/name.c:9",
                              "parse @ /src/proj/lib/name.c:15",
                              "main @ /src/proj/fuzz/missing.c:3"], src)
    assert "`copy_name` in `lib/name.c` (lines 3-11" in out
    assert ">>     9      memcpy(dst, src, n);" in out
    assert "/* Copies a name. */" in out and "static int" in out
    assert "`parse` in `lib/name.c` (lines 13-16" in out
    assert ">>    15      return copy_name(buf, in, n);" in out
    assert "unrelated" not in out and "missing.c" not in out


def test_crash_source_windows_a_long_function_and_skips_what_it_cannot_place(tmp_path):
    from agents import cc_fuzzer_crc as agent
    src = tmp_path / "src"
    src.mkdir()
    body = "\n".join(f"    x += {i};" for i in range(300))
    (src / "big.c").write_text(f"int big(int x)\n{{\n{body}\n    return x;\n}}\n")
    out = agent.crash_source(["big @ /src/p/big.c:200"], src, max_lines=20)
    assert "(lines 190-209" in out and ">>   200" in out
    assert agent.crash_source(["big @ /src/p/big.c:9999", "f @ ??:0", "g"], src) == ""
    assert agent.crash_source([], src) == "" and agent.crash_source(["big @ big.c:3"], None) == ""


def test_triage_context_includes_the_crash_source(tmp_path):
    from agents import cc_fuzzer_crc as agent
    src = _tree(tmp_path)
    rep = {"pov": "a.bin", "size": 9, "original_size": 30,
           "frames": ["copy_name @ /src/proj/lib/name.c:9"]}
    ctx = agent.triage_context([{"pov": "a.bin", "status": "crash"}], rep, ("", None), src)
    assert "Source at the crash" in ctx and ">>     9" in ctx
    assert "Source at the crash" not in agent.triage_context(
        [{"pov": "a.bin", "status": "crash"}], rep, ("", None))


def test_validation_context_puts_validation_first_and_guides_ubsan_fixes():
    from agents import cc_fuzzer_crc as agent
    asan = agent.validation_context(True, "address")
    assert "Validate before you instrument" in asan and "Undefined behaviour" not in asan
    ub = agent.validation_context(True, "undefined")
    assert "Undefined behaviour (this build is UBSan)" in ub and "Do not suppress" in ub
