"""cc-fuzzer-validated patching: the Claude agent writes candidates, we pick one.

    1. local triage of every provided PoV on the base build (crs.triage):
       frames, category, sanitizer excerpt, the byte map; crs.cluster groups
       them, and the largest cluster's representative is what the prompt
       describes
    2. rounds of the Claude agent (agents/claude_code.py), each guarded by
       the budget and capped with --max-budget-usd (or, when the CLI cannot
       price the model, a RoundLimit on the LiteLLM spend), writing
       candidate diffs to /work/patch-candidates/round-NN instead of
       /patches; diffs the agent ran through crc-patch-validate and edits
       it left unfinished in clean-src are harvested as candidates too
    3. every candidate is validated with crs.check_patch against ALL provided
       PoVs (plus the representative) through libCRS: before, build, after,
       tests (preferred), neighbours (preferred)
    4. the best candidate that "fixes" is written to /patches, once; the
       patcher's watcher submits it. A round with none feeds the verdicts
       back to the next round. With no round left, CRC_PATCH_FALLBACK picks
       a candidate that failed only the neighbours gate.

With no PoV (static mode) a candidate must build and pass the tests.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import time
from pathlib import Path

from cc_fuzzer_core import errors

from cc_fuzzer_crc import budget as crc_budget
from cc_fuzzer_crc import campaign as crc_campaign
from cc_fuzzer_crc import devnull, gatehook, libcrs, patchsel, paths, profile, report, runners

from agents import claude_code

logger = logging.getLogger("agent.cc_fuzzer_crc")

CAP_USD = float(os.environ.get("CRC_PATCH_CAP_USD", "50"))
RESERVE = float(os.environ.get("CRC_RESERVE", "0.12"))
ROUND_USD = float(os.environ.get("CRC_PATCH_ROUND_USD", "12"))
ROUND_TIMEOUT_S = int(os.environ.get("CRC_PATCH_ROUND_TIMEOUT_S", "2700"))
MAX_ROUNDS = int(os.environ.get("CRC_PATCH_ROUNDS", "6"))
# The patcher's run is limited to 7200 s, then SIGTERM and ~10 s before
# SIGKILL; a patch in /patches by then is still taken. Plan to a deadline
# measured from container start, with a margin for the submitter.
DEADLINE_S = int(os.environ.get("CRC_PATCH_DEADLINE_S", "6600"))
# time kept back after a round for validating its candidates (a sidecar
# rebuild, run-povs, the project tests)
VALIDATE_RESERVE_S = int(os.environ.get("CRC_PATCH_VALIDATE_RESERVE_S", "1200"))
MIN_ROUND_S = 600
# consecutive usage-policy refusals after which no more patch rounds start
MAX_POLICY_REFUSALS = int(os.environ.get("CRC_MAX_POLICY_REFUSALS", "3"))
# With no candidate that "fixes", submit one that passes everything CRC
# verifies (PoV stops, build, tests) and only failed our neighbours gate,
# rather than nothing. 0 turns it off.
FALLBACK = os.environ.get("CRC_PATCH_FALLBACK", "1") != "0"
# The rounds' back-off sleeps, apart from time.sleep so tests can record them
# without catching every other sleep in the process.
_sleep = time.sleep


def _process_age_s() -> float:
    """Seconds since this container's init (pid 1) started, else since this
    process started; 0 when /proc cannot say."""
    try:
        up = float(open("/proc/uptime").read().split()[0])
        tick = os.sysconf("SC_CLK_TCK")
        for pid in ("1", "self"):
            try:
                start = int(open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[19])
                return max(0.0, up - start / tick)
            except (OSError, ValueError, IndexError):
                continue
    except (OSError, ValueError):
        pass
    return 0.0


def setup(source_dir: Path, config: dict) -> None:
    claude_code.setup(source_dir, config)


def _files(d: Path, *, non_empty_only: bool = False) -> list[Path]:
    if not d.exists():
        return []
    out = sorted(f for f in d.rglob("*") if f.is_file() and not f.name.startswith("."))
    return [f for f in out if f.stat().st_size] if non_empty_only else out


def _download_build() -> None:
    if (paths.OUT).is_dir() and any(paths.OUT.iterdir()):
        return
    try:
        subprocess.run([libcrs.LIBCRS, "download-build-output", "build", str(paths.OUT)],
                       capture_output=True, text=True, timeout=900, check=False)
    except (OSError, subprocess.TimeoutExpired) as e:
        logger.warning("build output download failed: %s", e)


def _reset(source_dir: Path) -> None:
    subprocess.run(["git", "checkout", "--", "."], cwd=source_dir, capture_output=True)
    subprocess.run(["git", "clean", "-fdq"], cwd=source_dir, capture_output=True)


def _dedupe(povs) -> list[str]:
    seen, out = set(), []
    for p in povs:
        try:
            h = libcrs.sha256_file(p)
        except OSError:
            continue
        if h not in seen:
            seen.add(h)
            out.append(str(p))
    return out


SOURCE_FRAMES = int(os.environ.get("CRC_PATCH_SOURCE_FRAMES", "2"))
SOURCE_MAX_LINES = 80
_SOURCE_EXT = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inc", ".y", ".l")


def _locate(path: str, source_dir: Path, index: dict) -> Path | None:
    """The file in source_dir a frame's build path (/src/<project>/a/b.c)
    names: the one sharing the longest path suffix, at least the file name."""
    parts = Path(path).parts
    best, score = None, 0
    for cand in index.get(parts[-1], ()):
        rel = cand.relative_to(source_dir).parts
        n = 0
        while n < min(len(rel), len(parts)) and rel[-1 - n] == parts[-1 - n]:
            n += 1
        if n > score:
            best, score = cand, n
    return best


def _enclosing(lines: list, at: int, reach: int = 400) -> tuple[int, int]:
    """[start, end) of the function around line index `at`, by the layout
    nearly every C project uses: a top-level item ends with `}` or `;` at
    column 0 (or is an `#include`) and the function body closes with `}` at column 0, so the
    function (with its leading comment) runs from after the previous such
    line to the next `}`. A window around `at` when that is not in reach."""
    start = end = None
    for i in range(at - 1, max(-1, at - reach), -1):
        if lines[i].startswith(("}", "#include")) or (
                lines[i][:1] not in ("", " ", "\t") and lines[i].rstrip().endswith(";")):
            start = i + 1
            break
    else:
        if at < reach:
            start = 0
    for i in range(at, min(len(lines), at + reach)):
        if lines[i].startswith("}"):
            end = i + 1
            break
    if start is None or end is None:
        return max(0, at - 30), min(len(lines), at + 30)
    while start < at and not lines[start].strip():
        start += 1
    return start, end


def crash_source(frames: list, source_dir: Path | None, *, limit: int = SOURCE_FRAMES,
                 max_lines: int = SOURCE_MAX_LINES) -> str:
    """The source of the crash's top project functions, the faulting line
    marked: what the agent would otherwise spend its first turns finding."""
    if not frames or not source_dir or limit <= 0 or not Path(source_dir).is_dir():
        return ""
    source_dir = Path(source_dir)
    index: dict = {}
    for p in source_dir.rglob("*"):
        if p.suffix in _SOURCE_EXT and ".git" not in p.parts and p.is_file():
            index.setdefault(p.name, []).append(p)
    out, seen = [], set()
    for f in frames:
        fn, _, loc = str(f).partition(" @ ")
        path, _, line = loc.rpartition(":")
        if not path or not line.isdigit():
            continue
        src = _locate(path, source_dir, index)
        if src is None:
            continue
        try:
            text = src.read_text(errors="replace").splitlines()
        except OSError:
            continue
        at = int(line) - 1
        if not 0 <= at < len(text):
            continue
        start, end = _enclosing(text, at)
        if (src, start) in seen:
            continue
        seen.add((src, start))
        if end - start > max_lines:
            start, end = max(start, at - max_lines // 2), min(end, at + max_lines // 2)
        rel = src.relative_to(source_dir)
        body = [f"{'>>' if i == at else '  '} {i + 1:5d}  {text[i]}" for i in range(start, end)]
        out += ["", f"`{fn}` in `{rel}` (lines {start + 1}-{end}, `>>` = frame line):",
                "```", *body, "```"]
        if len(seen) >= limit:
            break
    if not out:
        return ""
    return "\n".join(["", "Source at the crash (the clean tree; read around it as needed):",
                      *out])


def triage_context(exports: list, rep: dict | None, basis: tuple,
                   source_dir: Path | None = None) -> str:
    """The "What the PoVs do" section appended to CLAUDE.md."""
    lines = ["## What the PoVs do (cc-fuzzer triage on the base build)", ""]
    if not exports:
        lines.append("Local triage was not available; reproduce with `libCRS run-pov`.")
        return "\n".join(lines)
    for e in exports:
        lines.append(f"- `{Path(e.get('provided_pov') or e.get('pov', '')).name}`: "
                     f"{e.get('status')}, {e.get('category') or '?'}, "
                     f"stack {e.get('stack_hash') or '?'}")
    if rep:
        lines += ["", f"Representative (shortest, minimized): `{rep.get('pov')}` "
                      f"({rep.get('size')} bytes, from {rep.get('original_size')})."]
        frames = rep.get("frames") or []
        if frames:
            lines += ["", "Top frames:", *[f"    {f}" for f in frames[:8]]]
        exc = (rep.get("sanitizer_excerpt") or "").strip().splitlines()
        if exc:
            lines += ["", "Sanitizer report (head):", "```", *exc[:25], "```"]
        src = crash_source(frames, source_dir)
        if src:
            lines.append(src)
    pov, sens = basis
    if sens and sens.get("mask"):
        lines += ["", f"Byte map of `{pov}` (`#` load-bearing, `~` a bound: the missing "
                      f"check is usually on the value those bytes feed, `.` filler):",
                  "```", sens["mask"][:256], "```"]
    return "\n".join(lines)


def validation_context(has_povs: bool, sanitizer: str = "address") -> str:
    """How candidates are judged, and the one command that judges them. In
    this mode it replaces the generic Required Validation Flow and Submission
    sections above."""
    lines = ["## How candidates are judged (this run overrides the validation and "
             "submission rules above)", "",
             "Write each candidate as a unified diff (from the clean source) into the patch "
             "dir above. You may write several candidates; they are validated after your "
             "run and the best valid one is submitted, so writing a candidate there is NOT "
             "a final submission. Every candidate is checked against ALL provided PoVs: each "
             "must crash before and none after (not even elsewhere), the build and the tests "
             "must pass, and single-byte variants of the PoV at the marked bytes must not "
             "reproduce the bug either, so bound the value, not the one input. Patches that "
             "edit the fuzz harness, tests or build files, or only delete code, are rejected."]
    if has_povs:
        lines += ["", "### Validate with these tools (not raw libCRS)", "",
                  "- `crc-patch-validate <diff>`: runs exactly the checks above (build, every "
                  "PoV before/after, tests, single-byte neighbours). Its first and last line is "
                  "`VERDICT: <status> (exit N) - <reason>`. Exit 0 = `fixes` (will be "
                  "submitted), 3 = only the neighbours gate failed (bound the value, not the "
                  "input), 1 = rejected: the reason and `[failed: ...]` steps say why. It takes "
                  "seconds (builds are cached by content): run it in the FOREGROUND, never in "
                  "the background, and do not sleep or poll for it.",
                  "- `cc-fuzzer patch scope <diff>`: instant, no build: the functions and lines "
                  "a diff touches and whether it only deletes code. Run it before validating.",
                  "- Use `libCRS apply-patch-build` / `run-pov` / `apply-patch-test` only to read "
                  "build or crash logs when a verdict needs explaining.",
                  "",
                  "Validate before you instrument: get a candidate fix through "
                  "`crc-patch-validate` first, from reading the code and the crash stack. A "
                  "debug or instrumented rebuild (`libCRS apply-patch-build` with prints) costs "
                  "minutes on a large target and returns no verdict; use one only after a "
                  "verdict needs explaining, and never instead of validating a candidate.",
                  "",
                  "There is no compiler in this container: the target is built and its tests run "
                  "only through `crc-patch-validate` (or libCRS). Do not write your own test "
                  "programs, harnesses or simulations of the code; validate the diff instead.",
                  "",
                  "Loop: write the fix in the clean source, generate the diff, `cc-fuzzer patch "
                  "scope`, `crc-patch-validate`; on a non-zero exit fix what the VERDICT names and "
                  "repeat. Get a first candidate validated early and refine from its verdict: "
                  "your round has a fixed budget, and edits still unvalidated when it ends are "
                  "only checked afterwards. Exit 0 is final: that diff is submitted and the run ends there, so make "
                  "sure the diff you validate is the one you mean. Do not re-check it with "
                  "libCRS or your own test inputs; `crc-patch-validate` already ran every check "
                  "the submission is judged on.",

                  "",
                  "Rules: a patch that only moves the crash (`does_not_fix`) did not fix it; "
                  "`inconclusive` means the check could not decide, not that the patch is good. "
                  "Do not read the source or internals of `crc-patch-validate`, `cc-fuzzer` or "
                  "`libCRS`, the state files they use, or earlier round logs in the scratch "
                  "directory: how to use them is fully described here. Spend your turns on the "
                  "target code and the fix."]
    if (sanitizer or "").lower() == "undefined":
        lines += ["", "### Undefined behaviour (this build is UBSan)", "",
                  "The PoV is undefined behaviour reported as `runtime error: ...` (signed "
                  "overflow, invalid shift, division by zero, ...). Fix the arithmetic where "
                  "the bad value is computed or first used: check the operands' range before "
                  "the operation and reject or clamp the input there, or widen the type when "
                  "the value is legitimately that large. Do not suppress the check (casts to "
                  "unsigned that only hide the report, attributes, sanitizer options)."]
    return "\n".join(lines)


def _feedback(results: list) -> str:
    if not results:
        return ""
    lines = ["## Previous candidates (did not qualify)", ""]
    for r in results[-6:]:
        why = "; ".join(r.get("problems") or []) or r.get("reason") or r.get("status")
        lines.append(f"- `{Path(r['candidate']).name}`: {r.get('status', 'rejected')}: {why}")
    return "\n".join(lines)


def _harvest(round_dir: Path, since: float) -> None:
    """Add the diffs the agent gave crc-patch-validate this round (not ones it
    rejected) to the round's candidates, unless already there by content: a
    round stopped mid-validation keeps its fix, and the agent need not copy it."""
    have = {d.read_bytes() for d in round_dir.glob("*.diff")}
    for p in patchsel.inbox_since(since):
        data = p.read_bytes()
        if data not in have:
            have.add(data)
            (round_dir / f"validated-{p.stem}.diff").write_bytes(data)
            logger.info("harvested %s (%s) from crc-patch-validate", p.name,
                        patchsel.inbox_status(p) or "no verdict yet")


def _harvest_wip(work_dir: Path, round_dir: Path, i: int) -> Path | None:
    """Edits the round left in {work_dir}/clean-src without writing a diff (a
    round that runs out of budget or time can stop after its fix and before
    `git diff`). Saved as a candidate, so it is validated like any other and
    the next round hears the verdict; then the tree is reset so every round
    starts from the clean source."""
    src = work_dir / "clean-src"
    if not (src / ".git").exists():
        return None
    # modified tracked files only: the download turns symlinks into regular
    # files (typechanges: on mongoose, a 2.1M-line diff against HEAD) and
    # adds the harness sources, neither of which is the agent's fix
    r = subprocess.run(["git", "-C", str(src), "diff", "HEAD", "--diff-filter=M"],
                       capture_output=True)
    subprocess.run(["git", "-C", str(src), "checkout", "-q", "--", "."], capture_output=True)
    subprocess.run(["git", "-C", str(src), "clean", "-fdq"], capture_output=True)
    diff = r.stdout if r.returncode == 0 else b""
    if not diff.strip():
        return None
    if any(d.read_bytes() == diff for d in round_dir.glob("*.diff")):
        return None             # the agent wrote this one itself
    out = round_dir / f"wip-round{i:02d}.diff"
    out.write_bytes(diff)
    logger.info("harvested the round's unfinished edits in %s as %s (%d bytes)",
                src, out.name, len(diff))
    return out


def _static_ok(diff: Path) -> tuple[bool, dict]:
    """No PoV: a candidate must build and not break the tests."""
    rc, line = runners.build(str(diff))
    res = {"candidate": str(diff), "build": json.loads(line)}
    if rc != 0:
        return False, {**res, "status": "build_failed", "reason": res["build"].get("reason")}
    rc, line = runners.test(str(diff))
    res["tests"] = json.loads(line)
    if rc != 0:
        return False, {**res, "status": "breaks_tests", "reason": res["tests"].get("reason")}
    return True, {**res, "status": "fixes", "reason": "builds and passes the tests (no PoV)"}


def run(source_dir: Path, pov_dir: Path, bug_candidate_dir: Path, diff_dir: Path,
        seed_dir: Path, harness: str, patches_dir: Path, work_dir: Path, *,
        language: str = "c", sanitizer: str = "address") -> bool:
    deadline = time.monotonic() + DEADLINE_S - _process_age_s()
    devnull.guard()     # PoV triage runs the harness here too
    os.environ["CRC_HARNESS"] = harness     # the gate hook's harness scope
    work_dir.mkdir(parents=True, exist_ok=True)
    povs = _files(pov_dir)
    diffs = _files(diff_dir, non_empty_only=True)
    _download_build()
    cfg = profile.patcher(delta=bool(diffs))
    c = crc_campaign.ensure(cfg)
    budget = crc_budget.Budget(c, "patch", CAP_USD, RESERVE)
    settings = gatehook.write_settings(work_dir / "crc-settings.json")

    exports, rep, basis, check = [], None, ("", None), _dedupe(povs)
    if povs:
        exports = patchsel.triage_povs(harness, povs, config=cfg, campaign=c)
        cls = patchsel.clusters(exports)
        rep = patchsel.representative(exports, cls)
        (paths.crc_dir() / "pov-clusters.json").write_text(
            json.dumps([x.as_dict() for x in cls], indent=1))
        if rep:
            basis = patchsel.neighbour_basis(harness, rep, cfg)
            check = _dedupe([basis[0]] + [str(p) for p in povs])
    patchsel.write_validate_context(harness=harness, povs=check, config=cfg,
                                    source_dir=source_dir, sensitivity=basis[1],
                                    stack_hash=(rep or {}).get("stack_hash") or "")
    context = triage_context(exports, rep, basis, source_dir) + "\n\n" + validation_context(bool(check), sanitizer)
    results: list = []
    exports_dir = paths.crc_dir() / "patch-exports"
    exports_dir.mkdir(parents=True, exist_ok=True)

    def finish(chosen=None):
        report.bundle(work_dir, extra={"harness": harness, "povs": [str(p) for p in povs],
                                       "chosen": chosen, "candidates": results,
                                       "budget": budget.status()})

    def submit(cand, why: str) -> bool:
        finish(str(cand.path))
        dest = patchsel.submit_once(cand.path)
        logger.warning("submitting %s as %s (%s)", cand.path, dest, why)
        return dest is not None

    tried: list = []
    max_flag = True
    worked, idle_rounds, declined_rounds, i = 0, 0, 0, 0
    while worked < MAX_ROUNDS:
        i += 1
        remaining = deadline - time.monotonic()
        round_s = int(min(ROUND_TIMEOUT_S, remaining - VALIDATE_RESERVE_S))
        if round_s < MIN_ROUND_S:
            logger.warning("%.0fs left before the deadline: no new round", remaining)
            break
        try:
            left = budget.guard()
        except errors.BudgetError as e:
            logger.warning("patch budget done: %s", e)
            break
        round_dir = paths.PATCH_CANDIDATES / f"round-{i:02d}"
        round_dir.mkdir(parents=True, exist_ok=True)
        _reset(source_dir)
        extra = ["--settings", str(settings)]
        cap = max(0.5, min(ROUND_USD, left))
        limit = None
        if max_flag and crc_budget.cli_can_price():
            extra += ["--max-budget-usd", f"{cap:.2f}"]
        else:
            limit = crc_budget.RoundLimit(cap)
        started = time.time()

        def stop(limit=limit, started=started):
            # a "fixes" verdict from crc-patch-validate is final: the round's
            # remaining turns would only copy the diff, which we harvest
            if patchsel.inbox_fixed_since(started) is not None:
                return "crc-patch-validate accepted a fix"
            return limit() if limit else None
        claude_code.run(source_dir, pov_dir, bug_candidate_dir, diff_dir, seed_dir, harness,
                        round_dir, work_dir, language=language, sanitizer=sanitizer,
                        extra_context="\n\n".join(x for x in (context, _feedback(results)) if x),
                        extra_args=extra, log_name=f"round{i:02d}", timeout=round_s,
                        should_stop=stop)
        log = work_dir / f"round{i:02d}_stdout.log"
        rows = crc_budget.record(c, agent="patcher", scope="patch",
                                 call_id=f"patch-round{i}", stream_log=log)
        err = (work_dir / f"round{i:02d}_stderr.log")
        tail = (err.read_text(errors="replace")[-8000:] if err.is_file() else "") + \
            (log.read_text(errors="replace")[-8000:] if log.is_file() else "")
        if "unknown option" in tail and "--max-budget-usd" in tail:
            max_flag = False
        _reset(source_dir)
        declined = crc_budget.policy_refusal(tail)
        declined_rounds = declined_rounds + 1 if declined else 0
        _harvest(round_dir, started)
        _harvest_wip(work_dir, round_dir, i)
        if declined and not any(round_dir.glob("*.diff")):
            # the provider declined under its usage policy: retrying at once
            # gets the same answer, so back off and stop after a few
            if declined_rounds >= MAX_POLICY_REFUSALS:
                logger.warning("provider declined %d patch rounds in a row (%s); no more "
                               "rounds", declined_rounds, declined)
                break
            wait = min(60 * 2 ** (declined_rounds - 1), 600,
                       max(0, int(deadline - time.monotonic() - VALIDATE_RESERVE_S)))
            logger.warning("patch round %d declined by the provider (%s); retrying in %ds",
                           i, declined, wait)
            _sleep(wait)
            continue
        if rows or crc_budget.reached_model(log):
            worked += 1
            idle_rounds = 0
        elif crc_budget.refusal(tail) is None:
            # nothing reached a model (upstream or network error): not a round
            # of the budget, but back off without passing the deadline
            idle_rounds += 1
            wait = min(60 * 2 ** (idle_rounds - 1), 600,
                       max(0, int(deadline - time.monotonic() - VALIDATE_RESERVE_S)))
            logger.warning("patch round %d reached no model (%d in a row); retrying in %ds",
                           i, idle_rounds, wait)
            if not any(round_dir.glob("*.diff")):
                _sleep(wait)
                continue

        cands = []
        for d in sorted(round_dir.glob("*.diff")):
            if deadline - time.monotonic() < 120:
                logger.warning("deadline: not validating %s", d.name)
                break
            if povs:
                cand = patchsel.validate(d, check, harness=harness, config=cfg,
                                         source_dir=source_dir, sensitivity=basis[1],
                                         stack_hash=(rep or {}).get("stack_hash") or "")
                cands.append(cand)
                res = cand.as_dict()
            else:
                ok, res = _static_ok(d)
                if ok:
                    cand = patchsel.Candidate(d)
                    cands.append(cand)
            results.append(res)
            (exports_dir / f"round{i:02d}-{d.stem}.json").write_text(
                json.dumps(res, indent=1, default=str))
            logger.info("candidate %s: %s %s", d.name, res.get("status"),
                        res.get("problems") or res.get("reason"))
        tried += cands
        best = patchsel.choose(cands) if povs else (cands[0] if cands else None)
        if best is not None:
            return submit(best, "validated")
        if crc_budget.refusal(tail):
            crc_budget.note_exhausted(c, agent="patcher", scope="patch", reason="provider refusal")
            break
    fb = patchsel.choose_fallback(tried) if (FALLBACK and povs) else None
    if fb is not None:
        return submit(fb, f"fallback: {fb.verdict.status}, {fb.verdict.reason}")
    finish(None)
    logger.warning("no candidate qualified; no patch submitted")
    return False
