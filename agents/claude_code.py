"""
Claude Code agent for autonomous vulnerability patching.

Implements the agent interface (setup / run) using Claude Code CLI
in agentic mode. Claude Code reads CLAUDE.md for workflow instructions,
then autonomously: analyzes evidence -> edits source -> builds via libCRS
-> tests via libCRS -> iterates -> writes final .diff to patches_dir.
"""

import json
import logging
import os
import signal
import subprocess
import time
from pathlib import Path

logger = logging.getLogger("agent.claude_code")


# 0 = no timeout (run until budget is exhausted)
try:
    AGENT_TIMEOUT = int(os.environ.get("AGENT_TIMEOUT", "0"))
except ValueError:
    AGENT_TIMEOUT = 0
if AGENT_TIMEOUT < 0:
    AGENT_TIMEOUT = 0


try:
    from cc_fuzzer_crc import streamfix
except ImportError:          # this agent also runs without the cc-fuzzer-crc adapter
    streamfix = None

_TEMPLATE_PATH = Path(__file__).with_suffix(".md")
_SECTIONS_DIR = _TEMPLATE_PATH.with_name("sections")


def _normalize_anthropic_base_url(url: str) -> str:
    """Convert a shared OpenAI-style ``.../v1`` base into Claude's base URL."""
    normalized = url.rstrip("/")
    if normalized.endswith("/v1"):
        normalized = normalized.removesuffix("/v1")
    return normalized


def _load_section(section_name: str) -> str:
    section_path = _SECTIONS_DIR / section_name
    return section_path.read_text()


def _load_prompt_templates() -> dict[str, str]:
    return {
        "agents_md": _TEMPLATE_PATH.read_text(),
        "workflow_pov": _load_section("workflow_pov.md"),
        "workflow_static": _load_section("workflow_static.md"),
        "pov_present": _load_section("pov_present.md"),
        "bug_candidates_present": _load_section("bug_candidates_present.md"),
        "pre_submit": _load_section("pre_submit.md"),
        "diff_present": _load_section("diff_present.md"),
        "seed_present": _load_section("seed_present.md"),
    }


def _md_inline(value: str) -> str:
    """Return a markdown-safe inline code span."""
    ticks = 1
    while "`" * ticks in value:
        ticks += 1
    fence = "`" * ticks
    return f"{fence}{value}{fence}"


def _snapshot_patch_state(patches_dir: Path) -> dict[str, tuple[int, int]]:
    """Capture patch file state by name -> (mtime_ns, size)."""
    state: dict[str, tuple[int, int]] = {}
    for p in patches_dir.glob("*.diff"):
        try:
            st = p.stat()
        except OSError:
            continue
        state[p.name] = (st.st_mtime_ns, st.st_size)
    return state


def _changed_patches(
    before: dict[str, tuple[int, int]], patches_dir: Path
) -> list[str]:
    """Return sorted patch names that are new or modified since snapshot."""
    now = _snapshot_patch_state(patches_dir)
    return sorted(name for name, state in now.items() if before.get(name) != state)


def _list_input_files(input_dir: Path, *, non_empty_only: bool = False) -> list[Path]:
    files = sorted(f for f in input_dir.rglob("*") if f.is_file() and not f.name.startswith("."))
    if not non_empty_only:
        return files
    return [f for f in files if f.read_text(errors="replace").strip()]


# Context the model re-sends every turn. Claude Code takes an unknown model's
# window as 200k and compacts only near 160k, and large Reads make up most of
# what is re-sent, so both are capped. Both names are registered in
# ParallaxCRS's claude-code.contract.json (github.com/cloudripper/parallax-crs):
#   CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS (default 25000): a larger Read fails
#     with Claude Code's own "use offset and limit" message
#   CLAUDE_AUTOCOMPACT_PCT_OVERRIDE (a percent of the window less its output
#     reserve): 50 compacts near 90k instead of ~160k
CONTEXT_ENV = {"CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS": "6000",
               "CLAUDE_AUTOCOMPACT_PCT_OVERRIDE": "50"}


def setup(source_dir: Path, config: dict) -> None:
    """One-time agent configuration.

    - Sets IS_SANDBOX, and defaults CLAUDE_CODE_DISABLE_BACKGROUND_TASKS and
      CONTEXT_ENV (an existing value wins)
    - With CLAUDE_CODE_OAUTH_TOKEN set, uses OAuth; otherwise, given the
      framework's LiteLLM URL and key, sets ANTHROPIC_BASE_URL (through the
      stream-fix proxy when the cc-fuzzer-crc adapter is installed),
      ANTHROPIC_AUTH_TOKEN and an empty ANTHROPIC_API_KEY
    - Writes ~/.claude.json (onboarding done, source_dir trusted)
    - Adds CLAUDE.md to a global gitignore so it never lands in a patch

    CLAUDE.md itself is written by run().
    """
    try:
        ver = subprocess.run(
            ["claude", "--version"], capture_output=True, text=True, timeout=10,
        )
        logger.info("Claude Code CLI version: %s", ver.stdout.strip() or ver.stderr.strip())
    except Exception as e:
        logger.warning("Failed to get Claude Code version: %s", e)

    llm_api_url = config.get("llm_api_url", "")
    llm_api_key = config.get("llm_api_key", "")

    os.environ["IS_SANDBOX"] = "1"
    # Tools run in the foreground: a backgrounded build, validator or harness run
    # gets polled with sleeps, and a round stopped meanwhile loses its result.
    os.environ.setdefault("CLAUDE_CODE_DISABLE_BACKGROUND_TASKS", "1")
    for name, value in CONTEXT_ENV.items():   # crs.yaml may override
        os.environ.setdefault(name, value)

    oauth_token = os.environ.get("CLAUDE_CODE_OAUTH_TOKEN", "")
    if oauth_token:
        logger.info("CLAUDE_CODE_OAUTH_TOKEN found, using OAuth authentication (ignoring OSS_CRS LLM config)")
    elif llm_api_url and llm_api_key:
        anthropic_base_url = _normalize_anthropic_base_url(llm_api_url)
        if streamfix is not None:   # repairs LiteLLM's repeated stream events
            anthropic_base_url = streamfix.start(anthropic_base_url)
        os.environ["ANTHROPIC_BASE_URL"] = anthropic_base_url
        os.environ["ANTHROPIC_AUTH_TOKEN"] = llm_api_key
        os.environ["ANTHROPIC_API_KEY"] = ""
        logger.info("Claude Code configured with LiteLLM proxy: %s", anthropic_base_url)
        logger.info("ANTHROPIC_MODEL: %s", os.environ.get("ANTHROPIC_MODEL", "(default)"))
        logger.info("CLAUDE_CODE_SUBAGENT_MODEL: %s", os.environ.get("CLAUDE_CODE_SUBAGENT_MODEL", "(default)"))
        logger.info("ANTHROPIC_DEFAULT_OPUS_MODEL: %s", os.environ.get("ANTHROPIC_DEFAULT_OPUS_MODEL", "(default)"))
        logger.info("ANTHROPIC_DEFAULT_SONNET_MODEL: %s", os.environ.get("ANTHROPIC_DEFAULT_SONNET_MODEL", "(default)"))
        logger.info("ANTHROPIC_DEFAULT_HAIKU_MODEL: %s", os.environ.get("ANTHROPIC_DEFAULT_HAIKU_MODEL", "(default)"))
    else:
        logger.warning("No LLM API URL/key set, Claude Code may not work")

    # Write Claude JSON config
    claude_config = {
        "numStartups": 0,
        "autoUpdaterStatus": "disabled",
        "userID": "-",
        "hasCompletedOnboarding": True,
        "lastOnboardingVersion": "1.0.0",
        "projects": {
            str(source_dir): {
                "hasTrustDialogAccepted": True,
                "hasCompletedProjectOnboarding": True,
            }
        },
    }
    claude_json = Path.home() / ".claude.json"
    claude_json.write_text(json.dumps(claude_config))
    claude_json.chmod(0o600)
    logger.info("Wrote Claude config to %s", claude_json)

    # Global gitignore so runtime instructions never leak into patches.
    global_gitignore = Path.home() / ".gitignore"
    existing = ""
    if global_gitignore.exists():
        existing = global_gitignore.read_text(errors="replace")
    lines = [line.rstrip("\n") for line in existing.splitlines()]
    if "CLAUDE.md" not in lines:
        lines.append("CLAUDE.md")
    global_gitignore.write_text("\n".join(lines).rstrip("\n") + "\n")
    try:
        git_cfg = subprocess.run(
            ["git", "config", "--global", "core.excludesFile", str(global_gitignore)],
            capture_output=True,
        )
        if git_cfg.returncode != 0:
            logger.warning(
                "Failed to set global git excludesFile: %s",
                git_cfg.stderr.decode(errors="replace") if isinstance(git_cfg.stderr, bytes) else git_cfg.stderr,
            )
    except OSError as e:
        logger.warning("Failed to run git config for excludesFile: %s", e)

    logger.info("Agent setup complete")


def _wait(proc: subprocess.Popen, timeout: int | None, should_stop) -> str | None:
    """proc.wait(timeout) that also polls `should_stop()` every few seconds.

    Returns the stop reason when `should_stop` asked to end the run (the process
    is still alive), None when the process exited; raises TimeoutExpired."""
    if should_stop is None:
        proc.wait(timeout=timeout)
        return None
    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        step = 5.0 if deadline is None else max(0.0, min(5.0, deadline - time.monotonic()))
        try:
            proc.wait(timeout=step)
            return None
        except subprocess.TimeoutExpired:
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(proc.args, timeout) from None
        reason = should_stop()
        if reason:
            return reason


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        time.sleep(2)
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()


def run(
    source_dir: Path,
    pov_dir: Path,
    bug_candidate_dir: Path,
    diff_dir: Path,
    seed_dir: Path,
    harness: str,
    patches_dir: Path,
    work_dir: Path,
    *,
    language: str = "c",
    sanitizer: str = "address",
    extra_context: str = "",
    extra_args: list | None = None,
    log_name: str = "claude",
    timeout: int | None = None,
    should_stop=None,
) -> bool:
    """Launch Claude Code in agentic mode to autonomously fix the vulnerability.

    The input directories contain boot-time evidence fetched by the patcher.
    This function lists the files in them, writes CLAUDE.md (with concrete
    paths, plus `extra_context` when given) into source_dir, and runs
    `claude -p` with the prompt on stdin. Claude Code analyzes, edits,
    builds, tests, iterates, and writes the final .diff to patches_dir.

    `timeout` (seconds, 0 = no limit) overrides AGENT_TIMEOUT when given;
    `should_stop`, polled every few seconds, can end the run early. Output goes to
    work_dir/<log_name>_stdout.log and _stderr.log.

    Returns True if a patch file in patches_dir is new or changed.
    """
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        templates = _load_prompt_templates()
    except OSError as e:
        logger.error("Failed to load prompt template(s): %s", e)
        return False

    povs = _list_input_files(pov_dir)
    bug_candidates = _list_input_files(bug_candidate_dir)
    diffs = _list_input_files(diff_dir, non_empty_only=True)
    seeds = _list_input_files(seed_dir)

    pov_sections = []
    for pov_path in povs:
        pov_sections.append(
            f"- POV: {_md_inline(str(pov_path))}\n"
            f"  Reproduce/Test: {_md_inline(f'libCRS run-pov {pov_path} <response_dir> --harness {harness} [--rebuild-id <rebuild_id>]')}"
        )

    fmt_vars = dict(source_dir=source_dir, work_dir=work_dir, patches_dir=patches_dir)
    if pov_sections:
        pov_list = "\n".join(pov_sections)
        pov_section = templates["pov_present"].format(
            pov_count=len(povs),
            pov_list=pov_list,
        )
        workflow_section = templates["workflow_pov"].format(**fmt_vars)
        pre_submit_pov = "- [ ] `retcode` = 0 for EVERY provided POV variant\n"
    else:
        pov_section = ""
        workflow_section = templates["workflow_static"].format(**fmt_vars)
        pre_submit_pov = ""

    bug_candidate_list = "\n".join(f"- {_md_inline(str(p))}" for p in bug_candidates)
    if bug_candidate_list:
        bug_candidate_section = templates["bug_candidates_present"].format(
            bug_candidate_list=bug_candidate_list
        )
    else:
        bug_candidate_section = ""

    diff_list = "\n".join(f"- {_md_inline(str(p))}" for p in diffs)
    if diff_list:
        diff_section = templates["diff_present"].format(diff_list=diff_list)
    else:
        diff_section = ""

    seed_list = "\n".join(f"- {_md_inline(str(p))}" for p in seeds)
    if seed_list:
        seed_section = templates["seed_present"].format(seed_list=seed_list)
    else:
        seed_section = ""

    if diffs:
        diff_validation_hint = (
            "- [ ] Patch considers the provided diff context when relevant\n"
        )
    else:
        diff_validation_hint = ""

    pre_submit_section = templates["pre_submit"].format(
        pov_line=pre_submit_pov,
        diff_line=diff_validation_hint,
    )

    claude_md = templates["agents_md"].format(
        language=language,
        sanitizer=sanitizer,
        source_dir=source_dir,
        work_dir=work_dir,
        harness=harness,
        patches_dir=patches_dir,
        workflow_section=workflow_section,
        pov_section=pov_section,
        bug_candidate_section=bug_candidate_section,
        seed_section=seed_section,
        pre_submit_section=pre_submit_section,
        diff_section=diff_section,
    )
    if extra_context:
        claude_md = claude_md.rstrip("\n") + "\n\n" + extra_context.strip() + "\n"
    (source_dir / "CLAUDE.md").write_text(claude_md)

    target = os.environ.get("OSS_CRS_TARGET", source_dir.name)

    prompt_lines = [
        f"Fix the {sanitizer} vulnerability in project {_md_inline(target)} (harness: {_md_inline(harness)}).",
        "",
        "Available evidence:",
        f"- POV variants: {len(povs)}",
        f"- Bug-candidate files: {len(bug_candidates)}",
        f"- Diff files: {len(diffs)}",
        f"- Seed files: {len(seeds)}",
    ]
    if povs:
        pov_files = " ".join(_md_inline(str(p)) for p in povs)
        prompt_lines.append(f"- POV files: {pov_files}")
    if bug_candidates:
        bug_files = " ".join(_md_inline(str(p)) for p in bug_candidates)
        prompt_lines.append(f"- Bug-candidate report files: {bug_files}")
    if diffs:
        diff_files = " ".join(_md_inline(str(p)) for p in diffs)
        prompt_lines.append(f"- Diff files: {diff_files}")
    if seeds:
        seed_files = " ".join(_md_inline(str(p)) for p in seeds)
        prompt_lines.append(f"- Seed files: {seed_files}")
    prompt_lines.extend(
        [
            "",
            "Read CLAUDE.md for workflow, tools, and submission instructions.",
        ]
    )
    prompt = "\n".join(prompt_lines)

    stdout_log = work_dir / f"{log_name}_stdout.log"
    stderr_log = work_dir / f"{log_name}_stderr.log"

    system_prompt = (
        f"You are an expert security engineer and software developer fixing a {sanitizer} vulnerability in `{target}` ({language}). "
        "Read and follow CLAUDE.md. This is a non-interactive patching run: "
        "do not enter Plan Mode or request approval; implement, validate, and "
        "submit the final patch in this session."
    )

    cmd = [
        "claude",
        "-p",
        "--verbose",
        "--dangerously-skip-permissions",
        "--disallowedTools",
        "EnterPlanMode",
        "ExitPlanMode",
        # nothing to reach (no network), nobody to ask, nothing to schedule
        "WebFetch", "WebSearch", "AskUserQuestion", "CronCreate", "CronDelete", "CronList",
        "ScheduleWakeup", "Workflow", "EnterWorktree", "ExitWorktree",
        # unused in a patching run; each tool's schema is re-sent with every request
        "DesignSync", "SendMessage", "ListAgents", "ReportFindings",
        "--output-format", "stream-json",
        "--append-system-prompt", system_prompt,
        *(extra_args or []),
    ]
    agent_timeout = AGENT_TIMEOUT if timeout is None else timeout

    existing_patches = _snapshot_patch_state(patches_dir)

    try:
        with open(stdout_log, "w") as out_f, open(stderr_log, "w") as err_f:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=out_f,
                stderr=err_f,
                text=True,
                cwd=source_dir,
                start_new_session=True,
            )
            try:
                proc.stdin.write(prompt)
                proc.stdin.close()
                stopped = _wait(proc, agent_timeout or None, should_stop)
                if stopped:
                    logger.warning("Claude Code stopped: %s; killing process tree", stopped)
                    _kill_tree(proc)
                logger.info("Claude Code exit code: %d", proc.returncode)
            except subprocess.TimeoutExpired:
                logger.warning("Claude Code timed out (%ds), killing process tree", agent_timeout)
                _kill_tree(proc)
    except Exception as e:
        logger.error("Error running Claude Code: %s", e)
        return False

    subprocess.run(
        ["chmod", "-R", "og+rX", str(Path.home() / ".claude")],
        capture_output=True,
    )

    if proc.returncode != 0:
        logger.warning("Claude Code failed (rc=%d), see %s", proc.returncode, stderr_log)

    changed_patches = _changed_patches(existing_patches, patches_dir)
    if changed_patches:
        logger.info(
            "Agent produced %d updated/new patch(es): %s",
            len(changed_patches),
            changed_patches,
        )
        return True

    logger.info("Agent did not produce a patch")
    return False
