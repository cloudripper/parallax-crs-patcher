# Changelog

## 1.0.0

First public release of the ParallaxCRS patcher (`crs-parallax-patcher`), an
OSS-CRS bug-fixing CRS.

- Fixes the PoVs, bug-candidate reports or diff it is given at startup, or
  what the ParallaxCRS finder (`crs-parallax-finder`,
  [cloudripper/parallax-crs](https://github.com/cloudripper/parallax-crs))
  found, via `oss-crs run --forward-artifacts`.
- The default strategy (`CRS_AGENT=cc_fuzzer_crc`) triages and clusters the
  PoVs on the base build, then runs Claude Code in budget-capped rounds. Each
  candidate patch is validated through libCRS (every PoV before and after, the
  build, the project's tests, single-byte neighbours of the PoV) before the
  best one is submitted once.
- `CRS_AGENT=claude_code` runs a single Claude Code session instead.
- Dependencies are pinned to release tags: cc-fuzzer-core 1.0.0
  (`cloudripper/cc-fuzzer@v1.0.0`) and the cc-fuzzer-crc adapter from
  ParallaxCRS 1.0.0 (`cloudripper/parallax-crs@v1.0.0`, `crs/cc-fuzzer-crc`).
  Claude Code CLI 2.1.285.
