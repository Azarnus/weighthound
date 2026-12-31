# STATE.md — weighthound

**The single source of truth.** Created 2026-12-26. No predecessor doc —
this project starts here.

## Where things stand

- **Active / dormant since:** active 2026-12-27 (M06 release readiness).
- **Version:** v0.2.0 — tagged 2026-12-28 (= M00–M10: bootstrap through
  the bug bounty; M09 rationale registry + `explain`, D1 zip labelling,
  M10 B1/B2/B3 fixes) and **published to PyPI 2026-12-29** (0.2.0 live;
  see Next for the R1 detour). Repo: github.com/Azarnus/weighthound
  (**public since 2026-12-29** — owner decision; pre-publication scan clean:
  no secrets in tree or full history; LICENSE holder updated to Azarnus, `0626fdb`).
- **CI:** cross-platform matrix verified 2026-12-29 — ubuntu 4/4 +
  windows 4/4 + macos 3/4 green on single commits (three commits with
  all three OSes green); zero PRODUCT test failures since the C3 fix
  (two test-harness defects followed — C4 stale fixture cache, C5
  Windows path escaping in the examples normalizer — both CI-found,
  both fixed same day; see register); macos runner capacity remains
  the only open variable (full evidence + owner closure decision:
  Next item 1(b); py3.11 first-green 2026-12-30, run 52614307732).
- **Missions 11–14 (2026-12-30, COMPLETE):** `weighthound demo` +
  invisible-Unicode stego (GGUF-009/ST-006/ONNX-006) + `examples/` +
  leftover-bytes carving + entropy (GGUF-010/ST-007) + Range-lite
  scan-repo (REPO-005) + Tier 2: Python lexical audit (PY-001..008) +
  template/prompt audit (TPL-001..004). Registry: **54 checks**.
  Suite: **221 passed**. See Next items 2–5 + the four mission files.
- **Tests:** see "Done" section — count only what pytest actually printed.
- **Core law:** never load/execute a model; static inspection only.

## 🔴 Critical caveats (read before making any status claim)

1. Behavioral backdoor detection (sleeper agents) is **out of scope for v1**
   — a static file auditor cannot see it. Any claim of "detects malicious
   models" must be qualified: file-level threats only (pickle RCE, parser
   anomalies, hostile templates, tampered blobs).
2. The 92 GB quant at `/mnt/storage/Qwen3.8-Flash-Next/` has a non-standard
   shard layout (33 parts, shard tensor counts looked odd in a raw header
   peek) — do not assume llama.cpp split semantics; parse and report facts.

## Done (verified against code, date)

- **Bootstrap** (2026-12-26): repo init, .gitignore, README stub —
  evidence: root commit `d148ff9`, `git log --oneline` output in
  `docs/handoffs/mission-00-bootstrap.md`.
- **M01 core** (2026-12-26): package skeleton (`src/weighthound/`:
  findings/identify/report/cli), fixture generator, pytest suite — evidence:
  `docs/handoffs/mission-01-core-identify.md`.
- **M02 GGUF audit** (2026-12-26): `gguf_parser.py` (read-only header/KV/
  tensor-table parser) + `gguf_audit.py` (checks GGUF-001..008: parse
  failure, absurd counts, offset-beyond-file, size overflow, layout oddities,
  split-shard awareness, Jinja2 SSTI template scan, metadata URL/command
  scan). **Tests: 47 passed** (2026-12-26). Real-file validation (read-only):
  qwen3-vl 5.7 GiB blob, embeddinggemma 593 MiB blob, quant shards
  1/2/33 of the 33-shard 92 GB set — **all CLEAN, exit 0**. Two false
  positives found on real files and fixed (tokenizer vocab scan; stale ggml
  type table — now pinned to the owner's llama.cpp source with an empirical
  anchor test). Evidence: `docs/handoffs/mission-02-gguf-audit.md`.
  **Caveat:** GGUF-004 exact-size checks cover types in `EXACT_SIZES`
  (transcribed from ggml-common.h static_asserts); unknown/IQ-block types
  fall back to a 1-bit/elem lower bound — missed-detection surface, by design
  (no guessing).

- **M03 pickle + safetensors** (2026-12-26): `pickle_scan.py` (pickletools
  opcode walk — never unpickles; dangerous-globals table incl. posix.system
  alias; multi-concatenated-stream scanning; nested-pickle detection;
  zip-bomb size caps) + `safetensors_audit.py` (header/offsets/dtype/metadata
  checks). **Tests: 65 passed** (2026-12-26). Real-file validation (owner-
  authorized tiny downloads in `samples/`): tiny-distilbert pytorch_model.bin
  → CLEAN, tiny-random-mpnet model.safetensors (87 tensors) → CLEAN. Real
  files caught 3 bugs fixtures missed (concatenated streams, GLOBAL operand
  resolution, order-dependent overlap check) — all fixed with regression
  fixtures. Evidence: `docs/handoffs/mission-03-pickle-safetensors.md`.
  **Caveat:** dangerous-globals table is curated, not exhaustive —
  obfuscated payloads (e.g. getattr chains via allowlisted modules) can
  slip through; INFO-level "unusual global" is the safety net, not a
  guarantee.

- **M04 ollama-verify + Markdown report** (2026-12-26):
  `ollama_verify.py` (manifest walk, per-layer size + SHA-256 re-hash,
  OV-001..004, orphan-blob accounting, `--model` filter; strictly read-only,
  chunked streaming, TTY-gated progress) + `render_markdown()` + `scan --md`
  + `ollama-verify` subcommand. **Tests: 74 passed** (2026-12-26). Real-run
  validation on the owner's store `/mnt/storage/Ollama` (read-only):
  **7 models, 29 layers, all hashes + sizes match → CLEAN, exit 0** in 52 s
  (~70 GiB hashed); 7 orphan blobs counted (informational). Full fixture
  scan with JSON+MD: 23 files, exit 1 as expected (6 CRITICAL / 7 HIGH are
  the malicious fixtures). Evidence:
  `docs/handoffs/mission-04-ollama-verify.md`.

- **README rewrite** (2026-12-26): full public-facing README — checks
  catalog (verified by grepping check_ids from the tree, not memory),
  install/usage, exit codes, honest scope limits. Commit follows this edit.

- **M05 HDF5 + ONNX audits** (2026-12-26): `onnx_audit.py` (stdlib protobuf
  wire-format walker — ranges only, never copies payloads; ModelProto field
  numbers pinned to onnx.proto + empirical anchor on a real CNTK file;
  ONNX-001..005) + `h5_audit.py` (superblock v0/v2/v3 parsing — layouts
  pinned to the HDF5 File Format Specification v4.0 AND cross-checked
  against real h5py-generated files; v1 deliberately limited: no anchor
  obtainable; printable-run-guarded string sweep; HDF5-001..006).
  **Tests: 91 passed** (2026-12-26). Real-file validation: real 26 KB
  tiny-mnist.onnx + real HDF5 probes (v0 + v2 superblocks) → all CLEAN,
  exit 0. Notable findings: HDF5 2.0 (bundled in h5py 3.16) defaults to
  the classic v0 superblock; v0's 4-byte consistency flag confirmed by
  EOF-address-exact-file-size alignment. Dev-only dep added: h5py (runtime
  stays stdlib-only). Evidence: `docs/handoffs/mission-05-h5-onnx.md`.
  **Caveat:** the ONNX walker audits top-level fields + graph name/doc +
  opsets + metadata only — it does not descend into nodes/initializers;
  a payload hidden deep inside a TensorProto raw_data field is not seen.

- **M06 release readiness** (2026-12-27): Windows-console safety guard
  (`_harden_stdio()` in cli.main — cp1252/cp850 glyphs degrade to `?`
  instead of crashing; regression test mutation-verified: guard off →
  FAILED, on → passed), LICENSE (MIT), CHANGELOG.md, SECURITY.md
  (disclosure policy), packaging metadata (classifiers/keywords/dev
  extras: build+twine), CI matrix (ubuntu/macos/windows × py3.11–3.14 =
  12 jobs + package-build job) and tag-triggered PyPI trusted-publishing
  workflow. **Tests: 92 passed** (2026-12-27). Packaging verified:
  `python -m build` OK, `twine check --strict` PASSED ×2, clean-venv
  wheel install → `weighthound 0.1.0` + scan CLEAN exit 0, zero
  non-stdlib deps. Local tag `v0.1.0` created. Evidence:
  `docs/handoffs/mission-06-release-readiness.md`.
  **Honest status:** the CI matrix is configured + YAML-checked but NOT
  yet executed (needs the owner's GitHub push); "tested on 3 OSes" stays
  a claim until the first green CI run.
  **Postscript (2026-12-29): caveat CLOSED.** The matrix has since
  executed for real: ubuntu 4/4 + windows 4/4 + macos (py3.12/3.13/
  3.14 across runs) green, three separate commits with all three OSes
  green simultaneously; zero test failures since the C3 fix. The one
  cell never green (macos py3.11) is platform-capacity-blocked, not
  code-blocked (10/10 cancellations since `fc2db6b`). Full evidence +
  owner's closure decision: Next item 1(b).

- **M07 HF-aware workflow: `scan-repo`** (2026-12-27): new subcommand
  `weighthound scan-repo <hf-repo-id>` — fetches the repo file list from the
  HF API (`?blobs=true&revision=`, shape pinned empirically), downloads files
  up to `--max-download-mb` (default 64; `0` = no cap) into a throwaway temp
  dir, **verifies every download's SHA-256 against the declared LFS hash**,
  then runs the static audit pipeline; `--list` prints the inventory without
  downloading. New module `hf_repo.py` (stdlib urllib/hashlib/fnmatch only;
  HTTP layer is monkeypatchable → the suite stays offline + deterministic);
  checks REPO-001 (hash mismatch, CRITICAL) / REPO-002 (size mismatch, HIGH)
  / REPO-003 (download failure or hostile path, MEDIUM) / REPO-004 (skipped,
  INFO). Path-traversal-safe (`_safe_dest` rejects absolute + `..` names),
  temp dir always removed, and `scan_one` is injected so `hf_repo` never
  imports `cli` (no circular import; audit registry stays single-sourced).
  **Tests: 107 passed** (2026-12-27; 15 new — the suite caught + fixed a
  `_safe_dest` absolute-path bug during development). Live validation on the
  real repo `sshleifer/tiny-distilbert-...`: 7 files, 7 downloaded, **both
  LFS hashes verified**, pickle + HDF5 audits ran on the real weights →
  CLEAN, exit 0. Evidence: `docs/handoffs/mission-07-scan-repo.md`.
  **Limits:** models only in v1 (datasets = fast-follow, same API shape);
  non-LFS files are content-audited but their integrity can't be verified
  (no published sha256 — counted, not a finding); large files are skipped by
  default (cap) with a REPO-004 INFO + an explicit WARNING, so "CLEAN" never
  silently means "nothing was scanned."

- **M08 HTML report (`--html`)** (2026-12-27): the owner-chosen access layer
  (interface decision: "CLI + HTML report" — CLI stays the product, no GUI/TUI,
  zero-dep trust story intact). `render_html()` in `report.py` emits a single
  **self-contained** HTML file (inline CSS, no JavaScript, no external
  resources → opens offline, no privacy leaks): verdict banner, severity-count
  table, optional context (repo/store), and per-file findings with color-coded
  severity badges. Wired as `--html PATH` on `scan`, `scan-repo`, and
  `ollama-verify`. **Security property (tested):** every untrusted string
  (paths, finding titles/details, evidence, extra) is `html.escape`d, so a
  malicious model can't inject markup/JS into its own report. **Tests: 114
  passed** (2026-12-27; 7 new). The suite caught a real bug (html.escape on an
  int extra value → fixed with `str()`). Live: `scan-repo --html` → valid
  4.7 KB report, verdict CLEAN; `scan <malicious fixtures> --html` → valid
  19.7 KB report, verdict FINDINGS, **zero raw `<script>`** despite hostile
  fixture content. Evidence: `docs/handoffs/mission-08-html-report.md`.
  **Release note:** folded into v0.1.0 (owner decision 2026-12-27) — the
  tag moved off M07 onto the fold commit; nothing was published, so the
  first release carries M00–M08. **Identity rewrite (same day, owner
  request):** every commit's author/committer name changed from
  "Maxence" to "Azarnus" via `git filter-branch` + force-push — all
  pre-rewrite SHAs cited in this file and older handoffs are stale; the
  rewritten history is what lives on GitHub.

- **M09 check rationale + self-explaining reports** (2026-12-28; *Done
  entry backfilled 2026-12-28 during M10 — the M09 commit updated this
  file's header/Next but skipped its Done entry*): `checks_meta.py`
  registry — 36 checks with what/why/limits + SEVERITY_LEGEND +
  REPORT_LIMITS; `weighthound explain [CHECK-ID...]` subcommand
  (catalog / full blocks / exit 2 on unknown, case-insensitive);
  reports reworked: severity legend (dangerous facts vs advisories),
  fired-check glossary with `#check-ID` anchors linked from findings,
  "Limits of this scan" grey-zone block, collapsible `<details>` per
  file, auto dark mode (CSS media query) — still zero JS / zero
  external refs; drift-guard test fails the suite on undocumented
  checks; scan-repo Context shows the unverifiable count.
  **Tests: 130 passed** (2026-12-28; 16 new). Live-verified: fixtures
  FINDINGS exit 1 (18 glossary anchors, 0 dangling, 0 external refs),
  scan-repo CLEAN exit 0, `explain` full blocks for GGUF-008/PICKLE-001.
  Evidence: `docs/handoffs/mission-09-check-rationale.md`.

- **M10 pre-release bug bounty (security self-audit)** (2026-12-28):
  owner request — *"before going public, do a bug bounty on our app."*
  Threat model: weighthound's job is reading hostile bytes → every parser,
  the report renderers, and directory walking are the attack surface.
  Method: manual cap/guard review + **`scripts/fuzz_bounty.py`** —
  deterministic adversarial harness (fixed seed `0xDEADBEEF`): 189-file
  mutation fuzz (truncations / byte flips / magic+garbage / random)
  through `scan` in subprocesses with hard timeouts (a hang is never a
  pass), plus targeted hostile structures, XSS report verification
  (hostile filename **and** hostile zip entry name), FIFO probe, and an
  offline `_safe_dest` probe. **First run: 3/7** — caught three real
  defects: **B1** a planted FIFO named `*.gguf` hung the whole directory
  scan (`open()` blocks forever); **B2** hitting the pickle nesting depth
  cap silently truncated coverage (deeper pickles invisible, no report —
  an honesty-contract violation); **B3** a zip with an unknown extract
  version raises `NotImplementedError` from zipfile (neither `BadZipFile`
  nor `OSError`) which escaped identify and **aborted the entire scan**
  (rc=2, remaining files unaudited) — one corrupted byte in the version
  field was a whole-scan DoS. All three fixed (regular-files-only walk;
  depth-cap hit now reports INFO under PICKLE-002, registry `limits`
  updated; `_peek_zip` catches broadly + `_scan_zip`/`_scan_file`/
  `cmd_identify` turn failures into findings/per-file errors). The
  harness's own first revision had an off-by-2 (central-directory size
  field is +24, not +22) — the accidental corruption it caused verified
  zipfile's overlap guard fires → PICKLE-004 MEDIUM. **After fixes: 8/8
  probe groups; Tests: 139 passed** (2026-12-28; 5 new regressions in
  `tests/test_bounty_regressions.py`). Evidence:
  `docs/handoffs/mission-10-bug-bounty.md`. **Honest limits:** one fixed
  fuzz seed (reproducible, not exhaustive); `hf_repo`'s network layer
  not fuzzed (path safety covered offline); the zip-bomb cap finding is
  LOW by design (coverage advisory, exit 0 under FAIL_AT=MEDIUM).

## Next (priority order)

1. **PyPI publication — DONE (2026-12-29).** weighthound **0.2.0 is
   live**: wheel 63,990 B + sdist 75,817 B, uploaded 2026-12-29T10:40:49Z
   — verified via `pypi.org/pypi/weighthound/json` (HTTP 200,
   `info.version = 0.2.0`). The pending trusted publisher was consumed
   by the first successful publish and is now permanent: **future
   releases = push a `v*` tag**, nothing else. Route here: owner set up
   the pending publisher correctly on the first try; the v0.1.0/v0.2.0
   runs failed at **checkout**, not PyPI (defect R1: the permissions
   block replaced the token defaults → no `contents: read` → 404 on the
   private repo, git 128); fix + tag move re-fired the workflow →
    success. Remaining verification: (a) **DONE 2026-12-29** — fresh
    throwaway venv on this machine: `pip install weighthound` from
    PyPI → 0.2.0, then identify/scan/explain all correct (rce.pkl →
    CRITICAL PICKLE-001 exit 1; benign.gguf → CLEAN exit 0);
    (b) first green **CI** run — **CLOSED 2026-12-29 on accumulated evidence (owner decision)** — every push since `4ca3f01` was red until
    the Windows cause was found. Trail: C1 (raw fixture path; fixed —
    ubuntu 4/4 green on `fc2db6b`); C2 (locale-dependent test reads;
    fixed — but a cp1252 probe proved it was NOT the Windows cause);
    `scripts/ci_annotate.py` v2 (v1's payload was schema-invalid — see
    defect register — v2 publishes failure details as anonymously-
    readable check-run annotations) delivered the answer on `6aa3442`:
    Windows failed 6 tests = defect **C3** (fixed). The C3 fix ran on
    `ed8bb1d` → run 52582487144: **10/13 success, 0 test failures** —
    windows 4/4 GREEN (C3 confirmed end-to-end on real Windows
    runners), ubuntu 4/4, package build, macos py3.13; 3 macOS legs
    cancelled while queued. Repeated on `9ef0204` → run 52585726880:
    10/13, same shape. **The cancellations were GitHub's, not ours:**
    owner confirms no manual cancels; all six cancelled legs span
    exactly 15.0 min created→cancelled (timestamps verified; no
    timeout or concurrency in ci.yml). Known platform behavior: jobs
    that don't acquire a hosted runner within ~15 min of queueing are
    auto-cancelled — ongoing macOS-arm64 capacity crunch since at
    least Nov 2026 (community discussions #212075 and #214411 — the
    latter an exact mirror; actions/runner#4833; githubstatus shows no
    incident — the give-up threshold is observed behavior, not
    documented). **Mitigation that worked (`2495c1c`):** macOS split
    into its own job with max-parallel: 1 — each version requests a
    runner on its turn (a fresh 15-min window) instead of 4 jobs
    competing for ~1 slot per window; coverage identical (3 OS x
    py3.11-3.14). Result, run 52592248959: **12/13 success, 0
    failures** — windows 4/4, ubuntu 4/4, build, and **macos 3/4 green
    in one run**: py3.12, py3.13, py3.14 each found a runner in their
    own window; py3.11 cancelled in the first window before any test
    ran. Serialization confirmed working: non-head legs are no longer
    cancelled at 15 min from run creation (they survived 22+ min while
    queued). The run-level badge reads "failure" only because of the
    commit.** A follow-up run on `35a8d02` → run 52598730036:
    **11/13 success, 0 failures** — macos py3.13+3.14 green, py3.11
    and py3.12 cancelled in their windows; all three OSes green on the
    same commit again (second consecutive). Full macOS history pulled
    from the API (15 runs): py3.12 green ×5, py3.13 green ×5, py3.14
    green ×3, **py3.11 green ×0** — and a correction to an earlier
    note in this trail: py3.11 *has* executed, five times, on pre-C1
    commits (`0626fdb`..`486e73d`), failing exactly like every other
    platform then (defect C1, fixed `fc2db6b`); since `fc2db6b` it has
    been cancelled **10/10** — the capacity crunch started there.
    Systematic pattern from both serialized runs: the *head* of the
    queue died while later legs found runners (the slot pool refills
    over time), so py3.11's first position is structurally disadvantaged
    — not luck. **Closure (owner decision, 2026-12-29): close on
    evidence.** Final record: ubuntu 4/4 green on every run since
    `fc2db6b`; windows 4/4 green on every run since `ed8bb1d` (4
    consecutive, C3 proven end-to-end on real runners); macos green on
    py3.12/3.13/3.14 (cumulative ×5/×5/×3; three commits with all
    three OSes green: `ed8bb1d`, `2495c1c`, `35a8d02`); zero test
    failures since `ed8bb1d`. The one cell never green (macos py3.11)
    is blocked by platform runner capacity — documented above with
    timestamps, community references, and serialized-run evidence.
    M06's caveat is closed: "tested on 3 OSes" is a verified fact, not
    a claim. Note: this closing push triggers one more CI run; expect
    a red badge from the py3.11 cancellation — paperwork, not
    regression. Remaining backlog (action version bumps etc.) rides
    with future commits, owner's call.
    First folded in (owner transparency request, 2026-12-29):
    **docs update** — README "Testing & CI" section (per-platform
    verified-status table; the macOS/py3.11 capacity limit documented
    user-facing, with community references), CHANGELOG [Unreleased]
    (the C3 detection fix — it changes scan verdicts — plus CI
    topology + annotator), AGENTS.md CI note. The closing run
    (52607185870) cancelled py3.11 again as well — now 11/11 since
    `fc2db6b`; its py3.13/3.14 legs were still queued at writing
    time. The macOS limitation is now user-facing, not just an
    internal record.
    Update 2026-12-30: run 52614307732 (`e791924`) — macos py3.11
    **SUCCESS** (first completion ever, 12th attempt) + py3.14
    success; py3.12/3.13 cancelled. Capacity remains unstable;
    README footnote updated with the first-green data point.
    **Post-publication integrity check (2026-12-29):** the wheel was
    downloaded from files.pythonhosted.org and `diff -r`'d against the
    `v0.2.0` tag source → **identical**; METADATA `Version: 0.2.0`;
    M10 fixes confirmed inside the published artifact (B1/B2 markers).
    (The local-build sha256 differs from PyPI's — expected: different
    tree revision + build toolchain; the content diff is the meaningful
    check.) Sync state at the same time: HEAD = origin/main = `44cebcb`
    (0/0), tags v0.1.0→`986cf23` + v0.2.0→`4ca3f01` local == remote,
    working tree clean, single branch, no dist//samples tracked.
2. **Mission 11 record (2026-12-30): demo + stego check done,
   examples pending.** (a) `weighthound demo` subcommand (6e6ab8f):
   fixture builders moved into the package (`weighthound.demo` —
   scripts/ is not in the wheel, so pip users could not run the dev
   script before); demo builds 36 inert fixtures in a temp dir, scans
   14, prints verdicts, exits 0 (detections ARE the demonstration).
   Byte-identity of the move proven: old script (e791924) vs packaged
   builders → `diff -r` = 0 differing files. (b) Invisible-Unicode
   steganography check GGUF-009/ST-006/ONNX-006 (shared module
   `unicode_stego.py`): BiDi overrides + tag characters (decoded into
   evidence) + isolates/marks; ‹U+XXXX› escaping makes the hidden
   visible; FP discipline (ZWJ/ZWNJ/BOM/variation selectors not
   flagged, division flags exempt, tokenizer data tables excluded);
   registry 36 → 39. Double-sweep defect caught pre-commit via demo
   output (see mission file). (c) Tier decision recorded in
   docs/handoffs/mission-11-demo-examples-stego.md: stego implemented
   now; carving/entropy → v0.3.0 first, then Range-lite, then Tier 2;
   Tier 3 by demand. (d) Phase A (`examples/`) DONE 2026-12-30:
   23 committed files — benign real repo (`sshleifer/tiny-distilbert-…`
   pinned `33a976c7ab7d`, CLEAN, 7 files) + 10 detection report pairs
   + MANIFEST (commit shas, LFS sha256s, exit codes, check ids);
   `tests/test_examples.py` regen-diffs detections byte-for-byte +
   checks MANIFEST ↔ report consistency. Suite: **158 passed**.
   Mission 11 complete (mission file: COMPLETE).
3. **Mission 12 record (2026-12-30): leftover-bytes carving +
   entropy DONE.** GGUF-010 / ST-007 (shared `carving.py`): complement
   of declared tensor spans (tail + gaps) → verified executable magic
   (PE w/ e_lfanew chain, ELF, Mach-O — HIGH), archive magic (ZIP/7z —
   MEDIUM), shebang (LOW), entropy ≥7.0 over ≥1 KiB leftovers (MEDIUM;
   entropy ONLY on leftovers — weight data is high-entropy everywhere).
   Streaming w/ per-span carry reset; 32 MiB/8 MiB caps in evidence;
   unknown-quant files skip entropy. Registry 39 → 41. REAL-FILE
   VALIDATION (read-only): 3 real shards (0.7–1.7 GiB) + 1 Ollama blob
   (931 MiB, 334 tensors) — all fully clean AND leftover probed = 0 B
   (check demonstrably ran; well-formed files have no hiding place).
   Suite: **169 passed**. Mission file:
   docs/handoffs/mission-12-carving-entropy.md. Next v0.3.0 items:
   Range-lite, then Tier 2 (.py audit + Ollama template audit).
4. **Mission 13 record (2026-12-30): Range-lite scan-repo DONE.**
   REPO-005 + module `range_scan.py`: over-cap GGUF/safetensors files
   are inspected via HTTP Range (head 4 MiB + tail 4 MiB) assembled into
   a SPARSE declared-size proxy (middle = file hole; ~8 MiB of real
   bytes for any file size) that runs through the SAME audits — no
   blind-spot skip. Honesty: proxied files never hash-verified (impossible
   from partial bytes) — INFO annotation + identity meta + separate
   counter; server ignoring Range → head-only proxy (meta says so);
   window failure → plain skip. Pickle/ONNX/HDF5 not range-applicable
   (stream / whole-structure audits) — skip detail says why.
   `--no-range-scan` escape hatch. Registry 41 → 42. Suite: **185
   passed** (16 new). LIVE-verified: microsoft/Phi-3-mini-4k-instruct-gguf
   q4 (2.2 GiB, real HTTP 206s, 8 MiB fetched, CLEAN exit 0; leftover
   probe: 195 tensors from head window alone, leftover = 0 B). Examples
   regenerated for the new REPORT_LIMITS bullet. Mission file:
   docs/handoffs/mission-13-range-lite.md. Next v0.3.0 item: Tier 2
   (.py lexical audit + Ollama template audit).
5. **Mission 14 record (2026-12-30): Tier 2 DONE — Python lexical
   audit + template/prompt audit. v0.3.0 roadmap complete.**
   PY-001..008 (`py_audit.py`): token-level .py audit via stdlib
   `tokenize` (never an executor) — shell/exec primitives +
   download-and-execute + exec-of-decoded-bytes (CRITICAL), subprocess +
   dynamic code/sandbox-escape + persistence writes (HIGH), literal
   eval/exec + unparseable source (MEDIUM). FP discipline tested:
   strings/comments never fire; plain imports + literal `__import__`
   exempt; benign torch-style modeling file CLEAN. TPL-001..004
   (`template_audit.py` + `prompt_audit.py`): Modelfile/.template/.system
   — injection lexicon (fires on GGUF chat templates too), curl|sh
   strings, URL/base64 lures, whole-file Unicode stego. Registry 42 →
   54. Suite: **221 passed** (36 new; both locales). 14 new fixtures
   (created, never executed), demo 21 picks, examples +3 pairs
   (injection/py_dropper/Modelfile_evil). Mission file:
   docs/handoffs/mission-14-tier2-python-template.md.
   **RELEASED v0.3.0 (2026-12-31).** Final gate on `d8d81a9`:
   12/13 legs success (ubuntu 4/4, windows 4/4 — W1 fix confirmed on
   real Windows, macos 3.11/3.12/3.13, build check); macos py3.14
   cancelled in queue (capacity artifact). Owner: ship per v0.2.0
   precedent. Tag `v0.3.0` pushed → **PyPI 0.3.0 live** (wheel sha256
   1f010a57...b157, sdist 4d78440d...ebfc5); owner's tool upgraded
   (`weighthound 0.3.0`). En route: **defect W1** (pickle fixtures
   embed the build platform's os.system module 'posix'/'nt' — Windows
   CI red on all 4 legs since mission 11, missed in those missions'
   checks; fixed via `demo._canon_pickle` + host-independent
   regression test; lesson: CI gates assert CONCLUSIONS, never just
   statuses). Suite **222 passed** (both locales). README Testing & CI
   refreshed (222 tests, gate table, generalized macOS footnote).
   Mission file: mission-14-tier2-python-template.md (RELEASE SHIPPED
   section, actual outputs pasted).
   **Launch status (2026-12-31): storefront 100% — API-verified.**
   Repo description + homepage (→ PyPI) + 16 topics (onnx typo fixed);
   GitHub Release v0.3.0 live with clean body (checksums + CHANGELOG);
   README badges; PyPI 0.3.0 default for all installs. Next: owner
   picks a Show HN day (suggested Tue Jan 6 / Wed Jan 7, 13:00–16:00
   UTC) — agent drafts HN post + dev.to article + r/LocalLLaMA post.
   Checklist + paste-ready blocks: docs/handoffs/launch-kit-v0.3.0.md.
6. **scan-repo datasets fast-follow:** `/api/datasets/` has the same
   response shape; ship once empirically verified (format-knowledge policy).
7. Later, by demand: SARIF output / GitHub Action for CI integration;
   small user-defined rules engine. Deliberately avoided for now: GUI,
   standalone binaries, behavioral probing (separate sandboxed project +
   explicit owner sign-off would be required).

## Registers & history

- **Defect register:**
  - **D1 (2026-12-28, found + fixed same day):** `detect_format` labelled
    *every* readable zip `pytorch-zip` — the test `"pickle" in detail`
    matched the phrase "no pickle", so the plain-`zip` branch was dead
    code. Found by the MLX `.npz` probe (a zip of .npy members came back
    "pytorch-zip"). Impact: labelling only — `audit_pickle`'s zip branch
    found no pickle entries and emitted nothing; but the mislabel
    *overstated* coverage (a non-audited zip looked audited), which is the
    dangerous direction for an auditor. Fixed structurally: `_peek_zip`
    now returns a `has_pickle` flag, never a substring test. Same probe
    also drove: `.npz`/`.npy` added to `MODEL_EXTENSIONS` (dir scans see
    MLX weight files), `\x93NUMPY` magic → format `npy` (bare .npy was
    "unrecognized"), and a REPORT_LIMITS bullet + README row stating the
    identification-only gap until an npz-audit module lands. Regression
    tests: `test_plain_zip_is_not_pytorch_zip`,
    `test_mlx_style_npz_identified_as_zip`, `test_bare_npy_magic`,
    `test_npz_collected_by_dir_scan`.
   - **B1/B2/B3 (2026-12-28, M10 bug bounty, found + fixed same day):**
     **B1** a planted FIFO named like a model hung the whole directory
     scan — `collect_targets` now requires `os.path.isfile` (regular
     files / symlinks only). **B2** hitting the pickle nesting depth cap
     silently truncated coverage — cap hits now report INFO "nested
     pickle at depth cap — not inspected further" (PICKLE-002; registry
     `limits` updated). **B3** a zip with an unknown extract version
     raised `NotImplementedError` (neither `BadZipFile` nor `OSError`)
     which escaped identify and aborted the entire scan — `_peek_zip`
     now catches broadly, `_scan_zip` treats it as PICKLE-004 HIGH, and
     `_scan_file`/`cmd_identify` record per-file errors instead of
     propagating. Regressions: `tests/test_bounty_regressions.py` (5
     tests); harness: `scripts/fuzz_bounty.py` (3/7 → 8/8). Evidence:
     `docs/handoffs/mission-10-bug-bounty.md`.
   - **R1 (2026-12-29, found on the first real Release run, fixed same
     day):** `release.yml`'s `permissions:` block listed only
     `id-token: write` — an explicit permissions block **replaces** the
     GITHUB_TOKEN defaults, so `actions/checkout` had no `contents:
     read` and got 404 "repository not found" on the PRIVATE repo (git
     exit 128). The workflow never reached PyPI — the v0.1.0 and
     v0.2.0 runs both died here, which is why re-running after the
     trusted-publisher setup "still failed". Latent since M06 (the
     workflow had never executed). Fixed: `contents: read` added;
     v0.2.0 tag moved to the fix commit; ci.yml verified unaffected
     (no permissions block → defaults apply). **Closed 2026-12-29:**
     the re-fired run published 0.2.0 successfully (wheel + sdist live
     on PyPI) — fix verified in production.
   - **C1 (2026-12-29, caught by the first real CI run, fixed same
     day):** `test_scan_covers_every_file_past_a_hostile_zip` (M10)
     copied `benign.gguf` from the *generated* fixtures dir via a raw
     path — fixtures are generated at test time and gitignored, so on
     a fresh checkout (i.e., every CI job) the file did not exist yet:
     **12/12 matrix jobs failed at the pytest step** while the dev
     machine (files already present) showed 139/139 green. Fixed: the
     test now requests conftest's `fx` fixture (the canonical
     generation trigger). Lesson: a green local suite ≠ green CI;
     fixtures must come from the conftest API, never raw paths.
   - **C2 (2026-12-29, found while chasing the red Windows CI legs,
     fixed same day):** two tests read tool-written JSON reports with a
     locale-dependent `open()` (`test_cli.py::test_scan_over_fixture_dir`,
     `test_ollama_verify.py::test_cli_ollama_verify`). The reports are
     UTF-8 (product code pins encoding everywhere — re-audited), but the
     test reads used the locale encoding: under `LC_ALL=C` (ascii) that
     is a hard `UnicodeDecodeError` — reproduced on Linux (2 failed /
     137 passed pre-fix). Fixed: explicit `encoding="utf-8"` at both
     call sites; full suite green under `LC_ALL=C PYTHONUTF8=0` — no
     env crutches. Lesson: every read of tool-written text in tests must
     pin encoding="utf-8".
     **Post-script (probe, same day) — Windows cause NOT confirmed:** an
     empirical cp1252 probe on a real 27 KB report (its only non-ascii
     char is the em-dash U+2014 → bytes e2 80 94, all defined in cp1252;
     zero of the five cp1252-undefined bytes 81/8D/8F/90/9D) shows
     cp1252 decoding *succeeds* (mojibake, no exception) — so C2 alone
     cannot explain the red Windows legs. Job logs stay sign-in-gated
     even on a public repo (logs API: 403 for anonymous; website:
     "Sign in to view logs"), so the Windows root cause is **open**
     pending owner-pasted step logs; the `fe24d22` run will show
     empirically whether the C2 fix changed anything on Windows.
     Follow-up (same day): pinned encoding="utf-8" on the two test-side
     `write_text()` calls (`test_identify.py`, `test_ollama_verify.py`) —
     content there is provably ASCII (json.dumps defaults to
     ensure_ascii), so no live defect; pinned for consistency with the
     lesson.
   - **C3 (2026-12-29, found by the annotator on the `6aa3442` run,
     fixed same day):** the first *legible* Windows report (6 failed /
     132 passed / 1 skipped on all four legs — the 1 skip is the FIFO
     test, guarded) exposed two classes. (1) **Product gap:** `os.system`
     pickles as `posix.system` on Linux but `nt.system` on Windows (the
     fixture generator pickles the host's reference), and the dangerous
     table + exec-prefix rule covered only os/posix → an `nt.system` RCE
     payload scored LOW "unusual global reference" instead of CRITICAL
     **on any host**. Fixed: `("nt","system")` CRITICAL in the table,
     exec-prefix modules extended to `nt` (nt.spawnl etc.), threat-model
     note + checks_meta text updated; new host-independent unit test over
     `_judge_global` (os/posix/nt system + nt.spawnl → CRITICAL; nt.stat
     stays INFO — no false-positive creep). (2) Platform-dependent *test
     expectations*: hardcoded `("posix","system")` assertions (now
     alias-aware, with a comment saying why) and `os.path.join(base,
     "sub/dir/x")` in the `_safe_dest` test — which keeps forward slashes
     on Windows while the product normalizes via realpath (product
     correct; expectation now component-wise). Lessons: a file's verdict
     must never depend on the scanning host; fixture aliases are
     host-dependent by construction and tests must say so; and the
     annotation channel paid for itself on the first run it could
     actually publish. Suite: 140 passed (incl. `LC_ALL=C PYTHONUTF8=0`).
   - **C4 (2026-12-30, found by CI on the `eeafd0b` run, fixed same
     day):** mission 11 added 4 stego fixtures to the builder, but
     `test_scan_over_fixture_dir` hardcodes `files_scanned == 31`
     (model-like fixture count). CI (fresh checkout → fresh fixture
     generation) failed ubuntu 4/4 + windows 4/4 + macos py3.11:
     `assert 35 == 31`. **Why local said 157 passed:** conftest's
     `fixtures_dir` only regenerated when `benign.gguf` was missing —
     the local `tests/fixtures/generated/` predated the stego fixtures,
     so the local suite silently tested the OLD set. Fix (both sides):
     assertion 31 → 35 with a provenance comment, and conftest now
     regenerates unconditionally every session via
     `weighthound.demo.build_all` (deterministic, fast — the cache trap
     is gone; the script-wrapper path stays covered by test_demo.py).
     Lessons: a cached fixture dir is a testing lie — regenerate
     unconditionally; hardcoded aggregate counts must carry provenance
     comments so fixture-set changes know what to update. Verified:
     `rm -rf tests/fixtures/generated` → **157 passed** (also under
     `LC_ALL=C PYTHONUTF8=0`). (Register entry landed one commit
     after the fix — the insertion anchor failed on the first attempt;
     git history preserves both.)
   - **C5 (2026-12-30, found by CI on the post-C4 runs, fixed same
     day):** the examples regen-diff test (eeafd0b) failed all 4
     windows legs while ubuntu went green and macos py3.11 succeeded
     in 15s: `detections/*.report.json drifted`. Root cause: the
     normalizer stripped temp prefixes from the RAW JSON text keyed on
     `os.sep` — Windows reports store backslashes JSON-escaped
     (`C:\\Users\\...`), so the single-backslash pattern never matched
     and the temp path survived into the regenerated report. Fixed:
     parse-first (`normalize_report_json` — backslashes become real
     characters), separator-aware stripping (`\\`, `/`, os.sep),
     re-serialized with dump_json's exact settings (indent=2,
     ensure_ascii=False, trailing newline) → byte-stable on any host
     OS. New regression test simulates Windows-style paths on any OS.
     Bonus bug found while verifying: `--skip-benign` overwrote the
     committed MANIFEST with `benign: []` — now preserves existing
     entries (round-trip verified: 0 diff). Lessons: never key path
     normalization on os.sep when data may come from another OS;
     host-dependent test-harness defects are the C3 family (product
     side) recurring in the test code. Verified: **158 passed**; all
     20 detection reports byte-identical on Linux regeneration.
- **Decisions:** name = `weighthound`; Python stdlib-only runtime; docs in
  English (project may be published).
- **Handoff history:** `docs/handoffs/` — one file per mission, never
  rewritten once finished.
- **Incidents:** none yet.