# M07 — HF-aware workflow: `scan-repo` — DONE

**APPROVAL:** 2026-12-27 · **APPROVED** by Maxence (owner, chat: "Let's move
onto M07").

**OBJECTIVE:** the "scan before you trust" moment. A new subcommand
`weighthound scan-repo <hf-repo-id>` that:

1. Fetches the repo's file list from the Hugging Face API
   (`GET https://huggingface.co/api/models/<repo>?blobs=true&revision=<ref>`),
   which declares each file's `size` and, for LFS files, its `sha256`
   (shape pinned empirically 2026-12-27 — see verification below).
2. `--list` mode prints the full inventory (name / size / declared hash)
   and downloads nothing.
3. Otherwise downloads every file up to `--max-download-mb` (default 64 MB;
   `0` = no cap) into a throwaway temp dir, **verifies each download's
   SHA-256 against the declared LFS hash**, then runs the existing static
   audit pipeline on it. Skipped/filtered files are reported as INFO so the
   report shows exactly what was and wasn't inspected.
4. Never loads or executes anything; downloads are byte-for-byte and inspected
   by the same audits as `scan`. Temp dir is always cleaned up. Nothing is
   written next to the owner's models.

**New checks (REPO-):**
- REPO-001 CRITICAL — downloaded SHA-256 ≠ declared LFS sha256 (tampering /
  corruption in transit or a lying repo). The headline integrity check.
- REPO-002 HIGH — downloaded size ≠ declared size.
- REPO-003 MEDIUM — a selected file failed to download (per-file, scan
  continues).
- REPO-004 INFO — file not downloaded (over cap or filtered out);
  transparency, never affects exit code.

**Design notes:**
- HF HTTP layer (`_http_get_json` / `_http_download`) is module-level so tests
  monkeypatch it — the whole suite stays offline + deterministic.
- `scan_repo(..., scan_one=...)` takes the per-file scanner as an injected
  callable, so `hf_repo.py` never imports `cli` (no circular import) and the
  audit registry stays single-sourced in `cli.AUDITS`.
- Path-traversal guard (`_safe_dest`) rejects `..`/absolute names from a
  hostile listing before anything is written.
- Token: optional, read from `HF_TOKEN` env (gated/private repos); never
  logged. Fatal repo-level errors (404/gated/network) → `RepoError` → exit 2.

**SCOPE DECISION:** models only in v1 (`/api/models/`). Datasets are a
documented fast-follow — the API shape is identical, so it's a URL-prefix
change, but per the format-knowledge policy it ships only once empirically
verified, and models are the stated use case.

**OUT OF SCOPE:** GUI/TUI (owner decision pending — see chat); caching
downloads across runs (temp+cleanup only in v1); interactive confirm before
large downloads (the `--max-download-mb` cap is the control).

**CONSTRAINTS:** runtime stays stdlib-only (urllib/hashlib/fnmatch/tempfile —
all stdlib); never execute/load a model (rule 2); never write to the owner's
model dirs (rule 3) — downloads go to `tempfile.mkdtemp` and are removed.

**VERIFICATION PROTOCOL:**

- [x] `.venv/bin/python -m pytest tests/ -q` — expected: all pass incl. new
  `tests/test_hf_repo.py` (offline; HTTP monkeypatched) —
  **actual output (2026-12-27):**
  ```
  107 passed in 0.12s
  ```
  (92 pre-M07 + 15 new in test_hf_repo.py. Two real bugs were caught by the
  suite during development and fixed: `_safe_dest` silently *relocated*
  absolute paths instead of rejecting them; a test wrongly assumed a non-LFS
  file under the cap wasn't downloaded.)
- [x] Mutation check on REPO-001 + traversal resilience — **actual output:**
  ```
  tests/test_hf_repo.py::test_scan_repo_hash_mismatch_is_critical PASSED
  tests/test_hf_repo.py::test_scan_repo_hostile_filename_is_finding_not_crash PASSED
  tests/test_hf_repo.py::test_safe_dest_rejects_traversal_and_absolute PASSED
  3 passed in 0.03s
  ```
  A declared-hash mismatch yields exactly one CRITICAL REPO-001 with the real
  computed hash in evidence, and exit code 1.
- [x] LIVE (network, real repo `sshleifer/tiny-distilbert-...`) —
  **actual output (2026-12-27):**
  ```
  scan-repo --list:
    sshleifer/tiny-distilbert-base-cased-distilled-squad @ main — 7 files, 734.5 KiB
      pytorch_model.bin  [239.1 KiB]  849b1b8d5e5207df…
      tf_model.h5        [285.9 KiB]  a2fb026c97b76e5a…   (+ 5 non-LFS files)

  scan-repo (download + verify + audit):
      pytorch_model.bin  [pickle, 239.1 KiB]  sha256:849b1b8d5e5207df…
          raw pickle stream, protocol 2 — no findings
      tf_model.h5        [hdf5, 285.9 KiB]    sha256:a2fb026c97b76e5a…
          HDF5 signature (Keras .h5 family) — no findings
      summary: nothing  →  CLEAN
      repo: …@main — files: 7, downloaded: 7, hashes verified: 2,
            skipped: 0, unverifiable: 5
  scan exit=0
  ```
  Both LFS files' downloaded bytes hash to their declared sha256; the pickle
  and HDF5 audits ran on the real weights. Markdown report written with the
  repo-extra header (repo/revision/files_total/files_downloaded/
  hashes_verified/files_skipped).
- [x] Path-traversal-hostile listing → no file written outside temp, scan
  continues — **actual output:** `test_scan_repo_hostile_filename_is_finding_not_crash`
  PASSED (a `../escape.gguf` entry becomes a REPO-003 finding; the legit file
  in the same repo is still downloaded + verified; nothing escapes the temp
  dir, which is removed in `finally`).

**REFLECTION:**
- The injected-`scan_one` design kept `hf_repo.py` free of any import of
  `cli`/the audit registry (no circular import), so the audit list stays
  single-sourced in `cli.AUDITS` and the new module is trivially testable.
- Monkeypatching the two module-level HTTP functions made the whole suite
  offline + deterministic; the one live run is the only network dependency and
  it's a ~735 KB repo, so it's fast and cheap.
- The suite earned its keep immediately: it caught the `_safe_dest` absolute-path
  bug (silent relocation is worse than an explicit reject for a security tool)
  before any of it shipped.
- Honest limits: models only in v1 (datasets = documented fast-follow);
  non-LFS files (config.json, tokenizer files) have no published sha256, so
  they're content-audited but their *integrity* can't be verified against HF
  (counted in `files_unverifiable`, not a finding). Large files are skipped by
  default (64 MB cap) with a REPO-004 INFO + a clear WARNING line, so "CLEAN"
  never silently means "I scanned nothing."

**STATUS / AUDIT:**
- status: completed
- results logged in STATE.md: 2026-12-27
- audit_notes: Empty