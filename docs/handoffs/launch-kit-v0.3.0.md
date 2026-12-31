# Launch kit — v0.3.0 (paste-ready blocks)

Created 2026-12-31 after the v0.3.0 release. These blocks are for the
few things that need a logged-in browser session (the agent's GitHub MCP
access has no release/repo-metadata tools). Everything else is done.

## 0. Owner checklist (in order)

**Storefront first — before any traffic (≈15 min):**
- [x] 1. Repo description + homepage + topics — **DONE 2026-12-31,
       API-verified** (description ✓, homepage → PyPI ✓, 16 topics ✓
       incl. the `onmx`→`onnx` typo fix; note: the repo API caches for
       a few minutes — verify against the homepage HTML if confused)
- [x] 2. GitHub Release v0.3.0 — **DONE 2026-12-31** (live, not
       draft/prerelease)
- [x] 2b. Release body fix — **DONE** (fence wrapper + §3 text
       removed; closing sh-fence restored; API-verified: 1863 chars,
       2 fence lines, checksums + CHANGELOG link intact)
- [x] 3. ~~Backfill Releases for v0.2.0 and v0.1.0~~ — **SKIPPED**
       (owner decision 2026-12-31, agreed: PyPI serves the latest by
       default; nobody installs old versions; tags + CHANGELOG already
       preserve the history)

**Account readiness (before posting anywhere):**
- [ ] 4. Reddit: check your account's karma/age — r/LocalLLaMA and
       friends auto-remove posts from throwaway accounts. If thin,
       comment usefully in a few threads first.
- [ ] 5. HN account exists (Show HN works from any account; a little
       history helps). Read the Show HN guidelines once:
       news.ycombinator.com/newsguidelines.html
- [ ] 6. dev.to (or Hashnode) account created.

**Launch wave (agent drafts, owner posts):**
- [ ] 7. Show HN — weekday 13:00–16:00 UTC (suggested: Tue Jan 6 or
       Wed Jan 7). Block 2–3 h afterwards to answer comments (HN
       threads live or die in the first hours; author replies matter).
- [ ] 8. dev.to article published (same week, a day after HN).
- [ ] 9. r/LocalLLaMA post (respect self-promo norms: problem first,
       link last; stay in the comments).

**Week after:**
- [ ] 10. Awesome-list PRs (awesome-python, awesome-security,
       LLM-security lists) — agent prepares exact text/diff, owner
       clicks through the fork → edit → PR flow.
- [ ] 11. Wave-2 subreddits (r/MachineLearning, r/Python Showoff
       Saturday, r/netsec, r/programming) — different angles.
- [ ] 12. Watch the repo's Issues; security tools attract questions —
       fast, kind answers are marketing.

## 1. Repo description + topics (homepage ⚙️ gear — NOT in Settings)

Location (corrected 2026-12-31 — earlier note said "Settings →
General", which is wrong; the fields are not on the settings page):
repo **homepage** → the **About** block under the repo name → the
small **⚙️ gear icon** at its right edge → dialog with Description,
Website, and Topics fields.

**Description** (paste as-is):

```
Static security auditor for open-weight model files — GGUF, safetensors, pickle, ONNX, HDF5 — plus Ollama store integrity and Hugging Face repo scanning. Detects malicious content without ever loading or executing a model. Zero dependencies, CLI + HTML report.
```

**Homepage field:** `https://pypi.org/project/weighthound/`

**Topics** (paste one per line or space-separated; GitHub max 20):

```
security static-analysis malware-detection supply-chain-security gguf safetensors pytorch huggingface ollama onnx hdf5 llm-security model-scanning cli python security-tools
```

## 2. GitHub Release for v0.3.0 (Releases → Draft new release)

Tag: `v0.3.0` (already pushed — select it as the target).
Title: `v0.3.0 — Tier 2: Python + template audits`

> **PASTE HYGIENE (2026-12-31 incident):** the first published body
> accidentally included the ```markdown fence line AND the §3 plan
> text below it — the release rendered as one giant code block with
> internal planning notes on a public page. Fixed by re-pasting. Rule:
> copy ONLY the text strictly between the fences below — never the
> fence lines themselves, never anything after the closing fence.
> (To edit an existing release: Releases → v0.3.0 → ⋯ → Edit release.)

Body (paste everything INSIDE this block):

```markdown
**54 static security checks** for open-weight model files — without ever
loading or executing a model. Pure-stdlib Python, zero dependencies, MIT.

```sh
uv tool install weighthound     # or: pipx install weighthound / pip install weighthound
weighthound demo                # 60-second self-demo: inert fixtures, nothing executed
```

### What's new in 0.3.0

- **Tier 2 — `trust_remote_code` Python audit (PY-001..008):** token-level
  lexical analysis of `.py` files (stdlib `tokenize`, never an executor):
  shell/exec primitives, download-and-execute, exec of decoded bytes,
  subprocess, sandbox-escape idioms, persistence writes, literal eval,
  unparseable source. Benign torch-style modeling code stays clean.
- **Tier 2 — template/prompt-file audit (TPL-001..004):** Modelfile /
  `.template` / `.system` files — prompt-injection idioms (also fires on
  GGUF chat templates), curl|sh strings, URL/base64 lures, invisible-
  Unicode stego over the whole file. Templates are never rendered.
- **Leftover-bytes carving + entropy (GGUF-010/ST-007):** verified
  PE/ELF/Mach-O/ZIP magics and high-entropy runs in the bytes no parser
  claims (tails + inter-tensor gaps).
- **Range-lite `scan-repo` (REPO-005):** over-cap GGUF/safetensors files
  are no longer a blind spot — head+tail 4 MiB windows via HTTP Range →
  sparse declared-size proxy → the same audits (~8 MiB for a file of any
  size). Proxied files are honestly marked never-hash-verified.
- **Defect W1 fix:** malicious-pickle fixtures (and the committed example
  reports) are now byte-identical on every platform — Windows CI green.

Suite: 222 tests, 3 OSes × py3.11–3.14 in CI. Full history:
[CHANGELOG](https://github.com/Azarnus/weighthound/blob/main/CHANGELOG.md).

**PyPI checksums (sha256):**
- `weighthound-0.3.0-py3-none-any.whl` — `1f010a573a068e187bfe8ef2fb5b21b80193d2233281410f8b3c9a1ef499b157`
- `weighthound-0.3.0.tar.gz` — `4d78440d0d6b1c5df1b483217fd721da87203a7a601a2062dfa28183bcaebfc5`
```

Optional: backfill `v0.2.0` (2026-12-29: first PyPI release — formats GGUF/
pickle/safetensors/ONNX/HDF5, ollama-verify, scan-repo, HTML reports, 42
checks) and `v0.1.0` the same way so the Releases page tells the whole story.

## 3. Channel plan (priority order)

### This week — the launch wave (owner posts; agent drafts)

1. **Show HN** (biggest single lever for a dev/security tool).
   Timing: weekday 13:00–16:00 UTC (Tue–Thu). NOT on a holiday.
   Title draft: "Show HN: Weighthound – a static auditor for malicious
   ML model files that never executes them".
   Angle that works on HN: the *never-execute* design + the self-
   explaining check registry + the zero-deps stance + the W1 story
   (Windows CI caught a real cross-platform determinism bug).
2. **Launch article** on dev.to/Hashnode (same text can cross-post):
   story-driven — "Your .safetensors file can own your laptop. Here's
   how to check it without running it." Pickle-RCE history, the GGUF
   CVE class, prompt injection, and the three-layer answer (parse-only
   auditing, carve the undeclared bytes, hash-verify the store).
3. **r/LocalLLaMA** — the Ollama-store-audit angle lands here directly
   ("your Ollama store can be tampered with; re-hash it in 52 s").
   Respect their self-promo norms: lead with the problem + lessons,
   link last.

### Following weeks — compounding

4. **Awesome-list PRs:** awesome-python, awesome-security, LLM-security
   lists, Hugging Face ecosystem lists. Each is a permanent referral.
5. **Positioning page/README section** — "complements, not replaces"
   (modelscan / weightprobe / weightguard landscape); good for SEO on
   "malware scanner huggingface models" and establishes credibility.
6. **Wave 2 Reddit:** r/MachineLearning, r/Python (Showoff Saturday),
   r/netsec, r/programming — different angles, not the same text.
7. **Roadmap lever:** a GitHub Action ("scan your model repo on push")
   turns users into distributors — already on the roadmap.

### Standing

- README now carries badges (PyPI/Python/license/zero-deps). The live CI
  badge was deliberately skipped: macOS capacity cancellations would
  flicker it red and hurt conversion (Testing & CI explains why).
- One subtle "if this saved you, star the repo" line can be added to the
  README footer if the owner wants.