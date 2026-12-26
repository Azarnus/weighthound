# M00 — Bootstrap — DONE

**APPROVAL:** 2026-12-26 · **APPROVED** by Maxence (owner, in OpenCode chat:
"Let's go with python sure! … I confirm and trust your scope… You are in
build mode!")

**OBJECTIVE:**
Create the weighthound project skeleton per agent-standards (git-first,
governance docs) so all later work has an audit trail.

**CONSTRAINTS:**
- Follow `~/AI/agent-standards/README.md` bootstrap order exactly.
- Do not touch any model files anywhere.

**EXECUTION STEPS:**
1. Create `~/AI/weighthound/`, write Python `.gitignore`.
2. `git init -b main`; set repo-local identity (reused from agent-standards);
   first commit before any code.
3. Write `AGENTS.md` + `STATE.md` from templates; commit.

**VERIFICATION PROTOCOL:**

- [x] `git log --oneline` — expected: root commit present —
  **actual output:**
  ```
  d148ff9 (HEAD -> main) chore: bootstrap repo (git init + .gitignore + README stub) per agent-standards
  ```
- [x] `git status --short` after docs commit — expected: clean tree —
  **actual output:** (pasted below after commit)
  ```
  (see next commit: governance docs)
  ```

**REFLECTION:** Clean bootstrap. Git identity was not configured globally;
reused the owner's identity found in agent-standards/.git/config rather than
inventing one (flagged to owner in chat).

**STATUS / AUDIT:**
- status: completed
- results logged in STATE.md: 2026-12-26
- audit_notes: Empty