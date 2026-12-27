# Security policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | ✅        |

## Scope

weighthound is a **static** auditor: it parses model-file bytes and never
loads or executes anything. Reports of the following are in scope:

- **Crashes or hangs** in weighthound itself on hostile input (the
  parsers are designed to survive arbitrary bytes; a crash is a bug).
- **False negatives** in the detection tables (e.g. a dangerous pickle
  global that slips through — please include the file or a minimal
  reproduction; do NOT attach live malware you are not able to share
  safely).
- **Writes or side effects**: weighthound must never modify, move, or
  delete scanned files, or make network calls during `scan`/`identify`.
  Any such behavior is a critical bug.
- **Supply-chain concerns** about the package itself (deps, build
  process, install scripts).

## Out of scope (documented limits, not vulnerabilities)

- **Behavioral backdoors / sleeper agents** in models. weighthound
  detects file-level threats only; a model that behaves maliciously on
  specific inputs is invisible to any static audit. This is a documented
  design limit, not a reportable flaw.
- Payloads hidden from the curated dangerous-globals table by
  obfuscation (the INFO-level "unusual global" is a safety net, not a
  guarantee). See README → "What weighthound cannot do".
- Findings in *scanned models* themselves (weighthound reports them;
  whether a URL in metadata is "malicious" is a judgment call the tool
  surfaces, not decides).

## Reporting a vulnerability

**Please do not open a public issue for security-sensitive reports.**

- Email: azarnus@protonmail.com (include "weighthound" in the subject)
- Once the GitHub repository is public, GitHub's private
  "Report a vulnerability" (Security advisory) tab is also available.

Expect an acknowledgment within a few days. This is a small
one-person-maintainer project; please be patient with response times.

## Disclosure policy

Coordinated disclosure is appreciated: we will credit reporters (unless
you prefer anonymity), fix confirmed issues in a patch release, and ask
for a reasonable embargo window (default: 90 days from acknowledgment,
negotiable).
