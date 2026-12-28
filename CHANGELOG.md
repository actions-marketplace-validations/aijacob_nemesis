# Changelog

## 1.1.2 (2026-12-28)

- A file with one very long line, such as minified code, no longer keeps a scan busy for a minute or more. One such file in a pull request could stall the check.

## 1.1.1 (2026-12-24)

Fewer false alarms in JavaScript and TypeScript.

- Searching text with a regular expression (`/x/.exec(input)`) is no longer reported as running a shell command or an SQL query. Real `exec` calls on the same line, or with "regex" somewhere in the line, are now found where they were skipped before.
- `Map.get`, `app.get` and `fetch.get` with a template string are only reported as SQL when the text contains SQL.

The GitHub Action reports what it found.

- When there were findings, the Action stopped before writing the summary, the pull request comment and the scan results, so you only saw a failed job. It now writes all of them, then fails.
- Results are now uploaded to GitHub code scanning. That step was always skipped before.

## 1.1.0 (2026-12-21)

New checks drawn from a full security review of a production support desk. Run against that codebase before its fixes, the new rules flag the vulnerable lines behind 10 of the confirmed bugs.

- 12 new pattern rules (118 in all):
  - `NMS-WEB-070` inline-or-download decided by comparing a content type as an exact string (`image/svg+xml; charset=utf-8` slips through)
  - `NMS-WEB-071` HTML sanitized with regular expressions
  - `NMS-WEB-072` LIKE patterns built without escaping `%` and `_`
  - `NMS-WEB-073` numbers taken from `MAX(...)+1`
  - `NMS-WEB-074` sender identity taken from `Reply-To`
  - `NMS-WEB-075` page text taken from the URL (content spoofing on sign-in pages)
  - `NMS-WEB-076` identity provider `error_description` forwarded to the user
  - `NMS-WEB-077` bot token in the request URL, which error messages print
  - `NMS-WEB-078` client IP from the leftmost `X-Forwarded-For` entry
  - `NMS-WEB-079` Go handlers that load data with a nil user and skip the visibility filter
  - `NMS-WEB-080` one-time tokens read and deleted in separate steps
  - `NMS-AI-032` agent tools that let a chat user rewrite their email or phone
- Rules can now say what must not appear nearby (`notNear`), so fixed code stays quiet.
- `--deep` reviews and the Claude Code skill now walk a checklist of logic flaws patterns can't see: actions run as "system" on a user's behalf, side doors around visibility filters, identity linked on unverified data, delegated admin that reaches SSO, sockets that keep old permissions, features off in settings but live in the API, check-then-insert races and input that blocks a queue forever.

## 1.0.1 (2026-12-12)

- GitHub Action description shortened for the GitHub Marketplace listing.

## 1.0.0 (2026-12-12)

First release.

- `scan`: 106 pattern rules across 15+ languages and config formats, model verification of every candidate, independent refutation pass for high and critical findings, `--deep` model-led review, `--diff` for pull requests, secret redaction before any model call
- `fix`: one branch per finding, validated search-and-replace edits, tests gate the commit, one retry with the failure output, `--pr` through the GitHub CLI or `GITHUB_TOKEN`, never touches the base branch
- `deps` and `sbom`: 13 lockfile formats, OSV.dev vulnerabilities and malicious packages, hallucinated and brand-new package detection, typosquats, non-registry sources, license risk, CycloneDX 1.5
- `mcp`: repo and user MCP config audit, MCP server source checks for tool poisoning and unsafe tool implementations
- `redteam`: 10 categories plus custom policies, 16 layerable transforms, crescendo ladders, adaptive attacker, canary and marker verdicts, sandboxed command targets, openai / anthropic / http / command / demo targets
- `console`: hardened local web console
- Reports: text, JSON, SARIF 2.1.0, Markdown, HTML, JUnit, CSV
- GitHub Action, Claude Code plugin with skill and slash commands, library API
- 10 model providers plus any OpenAI-compatible endpoint
- Zero runtime dependencies, zero telemetry
