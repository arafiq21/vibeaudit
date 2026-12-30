# VibeAudit

[![License MIT](https://img.shields.io/badge/license-MIT-18794e.svg)](LICENSE) [Releases](https://github.com/arafiq21/vibeaudit/releases) · [Limitations](#limitations)

One Go binary checks your web app for hardcoded secrets, risky code patterns and weak HTTP security policies, with offline scans of your working tree and recent Git history.

## A real scan

This terminal capture from Lineup Tennis shows how one finding affects the score. The result reflects the site at scan time. The CSP rule flags policies it cannot classify, including some valid nonce-based policies.

```console
$ audit scan https://lineuptennis.com
VibeAudit  "https://lineuptennis.com"  HTTP 200
PASS      TLS                     Verified. Earliest leaf expiry 2027-02-24T23:18:07Z
HIGH      CSP                     Missing, complex or outside local-only baseline. Review nonces and required sources.
          → Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'
PASS      HSTS                    HTTPS with at least one year of HSTS
PASS      X-Frame-Options         Framing restricted by XFO or CSP
PASS      X-Content-Type-Options  MIME sniffing restricted
PASS      Referrer-Policy         Cross-origin referrer limited
PASS      Permissions-Policy      Camera, microphone and location disabled
PASS      CORS                    No cross-origin grant observed on this response
Response policy score  80/100
```

## Quickstart

**With Go 1.22 or newer**, run the following and ensure your Go binary directory is on PATH.

```sh
go install github.com/arafiq21/vibeaudit/cmd/audit@latest
audit --version
```

**Without Go**, open [GitHub Releases](https://github.com/arafiq21/vibeaudit/releases/latest). Download the ZIP for your system and compare its SHA-256 digest with the matching entry in SHA256SUMS. On macOS use `shasum -a 256`, on Linux use `sha256sum`, and on Windows use `Get-FileHash` with the ZIP path.

| Platform | Intel or AMD 64-bit | ARM64 |
|---|---|---|
| macOS | audit-darwin-amd64.zip | audit-darwin-arm64.zip (Apple silicon) |
| Linux | audit-linux-amd64.zip | audit-linux-arm64.zip |
| Windows | audit-windows-amd64.zip | audit-windows-arm64.zip |

Extract the ZIP and run `./audit --help` or `.\audit.exe --help` in PowerShell from the extracted directory. Move the executable to a directory on PATH to use the commands below.

## Usage

Run directory scans at the project root. Choose a URL you control for the HTTP check.

```sh
audit scan https://example.com
audit scan .
audit scan . --history=20
audit scan . --json > ../audit.json
audit scan . --sarif > ../audit.sarif
audit scan . --config=review.json
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed with no high or critical findings |
| 1 | At least one high or critical finding |
| 2 | Invalid invocation, incomplete scan or output failure |

Incomplete scans have a null score. Set NO_COLOR to disable terminal colors. Reports omit matched secret values, but paths and commit identifiers can still be sensitive.

## Architecture

| Package | Responsibility |
|---|---|
| cmd/audit | Argument parsing, signal handling and CI exit status |
| internal/scanner | HTTP transport, filesystem traversal, scan limits and scoring |
| internal/rules | Header policies, credential patterns and framework checks |
| internal/history | Local Git objects, pack indexes, delta decoding and first-parent traversal |
| internal/report | Terminal, JSON and SARIF 2.1.0 output |

## Limitations

Scores are heuristics. Neither scan verifies application authorization, deployed database permissions or business logic. Source analysis uses text patterns without data-flow tracking. A clean result can miss issues, and legitimate code can trigger a review.

Use a URL you control. Choose a public HTML page without tokens. The CLI makes a GET, closes the response body without processing it, and follows up to eight same-host HTTPS redirects on the original or standard HTTPS port. HTTP URLs send the initial request in plaintext. HTTPS input does not test HTTP upgrades. The client uses direct connections, TLS 1.2 or newer, a 15-second total timeout and 128 KiB response header limit. Do not expose this CLI as a service accepting untrusted targets.

Start at 100 and subtract 50 per critical, 20 per high and 5 per medium, floored at zero. For URLs the score measures one response against a conservative HTML baseline. A 100 cannot certify a site. Non-2xx final responses are unscored. TLS uses Go chain and hostname verification without revocation checks. The expiry warning covers the earliest observed leaf certificate within 14 days.

The rules use simple directive checks, not a browser parser. Multiple or complex policies, nonce/hash CSP, APIs, public CORS and intentional device access may need manual review. A CORS pass describes only the response without an Origin header. No path discovery or origin reflection testing is performed. Test suggested headers in staging. Trial CSP in Report-Only mode first and verify HTTPS continuity before enabling year-long HSTS.

## Local scanning


Directory scans run offline and check the current files, including untracked and ignored .env files. A match does not establish that a credential is valid, committed or publicly exposed. The scanner checks Stripe, Resend, Supabase secret keys and service_role JWT claims, OpenAI, Anthropic and AWS access key IDs. Entropy review requires a credential-like assignment with at least 24 characters and 4 bits per character. Results include relative paths and line numbers. Treat paths as potentially sensitive.

Traversal is sequential. It excludes symlinks, special files, files containing NUL bytes, files over 2 MiB and nested .git, node_modules, .next, dist, build, vendor and coverage directories. Each excluded subtree counts once. Scans stop at 256 MiB or 1,000 findings with exit 2. A score covers eligible files only. Use a stable local checkout. Split strings, encoded content and custom key formats may be missed.

### Framework review

Each rule reports its first match per file. These are review signals based on text. Check the surrounding code before changing production behavior.

| Rule | Review |
| --- | --- |
| NEXT-PUBLIC | Next.js public names containing service-role, private or secret key markers |
| REACT-HTML | React raw markup insertion and upstream sanitization |
| SQL-DYNAMIC | Template interpolation or concatenation directly in selected database calls |
| CORS-WILDCARD | Literal wildcard origin in JavaScript or TypeScript, including Worker responses |
| WEBHOOK-VERIFY | Webhook handler with no familiar verification call in the same file |
| DB-RLS, DB-POLICY | Disabled row-level security or unconditional policy predicates in SQL migrations |
| WORKER-VARS | Apparent secret bindings stored in Wrangler TOML, JSON or JSONC |

The webhook heuristic recognizes common Stripe, Resend and custom verification names. It cannot confirm signature validity, call order, middleware behavior or rejection of failed requests. Comments, strings, unrelated calls, dynamically composed queries and wrapper functions can cause false positives or missed findings. Migration review cannot determine deployed database state.

### History

Run `audit scan . --history=20` at a full checkout root. Choose 1–100 first-parent snapshots including HEAD. The built-in reader handles standard SHA-1 repositories with loose objects and version 2 pack indexes. It reads committed regular files including tracked generated directories, skips links and submodules, and runs only secret checks on history. Each distinct path and blob is visited once. The same matching line at the same path under the same rule is reported once across history, preferring current findings. The commit identifies a snapshot containing the line, not necessarily its introduction.

Use a trusted, stable checkout. Linked worktrees, bare repositories, alternate stores, shallow boundaries with missing parents, SHA-256 repositories and reftable refs may produce incomplete scans. Limits include 16 MiB per decoded object, 512 MiB of decoding work, 200,000 visited entries, one million indexed objects and 64 delta levels. A limit or unreadable object can stop history with exit 2. File exclusions and history coverage appear in terminal and JSON output.

### Configuration

Only an explicitly supplied JSON file can suppress findings. For example, after reviewing a public CORS route, save the following as review.json and run `audit scan . --config=review.json`.

```json
{"ignore":[{"id":"CORS-WILDCARD","path":"src/public.ts","reason":"Intentional public read-only feed"}]}
```

Paths are exact, relative to the scan root, with forward slashes. Suppressions apply to every occurrence of that rule in the path, including history, and affect the score. Keep CI configuration under trusted review. Store report files outside the scanned directory. JSON includes coverage, findings, score and any scan error. Repository SARIF 2.1.0 includes current locations and describes historical findings in messages without annotating stale lines.

### GitHub Actions

For an application repository with a reviewed copy of the Linux executable at tools/audit, use these steps inside an Ubuntu job with read-only contents permission.

```yaml
steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
      persist-credentials: false
  - run: ./tools/audit scan . --history=20 --json > "$RUNNER_TEMP/audit.json"
  - uses: actions/upload-artifact@v4
    if: always()
    with:
      name: audit-report
      path: ${{ runner.temp }}/audit.json
```

### Release engineering

The included CI workflow tests VibeAudit and builds archives on Ubuntu. Run scripts/build.sh and scripts/package.sh from the module root with Bash, Go, zip and sha256sum. Verify downloads with `sha256sum -c SHA256SUMS` from the directory containing all listed archives. The binaries are unsigned. Git is only needed to create test fixtures. MIT licensed.

## Build from source

```sh
go test ./...
go vet ./...
CGO_ENABLED=0 go build -trimpath -o audit ./cmd/audit
```

Push a stable version tag such as `v0.1.0` to run the release workflow. It tests, builds and attaches all six ZIP archives and SHA256SUMS to a GitHub Release.
