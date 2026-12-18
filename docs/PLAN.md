# Plan

## Purpose

Help people who install MCP servers and agents see what they have granted, and fix the gaps, without sending their configuration anywhere.

The tool automates the "how to test it" step of each control in the [five-control framework](https://akshay1410.github.io/framework/). It is a check, not a guarantee.

## Principles

1. Local only. No backend, no database, no accounts, no telemetry. The web page blocks network requests with a Content Security Policy.
2. Never print or store a secret value. Findings name where a credential sits, not what it is. A test enforces this.
3. Explain, then fix. Each finding gives the reason and a concrete change.
4. Say what is not known. Unrecognised servers are listed. The evidence control is reported as not assessable.
5. Few, high-confidence rules. A noisy tool stops being used.
6. Zero runtime dependencies, so the code is easy to audit.

## What runs where

| Part | Where it lives | Where it runs |
|------|----------------|---------------|
| Core (parser, rules, engine) | This repo | Browser tab, user's terminal, user's CI |
| Web page (`site/`) | GitHub Pages, built by Actions | User's browser, offline once loaded |
| CLI | npm package, built by Actions | User's terminal |
| GitHub Action (later) | GitHub Marketplace | User's own runner |
| Rule catalogue pages (later) | GitHub Pages | Static files |

## Phases

### Phase 1: prototype (this repository state)

- [x] Config parser for Claude Desktop, Claude Code, Cursor, VS Code (JSONC), Windsurf, Gemini CLI shapes
- [x] 8 rules across identity, authorisation, approval and containment
- [x] Plain-language capability summary from a seed server list
- [x] CLI with `--fail-on` for CI, web page, tests
- [ ] Validation survey: run the rules over a set of public configs and keep only rules whose findings are real and non-obvious

Go/no-go after the survey. If most findings are noise or already covered by other tools, stop and keep this as a reference project.

### Phase 2: make it useful

- Rule pages generated from rule metadata, linked from findings and from the articles
- "Harden" output: a corrected config as a diff (pin versions, remove auto-approve, narrow paths)
- Identity map: which credential each server receives and whether a person's identity reaches it
- SARIF output and a GitHub Action for code scanning
- Grow `data/servers.json` through pull requests; add a check that entries are well-formed
- Suppress a rule with an ignore file, with a required reason

### Phase 3: other ways to check identity

A config file shows how an agent is set up to sign in. It cannot show who is acting when a call happens. These checks use the running system. Order is by value for effort.

| # | Check | Input | Network | Status | Basis |
|---|-------|-------|---------|--------|-------|
| 1 | Token check | A JWT, from stdin or a file | None | Built (`apc token`) | RFC 8693 (`sub`, `act`, `may_act`), RFC 8707 and MCP authorization (`aud`), MCP security guidance (scope breadth, short life) |
| 2 | Log check | JSON lines from an agent or gateway | None | Next | Evidence control: who, which agent, which tool, arguments, decision, result |
| 3 | Server metadata check | A remote server URL | Yes, opt-in, CLI only | Planned | RFC 9728 `/.well-known/oauth-protected-resource`; the 401 `WWW-Authenticate` header |
| 4 | More config sources | Claude Code permissions, Codex config, editor settings, deployment manifests | None | Planned | Extends the existing parser |
| 5 | SARIF output and GitHub Action | Any of the above | None | Planned | Code scanning in the user's own CI |
| 6 | Token check in the web page | Pasted token | None | In progress | Same core as 1; text nodes only |
| 7 | Policy playground | A Cedar policy and a sample tool call | None | Later | Argument-aware rules that a config file cannot express |
| 8 | Public-config survey | Public `mcp.json` files | GitHub API, by the owner only | Needs approval | Keeps only rules whose findings are real |

Build order and what "done" means for each:

| Check | Done when |
|-------|-----------|
| Log check | `apc logs <file or ->` reads JSON lines, reports the share of records that have user, agent, tool, arguments, decision and result, and lists the gaps. Same core is used by a web tab. Tests include records with and without each field. |
| Server metadata check | `apc remote <url>` fetches the protected-resource metadata and the 401 challenge, validates `resource`, `authorization_servers`, `scopes_supported` and `bearer_methods_supported`, and compares with the config. Network code is isolated and tested against a local fake server. Off unless the command is run. |
| More config sources | Parsers and rules for Claude Code permissions (`allow`, `deny`, `ask`), Codex config, and Docker Compose or Kubernetes manifests for agent services, each with fixtures. |
| SARIF and Action | `--format sarif` validates against the SARIF 2.1.0 schema; a composite Action runs the CLI and uploads results to code scanning. |
| Web: logs and token tabs | Same inputs as the CLI. No network, text nodes only, covered by the existing page tests. |

### Site and experience

Goal: a product site that looks like a product, with one clear action on the first screen.

1. Landing page: headline, three actions (check a config, check a token, source), an animated picture of a tool call passing the five controls, a trust strip (nothing uploaded, no account, no dependencies), a preview of the result, the five controls with pictures, the four ways to check, a terminal example, and a privacy section.
2. Tool page at `/check/` with a Config mode and a Token mode, and later a Logs mode. The result shows pictures first (identity chain, severity bar, control strip, reach table) and detail second.
3. One design system: tokens for colour, spacing, type and motion, light and dark, shared by every page. Inline SVG only (the Content Security Policy blocks images and inline styles).
4. Roadmap page that shows what is built, next and planned, so visitors can see direction.
5. Accessibility kept as a rule: meaning never by colour alone, keyboard paths, reduced motion respected, contrast checked.
6. Later: rule pages with one picture each, a "before and after" config diff for each fix, a short animated walkthrough of a delegated token.


Rules for all of these:

- Local by default. Only check 3 touches the network, only when asked, and never from the web page (the Content Security Policy blocks it).
- Never echo a token or a credential. A test asserts this for check 1.
- Check 3 guards against server-side request forgery: refuse private, link-local and cloud-metadata addresses, require https, do not follow redirects, set a short timeout.
- State what each check cannot know. The token check does not verify signatures, so it cannot say a token is genuine.

How this differs from existing scanners: Snyk Agent Scan (formerly mcp-scan) focuses on tool descriptions and needs an account and an upload. This tool stays local, needs no account, and maps findings to the five controls.

Later in this phase: audit-record schema and a local log viewer.

### Phase 4: only if people ask

- VS Code extension that underlines risky entries inside `mcp.json`
- Local proxy that enforces rules, asks for approval and writes an audit log

## Validation plan

1. Collect public `.mcp.json`, `.cursor/mcp.json` and `.vscode/mcp.json` files into a local folder. Public files only, collected by a separate step with the owner's own GitHub token. Do not open issues or pull requests on other people's repositories.
2. `npm run survey -- <folder>` to count hits per rule.
3. Read a sample of findings per rule by hand. Mark each real, noise or obvious.
4. Rewrite or drop rules with a high noise rate. Record the results here.

## Risks

- Crowded space. The angle is identity and governance, the explanation, and the link to the framework, not scanner coverage.
- False positives. Mitigated by few rules, tests for both sides of each rule, and the survey.
- Staleness. Client config formats and the MCP specification change. Each rule cites its source and the site shows a "last reviewed" date.
- The browser tool processes untrusted input. It builds output with text nodes only and makes no network calls.
