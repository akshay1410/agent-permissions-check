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

### Phase 3: more checks

- Token inspector (browser): `aud`, `act`, `azp`, `sub`, scopes, expiry, for delegation debugging
- Audit-record schema and a local log viewer (the evidence control)
- Cedar policy playground (WASM) for argument-aware rules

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
