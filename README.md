# agent-permissions-check

A local-first check of MCP and AI agent configuration. It reads the config files your agent client already uses and reports where the setup falls short of five governance controls: identity, authorisation, approval, containment and evidence.

- Explains in plain language what the setup lets an agent do.
- Runs on your machine. No server, no account, no telemetry. Nothing is uploaded.
- Every finding says why it matters, how to fix it, and links to the framework behind it.

Status: early prototype. The rule set is small on purpose.

Try it in the browser: [akshay1410.github.io/agent-permissions-check](https://akshay1410.github.io/agent-permissions-check/). The [check page](https://akshay1410.github.io/agent-permissions-check/check/) has a Config tab and a Token tab. Add `#example` (config) or `#token-example` (token) to the address to see a result straight away.

Docs on the site: [how it works](https://akshay1410.github.io/agent-permissions-check/how-it-works/), [run it locally](https://akshay1410.github.io/agent-permissions-check/run-locally/), [CLI](https://akshay1410.github.io/agent-permissions-check/cli/), [examples](https://akshay1410.github.io/agent-permissions-check/examples/), [rules](https://akshay1410.github.io/agent-permissions-check/rules/), [roadmap](https://akshay1410.github.io/agent-permissions-check/roadmap/), [troubleshooting](https://akshay1410.github.io/agent-permissions-check/troubleshooting/) and [articles](https://akshay1410.github.io/agent-permissions-check/articles/).

![The check page before a config is pasted: a diagram of how a tool call is checked](docs/images/empty-light.png)

![A result: severity bar, the five controls, what each server can reach, and findings with fixes](docs/images/result-light.png)

## Use it

```
npm install
npm run build:cli
node dist/cli.js examples/risky
```

```
apc [paths...] [--user] [--format text|json|markdown] [--verbose] [--fail-on high|medium|low|none] [--no-color]
```

- No path: checks the current directory for `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` and `.gemini/settings.json`.
- `--user`: also checks your home-folder configs (Claude Desktop, Cursor, Claude Code, Windsurf, Gemini CLI).
- `--verbose`: adds the reasoning and a reference link to each finding. The default output is compact.
- `--format markdown`: a report you can paste into a pull request or ticket.
- `--fail-on high`: exit code 1 when a finding is at least that severe, for CI.

Check an access token (who it is for, who is acting, audience, scopes, lifetime). It reads claims only: no signature check, no network, and the token is never printed. Pipe it in so it stays out of shell history:

```
pbpaste | apc token -
apc token token.txt --format json --fail-on high
```

Web version, locally: `npm run build:site`, then `python3 -m http.server 8080 --directory site` and open `http://localhost:8080/check/`. Opening `site/check/index.html` directly also works. The site has a light and a dark theme (toggle in the header, or `?theme=dark`). It makes no network requests; the page policy blocks them. It shows a severity bar, the five controls as a strip with a status each, a table of what every server can reach, findings grouped by control with copyable fixes, and an annotated copy of your config with the flagged servers marked. Reports can be downloaded as Markdown or JSON.

## Rules

| Id | Control | What it looks for |
|----|---------|-------------------|
| APC-ID-001 | identity | A credential written in the file (env, headers, arguments, URL) |
| APC-ID-002 | identity | A remote server authenticated with a fixed token in a header |
| APC-AZ-001 | authorisation | Access to a whole drive or home folder |
| APC-AP-001 | approval | Auto-approved tools, `trust: true`, wildcard approval |
| APC-CT-001 | containment | `npx`, `uvx`, `docker run` and similar without a pinned version |
| APC-CT-002 | containment | A remote server over plain `http` |
| APC-CT-003 | containment | A container run with `--privileged`, host network or a broad mount |
| APC-CT-004 | containment | Private data, untrusted content and an outbound channel in one setup |

The fifth control, evidence (what is recorded for each action), cannot be judged from a config file, so the tool reports it as not assessable instead of passing it.

## Limits

These are indicators from the config file. The tool cannot see what a server does at runtime, and the server list it uses to describe capabilities (`data/servers.json`) is a small seed. A clean result does not mean a setup is safe.

## Develop

```
npm run check      # typecheck and tests
npm run build      # CLI in dist/, web page bundle and docs pages in site/
npm run build:site # web page bundle and docs pages only
npm run snapshots  # regenerate site/img/*.png (needs Google Chrome; run after build:site)
npm run survey -- <folder>   # count rule hits over a local folder of configs
```

Docs pages are written in `content/*.html` and turned into `site/<name>/index.html` by `scripts/build-pages.ts`; edit the content files, not the generated output.

Rules live in `src/core/rules/`. Each rule has an id, a control, a default severity, a rationale, a fix and a `check` function, and each needs tests in `test/rules.test.ts`. See [docs/PLAN.md](docs/PLAN.md) for the roadmap and [CONTRIBUTING.md](CONTRIBUTING.md).

Part of the work behind the [five-control framework](https://akshay1410.github.io/framework/).

## License

Apache-2.0. See [LICENSE](LICENSE).
