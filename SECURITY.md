# Security

## What this tool handles

It reads config files that can contain credentials. Design rules:

- No network calls from the web page, which sets `connect-src 'none'`. The CLI makes none either, except `apc probe`: it is opt-in, asks before each server, starts a command or contacts an address only as written in your config, passes no shell secrets to it, only asks for the tool list and never calls a tool or a model. `apc mcp` does not include it.
- Findings name the location of a credential (for example `env GITHUB_TOKEN`), never its value. Tests check that values do not appear in text or JSON output.
- The web page builds its output with text nodes, not HTML, so a hostile config cannot inject markup.

## Reporting a problem

If you find a way to make the tool leak a value, make a network request, or run markup from a config, please open a private security advisory on the repository (Security tab, "Report a vulnerability") instead of a public issue.

For a wrong or noisy finding, a normal issue is fine.
