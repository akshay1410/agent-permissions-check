# Security

## What this tool handles

It reads config files that can contain credentials. Design rules:

- No network calls from the CLI or the web page. The page sets `connect-src 'none'`.
- Findings name the location of a credential (for example `env GITHUB_TOKEN`), never its value. Tests check that values do not appear in text or JSON output.
- The web page builds its output with text nodes, not HTML, so a hostile config cannot inject markup.

## Reporting a problem

If you find a way to make the tool leak a value, make a network request, or run markup from a config, please open a private security advisory on the repository (Security tab, "Report a vulnerability") instead of a public issue.

For a wrong or noisy finding, a normal issue is fine.
