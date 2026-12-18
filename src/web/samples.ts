/** The two example configs from the examples folder, so the page can open them. A test keeps them identical to the files. */
export const RISKY = `{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/jane"],
      "alwaysAllow": ["read_file", "write_file"]
    },
    "web": {
      "command": "uvx",
      "args": ["mcp-server-fetch"]
    },
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github@latest"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "example-not-a-real-token-1234" }
    },
    "internal": {
      "url": "http://tools.example.com/mcp",
      "headers": { "Authorization": "Bearer example-not-a-real-token-5678" }
    }
  }
}`;

export const CAREFUL = `{
  "mcpServers": {
    "files": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.1.14", "/Users/jane/projects/app"]
    },
    "github": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "-e", "GITHUB_PERSONAL_ACCESS_TOKEN", "ghcr.io/github/github-mcp-server:v0.5.0"],
      "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "\${env:GITHUB_TOKEN}" }
    }
  }
}`;

/** A VS Code settings.json with chat approval settings. */
export const VSCODE = `{
  "editor.formatOnSave": true,
  "chat.tools.global.autoApprove": true,
  "chat.tools.terminal.autoApprove": {
    "git diff": true,
    "npm run test": true,
    "/.*/": true,
    "sudo": { "approve": true }
  },
  "chat.tools.terminal.ignoreDefaultAutoApproveRules": true,
  "chat.tools.urls.autoApprove": { "https://*": true }
}`;

/** A Claude Code settings file, to show the permission rules. */
export const SETTINGS = `{
  "permissions": {
    "allow": [
      "Bash",
      "Bash(npx *)",
      "Bash(npm run test *)",
      "WebFetch",
      "Edit",
      "mcp__github"
    ],
    "defaultMode": "bypassPermissions"
  },
  "enableAllProjectMcpServers": true
}`;
