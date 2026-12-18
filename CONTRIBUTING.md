# Contributing

Useful contributions, roughly in order of value:

1. **A real-world config that produces a wrong or missing finding.** Remove all secrets first.
2. **An entry in `data/servers.json`.** Give the package or URL fragments to match, what the server can do in plain words, and its classes (`private-data`, `untrusted-content`, `outbound`).
3. **A missed attack or a false alarm in the instruction-file rules.** Add the file text to `test/corpus/cases.ts` (a hostile file in `malicious`, an ordinary one in `benign`; mark a case `hard` only if it needs judgement about meaning, and say why), then run `npm run corpus`. A new instruction-file rule should add both kinds of case, and the numbers it prints are the ones to quote.
4. **A new rule.** Add it to the file for its control in `src/core/rules/`, register it, and add tests in `test/rules.test.ts` for a config that should fire and one that should not.

## Rule requirements

- High confidence. If a finding would often be wrong, lower its severity or leave it out.
- Report where a problem is, never a secret value.
- `rationale` says why it matters in two sentences or fewer. `fix` says what to change.
- Cite a source: the framework page, an RFC, or a published specification.

## Checks before a pull request

```
npm run check
npm run build
```

Do not add runtime dependencies without discussing it first.
