import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { scan } from '../src/core/engine';
import { parseConfig } from '../src/core/parse';
import { JSON_SCHEMA_VERSION, formatJson } from '../src/core/report';

type Schema = Record<string, unknown>;
const root = JSON.parse(readFileSync('schema/report-v1.json', 'utf8')) as Schema;

/** Checks the subset of JSON Schema the report schema uses, so the repo needs no validator dependency. */
function validate(value: unknown, schema: Schema, path: string, errors: string[]): void {
  if (typeof schema.$ref === 'string') {
    const target = (schema.$ref as string).replace('#/', '').split('/').reduce<unknown>((o, k) => (o as Schema)[k], root);
    return validate(value, target as Schema, path, errors);
  }
  for (const part of (schema.allOf as Schema[] | undefined) ?? []) validate(value, part, path, errors);
  if ('const' in schema && value !== schema.const) errors.push(`${path}: expected ${String(schema.const)}`);
  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) errors.push(`${path}: not in enum`);
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? (schema.type as string[]) : [schema.type as string];
    const actual = value === null ? 'null' : Array.isArray(value) ? 'array' : Number.isInteger(value) ? 'integer' : typeof value;
    if (!types.some((t) => t === actual || (t === 'number' && actual === 'integer'))) {
      errors.push(`${path}: expected ${types.join('|')}, got ${actual}`);
      return;
    }
  }
  if (typeof value === 'string' && typeof schema.pattern === 'string' && !new RegExp(schema.pattern).test(value)) {
    errors.push(`${path}: does not match pattern`);
  }
  if (typeof value === 'number' && typeof schema.minimum === 'number' && value < schema.minimum) errors.push(`${path}: below minimum`);
  if (Array.isArray(value) && schema.items) value.forEach((v, i) => validate(v, schema.items as Schema, `${path}[${i}]`, errors));
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    for (const key of (schema.required as string[] | undefined) ?? []) if (!(key in obj)) errors.push(`${path}: missing ${key}`);
    for (const [key, sub] of Object.entries((schema.properties as Record<string, Schema> | undefined) ?? {})) {
      if (key in obj) validate(obj[key], sub, `${path}.${key}`, errors);
    }
  }
}

function report(files: Record<string, string>, version?: string): unknown {
  const parsed = Object.entries(files).map(([path, text]) => parseConfig(path, text));
  return JSON.parse(formatJson(scan(parsed), version));
}

describe('JSON report schema', () => {
  it('declares the same version the code emits', () => {
    expect(JSON_SCHEMA_VERSION).toBe(1);
    expect((root.properties as Record<string, Schema>).schemaVersion?.const).toBe(JSON_SCHEMA_VERSION);
  });

  it('accepts a report with findings, notes and tool version', () => {
    const risky = readFileSync('examples/risky/.mcp.json', 'utf8');
    const out = report({ '.mcp.json': risky }, '9.9.9') as { findings: unknown[]; tool: { version: string } };
    expect(out.findings.length).toBeGreaterThan(0);
    expect(out.tool).toEqual({ name: 'agentgovern', version: '9.9.9' });
    const errors: string[] = [];
    validate(out, root, '$', errors);
    expect(errors).toEqual([]);
  });

  it('accepts a report for a clean config without the tool block', () => {
    const out = report({ '.mcp.json': JSON.stringify({ mcpServers: {} }) });
    const errors: string[] = [];
    validate(out, root, '$', errors);
    expect(errors).toEqual([]);
    expect(out).not.toHaveProperty('tool');
  });

  it('rejects a report that breaks the contract', () => {
    const errors: string[] = [];
    validate({ schemaVersion: 2, files: [], findings: [{ ruleId: 'x' }], controls: [] }, root, '$', errors);
    expect(errors.length).toBeGreaterThan(2);
  });
});
