#!/usr/bin/env node
/**
 * openapi-auth-auditor CLI
 * Zero-dependency offline OpenAPI 3.0/3.1 & Swagger 2.0 OWASP API Security Top 10:2023 auditor.
 * Exit codes: 0 = pass, 1 = findings detected, 2 = usage/input error.
 */

import fs from 'node:fs';
import {
  MAX_FILE_BYTES,
  auditDirectory,
  auditFile,
  auditOpenApiContent,
  runDemoAudit,
  toSarifLog,
} from '../src/index.mjs';

const VERSION = '1.0.0';

function printHelp() {
  process.stdout.write(`openapi-auth-auditor v${VERSION} — Offline OpenAPI 3.x / Swagger 2.0 OWASP API Top 10:2023 Auditor

Usage:
  openapi-auth-auditor --file <openapi.yaml|json> [--json | --sarif]
  openapi-auth-auditor --dir <specs-dir>            [--json | --sarif]
  openapi-auth-auditor --stdin                      [--json | --sarif]
  openapi-auth-auditor --demo                       [--json | --sarif]

Options:
  --file <path>   Audit a single OpenAPI 3.0/3.1 or Swagger 2.0 file (.yaml/.yml/.json)
  --dir <path>    Recursively audit all OpenAPI/Swagger specs in a directory
  --stdin         Read OpenAPI JSON or YAML from stdin (max 5 MB)
  --demo          Audit built-in vulnerable vs hardened OpenAPI 3.1 demo specs
  --json          Emit structured JSON report
  --sarif         Emit OASIS SARIF 2.1.0 JSON for GitHub Code Scanning
  --version, -v   Show version
  --help, -h      Show this help message

Exit codes:
  0  Zero security findings
  1  One or more security findings detected
  2  CLI usage, file, or parse error
`);
}

function readStdinBounded() {
  const chunks = [];
  let total = 0;
  const buf = fs.readFileSync(0);
  total += buf.length;
  if (total > MAX_FILE_BYTES) {
    throw new Error(`stdin exceeds ${MAX_FILE_BYTES} byte safety cap`);
  }
  chunks.push(buf);
  return Buffer.concat(chunks).toString('utf8');
}

function formatTextReport(report, label = '') {
  const lines = [];
  const header = label ? `=== ${label} ===` : '=== openapi-auth-auditor ===';
  lines.push(header);
  lines.push(
    `Files: ${report.filesScanned} | Operations: ${report.operationsScanned} | Findings: ${report.findings.length} (CRITICAL: ${report.counts.CRITICAL}, HIGH: ${report.counts.HIGH}, MEDIUM: ${report.counts.MEDIUM}, LOW: ${report.counts.LOW})`,
  );
  if (report.findings.length === 0) {
    lines.push('PASS — 0 OWASP API Top 10:2023 findings.');
  } else {
    for (const f of report.findings) {
      lines.push(`[${f.severity}] ${f.ruleId} (${f.owasp} · ${f.cwe}) ${f.file}:${f.line} — ${f.message}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function main() {
  const args = process.argv.slice(2);
  let mode = null;
  let target = '';
  let format = 'text';

  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a === '--help' || a === '-h') {
      printHelp();
      process.exit(0);
    } else if (a === '--version' || a === '-v') {
      process.stdout.write(`${VERSION}\n`);
      process.exit(0);
    } else if (a === '--file') {
      mode = 'file';
      target = args[++i] || '';
    } else if (a === '--dir') {
      mode = 'dir';
      target = args[++i] || '';
    } else if (a === '--stdin') {
      mode = 'stdin';
    } else if (a === '--demo') {
      mode = 'demo';
    } else if (a === '--json') {
      format = 'json';
    } else if (a === '--sarif') {
      format = 'sarif';
    } else {
      process.stderr.write(`Unknown argument: ${a}\n`);
      process.exit(2);
    }
  }

  if (!mode) {
    printHelp();
    process.exit(2);
  }

  try {
    if (mode === 'demo') {
      const demo = runDemoAudit();
      if (format === 'json') {
        process.stdout.write(`${JSON.stringify(demo, null, 2)}\n`);
      } else if (format === 'sarif') {
        process.stdout.write(`${JSON.stringify(toSarifLog(demo.vulnerable), null, 2)}\n`);
      } else {
        process.stdout.write(formatTextReport(demo.vulnerable, 'DEMO: Vulnerable OpenAPI 3.1 Spec'));
        process.stdout.write('\n');
        process.stdout.write(formatTextReport(demo.hardened, 'DEMO: Hardened OpenAPI 3.1 Spec'));
      }
      process.exit(0);
    }

    let report;
    if (mode === 'file') {
      if (!target) throw new Error('--file requires a path');
      report = auditFile(target);
    } else if (mode === 'dir') {
      if (!target) throw new Error('--dir requires a path');
      report = auditDirectory(target);
    } else if (mode === 'stdin') {
      const raw = readStdinBounded();
      report = auditOpenApiContent(raw, { filePath: 'stdin.yaml' });
    }

    if (format === 'json') {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else if (format === 'sarif') {
      process.stdout.write(`${JSON.stringify(toSarifLog(report), null, 2)}\n`);
    } else {
      process.stdout.write(formatTextReport(report));
    }

    process.exit(report.passed ? 0 : 1);
  } catch (err) {
    const msg = err && typeof err.message === 'string' ? err.message : 'Audit failed';
    process.stderr.write(`Error: ${msg}\n`);
    process.exit(2);
  }
}

main();
