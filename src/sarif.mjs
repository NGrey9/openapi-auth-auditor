/**
 * OASIS SARIF 2.1.0 Serializer for GitHub Code Scanning CI
 */

import { RULES } from './rules.mjs';

export function toSarifLog(report, { toolVersion = '1.0.0' } = {}) {
  const rules = Object.values(RULES).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.shortDescription },
    fullDescription: { text: r.helpText },
    defaultConfiguration: { level: r.sarifLevel },
    properties: {
      tags: ['security', 'openapi', 'api', r.cwe, `OWASP-${r.owasp}`],
      precision: 'high',
      'problem.severity': r.sarifLevel,
    },
  }));

  const results = (report.findings || []).map((f) => {
    const meta = RULES[f.ruleId];
    const level = f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : 'warning';
    const uri = typeof f.file === 'string' && f.file.trim() ? f.file.replace(/\\/g, '/') : 'openapi.yaml';
    const startLine = Number.isInteger(f.line) && f.line > 0 ? f.line : 1;
    return {
      ruleId: f.ruleId,
      level,
      message: {
        text: `[${f.severity} · ${f.cwe} · OWASP ${f.owasp}] ${f.message}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine },
          },
        },
      ],
      properties: {
        ruleName: f.rule,
        severity: f.severity,
        cwe: f.cwe,
        owasp: f.owasp,
        endpoint: f.endpoint || '',
        pointer: f.pointer || '',
        remediation: f.fix || (meta ? meta.helpText : ''),
      },
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'openapi-auth-auditor',
            version: toolVersion,
            informationUri: 'https://github.com/NGrey9/openapi-auth-auditor',
            rules,
          },
        },
        results,
      },
    ],
  };
}
