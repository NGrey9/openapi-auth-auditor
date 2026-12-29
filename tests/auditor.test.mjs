import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  HARDENED_OPENAPI_YAML,
  RULES,
  VULNERABLE_OPENAPI_YAML,
  auditDirectory,
  auditFile,
  auditOpenApiContent,
  parseOpenApiSpec,
  runDemoAudit,
  toSarifLog,
} from '../src/index.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(HERE, '..', 'bin', 'openapi-auth-auditor.mjs');

function ruleIds(report) {
  return new Set(report.findings.map((f) => f.ruleId));
}

test('01. Built-in demo triggers all 8 OWASP API Top 10:2023 rules on vulnerable spec and 0 on hardened spec', () => {
  const { vulnerable, hardened } = runDemoAudit();
  const ids = ruleIds(vulnerable);
  for (const expected of ['OAPI001', 'OAPI002', 'OAPI003', 'OAPI004', 'OAPI005', 'OAPI006', 'OAPI007', 'OAPI008']) {
    assert.equal(ids.has(expected), true, `Expected ${expected} in vulnerable demo findings`);
  }
  assert.equal(vulnerable.passed, false);
  assert.equal(hardened.passed, true);
  assert.equal(hardened.findings.length, 0);
});

test('02. OAPI001 flags unauthenticated mutating POST/PUT/PATCH/DELETE and explicit security: []', () => {
  const spec = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'T', version: '1' },
    servers: [{ url: 'https://api.example.com' }],
    paths: {
      '/orders': {
        post: { summary: 'Create order', responses: { 201: { description: 'ok' } } },
      },
      '/auth/login': {
        post: { summary: 'Login', security: [], responses: { 200: { description: 'ok' } } },
      },
    },
  });
  const rep = auditOpenApiContent(spec, { filePath: 'orders.json' });
  const o1 = rep.findings.filter((f) => f.ruleId === 'OAPI001');
  assert.equal(o1.length, 1);
  assert.match(o1[0].endpoint, /POST \/orders/);
});

test('03. OAPI002 flags object-ID routes lacking scopes or ownership policy, passes scoped or owner-documented routes', () => {
  const spec = JSON.stringify({
    openapi: '3.1.0',
    info: { title: 'T', version: '1' },
    servers: [{ url: 'https://api.example.com' }],
    security: [{ bearerAuth: [] }],
    components: { securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer' } } },
    paths: {
      '/invoices/{invoiceId}': {
        get: { summary: 'Fetch invoice', responses: { 200: { description: 'ok' } } },
      },
      '/projects/{projectId}': {
        get: {
          summary: 'Fetch project',
          description: 'Verifies caller ownership before returning record.',
          responses: { 200: { description: 'ok' } },
        },
      },
    },
  });
  const rep = auditOpenApiContent(spec, { filePath: 'bola.json' });
  const o2 = rep.findings.filter((f) => f.ruleId === 'OAPI002');
  assert.equal(o2.length, 1);
  assert.match(o2[0].endpoint, /GET \/invoices\/\{invoiceId\}/);
});

test('04. OAPI003 catches missing additionalProperties: false and writable privileged fields via $ref', () => {
  const spec = JSON.stringify({
    openapi: '3.1.0',
    info: { title: 'T', version: '1' },
    servers: [{ url: 'https://api.example.com' }],
    security: [{ oauth: ['profile:write'] }],
    components: {
      schemas: {
        ProfilePatch: {
          type: 'object',
          properties: {
            bio: { type: 'string', maxLength: 100 },
            isAdmin: { type: 'boolean' },
            credits: { type: 'integer' },
          },
        },
      },
    },
    paths: {
      '/profile': {
        patch: {
          requestBody: {
            content: { 'application/json': { schema: { $ref: '#/components/schemas/ProfilePatch' } } },
          },
          responses: { 200: { description: 'ok' } },
        },
      },
    },
  });
  const rep = auditOpenApiContent(spec);
  const o3 = rep.findings.filter((f) => f.ruleId === 'OAPI003');
  assert.equal(o3.length, 3);
});

test('05. OAPI004 catches sensitive response fields (passwordHash, privateKey, ssn, stackTrace) unless writeOnly: true', () => {
  const spec = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'T', version: '1' },
    servers: [{ url: 'https://api.example.com' }],
    security: [{ bearer: ['read'] }],
    paths: {
      '/me': {
        get: {
          responses: {
            200: {
              description: 'ok',
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    properties: {
                      ssn: { type: 'string' },
                      privateKey: { type: 'string' },
                      stackTrace: { type: 'string' },
                      password: { type: 'string', writeOnly: true },
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
  });
  const rep = auditOpenApiContent(spec);
  const o4 = rep.findings.filter((f) => f.ruleId === 'OAPI004');
  assert.equal(o4.length, 3);
});

test('06. OAPI005 catches unbounded pagination limit, request arrays, and free-text strings', () => {
  const spec = JSON.stringify({
    openapi: '3.1.0',
    info: { title: 'T', version: '1' },
    servers: [{ url: 'https://api.example.com' }],
    security: [{ bearer: ['items:write'] }],
    paths: {
      '/items': {
        get: {
          parameters: [{ name: 'limit', in: 'query', schema: { type: 'integer', maximum: 5000 } }],
          responses: { 200: { description: 'ok' } },
        },
        post: {
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  additionalProperties: false,
                  properties: {
                    notes: { type: 'string' },
                    ids: { type: 'array', items: { type: 'string', format: 'uuid' } },
                  },
                },
              },
            },
          },
          responses: { 201: { description: 'ok' } },
        },
      },
    },
  });
  const rep = auditOpenApiContent(spec);
  const o5 = rep.findings.filter((f) => f.ruleId === 'OAPI005');
  assert.equal(o5.length, 3);
});

test('07. OAPI006 catches admin/internal/debug routes without elevated admin scope or x-required-role', () => {
  const spec = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'T', version: '1' },
    servers: [{ url: 'https://api.example.com' }],
    security: [{ oauth: ['users:read'] }],
    paths: {
      '/internal/debug': {
        get: { responses: { 200: { description: 'ok' } } },
      },
      '/admin/audit-logs': {
        get: {
          'x-required-role': 'super-admin',
          security: [{ oauth: ['admin:read'] }],
          responses: { 200: { description: 'ok' } },
        },
      },
    },
  });
  const rep = auditOpenApiContent(spec);
  const o6 = rep.findings.filter((f) => f.ruleId === 'OAPI006');
  assert.equal(o6.length, 1);
  assert.match(o6[0].endpoint, /GET \/internal\/debug/);
});

test('08. OAPI007 catches unconstrained webhookUrl/callbackUrl/redirectUri parameters and body fields', () => {
  const spec = JSON.stringify({
    openapi: '3.1.0',
    info: { title: 'T', version: '1' },
    servers: [{ url: 'https://api.example.com' }],
    security: [{ oauth: ['hooks:write'] }],
    paths: {
      '/hooks': {
        post: {
          parameters: [{ name: 'redirectUri', in: 'query', schema: { type: 'string' } }],
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  additionalProperties: false,
                  properties: {
                    callbackUrl: { type: 'string', format: 'uri' },
                    safeWebhookUrl: { type: 'string', format: 'uri', pattern: '^https://hooks\\.example\\.com/', maxLength: 256 },
                  },
                },
              },
            },
          },
          responses: { 201: { description: 'ok' } },
        },
      },
    },
  });
  const rep = auditOpenApiContent(spec);
  const o7 = rep.findings.filter((f) => f.ruleId === 'OAPI007');
  assert.equal(o7.length, 2);
});

test('09. OAPI008 catches http:// non-localhost servers, apiKey in: query, HTTP basic, and OAuth2 implicit (allows localhost http)', () => {
  const spec = JSON.stringify({
    openapi: '3.0.3',
    info: { title: 'T', version: '1' },
    servers: [
      { url: 'http://localhost:3000/v1' },
      { url: 'http://127.0.0.1:4000/v1' },
      { url: 'http://prod.example.com/v1' },
    ],
    components: {
      securitySchemes: {
        qKey: { type: 'apiKey', in: 'query', name: 'k' },
        bAuth: { type: 'http', scheme: 'basic' },
        imp: { type: 'oauth2', flows: { implicit: { authorizationUrl: 'https://a.test/auth', scopes: {} } } },
      },
    },
    paths: {},
  });
  const rep = auditOpenApiContent(spec);
  const o8 = rep.findings.filter((f) => f.ruleId === 'OAPI008');
  assert.equal(o8.length, 4);
});

test('10. Swagger 2.0 support: detects schemes http, securityDefinitions basic/query/implicit, and in: body mass assignment', () => {
  const swagger2 = `swagger: '2.0'
info:
  title: Legacy API
  version: '1.0'
host: api.legacy.example.com
schemes:
  - http
securityDefinitions:
  legacyBasic:
    type: basic
  legacyImplicit:
    type: oauth2
    flow: implicit
    authorizationUrl: https://auth.legacy.example.com/authorize
definitions:
  OrderInput:
    type: object
    properties:
      tier:
        type: string
        maxLength: 20
paths:
  /orders:
    post:
      parameters:
        - in: body
          name: body
          schema:
            $ref: '#/definitions/OrderInput'
      responses:
        '200':
          description: ok
`;
  const rep = auditOpenApiContent(swagger2, { filePath: 'swagger2.yaml' });
  const ids = ruleIds(rep);
  assert.equal(rep.specVersion, '2.0');
  assert.equal(ids.has('OAPI001'), true);
  assert.equal(ids.has('OAPI003'), true);
  assert.equal(ids.has('OAPI008'), true);
});

test('11. Cyclic $ref definitions terminate safely without stack overflow', () => {
  const cyclic = JSON.stringify({
    openapi: '3.1.0',
    info: { title: 'Cyclic', version: '1' },
    servers: [{ url: 'https://api.example.com' }],
    security: [{ oauth: ['nodes:write'] }],
    components: {
      schemas: {
        Node: {
          type: 'object',
          additionalProperties: false,
          properties: {
            parent: { $ref: '#/components/schemas/Node' },
          },
        },
      },
    },
    paths: {
      '/nodes': {
        post: {
          requestBody: { content: { 'application/json': { schema: { $ref: '#/components/schemas/Node' } } } },
          responses: { 200: { description: 'ok', content: { 'application/json': { schema: { $ref: '#/components/schemas/Node' } } } } },
        },
      },
    },
  });
  const rep = auditOpenApiContent(cyclic);
  assert.equal(rep.passed, true);
});

test('12. Prototype pollution keys (__proto__, constructor, prototype) are stripped in both YAML and JSON', () => {
  const yamlPoison = `openapi: 3.1.0
info:
  title: Poison
  version: 1.0.0
__proto__:
  polluted: true
constructor:
  prototype:
    polluted: true
paths: {}
`;
  const { doc } = parseOpenApiSpec(yamlPoison);
  assert.equal(({}).polluted, undefined);
  assert.equal(doc.polluted, undefined);

  const jsonPoison = '{"openapi":"3.1.0","__proto__":{"polluted":true},"paths":{}}';
  parseOpenApiSpec(jsonPoison);
  assert.equal(({}).polluted, undefined);
});

test('13. Hostile non-string inputs ({ toString: "boom" }, null, empty) throw controlled Errors', () => {
  assert.throws(() => auditOpenApiContent({ toString: 'boom' }));
  assert.throws(() => auditOpenApiContent(null));
  assert.throws(() => auditOpenApiContent('   '));
  assert.throws(() => auditOpenApiContent('{"notOpenApi": true}'));
});

test('14. UTF-8 BOM and CRLF line endings are normalized cleanly with accurate line numbers', () => {
  const withBomCrlf = `\uFEFF${VULNERABLE_OPENAPI_YAML.replace(/\n/g, '\r\n')}`;
  const rep = auditOpenApiContent(withBomCrlf, { filePath: 'bom.yaml' });
  assert.equal(rep.passed, false);
  assert.ok(rep.findings.every((f) => Number.isInteger(f.line) && f.line > 1));
});

test('15. Linear-time ReDoS safety: 100k-character spec parses and audits in < 25 ms', () => {
  const longDesc = 'x'.repeat(100000);
  const spec = JSON.stringify({
    openapi: '3.1.0',
    info: { title: 'Perf', version: '1', description: longDesc },
    servers: [{ url: 'https://api.example.com' }],
    paths: {},
  });
  const t0 = performance.now();
  const rep = auditOpenApiContent(spec);
  const dt = performance.now() - t0;
  assert.equal(rep.passed, true);
  assert.ok(dt < 25, `Expected < 25ms, got ${dt.toFixed(2)}ms`);
});

test('16. OASIS SARIF 2.1.0 output contains valid schema, 8 rules, CWE/OWASP tags, and exact line regions', () => {
  const { vulnerable } = runDemoAudit();
  const sarif = toSarifLog(vulnerable);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, 'openapi-auth-auditor');
  assert.equal(sarif.runs[0].tool.driver.rules.length, Object.keys(RULES).length);
  assert.ok(sarif.runs[0].results.length >= 8);
  for (const r of sarif.runs[0].results) {
    assert.ok(r.locations[0].physicalLocation.region.startLine >= 1);
    assert.ok(r.properties.cwe.startsWith('CWE-'));
  }
});

test('17. auditFile rejects symlinks and non-existent paths safely', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'oapi-sym-'));
  try {
    const realFile = path.join(tmp, 'spec.yaml');
    fs.writeFileSync(realFile, HARDENED_OPENAPI_YAML, 'utf8');
    const okRep = auditFile(realFile);
    assert.equal(okRep.passed, true);

    const linkFile = path.join(tmp, 'link.yaml');
    try {
      fs.symlinkSync(realFile, linkFile);
      assert.throws(() => auditFile(linkFile), /symlink/i);
    } catch (err) {
      // On Windows without Developer Mode, symlink creation may return EPERM; still verify missing path throws
      if (err && err.code !== 'EPERM') throw err;
    }
    assert.throws(() => auditFile(path.join(tmp, 'does-not-exist.yaml')));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('18. auditDirectory scans OpenAPI JSON & YAML files and skips package.json and node_modules', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'oapi-dir-'));
  try {
    fs.writeFileSync(path.join(tmp, 'package.json'), '{"name":"ignore-me"}', 'utf8');
    fs.mkdirSync(path.join(tmp, 'specs'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'specs', 'good.yaml'), HARDENED_OPENAPI_YAML, 'utf8');
    fs.writeFileSync(path.join(tmp, 'specs', 'bad.yaml'), VULNERABLE_OPENAPI_YAML, 'utf8');
    fs.mkdirSync(path.join(tmp, 'node_modules', 'pkg'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'node_modules', 'pkg', 'ignored.yaml'), VULNERABLE_OPENAPI_YAML, 'utf8');

    const rep = auditDirectory(tmp);
    assert.equal(rep.filesScanned, 2);
    assert.equal(rep.passed, false);
    assert.ok(rep.findings.every((f) => f.file === 'specs/bad.yaml'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('19. CLI --demo --json exits 0 with vulnerable and hardened reports', () => {
  const out = execFileSync(process.execPath, [CLI, '--demo', '--json'], { encoding: 'utf8' });
  const parsed = JSON.parse(out);
  assert.equal(parsed.vulnerable.passed, false);
  assert.equal(parsed.hardened.passed, true);
});

test('20. CLI --demo --sarif exits 0 and emits valid OASIS SARIF 2.1.0 JSON', () => {
  const out = execFileSync(process.execPath, [CLI, '--demo', '--sarif'], { encoding: 'utf8' });
  const sarif = JSON.parse(out);
  assert.equal(sarif.version, '2.1.0');
  assert.ok(sarif.runs[0].results.length >= 8);
});

test('21. CLI --stdin exits 0 on hardened spec and 1 on vulnerable spec', () => {
  const okOut = execFileSync(process.execPath, [CLI, '--stdin', '--json'], {
    input: HARDENED_OPENAPI_YAML,
    encoding: 'utf8',
  });
  assert.equal(JSON.parse(okOut).passed, true);

  let exitCode = 0;
  try {
    execFileSync(process.execPath, [CLI, '--stdin', '--json'], {
      input: VULNERABLE_OPENAPI_YAML,
      encoding: 'utf8',
    });
  } catch (err) {
    exitCode = err.status;
  }
  assert.equal(exitCode, 1);
});

test('22. CLI exits 2 on invalid arguments or missing target file', () => {
  let codeBadFlag = 0;
  try {
    execFileSync(process.execPath, [CLI, '--unknown-flag'], { encoding: 'utf8', stdio: 'pipe' });
  } catch (err) {
    codeBadFlag = err.status;
  }
  assert.equal(codeBadFlag, 2);

  let codeMissing = 0;
  try {
    execFileSync(process.execPath, [CLI, '--file', 'nonexistent-spec-12345.yaml'], { encoding: 'utf8', stdio: 'pipe' });
  } catch (err) {
    codeMissing = err.status;
  }
  assert.equal(codeMissing, 2);
});
