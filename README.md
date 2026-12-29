# `openapi-auth-auditor` — Zero-Dependency OpenAPI 3.0/3.1 & Swagger 2.0 OWASP API Security Top 10:2023 Static Auditor

> Audit OpenAPI 3.0/3.1 and Swagger 2.0 specifications (`.yaml`, `.yml`, `.json`) 100% offline against **8 high-precision OWASP API Security Top 10:2023 rules (`OAPI001–OAPI008`)** with exact line numbers, local `$ref` resolution, and native **OASIS SARIF 2.1.0** output for GitHub Code Scanning. **Zero external npm dependencies (`Node.js >= 20`, MIT).**

---

## Why `openapi-auth-auditor`?

API gateways and schema generators happily deploy OpenAPI specs containing silent security regressions: mutating `POST`/`PATCH` routes left unauthenticated (`security: []`), object-ID endpoints missing BOLA/IDOR authorization scopes, request schemas permitting mass assignment (`role`, `isAdmin`, missing `additionalProperties: false`), response DTOs leaking `passwordHash` or `apiSecret`, unbounded pagination/array inputs, exposed `/admin`/`/metrics` routes, unconstrained SSRF `webhookUrl` fields, and cleartext `http://` servers or `apiKey in: query`.

`openapi-auth-auditor` catches all 8 classes **offline in milliseconds** without installing external YAML/OpenAPI parsers or sending your internal API contracts to a third-party SaaS.

---

## 8 Built-In OWASP API Security Top 10:2023 Rules

| Rule ID | Severity | OWASP API | CWE | What It Catches |
| --- | --- | --- | --- | --- |
| **`OAPI001`** | `CRITICAL` | `API2:2023` | `CWE-306` | Mutating endpoint (`POST`/`PUT`/`PATCH`/`DELETE`) missing effective `security` or overriding with `security: []` |
| **`OAPI002`** | `HIGH` | `API1:2023` | `CWE-639` | Object-ID path parameter (`/{id}`, `/{userId}`, `/{orderId}`) lacking auth scopes or ownership policy documentation |
| **`OAPI003`** | `HIGH` | `API3:2023` | `CWE-915` | Mutating request schema omitting `additionalProperties: false` or accepting writable privileged fields (`role`, `isAdmin`, `tier`, `balance`, `permissions`) |
| **`OAPI004`** | `HIGH` | `API3:2023` | `CWE-200` | Response schema exposing sensitive credential/PII/debug fields (`passwordHash`, `apiSecret`, `privateKey`, `ssn`, `accessToken`, `stackTrace`) |
| **`OAPI005`** | `MEDIUM` | `API4:2023` | `CWE-770` | Unbounded pagination `limit` (missing `maximum <= 1000`), request arrays missing `maxItems`, or free-text strings missing `maxLength` |
| **`OAPI006`** | `HIGH` | `API5:2023` | `CWE-862` | Privileged `/admin`, `/internal`, `/debug`, `/metrics` path lacking elevated admin scope or `x-required-role` gate |
| **`OAPI007`** | `HIGH` | `API7:2023` | `CWE-918` | Webhook/callback/redirect URL parameter or body field (`webhookUrl`, `callbackUrl`, `redirectUri`, `targetUrl`) missing strict `pattern` and `maxLength` |
| **`OAPI008`** | `CRITICAL` | `API8:2023` | `CWE-319` | Non-localhost `http://` server URL, `apiKey` passed `in: query`, HTTP `basic` auth, or deprecated OAuth2 `implicit` flow |

---

## Quick Start (`Node.js >= 20`, Zero Dependencies)

```bash
# 1. Run built-in vulnerable vs hardened OpenAPI 3.1 demo
node bin/openapi-auth-auditor.mjs --demo

# 2. Audit a single OpenAPI 3.0/3.1 or Swagger 2.0 spec (.yaml, .yml, .json)
node bin/openapi-auth-auditor.mjs --file ./openapi.yaml

# 3. Recursively audit all OpenAPI specs in a repository (JSON or SARIF 2.1.0)
node bin/openapi-auth-auditor.mjs --dir ./api-specs --sarif > openapi-audit.sarif

# 4. Audit from stdin (exit code 0 = pass, 1 = findings, 2 = input error)
cat openapi.yaml | node bin/openapi-auth-auditor.mjs --stdin --json

# 5. Run full automated test suite (22/22 PASS)
npm test
```

---

## Verbatim `--demo` Output

```text
=== DEMO: Vulnerable OpenAPI 3.1 Spec ===
Files: 1 | Operations: 3 | Findings: 17 (CRITICAL: 5, HIGH: 8, MEDIUM: 4, LOW: 0)
[CRITICAL] OAPI008 (API8:2023 · CWE-319) demo/vulnerable-api.yaml:6 — Server URL "http://api.acme-saas.example.com/v1" uses cleartext http:// for a non-localhost host.
[CRITICAL] OAPI008 (API8:2023 · CWE-319) demo/vulnerable-api.yaml:11 — API key security scheme "queryKey" passes credentials in query string (in: query), leaking keys into logs and Referer headers.
[CRITICAL] OAPI008 (API8:2023 · CWE-319) demo/vulnerable-api.yaml:15 — Security scheme "legacyBasic" uses legacy HTTP Basic authentication instead of scoped bearer/OAuth2 tokens.
[CRITICAL] OAPI008 (API8:2023 · CWE-319) demo/vulnerable-api.yaml:19 — OAuth2 security scheme "oauthImplicit" enables deprecated implicit flow (exposes tokens in URL fragments).
[HIGH] OAPI002 (API1:2023 · CWE-639) demo/vulnerable-api.yaml:51 — Object-ID route GET /users/{userId} (param {userId}) lacks scoped authorization or explicit ownership policy documentation (BOLA/IDOR risk).
[MEDIUM] OAPI005 (API4:2023 · CWE-770) demo/vulnerable-api.yaml:55 — Pagination parameter "limit" on GET /users/{userId} has no safe upper bound (missing maximum <= 1000).
[HIGH] OAPI004 (API3:2023 · CWE-200) demo/vulnerable-api.yaml:45 — Response 200 on GET /users/{userId} exposes sensitive field "passwordHash" without writeOnly: true.
[HIGH] OAPI004 (API3:2023 · CWE-200) demo/vulnerable-api.yaml:47 — Response 200 on GET /users/{userId} exposes sensitive field "apiSecret" without writeOnly: true.
[CRITICAL] OAPI001 (API2:2023 · CWE-306) demo/vulnerable-api.yaml:74 — Mutating endpoint PATCH /users/{userId} has no effective authentication (missing security requirement or explicit security: []).
[HIGH] OAPI002 (API1:2023 · CWE-639) demo/vulnerable-api.yaml:72 — Object-ID route PATCH /users/{userId} (param {userId}) lacks scoped authorization or explicit ownership policy documentation (BOLA/IDOR risk).
[HIGH] OAPI003 (API3:2023 · CWE-915) demo/vulnerable-api.yaml:24 — Mutating request schema on PATCH /users/{userId} omits additionalProperties: false (permits undocumented mass-assignment fields).
[MEDIUM] OAPI005 (API4:2023 · CWE-770) demo/vulnerable-api.yaml:27 — Free-text string request field "displayName" on PATCH /users/{userId} omits maxLength bound.
[HIGH] OAPI003 (API3:2023 · CWE-915) demo/vulnerable-api.yaml:29 — Mutating request body on PATCH /users/{userId} accepts writable privileged field "role" without readOnly: true (Mass Assignment).
[MEDIUM] OAPI005 (API4:2023 · CWE-770) demo/vulnerable-api.yaml:29 — Free-text string request field "role" on PATCH /users/{userId} omits maxLength bound.
[HIGH] OAPI007 (API7:2023 · CWE-918) demo/vulnerable-api.yaml:31 — URL request field "webhookUrl" on PATCH /users/{userId} lacks strict HTTPS pattern and maxLength constraints (SSRF risk).
[MEDIUM] OAPI005 (API4:2023 · CWE-770) demo/vulnerable-api.yaml:34 — Array request field "tags" on PATCH /users/{userId} omits maxItems bound.
[HIGH] OAPI006 (API5:2023 · CWE-862) demo/vulnerable-api.yaml:85 — Privileged admin/internal route GET /admin/metrics lacks an explicit elevated scope (e.g. admin:write) or x-required-role gate.

=== DEMO: Hardened OpenAPI 3.1 Spec ===
Files: 1 | Operations: 3 | Findings: 0 (CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0)
PASS — 0 OWASP API Top 10:2023 findings.
```

---

## Hardened Scanner Security Guarantees

- **Zero External Dependencies:** Pure Node.js 20+ ESM — no `node_modules/`, no supply-chain risk.
- **Prototype-Pollution & Cyclic `$ref` Safe:** Strips `__proto__`, `constructor`, and `prototype` keys across both YAML and JSON, guards recursive `$ref` graphs with cycle detection and max depth `40`.
- **Bounded Ingress:** Rejects symlinks via `lstatSync()`, enforces a `5 MB` per-file cap, strips UTF-8 BOMs, handles `{ toString: "boom" }` safely, and runs `100k`-character inputs in `< 2 ms`.

---

## GitHub Actions CI + Code Scanning (OASIS SARIF 2.1.0)

```yaml
name: OpenAPI Security Gate
on: [push, pull_request]

permissions: {}

jobs:
  openapi-audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4
        with:
          node-version: "20"
      - name: Run openapi-auth-auditor (SARIF 2.1.0)
        run: |
          node bin/openapi-auth-auditor.mjs --dir . --sarif > openapi-audit.sarif || true
      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: openapi-audit.sarif
      - name: Enforce Zero Findings Gate
        run: node bin/openapi-auth-auditor.mjs --dir .
```

---

## Sibling Free MIT Zero-Dependency Security CLIs

- **`nextjs-edge-guard` (Next.js 15/16 App Router, Middleware & CVE-2025-29927 Auditor):** https://github.com/NGrey9/nextjs-edge-guard
- **`pg-rls-guard` (PostgreSQL, Supabase & Prisma RLS Migration Auditor):** https://github.com/NGrey9/pg-rls-guard
- **`gha-ai-guard` (GitHub Actions & AI-Agent Workflow Auditor):** https://github.com/NGrey9/gha-ai-guard
- **`mcp-firewall-check` (MCP 2025-03-26 Tool Schemas & Transports):** https://github.com/NGrey9/mcp-firewall-check
- **`webhook-doctor` (HMAC/Ed25519 Webhook Verification & Replay Diagnostics):** https://github.com/NGrey9/webhook-doctor

---

## Need Production Zero-Dependency Security Kits or Agent Skills?

`openapi-auth-auditor` is 100% free and MIT-licensed for auditing OpenAPI and Swagger specifications. If you want drop-in, adversarial-tested Node.js 20+ security kits or offline `SKILL.md` agent skills:

- **Live Demos & Full Zero-Dependency Catalog:** https://ngrey9.github.io/nhannt-studio/#kits
- **Node.js 20 Security & Webhook Hardener Agent Skill (`$19` one-time, `12/12 PASS`):** https://buy.polar.sh/polar_cl_9TbaDDUEnKmcyPo0uA4CeBXohVeT9X7JMDyee21nswe
- **3-Skill Agent Bundle (`$49` one-time — `EU Compliance Mesh` + `MCP Firewall Auditor` + `Node Security Hardener`, `36/36 PASS`):** https://buy.polar.sh/polar_cl_Td1WtmKVToRjIFQQI0XTD8LRk4rgYmHoTFnj212hpuy
- **Webhook & SaaS Entitlement Engine v1 (`$79` one-time, `39/39` adversarial PASS):** https://buy.polar.sh/polar_cl_bMP4vRGXqSzNbqycK51WN9j3GtiO715zL8iKq3UzOlZ
- **Agent Security Starter v1 (`$79` one-time, `7/7 PASS`):** https://buy.polar.sh/polar_cl_EbGI4dkmi7rHnlKLu9zdJsfasz6bw6BmMTQ1r425PZe
- **MCP Server & Tool-Firewall Starter v1 (`$89` one-time):** https://buy.polar.sh/polar_cl_ELuVCv1z1YiBQTHTVqR0XXrlx3Qg4Tjbie9410XL2Eh
- **Complete 5-Kit Studio Bundle (`$229` one-time — all 5 zero-dependency Node.js 20+ production kits):** https://buy.polar.sh/polar_cl_XTUO5vLX8zNvI6GV689cEbZl8ZfvKdPWxYOHB2GVFe3
