/**
 * OWASP API Security Top 10:2023 Rule Metadata (OAPI001-OAPI008)
 */

export const RULES = Object.freeze({
  OAPI001: Object.freeze({
    id: 'OAPI001',
    name: 'UnauthenticatedMutatingEndpoint',
    severity: 'CRITICAL',
    sarifLevel: 'error',
    owasp: 'API2:2023',
    cwe: 'CWE-306',
    shortDescription: 'Mutating endpoint lacks authentication requirement',
    helpText:
      'Declare a non-empty global or operation-level security scheme (e.g. bearerAuth or oauth2) on every state-changing POST/PUT/PATCH/DELETE endpoint and remove explicit security: [] overrides.',
  }),
  OAPI002: Object.freeze({
    id: 'OAPI002',
    name: 'PotentialBolaIdorObjectId',
    severity: 'HIGH',
    sarifLevel: 'error',
    owasp: 'API1:2023',
    cwe: 'CWE-639',
    shortDescription: 'Object-ID path parameter lacks auth scopes or ownership policy',
    helpText:
      'Require explicit scoped authorization (e.g. orders:read / orders:write) and document or annotate object-level ownership enforcement (x-ownership / description) on every {id} resource route.',
  }),
  OAPI003: Object.freeze({
    id: 'OAPI003',
    name: 'MassAssignmentRequestSchema',
    severity: 'HIGH',
    sarifLevel: 'error',
    owasp: 'API3:2023',
    cwe: 'CWE-915',
    shortDescription: 'Request schema permits mass assignment or writable privileged fields',
    helpText:
      'Set additionalProperties: false on every mutating request body object schema and mark privileged properties (role, isAdmin, tier, balance, permissions) readOnly: true or exclude them from input DTOs.',
  }),
  OAPI004: Object.freeze({
    id: 'OAPI004',
    name: 'SensitiveResponseFieldExposure',
    severity: 'HIGH',
    sarifLevel: 'error',
    owasp: 'API3:2023',
    cwe: 'CWE-200',
    shortDescription: 'Response schema exposes credentials, PII, or internal stack traces',
    helpText:
      'Remove password hashes, API secrets, private keys, SSNs, raw tokens, and stackTrace fields from response DTO schemas (or mark write-only fields writeOnly: true).',
  }),
  OAPI005: Object.freeze({
    id: 'OAPI005',
    name: 'UnboundedInputResourceConsumption',
    severity: 'MEDIUM',
    sarifLevel: 'warning',
    owasp: 'API4:2023',
    cwe: 'CWE-770',
    shortDescription: 'Unbounded pagination limit, array, or free-text string input',
    helpText:
      'Enforce explicit upper bounds: maximum <= 1000 on pagination parameters, maxItems on request arrays, and maxLength on free-text request strings.',
  }),
  OAPI006: Object.freeze({
    id: 'OAPI006',
    name: 'ExposedAdminOrInternalRoute',
    severity: 'HIGH',
    sarifLevel: 'error',
    owasp: 'API5:2023',
    cwe: 'CWE-862',
    shortDescription: 'Admin or internal endpoint lacks explicit elevated role/scope gate',
    helpText:
      'Remove internal/debug/metrics routes from public OpenAPI specs or require explicit elevated OAuth2/RBAC scopes (e.g. admin:write) or x-required-role metadata.',
  }),
  OAPI007: Object.freeze({
    id: 'OAPI007',
    name: 'UnconstrainedSsrfUrlParameter',
    severity: 'HIGH',
    sarifLevel: 'error',
    owasp: 'API7:2023',
    cwe: 'CWE-918',
    shortDescription: 'Webhook, callback, or redirect URL input lacks pattern and length bounds',
    helpText:
      'Constrain every webhookUrl, callbackUrl, redirectUri, or targetUrl schema with a strict HTTPS allowlist pattern (e.g. ^https://...) and maxLength <= 2048, plus server-side SSRF/redirect guards.',
  }),
  OAPI008: Object.freeze({
    id: 'OAPI008',
    name: 'InsecureTransportOrWeakAuthScheme',
    severity: 'CRITICAL',
    sarifLevel: 'error',
    owasp: 'API8:2023',
    cwe: 'CWE-319',
    shortDescription: 'Cleartext HTTP server URL or weak authentication scheme',
    helpText:
      'Use https:// for all non-localhost servers, pass API keys via Authorization or custom headers (never in: query), replace HTTP basic auth, and migrate OAuth2 implicit flow to authorizationCode with PKCE.',
  }),
});
