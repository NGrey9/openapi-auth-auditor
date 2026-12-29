/**
 * Zero-Dependency Offline OpenAPI 3.0/3.1 & Swagger 2.0 Security Auditor (OAPI001-OAPI008)
 */

import fs from 'node:fs';
import path from 'node:path';
import { RULES } from './rules.mjs';
import { escapeJsonPointer, parseOpenApiSpec } from './yaml-lite.mjs';

export const MAX_FILE_BYTES = 5 * 1024 * 1024;
const SKIP_DIRS = new Set(['node_modules', '.git', '.next', 'dist', 'build', 'coverage']);
const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace']);
const MUTATING_METHODS = new Set(['post', 'put', 'patch', 'delete']);
const AUTH_EXEMPT_PATH_RE =
  /^\/(?:api\/v\d+\/)?(?:auth\/)?(?:login|signin|sign-in|signup|sign-up|register|oauth\/token|token|forgot-password|reset-password|healthz?)\/?$/i;

const OBJECT_ID_PARAM_RE =
  /\{([^}]*(?:id|uuid|slug|key|number|code|handle|account|user|order|invoice|org|tenant|project|doc|record)[^}]*)\}/i;

const OWNERSHIP_HINT_RE =
  /\b(?:owner|ownership|belongs?\s+to|tenant|self|scoped|rbac|abac|policy|caller|authorized|subject|sub\s+claim)\b/i;

const PRIVILEGED_FIELD_RE =
  /^(?:role|roles|isadmin|is_admin|admin|superuser|tier|plan|balance|credits|permissions|scopes|verified|emailverified|email_verified|accountstatus|account_status|subscriptionstatus|subscription_status|organizationid|organization_id|tenantid|tenant_id)$/i;

const SENSITIVE_RESPONSE_FIELD_RE =
  /^(?:password|passwordhash|password_hash|passwd|apisecret|api_secret|clientsecret|client_secret|privatekey|private_key|secretkey|secret_key|ssn|socialsecuritynumber|social_security_number|accesstoken|access_token|refreshtoken|refresh_token|sessiontoken|session_token|creditcard|credit_card|cardnumber|card_number|cvv|stacktrace|stack_trace|debugtrace|debug_trace)$/i;

const PAGINATION_PARAM_RE =
  /^(?:limit|pagesize|page_size|perpage|per_page|count|top|maxresults|max_results|take)$/i;

const ADMIN_PATH_RE =
  /^\/(?:api\/v\d+\/)?(?:admin|internal|debug|metrics|actuator|system|ops|backoffice|superuser)(?:\/|$)/i;

const ELEVATED_SCOPE_RE =
  /(?:admin|internal|ops|superuser|system|manage|staff|backoffice|elevated)/i;

const URL_INPUT_NAME_RE =
  /(?:webhook_?url|callback_?url|redirect_?uri|redirect_?url|return_?url|target_?url|avatar_?url|import_?url|fetch_?url|endpoint_?url|notify_?url)/i;

const LOCALHOST_RE = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i;

function isPlainObject(val) {
  return Boolean(val) && typeof val === 'object' && !Array.isArray(val);
}

function safeString(val) {
  return typeof val === 'string' ? val : '';
}

function resolveRef(doc, refStr, visited = new Set()) {
  if (typeof refStr !== 'string' || !refStr.startsWith('#/')) return null;
  if (visited.has(refStr)) return null;
  visited.add(refStr);
  const parts = refStr
    .slice(2)
    .split('/')
    .map((p) => p.replace(/~1/g, '/').replace(/~0/g, '~'));
  let cur = doc;
  for (const part of parts) {
    if (!cur || typeof cur !== 'object') return null;
    if (part === '__proto__' || part === 'constructor' || part === 'prototype') return null;
    cur = cur[part];
  }
  if (isPlainObject(cur) && typeof cur.$ref === 'string') {
    return resolveRef(doc, cur.$ref, visited);
  }
  return cur || null;
}

function deref(doc, node, visited = new Set()) {
  if (!isPlainObject(node)) return node;
  if (typeof node.$ref === 'string') {
    const target = resolveRef(doc, node.$ref, new Set(visited));
    return target || node;
  }
  return node;
}

function getLine(lineMap, ...pointers) {
  for (const ptr of pointers) {
    if (ptr && typeof lineMap[ptr] === 'number' && lineMap[ptr] > 0) {
      return lineMap[ptr];
    }
  }
  return 1;
}

function makeFinding(ruleId, { file, line, message, endpoint = '', pointer = '', fix = '' }) {
  const meta = RULES[ruleId];
  return {
    ruleId: meta.id,
    rule: meta.name,
    severity: meta.severity,
    owasp: meta.owasp,
    cwe: meta.cwe,
    file,
    line: Number.isInteger(line) && line > 0 ? line : 1,
    endpoint,
    pointer,
    message,
    fix: fix || meta.helpText,
  };
}

function getEffectiveSecurity(doc, op) {
  if (Object.prototype.hasOwnProperty.call(op, 'security') || op.security !== undefined) {
    return Array.isArray(op.security) ? op.security : [];
  }
  return Array.isArray(doc.security) ? doc.security : [];
}

function hasEffectiveAuth(secArray) {
  if (!Array.isArray(secArray) || secArray.length === 0) return false;
  return secArray.some((reqObj) => isPlainObject(reqObj) && Object.keys(reqObj).length > 0);
}

function collectSecurityScopes(secArray) {
  const scopes = [];
  if (!Array.isArray(secArray)) return scopes;
  for (const reqObj of secArray) {
    if (!isPlainObject(reqObj)) continue;
    for (const k of Object.keys(reqObj)) {
      const val = reqObj[k];
      if (Array.isArray(val)) {
        for (const sc of val) {
          if (typeof sc === 'string' && sc.trim()) scopes.push(sc.trim());
        }
      }
    }
  }
  return scopes;
}

function collectAllParams(doc, pathItem, op) {
  const merged = [];
  const rawList = [
    ...(Array.isArray(pathItem?.parameters) ? pathItem.parameters : []),
    ...(Array.isArray(op?.parameters) ? op.parameters : []),
  ];
  for (const p of rawList) {
    const resolved = deref(doc, p);
    if (isPlainObject(resolved)) merged.push(resolved);
  }
  return merged;
}

function extractRequestSchemas(doc, op, params) {
  const results = [];
  if (isPlainObject(op.requestBody)) {
    const body = deref(doc, op.requestBody);
    const content = isPlainObject(body?.content) ? body.content : null;
    if (content) {
      for (const mediaType of Object.keys(content)) {
        const media = content[mediaType];
        if (isPlainObject(media?.schema)) {
          const refPtr = typeof media.schema.$ref === 'string' ? media.schema.$ref.slice(1) : '';
          results.push({ schema: deref(doc, media.schema), refPtr });
        }
      }
    }
  }
  for (const p of params) {
    if (p.in === 'body' && isPlainObject(p.schema)) {
      const refPtr = typeof p.schema.$ref === 'string' ? p.schema.$ref.slice(1) : '';
      results.push({ schema: deref(doc, p.schema), refPtr });
    }
  }
  return results;
}

function extractResponseSchemas(doc, op) {
  const results = [];
  if (!isPlainObject(op.responses)) return results;
  for (const statusCode of Object.keys(op.responses)) {
    const resp = deref(doc, op.responses[statusCode]);
    if (!isPlainObject(resp)) continue;
    if (isPlainObject(resp.content)) {
      for (const mediaType of Object.keys(resp.content)) {
        const media = resp.content[mediaType];
        if (isPlainObject(media?.schema)) {
          const refPtr = typeof media.schema.$ref === 'string' ? media.schema.$ref.slice(1) : '';
          results.push({ statusCode, schema: deref(doc, media.schema), refPtr });
        }
      }
    }
    if (isPlainObject(resp.schema)) {
      const refPtr = typeof resp.schema.$ref === 'string' ? resp.schema.$ref.slice(1) : '';
      results.push({ statusCode, schema: deref(doc, resp.schema), refPtr });
    }
  }
  return results;
}

function isSpecDocument(doc) {
  if (!isPlainObject(doc)) return false;
  return typeof doc.openapi === 'string' || typeof doc.swagger === 'string';
}

export function auditOpenApiContent(source, { filePath = 'openapi.yaml' } = {}) {
  if (typeof source !== 'string') {
    throw new Error('OpenAPI specification source must be a string');
  }
  if (Buffer.byteLength(source, 'utf8') > MAX_FILE_BYTES) {
    throw new Error(`Specification exceeds ${MAX_FILE_BYTES} byte safety cap`);
  }

  const { doc, lineMap, format } = parseOpenApiSpec(source);
  if (!isSpecDocument(doc)) {
    throw new Error('Document is not a valid OpenAPI 3.x or Swagger 2.0 specification (missing openapi/swagger root field)');
  }

  const findings = [];
  const dedup = new Set();
  const push = (ruleId, info) => {
    const key = `${ruleId}|${info.endpoint || ''}|${info.pointer || ''}|${info.message}`;
    if (dedup.has(key)) return;
    dedup.add(key);
    findings.push(makeFinding(ruleId, { file: filePath, ...info }));
  };

  // OAPI008: Servers / Schemes (Cleartext HTTP) & Security Schemes (in: query, basic, implicit)
  if (Array.isArray(doc.servers)) {
    doc.servers.forEach((srv, idx) => {
      const url = safeString(srv?.url).trim();
      if (url.toLowerCase().startsWith('http://') && !LOCALHOST_RE.test(url)) {
        const ptr = `/servers/${idx}/url`;
        push('OAPI008', {
          line: getLine(lineMap, ptr, `/servers/${idx}`, '/servers'),
          endpoint: url,
          pointer: ptr,
          message: `Server URL "${url}" uses cleartext http:// for a non-localhost host.`,
        });
      }
    });
  }

  if (Array.isArray(doc.schemes) && doc.schemes.includes('http')) {
    const host = safeString(doc.host).trim().toLowerCase();
    const isLocal = host.startsWith('localhost') || host.startsWith('127.0.0.1');
    if (!isLocal) {
      push('OAPI008', {
        line: getLine(lineMap, '/schemes'),
        endpoint: host || 'swagger:schemes',
        pointer: '/schemes',
        message: 'Swagger 2.0 spec permits cleartext "http" transport in schemes[].',
      });
    }
  }

  const secSchemes = isPlainObject(doc.components?.securitySchemes)
    ? doc.components.securitySchemes
    : isPlainObject(doc.securityDefinitions)
      ? doc.securityDefinitions
      : null;

  const secBasePtr = isPlainObject(doc.components?.securitySchemes)
    ? '/components/securitySchemes'
    : '/securityDefinitions';

  if (secSchemes) {
    for (const schemeName of Object.keys(secSchemes)) {
      const s = deref(doc, secSchemes[schemeName]);
      if (!isPlainObject(s)) continue;
      const ptr = `${secBasePtr}/${escapeJsonPointer(schemeName)}`;
      const type = safeString(s.type).toLowerCase();
      const loc = safeString(s.in).toLowerCase();
      const httpScheme = safeString(s.scheme).toLowerCase();

      if (type === 'apikey' && loc === 'query') {
        push('OAPI008', {
          line: getLine(lineMap, `${ptr}/in`, ptr),
          endpoint: `securityScheme:${schemeName}`,
          pointer: `${ptr}/in`,
          message: `API key security scheme "${schemeName}" passes credentials in query string (in: query), leaking keys into logs and Referer headers.`,
        });
      }
      if ((type === 'http' && httpScheme === 'basic') || type === 'basic') {
        push('OAPI008', {
          line: getLine(lineMap, `${ptr}/scheme`, ptr),
          endpoint: `securityScheme:${schemeName}`,
          pointer: ptr,
          message: `Security scheme "${schemeName}" uses legacy HTTP Basic authentication instead of scoped bearer/OAuth2 tokens.`,
        });
      }
      if (type === 'oauth2') {
        const hasImplicit =
          (isPlainObject(s.flows) && isPlainObject(s.flows.implicit)) ||
          safeString(s.flow).toLowerCase() === 'implicit';
        if (hasImplicit) {
          push('OAPI008', {
            line: getLine(lineMap, `${ptr}/flows/implicit`, `${ptr}/flow`, ptr),
            endpoint: `securityScheme:${schemeName}`,
            pointer: ptr,
            message: `OAuth2 security scheme "${schemeName}" enables deprecated implicit flow (exposes tokens in URL fragments).`,
          });
        }
      }
    }
  }

  // Inspect all paths and HTTP operations
  const pathsObj = isPlainObject(doc.paths) ? doc.paths : makeNullEmpty();
  let operationsScanned = 0;

  for (const routePath of Object.keys(pathsObj)) {
    const pathItem = deref(doc, pathsObj[routePath]);
    if (!isPlainObject(pathItem)) continue;
    const pathPtr = `/paths/${escapeJsonPointer(routePath)}`;

    for (const methodKey of Object.keys(pathItem)) {
      const method = methodKey.toLowerCase();
      if (!HTTP_METHODS.has(method)) continue;
      const op = pathItem[methodKey];
      if (!isPlainObject(op)) continue;

      operationsScanned += 1;
      const opPtr = `${pathPtr}/${method}`;
      const opLine = getLine(lineMap, opPtr, pathPtr);
      const endpoint = `${method.toUpperCase()} ${routePath}`;
      const effSec = getEffectiveSecurity(doc, op);
      const hasAuth = hasEffectiveAuth(effSec);
      const scopes = collectSecurityScopes(effSec);
      const params = collectAllParams(doc, pathItem, op);
      const docNotes = `${safeString(op.summary)} ${safeString(op.description)} ${safeString(op['x-ownership'])} ${safeString(op['x-authz'])} ${safeString(op['x-required-role'])}`;

      // OAPI001: Unauthenticated mutating endpoint
      if (MUTATING_METHODS.has(method) && !hasAuth && !AUTH_EXEMPT_PATH_RE.test(routePath)) {
        push('OAPI001', {
          line: getLine(lineMap, `${opPtr}/security`, opPtr, pathPtr),
          endpoint,
          pointer: opPtr,
          message: `Mutating endpoint ${endpoint} has no effective authentication (missing security requirement or explicit security: []).`,
        });
      }

      // OAPI006: Admin / internal path lacking elevated role/scope
      if (ADMIN_PATH_RE.test(routePath)) {
        const hasElevatedScope = scopes.some((sc) => ELEVATED_SCOPE_RE.test(sc));
        const hasRoleHint =
          Boolean(safeString(op['x-required-role']).trim()) ||
          op['x-admin-only'] === true ||
          ELEVATED_SCOPE_RE.test(safeString(op['x-authz']));
        if (!hasAuth || (!hasElevatedScope && !hasRoleHint)) {
          push('OAPI006', {
            line: opLine,
            endpoint,
            pointer: opPtr,
            message: `Privileged admin/internal route ${endpoint} lacks an explicit elevated scope (e.g. admin:write) or x-required-role gate.`,
          });
        }
      }

      // OAPI002: Potential BOLA / IDOR on object-ID path parameter
      const idMatch = OBJECT_ID_PARAM_RE.exec(routePath);
      if (idMatch && !ADMIN_PATH_RE.test(routePath)) {
        const isSensitive = MUTATING_METHODS.has(method) || method === 'get';
        const hasOwnershipDoc = OWNERSHIP_HINT_RE.test(docNotes);
        const hasScopedAuth = scopes.length > 0;
        if (isSensitive && (!hasAuth || (!hasScopedAuth && !hasOwnershipDoc))) {
          push('OAPI002', {
            line: opLine,
            endpoint,
            pointer: opPtr,
            message: `Object-ID route ${endpoint} (param {${idMatch[1]}}) lacks scoped authorization or explicit ownership policy documentation (BOLA/IDOR risk).`,
          });
        }
      }

      // OAPI005 & OAPI007 on query/header/path parameters
      for (const p of params) {
        const pName = safeString(p.name);
        const pIn = safeString(p.in).toLowerCase();
        const pSchema = isPlainObject(p.schema) ? deref(doc, p.schema) : p;
        const pType = safeString(pSchema?.type).toLowerCase();

        if (pIn === 'query' && PAGINATION_PARAM_RE.test(pName)) {
          const maxVal = typeof pSchema?.maximum === 'number' ? pSchema.maximum : null;
          if (maxVal === null || maxVal > 1000) {
            push('OAPI005', {
              line: getLine(lineMap, `${opPtr}/parameters`, opPtr, pathPtr),
              endpoint,
              pointer: `${opPtr}/parameters/${pName}`,
              message: `Pagination parameter "${pName}" on ${endpoint} has no safe upper bound (missing maximum <= 1000).`,
            });
          }
        }

        if (
          (pIn === 'query' || pIn === 'header') &&
          (URL_INPUT_NAME_RE.test(pName) || safeString(pSchema?.format).toLowerCase() === 'uri')
        ) {
          const hasPattern = typeof pSchema?.pattern === 'string' && pSchema.pattern.trim().length > 0;
          const hasMaxLen = typeof pSchema?.maxLength === 'number' && pSchema.maxLength > 0;
          if (!hasPattern || !hasMaxLen) {
            push('OAPI007', {
              line: getLine(lineMap, `${opPtr}/parameters`, opPtr, pathPtr),
              endpoint,
              pointer: `${opPtr}/parameters/${pName}`,
              message: `URL parameter "${pName}" on ${endpoint} lacks strict HTTPS pattern and maxLength constraints (SSRF/open-redirect risk).`,
            });
          }
        }

        if (pIn === 'query' && pType === 'array' && typeof pSchema?.maxItems !== 'number') {
          push('OAPI005', {
            line: getLine(lineMap, `${opPtr}/parameters`, opPtr, pathPtr),
            endpoint,
            pointer: `${opPtr}/parameters/${pName}`,
            message: `Array query parameter "${pName}" on ${endpoint} omits maxItems bound.`,
          });
        }
      }

      // Inspect Request Body Schemas -> OAPI003 (Mass Assignment), OAPI005 (Unbounded), OAPI007 (SSRF URL)
      const reqSchemas = extractRequestSchemas(doc, op, params);
      for (const { schema, refPtr } of reqSchemas) {
        inspectRequestSchema(doc, schema, {
          endpoint,
          opPtr,
          schemaPtr: refPtr || `${opPtr}/requestBody`,
          isMutating: MUTATING_METHODS.has(method),
          lineMap,
          push,
          visited: new Set(),
        });
      }

      // Inspect Response Schemas -> OAPI004 (Sensitive Data Exposure)
      const respSchemas = extractResponseSchemas(doc, op);
      for (const { statusCode, schema, refPtr } of respSchemas) {
        inspectResponseSchema(doc, schema, {
          endpoint,
          statusCode,
          opPtr,
          schemaPtr: refPtr || `${opPtr}/responses/${statusCode}`,
          lineMap,
          push,
          visited: new Set(),
        });
      }
    }
  }

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    if (Object.prototype.hasOwnProperty.call(counts, f.severity)) {
      counts[f.severity] += 1;
    }
  }

  return {
    tool: 'openapi-auth-auditor',
    version: '1.0.0',
    format,
    specVersion: safeString(doc.openapi) || safeString(doc.swagger),
    filesScanned: 1,
    operationsScanned,
    passed: findings.length === 0,
    counts,
    findings,
  };
}

function makeNullEmpty() {
  return Object.create(null);
}

function inspectRequestSchema(doc, rawSchema, ctx, depth = 0) {
  if (depth > 12 || !isPlainObject(rawSchema)) return;
  const schema = deref(doc, rawSchema);
  if (!isPlainObject(schema) || ctx.visited.has(schema)) return;
  ctx.visited.add(schema);

  // Handle allOf / oneOf / anyOf composition
  for (const comb of ['allOf', 'oneOf', 'anyOf']) {
    if (Array.isArray(schema[comb])) {
      for (const sub of schema[comb]) {
        inspectRequestSchema(doc, sub, ctx, depth + 1);
      }
    }
  }

  const props = isPlainObject(schema.properties) ? schema.properties : null;
  if (ctx.isMutating && props) {
    if (schema.additionalProperties !== false) {
      ctx.push('OAPI003', {
        line: getLine(ctx.lineMap, ctx.schemaPtr, ctx.opPtr),
        endpoint: ctx.endpoint,
        pointer: ctx.schemaPtr,
        message: `Mutating request schema on ${ctx.endpoint} omits additionalProperties: false (permits undocumented mass-assignment fields).`,
      });
    }
  }

  if (props) {
    for (const propName of Object.keys(props)) {
      const propSchema = deref(doc, props[propName]);
      if (!isPlainObject(propSchema)) continue;
      const propPtr = `${ctx.schemaPtr}/properties/${escapeJsonPointer(propName)}`;
      const line = getLine(ctx.lineMap, propPtr, ctx.schemaPtr, ctx.opPtr);

      if (ctx.isMutating && PRIVILEGED_FIELD_RE.test(propName) && propSchema.readOnly !== true) {
        ctx.push('OAPI003', {
          line,
          endpoint: ctx.endpoint,
          pointer: propPtr,
          message: `Mutating request body on ${ctx.endpoint} accepts writable privileged field "${propName}" without readOnly: true (Mass Assignment).`,
        });
      }

      const pType = safeString(propSchema.type).toLowerCase();
      const pFmt = safeString(propSchema.format).toLowerCase();

      if (URL_INPUT_NAME_RE.test(propName) || pFmt === 'uri' || pFmt === 'url') {
        const hasPattern = typeof propSchema.pattern === 'string' && propSchema.pattern.trim().length > 0;
        const hasMaxLen = typeof propSchema.maxLength === 'number' && propSchema.maxLength > 0;
        if (!hasPattern || !hasMaxLen) {
          ctx.push('OAPI007', {
            line,
            endpoint: ctx.endpoint,
            pointer: propPtr,
            message: `URL request field "${propName}" on ${ctx.endpoint} lacks strict HTTPS pattern and maxLength constraints (SSRF risk).`,
          });
        }
      } else if (pType === 'string') {
        const boundedFmt =
          pFmt === 'uuid' || pFmt === 'date' || pFmt === 'date-time' || pFmt === 'email' || pFmt === 'ipv4';
        const isEnum = Array.isArray(propSchema.enum) || propSchema.const !== undefined;
        if (!boundedFmt && !isEnum && typeof propSchema.maxLength !== 'number') {
          ctx.push('OAPI005', {
            line,
            endpoint: ctx.endpoint,
            pointer: propPtr,
            message: `Free-text string request field "${propName}" on ${ctx.endpoint} omits maxLength bound.`,
          });
        }
      } else if (pType === 'array') {
        if (typeof propSchema.maxItems !== 'number') {
          ctx.push('OAPI005', {
            line,
            endpoint: ctx.endpoint,
            pointer: propPtr,
            message: `Array request field "${propName}" on ${ctx.endpoint} omits maxItems bound.`,
          });
        }
        if (isPlainObject(propSchema.items)) {
          inspectRequestSchema(doc, propSchema.items, { ...ctx, schemaPtr: `${propPtr}/items` }, depth + 1);
        }
      } else if (pType === 'object' || isPlainObject(propSchema.properties)) {
        inspectRequestSchema(doc, propSchema, { ...ctx, schemaPtr: propPtr }, depth + 1);
      }
    }
  }
}

function inspectResponseSchema(doc, rawSchema, ctx, depth = 0) {
  if (depth > 12 || !isPlainObject(rawSchema)) return;
  const schema = deref(doc, rawSchema);
  if (!isPlainObject(schema) || ctx.visited.has(schema)) return;
  ctx.visited.add(schema);

  for (const comb of ['allOf', 'oneOf', 'anyOf']) {
    if (Array.isArray(schema[comb])) {
      for (const sub of schema[comb]) {
        inspectResponseSchema(doc, sub, ctx, depth + 1);
      }
    }
  }

  if (isPlainObject(schema.items)) {
    inspectResponseSchema(doc, schema.items, { ...ctx, schemaPtr: `${ctx.schemaPtr}/items` }, depth + 1);
  }

  const props = isPlainObject(schema.properties) ? schema.properties : null;
  if (!props) return;

  for (const propName of Object.keys(props)) {
    const propSchema = deref(doc, props[propName]);
    if (!isPlainObject(propSchema)) continue;
    const propPtr = `${ctx.schemaPtr}/properties/${escapeJsonPointer(propName)}`;
    const line = getLine(ctx.lineMap, propPtr, ctx.schemaPtr, ctx.opPtr);

    if (SENSITIVE_RESPONSE_FIELD_RE.test(propName) && propSchema.writeOnly !== true) {
      ctx.push('OAPI004', {
        line,
        endpoint: ctx.endpoint,
        pointer: propPtr,
        message: `Response ${ctx.statusCode} on ${ctx.endpoint} exposes sensitive field "${propName}" without writeOnly: true.`,
      });
    }

    if (isPlainObject(propSchema.properties) || isPlainObject(propSchema.items)) {
      inspectResponseSchema(doc, propSchema, { ...ctx, schemaPtr: propPtr }, depth + 1);
    }
  }
}

export function auditFile(filePath) {
  if (typeof filePath !== 'string' || !filePath.trim()) {
    throw new Error('File path must be a non-empty string');
  }
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink()) {
    throw new Error(`Refusing to follow symlink: ${filePath}`);
  }
  if (!st.isFile()) {
    throw new Error(`Not a regular file: ${filePath}`);
  }
  if (st.size > MAX_FILE_BYTES) {
    throw new Error(`File exceeds ${MAX_FILE_BYTES} byte safety cap: ${filePath}`);
  }
  const raw = fs.readFileSync(filePath, 'utf8');
  return auditOpenApiContent(raw, { filePath });
}

function looksLikeOpenApiFile(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext !== '.json' && ext !== '.yaml' && ext !== '.yml') return false;
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_FILE_BYTES || st.size === 0) return false;
  const head = fs.readFileSync(filePath, 'utf8').slice(0, 1024);
  return /(?:^|[\s{,"'])(?:openapi|swagger)["']?\s*:/i.test(head);
}

export function auditDirectory(dirPath) {
  if (typeof dirPath !== 'string' || !dirPath.trim()) {
    throw new Error('Directory path must be a non-empty string');
  }
  const rootStat = fs.lstatSync(dirPath);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error(`Not a regular directory: ${dirPath}`);
  }

  const candidateFiles = [];
  function walk(cur) {
    for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
      if (SKIP_DIRS.has(ent.name)) continue;
      const full = path.join(cur, ent.name);
      const st = fs.lstatSync(full);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        walk(full);
      } else if (st.isFile() && looksLikeOpenApiFile(full)) {
        candidateFiles.push(full);
      }
    }
  }
  walk(dirPath);
  candidateFiles.sort();

  const allFindings = [];
  let totalOps = 0;
  for (const f of candidateFiles) {
    const rel = path.relative(dirPath, f).replace(/\\/g, '/');
    const raw = fs.readFileSync(f, 'utf8');
    const rep = auditOpenApiContent(raw, { filePath: rel });
    totalOps += rep.operationsScanned;
    allFindings.push(...rep.findings);
  }

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of allFindings) {
    if (Object.prototype.hasOwnProperty.call(counts, f.severity)) {
      counts[f.severity] += 1;
    }
  }

  return {
    tool: 'openapi-auth-auditor',
    version: '1.0.0',
    filesScanned: candidateFiles.length,
    operationsScanned: totalOps,
    passed: allFindings.length === 0,
    counts,
    findings: allFindings,
  };
}
