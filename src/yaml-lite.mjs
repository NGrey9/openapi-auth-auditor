/**
 * Zero-Dependency, Linear-Time, Prototype-Safe JSON & YAML OpenAPI Parser
 * Tracks exact source line numbers for JSON Pointer paths to power OASIS SARIF 2.1.0.
 */

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_DEPTH = 40;

export function escapeJsonPointer(segment) {
  return String(segment).replace(/~/g, '~0').replace(/\//g, '~1');
}

function makeNullObj() {
  return Object.create(null);
}

function stripInlineComment(raw) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && raw[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || raw[i - 1] === ' ' || raw[i - 1] === '\t') {
        return raw.slice(0, i).trimEnd();
      }
    }
  }
  return raw.trimEnd();
}

function splitTopLevel(str, delim = ',') {
  const parts = [];
  let start = 0;
  let depthBracket = 0;
  let depthBrace = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && str[i - 1] !== '\\') inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === '[') depthBracket += 1;
      else if (ch === ']') depthBracket -= 1;
      else if (ch === '{') depthBrace += 1;
      else if (ch === '}') depthBrace -= 1;
      else if (ch === delim && depthBracket === 0 && depthBrace === 0) {
        parts.push(str.slice(start, i));
        start = i + 1;
      }
    }
  }
  parts.push(str.slice(start));
  return parts;
}

function findUnquotedColon(str) {
  let inSingle = false;
  let inDouble = false;
  let depthBracket = 0;
  let depthBrace = 0;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle && str[i - 1] !== '\\') inDouble = !inDouble;
    else if (!inSingle && !inDouble) {
      if (ch === '[') depthBracket += 1;
      else if (ch === ']') depthBracket -= 1;
      else if (ch === '{') depthBrace += 1;
      else if (ch === '}') depthBrace -= 1;
      else if (ch === ':' && depthBracket === 0 && depthBrace === 0) {
        const next = str[i + 1];
        if (next === undefined || next === ' ' || next === '\t') {
          return i;
        }
      }
    }
  }
  return -1;
}

function unquoteKey(raw) {
  const s = raw.trim();
  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    try {
      return JSON.parse(s);
    } catch {
      return s.slice(1, -1);
    }
  }
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  return s;
}

function parseScalarOrFlow(raw, depth = 0) {
  if (depth > MAX_DEPTH) throw new Error('Maximum YAML nesting depth exceeded');
  const s = raw.trim();
  if (s === '' || s === 'null' || s === '~') return null;
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (s === '[]') return [];
  if (s === '{}') return makeNullObj();

  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevel(inner, ',').map((part) => parseScalarOrFlow(part, depth + 1));
  }

  if (s.startsWith('{') && s.endsWith('}')) {
    const inner = s.slice(1, -1).trim();
    const obj = makeNullObj();
    if (!inner) return obj;
    for (const part of splitTopLevel(inner, ',')) {
      const idx = findUnquotedColon(part);
      if (idx === -1) continue;
      const k = unquoteKey(part.slice(0, idx));
      if (!k || FORBIDDEN_KEYS.has(k)) continue;
      obj[k] = parseScalarOrFlow(part.slice(idx + 1), depth + 1);
    }
    return obj;
  }

  if (s.length >= 2 && s.startsWith('"') && s.endsWith('"')) {
    try {
      return JSON.parse(s);
    } catch {
      return s.slice(1, -1);
    }
  }
  if (s.length >= 2 && s.startsWith("'") && s.endsWith("'")) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?$/.test(s)) {
    const num = Number(s);
    if (Number.isFinite(num)) return num;
  }
  return s;
}

function sanitizeJsonValue(val, depth = 0) {
  if (depth > MAX_DEPTH) throw new Error('Maximum JSON nesting depth exceeded');
  if (val === null || typeof val !== 'object') return val;
  if (Array.isArray(val)) return val.map((item) => sanitizeJsonValue(item, depth + 1));
  const out = makeNullObj();
  for (const k of Object.keys(val)) {
    if (FORBIDDEN_KEYS.has(k)) continue;
    out[k] = sanitizeJsonValue(val[k], depth + 1);
  }
  return out;
}

function buildJsonLineMap(text) {
  const lineMap = makeNullObj();
  const lines = text.split('\n');
  const stack = [];
  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const trimmed = lines[i].trim();
    const keyMatch = /^"((?:[^"\\]|\\.)*)"\s*:/.exec(trimmed);
    if (keyMatch) {
      let key;
      try {
        key = JSON.parse(`"${keyMatch[1]}"`);
      } catch {
        key = keyMatch[1];
      }
      const indent = lines[i].search(/\S/);
      while (stack.length > 0 && stack[stack.length - 1].indent >= indent) {
        stack.pop();
      }
      stack.push({ indent, key });
      const ptr = `/${stack.map((s) => escapeJsonPointer(s.key)).join('/')}`;
      if (lineMap[ptr] === undefined) lineMap[ptr] = lineNo;
    }
  }
  return lineMap;
}

function parseYamlLines(text) {
  const rawLines = text.split('\n');
  const tokens = [];
  for (let i = 0; i < rawLines.length; i += 1) {
    const stripped = stripInlineComment(rawLines[i]);
    if (!stripped.trim()) continue;
    if (stripped.trim() === '---' || stripped.trim() === '...') continue;
    const indent = stripped.search(/\S/);
    tokens.push({ line: i + 1, indent, content: stripped.slice(indent) });
  }

  const lineMap = makeNullObj();
  let pos = 0;

  function parseBlock(minIndent, ptrPrefix, depth) {
    if (depth > MAX_DEPTH) throw new Error('Maximum YAML nesting depth exceeded');
    if (pos >= tokens.length) return makeNullObj();
    const first = tokens[pos];
    if (first.indent < minIndent) return null;
    if (first.content === '-' || first.content.startsWith('- ')) {
      return parseSequence(first.indent, ptrPrefix, depth);
    }
    return parseMapping(first.indent, ptrPrefix, depth);
  }

  function parseMultilineScalar(parentIndent, style) {
    const collected = [];
    const blockStartLine = tokens[pos - 1].line;
    let rawIdx = blockStartLine; // 0-based index of next line in rawLines
    while (rawIdx < rawLines.length) {
      const rawLine = rawLines[rawIdx];
      if (!rawLine.trim()) {
        collected.push('');
        rawIdx += 1;
        continue;
      }
      const ind = rawLine.search(/\S/);
      if (ind <= parentIndent) break;
      collected.push(rawLine.slice(ind));
      rawIdx += 1;
    }
    while (pos < tokens.length && tokens[pos].line <= rawIdx) {
      pos += 1;
    }
    return style.startsWith('>') ? collected.join(' ').trim() : collected.join('\n').trim();
  }

  function parseSequence(seqIndent, ptrPrefix, depth) {
    const arr = [];
    while (pos < tokens.length) {
      const tok = tokens[pos];
      if (tok.indent < seqIndent) break;
      if (tok.indent !== seqIndent) break;
      if (!(tok.content === '-' || tok.content.startsWith('- '))) break;

      const idx = arr.length;
      const itemPtr = `${ptrPrefix}/${idx}`;
      if (lineMap[itemPtr] === undefined) lineMap[itemPtr] = tok.line;

      const rest = tok.content.length > 1 ? tok.content.slice(2).trim() : '';
      pos += 1;

      if (!rest) {
        if (pos < tokens.length && tokens[pos].indent > seqIndent) {
          arr.push(parseBlock(tokens[pos].indent, itemPtr, depth + 1));
        } else {
          arr.push(null);
        }
        continue;
      }

      const colonIdx = findUnquotedColon(rest);
      if (colonIdx !== -1 && !rest.startsWith('{') && !rest.startsWith('[')) {
        const obj = makeNullObj();
        const k = unquoteKey(rest.slice(0, colonIdx));
        const valStr = rest.slice(colonIdx + 1).trim();
        const subIndent = seqIndent + 2;
        if (k && !FORBIDDEN_KEYS.has(k)) {
          const keyPtr = `${itemPtr}/${escapeJsonPointer(k)}`;
          if (lineMap[keyPtr] === undefined) lineMap[keyPtr] = tok.line;
          if (valStr === '|' || valStr === '|-' || valStr === '>' || valStr === '>-') {
            obj[k] = parseMultilineScalar(subIndent, valStr);
          } else if (valStr === '') {
            if (pos < tokens.length && tokens[pos].indent > subIndent) {
              obj[k] = parseBlock(tokens[pos].indent, keyPtr, depth + 1);
            } else if (pos < tokens.length && tokens[pos].indent === subIndent && (tokens[pos].content === '-' || tokens[pos].content.startsWith('- '))) {
              obj[k] = parseSequence(subIndent, keyPtr, depth + 1);
            } else {
              obj[k] = makeNullObj();
            }
          } else {
            obj[k] = parseScalarOrFlow(valStr, depth + 1);
          }
        }
        while (pos < tokens.length && tokens[pos].indent >= subIndent) {
          if (tokens[pos].indent === subIndent && (tokens[pos].content === '-' || tokens[pos].content.startsWith('- '))) {
            break;
          }
          const extra = parseMappingEntry(subIndent, itemPtr, obj, depth + 1);
          if (!extra) break;
        }
        arr.push(obj);
      } else {
        arr.push(parseScalarOrFlow(rest, depth + 1));
      }
    }
    return arr;
  }

  function parseMappingEntry(mapIndent, ptrPrefix, obj, depth) {
    if (pos >= tokens.length) return false;
    const tok = tokens[pos];
    if (tok.indent !== mapIndent) return false;
    const colonIdx = findUnquotedColon(tok.content);
    if (colonIdx === -1) {
      pos += 1;
      return true;
    }
    const k = unquoteKey(tok.content.slice(0, colonIdx));
    const valStr = tok.content.slice(colonIdx + 1).trim();
    pos += 1;

    const safe = Boolean(k) && !FORBIDDEN_KEYS.has(k);
    const keyPtr = safe ? `${ptrPrefix}/${escapeJsonPointer(k)}` : ptrPrefix;
    if (safe && lineMap[keyPtr] === undefined) lineMap[keyPtr] = tok.line;

    if (valStr === '|' || valStr === '|-' || valStr === '>' || valStr === '>-') {
      const textVal = parseMultilineScalar(mapIndent, valStr);
      if (safe) obj[k] = textVal;
      return true;
    }

    if (valStr === '') {
      if (pos < tokens.length && tokens[pos].indent > mapIndent) {
        const child = parseBlock(tokens[pos].indent, keyPtr, depth + 1);
        if (safe) obj[k] = child;
      } else if (
        pos < tokens.length &&
        tokens[pos].indent === mapIndent &&
        (tokens[pos].content === '-' || tokens[pos].content.startsWith('- '))
      ) {
        const seq = parseSequence(mapIndent, keyPtr, depth + 1);
        if (safe) obj[k] = seq;
      } else if (safe) {
        obj[k] = makeNullObj();
      }
      return true;
    }

    const parsedVal = parseScalarOrFlow(valStr, depth + 1);
    if (safe) obj[k] = parsedVal;
    return true;
  }

  function parseMapping(mapIndent, ptrPrefix, depth) {
    const obj = makeNullObj();
    while (pos < tokens.length) {
      const tok = tokens[pos];
      if (tok.indent < mapIndent) break;
      if (tok.indent > mapIndent) {
        pos += 1;
        continue;
      }
      if (tok.content === '-' || tok.content.startsWith('- ')) break;
      if (!parseMappingEntry(mapIndent, ptrPrefix, obj, depth)) break;
    }
    return obj;
  }

  const doc = parseBlock(0, '', 0);
  return { doc, lineMap };
}

export function parseOpenApiSpec(rawText) {
  if (typeof rawText !== 'string') {
    throw new Error('OpenAPI specification input must be a string');
  }
  const clean = rawText.charCodeAt(0) === 0xfeff ? rawText.slice(1) : rawText;
  const normalized = clean.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const trimmed = normalized.trim();
  if (!trimmed) {
    throw new Error('OpenAPI specification input is empty');
  }

  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed);
    const doc = sanitizeJsonValue(parsed, 0);
    const lineMap = buildJsonLineMap(normalized);
    return { doc, lineMap, format: 'json' };
  }

  const { doc, lineMap } = parseYamlLines(normalized);
  return { doc, lineMap, format: 'yaml' };
}
