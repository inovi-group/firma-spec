// FIRMA v2.1 chain verifier (JavaScript). Written from the public specification with an AI model
// (NVIDIA Nemotron), checked against conformance/ and the canonical JSON vectors. See README.md.
// License: GPL-3.0, as the rest of this repository.

import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// ============================================================================
// Custom JSON Parser preserving number lexical forms
// ============================================================================

class JsonLexer {
  constructor(input) {
    this.input = input;
    this.pos = 0;
    this.len = input.length;
  }

  peek() {
    return this.pos < this.len ? this.input[this.pos] : '';
  }

  next() {
    return this.pos < this.len ? this.input[this.pos++] : '';
  }

  skipWhitespace() {
    while (this.pos < this.len) {
      const c = this.input[this.pos];
      if (c === ' ' || c === '\t' || c === '\n' || c === '\r') this.pos++;
      else break;
    }
  }

  parseNumber() {
    const start = this.pos;
    let hasFraction = false;
    let hasExponent = false;

    if (this.peek() === '-') this.next();

    if (this.peek() === '0') {
      this.next();
    } else {
      while (this.peek() >= '0' && this.peek() <= '9') this.next();
    }

    if (this.peek() === '.') {
      hasFraction = true;
      this.next();
      while (this.peek() >= '0' && this.peek() <= '9') this.next();
    }

    const c = this.peek();
    if (c === 'e' || c === 'E') {
      hasExponent = true;
      this.next();
      if (this.peek() === '+' || this.peek() === '-') this.next();
      while (this.peek() >= '0' && this.peek() <= '9') this.next();
    }

    const lexical = this.input.slice(start, this.pos);
    const isInteger = !hasFraction && !hasExponent;
    return { type: 'number', value: lexical, isInteger };
  }

  parseString() {
    this.next(); // skip opening quote
    let result = '';
    while (this.pos < this.len) {
      const c = this.next();
      if (c === '"') break;
      if (c === '\\') {
        const esc = this.next();
        switch (esc) {
          case '"': result += '"'; break;
          case '\\': result += '\\'; break;
          case '/': result += '/'; break;
          case 'b': result += '\b'; break;
          case 'f': result += '\f'; break;
          case 'n': result += '\n'; break;
          case 'r': result += '\r'; break;
          case 't': result += '\t'; break;
          case 'u': {
            const hex = this.input.slice(this.pos, this.pos + 4);
            this.pos += 4;
            result += String.fromCharCode(parseInt(hex, 16));
            break;
          }
          default: result += esc;
        }
      } else {
        result += c;
      }
    }
    return { type: 'string', value: result };
  }

  parseKeyword() {
    const start = this.pos;
    while (this.pos < this.len && /[a-z]/.test(this.input[this.pos])) this.pos++;
    const word = this.input.slice(start, this.pos);
    if (word === 'true') return { type: 'true' };
    if (word === 'false') return { type: 'false' };
    if (word === 'null') return { type: 'null' };
    throw new Error(`Unknown keyword: ${word}`);
  }

  nextToken() {
    this.skipWhitespace();
    if (this.pos >= this.len) return { type: 'eof' };
    const c = this.peek();
    if (c === '{' || c === '}' || c === '[' || c === ']' || c === ':' || c === ',') {
      this.pos++;
      return { type: c };
    }
    if (c === '"') return this.parseString();
    if (c === '-' || (c >= '0' && c <= '9')) return this.parseNumber();
    if (c >= 'a' && c <= 'z') return this.parseKeyword();
    throw new Error(`Unexpected character: ${c} at position ${this.pos}`);
  }
}

class JsonParser {
  constructor(input) {
    this.lexer = new JsonLexer(input);
    this.current = this.lexer.nextToken();
  }

  eat(type) {
    if (this.current.type === type) {
      this.current = this.lexer.nextToken();
    } else {
      throw new Error(`Expected ${type}, got ${this.current.type}`);
    }
  }

  parseValue() {
    switch (this.current.type) {
      case '{': return this.parseObject();
      case '[': return this.parseArray();
      case 'string': {
        const v = this.current.value;
        this.eat('string');
        return { type: 'string', value: v };
      }
      case 'number': {
        const v = this.current.value;
        const isInt = this.current.isInteger;
        this.eat('number');
        return { type: 'number', value: v, isInteger: isInt };
      }
      case 'true': this.eat('true'); return { type: 'true' };
      case 'false': this.eat('false'); return { type: 'false' };
      case 'null': this.eat('null'); return { type: 'null' };
      default: throw new Error(`Unexpected token: ${this.current.type}`);
    }
  }

  parseArray() {
    this.eat('[');
    const elements = [];
    if (this.current.type !== ']') {
      while (true) {
        elements.push(this.parseValue());
        if (this.current.type === ',') this.eat(',');
        else break;
      }
    }
    this.eat(']');
    return { type: 'array', value: elements };
  }

  parseObject() {
    this.eat('{');
    const members = [];
    if (this.current.type !== '}') {
      while (true) {
        if (this.current.type !== 'string') throw new Error('Expected string key');
        const key = this.current.value;
        this.eat('string');
        this.eat(':');
        const value = this.parseValue();
        members.push({ key, value });
        if (this.current.type === ',') this.eat(',');
        else break;
      }
    }
    this.eat('}');
    return { type: 'object', value: members };
  }

  parse() {
    const result = this.parseValue();
    if (this.current.type !== 'eof') throw new Error('Trailing garbage');
    return result;
  }
}

function parseJsonPreservingNumbers(jsonString) {
  const parser = new JsonParser(jsonString);
  return parser.parse();
}

// ============================================================================
// Canonical JSON Serialization per §4.1
// ============================================================================

function escapeString(s) {
  let result = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    const code = c.charCodeAt(0);
    if (c === '"') result += '\\"';
    else if (c === '\\') result += '\\\\';
    else if (code === 0x08) result += '\\b';
    else if (code === 0x09) result += '\\t';
    else if (code === 0x0A) result += '\\n';
    else if (code === 0x0C) result += '\\f';
    else if (code === 0x0D) result += '\\r';
    else if (code < 0x20) result += '\\u' + code.toString(16).padStart(4, '0');
    else result += c;
  }
  return '"' + result + '"';
}

function serializeNumber(lexical, isInteger) {
  if (isInteger) {
    const n = BigInt(lexical);
    return n.toString();
  } else {
    const num = parseFloat(lexical);
    if (!isFinite(num)) throw new Error('NaN or Infinity not allowed');

    const expStr = num.toExponential();
    const [mantissa, expPart] = expStr.split(/[eE]/);
    const exponent = parseInt(expPart, 10);

    const isNegativeZero = num === 0 && 1 / num < 0;

    if (exponent < -4 || exponent >= 16) {
      const expSign = exponent >= 0 ? '+' : '-';
      const expDigits = Math.abs(exponent).toString().padStart(2, '0');
      const formattedExp = expSign + expDigits;
      return mantissa + 'e' + formattedExp;
    } else {
      let plain;
      if (isNegativeZero) {
        plain = '-0';
      } else {
        plain = num.toString();
      }
      if (!plain.includes('.') && !plain.includes('e') && !plain.includes('E')) {
        plain += '.0';
      }
      return plain;
    }
  }
}

function jsonCanonical(jsonString) {
  const ast = parseJsonPreservingNumbers(jsonString);
  return canonicalize(ast);
}

function canonicalize(ast) {
  switch (ast.type) {
    case 'object': {
      const sorted = [...ast.value].sort((a, b) => {
        const ka = a.key, kb = b.key;
        const len = Math.min(ka.length, kb.length);
        for (let i = 0; i < len; i++) {
          const ca = ka.codePointAt(i), cb = kb.codePointAt(i);
          if (ca !== cb) return ca - cb;
        }
        return ka.length - kb.length;
      });
      const parts = sorted.map(({ key, value }) => escapeString(key) + ':' + canonicalize(value));
      return '{' + parts.join(',') + '}';
    }
    case 'array': {
      const parts = ast.value.map(canonicalize);
      return '[' + parts.join(',') + ']';
    }
    case 'string': return escapeString(ast.value);
    case 'number': return serializeNumber(ast.value, ast.isInteger);
    case 'true': return 'true';
    case 'false': return 'false';
    case 'null': return 'null';
    default: throw new Error('Unknown AST type');
  }
}

function evaluateAst(ast) {
  switch (ast.type) {
    case 'object': {
      const obj = {};
      for (const { key, value } of ast.value) {
        obj[key] = evaluateAst(value);
      }
      return obj;
    }
    case 'array': return ast.value.map(evaluateAst);
    case 'string': return ast.value;
    case 'number': return parseFloat(ast.value);
    case 'true': return true;
    case 'false': return false;
    case 'null': return null;
    default: throw new Error('Unknown AST type');
  }
}

function sha3_512(data) {
  return createHash('sha3-512').update(data).digest();
}

function sha3_512Hex(data) {
  return sha3_512(data).toString('hex');
}

// ============================================================================
// Length-prefixed encoding for lp-v1
// ============================================================================

function lpEncode(str) {
  const buf = Buffer.from(str, 'utf8');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(buf.length, 0);
  return Buffer.concat([lenBuf, buf]);
}

// ============================================================================
// Record Hash Computation
// ============================================================================

const SUITE_STRENGTH = {
  'firma-classic-v1': 1,
  'firma-hybrid-v1': 2,
  'firma-pq-v1': 3
};

const REGISTERED_SUITES = new Set(['firma-classic-v1', 'firma-hybrid-v1']);
const RESERVED_SUITES = new Set(['firma-pq-v1']);

function getSuite(record) {
  return record.crypto_suite || 'firma-classic-v1';
}

function computeRecordHash(record) {
  const suite = getSuite(record);
  const predHash = record.predecessor_hash === null ? '' : record.predecessor_hash;
  const contentCanonical = record.contentCanonical || jsonCanonical(JSON.stringify(record.content));
  
  if (suite === 'firma-classic-v1') {
    const parts = [
      record.firma_id,
      record.record_type,
      record.version,
      record.actor_id,
      contentCanonical,
      record.timestamp_utc,
      predHash
    ];
    const input = parts.join('');
    return sha3_512Hex(input);
  } else {
    const domainTag = 'FIRMA-RECORD-HASH-v2.1';
    const parts = [
      Buffer.from(domainTag, 'utf8'),
      lpEncode(suite),
      lpEncode(record.firma_id),
      lpEncode(record.record_type),
      lpEncode(record.version),
      lpEncode(record.actor_id),
      lpEncode(contentCanonical),
      lpEncode(record.timestamp_utc),
      lpEncode(predHash)
    ];
    const input = Buffer.concat(parts);
    return sha3_512Hex(input);
  }
}

// ============================================================================
// Signature Verification
// ============================================================================

function base64ToBase64url(b64) {
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

function createEd25519PublicKey(publicKeyB64) {
  const raw = Buffer.from(publicKeyB64, 'base64');
  const x = base64ToBase64url(raw.toString('base64'));
  const jwk = { kty: 'OKP', crv: 'Ed25519', x };
  return createPublicKey({ key: jwk, format: 'jwk' });
}

function createMLDSA65PublicKey(publicKeyB64) {
  const raw = Buffer.from(publicKeyB64, 'base64');
  if (raw.length !== 1952) {
    throw new Error(`ML-DSA-65 public key must be 1952 bytes, got ${raw.length}`);
  }
  
  const PREFIX_HEX = "308207b2300b0609608648016503040312038207a100";
  const prefix = Buffer.from(PREFIX_HEX, "hex");
  const spki = Buffer.concat([prefix, raw]);
  
  return createPublicKey({ key: spki, format: 'der', type: 'spki' });
}

function verifySignature(record, actorKeys) {
  const suite = getSuite(record);
  const recordHashBytes = Buffer.from(record.record_hash, 'utf8');
  
  const edKeys = actorKeys.filter(k => k.alg === 'Ed25519');
  if (edKeys.length === 0) return { ok: false, error: 'No Ed25519 key registered for actor' };
  
  const edSig = Buffer.from(record.signature, 'base64');
  let edOk = false;
  for (const edKey of edKeys) {
    const edPubKey = createEd25519PublicKey(edKey.public_key);
    try {
      if (verify(null, recordHashBytes, edPubKey, edSig)) {
        edOk = true;
        break;
      }
    } catch (e) {
    }
  }
  
  if (!edOk) return { ok: false, error: 'Ed25519 signature verification failed' };
  
  if (suite === 'firma-hybrid-v1') {
    if (!record.signature_pq) return { ok: false, error: 'Missing ML-DSA-65 signature for hybrid suite' };
    
    const pqKeys = actorKeys.filter(k => k.alg === 'ML-DSA-65');
    if (pqKeys.length === 0) return { ok: false, error: 'No ML-DSA-65 key registered for actor' };
    
    const pqSig = Buffer.from(record.signature_pq, 'base64');
    let pqOk = false;
    for (const pqKey of pqKeys) {
      const pqPubKey = createMLDSA65PublicKey(pqKey.public_key);
      try {
        if (verify(null, recordHashBytes, { key: pqPubKey, context: Buffer.from('FIRMA-v2.1', 'utf8') }, pqSig)) {
          pqOk = true;
          break;
        }
      } catch (e) {
      }
    }
    
    if (!pqOk) return { ok: false, error: 'ML-DSA-65 signature verification failed' };
  } else if (record.signature_pq) {
    return { ok: false, error: 'signature_pq present but suite is not hybrid' };
  }
  
  return { ok: true };
}

// ============================================================================
// Key Registry Management
// ============================================================================

class KeyRegistry {
  constructor(pinnedKeys = []) {
    this.registry = new Map();
    this.ownerId = null;
    this.minSuite = 'firma-classic-v1';
    this.hasAnyKeys = false;
    this.pinnedActors = new Set();
    
    for (const entry of pinnedKeys) {
      this.registry.set(entry.actor_id, [...entry.keys]);
      this.pinnedActors.add(entry.actor_id);
      this.hasAnyKeys = true;
    }
  }

  getKeys(actorId) {
    return this.registry.get(actorId) || [];
  }

  hasKeys(actorId) {
    return this.registry.has(actorId);
  }

  isPinned(actorId) {
    return this.pinnedActors.has(actorId);
  }

  setOwner(actorId) {
    this.ownerId = actorId;
  }

  isOwner(actorId) {
    return this.ownerId === actorId;
  }

  processCR(record) {
    const errors = [];
    
    if (record.content.actors) {
      if (!this.isOwner(record.actor_id)) {
        errors.push('Only chain owner may add actor keys');
      } else {
        for (const actorEntry of record.content.actors) {
          const actorId = actorEntry.actor_id;
          // Skip pinned actors - pinned keys take precedence (§6.1)
          if (this.isPinned(actorId)) {
            continue;
          }
          const existing = this.registry.get(actorId) || [];
          const existingKeys = new Set(existing.map(k => k.alg + ':' + k.public_key));
          
          for (const keyEntry of actorEntry.keys) {
            const keyId = keyEntry.alg + ':' + keyEntry.public_key;
            if (!existingKeys.has(keyId)) {
              existing.push(keyEntry);
              existingKeys.add(keyId);
              this.hasAnyKeys = true;
            }
          }
          this.registry.set(actorId, existing);
        }
      }
    }
    
    if (record.content.min_suite) {
      if (!this.isOwner(record.actor_id)) {
        errors.push('Only chain owner may set min_suite');
      } else {
        const newMin = record.content.min_suite;
        const currentStrength = SUITE_STRENGTH[this.minSuite] || 0;
        const newStrength = SUITE_STRENGTH[newMin] || 0;
        if (newStrength < currentStrength) {
          errors.push('min_suite cannot be lowered');
        } else {
          this.minSuite = newMin;
        }
      }
    }
    
    return errors;
  }

  checkMinSuite(suite) {
    const suiteStrength = SUITE_STRENGTH[suite] || 0;
    const minStrength = SUITE_STRENGTH[this.minSuite] || 0;
    return suiteStrength >= minStrength;
  }
}

// ============================================================================
// Chain Verification
// ============================================================================

function verifyChain(chain, pinnedKeys, genesisHash, requireSuite = null) {
  const errors = [];
  const warnings = [];
  const registry = new KeyRegistry(pinnedKeys);
  let strongestSoFar = 0;
  
  if (chain.length === 0) {
    errors.push('Chain is empty');
    return { valid: false, errors, warnings };
  }
  
  // Validate requireSuite if provided
  if (requireSuite !== null) {
    if (!REGISTERED_SUITES.has(requireSuite) && !RESERVED_SUITES.has(requireSuite)) {
      errors.push(`Unknown or reserved require-suite: ${requireSuite}`);
      return { valid: false, errors, warnings };
    }
    if (RESERVED_SUITES.has(requireSuite)) {
      errors.push(`Reserved suite ${requireSuite} not allowed for require-suite`);
      return { valid: false, errors, warnings };
    }
  }
  
  // Check genesis
  const genesis = chain[0];
  if (genesis.predecessor_hash !== null) {
    errors.push('Genesis record must have predecessor_hash = null');
  }
  if (genesis.record_type !== 'CR') {
    errors.push('Genesis record must be type CR');
  }
  
  registry.setOwner(genesis.actor_id);
  
  if (genesisHash) {
    const computed = computeRecordHash(genesis);
    if (computed !== genesisHash.toLowerCase()) {
      errors.push(`Genesis hash mismatch: expected ${genesisHash}, got ${computed}`);
    }
  }
  
  // Verify each record (genesis included)
  for (let i = 0; i < chain.length; i++) {
    const record = chain[i];
    const suite = getSuite(record);
    
    // Rule 3: Suite must be registered and usable
    if (!REGISTERED_SUITES.has(suite)) {
      if (RESERVED_SUITES.has(suite)) {
        errors.push(`Record ${i}: reserved suite ${suite} not allowed`);
      } else {
        errors.push(`Record ${i}: unknown suite ${suite}`);
      }
      continue;
    }
    
    // Rule 4: Version must allow suite
    if (suite !== 'firma-classic-v1') {
      const versionParts = record.version.split('.').map(Number);
      if (versionParts.length < 3 || versionParts[0] < 2 || (versionParts[0] === 2 && versionParts[1] < 1)) {
        errors.push(`Record ${i}: version ${record.version} does not allow crypto_suite`);
      }
    }
    
    // Explicit firma-classic-v1 rejected
    if (record.crypto_suite === 'firma-classic-v1') {
      errors.push(`Record ${i}: explicit crypto_suite "firma-classic-v1" not allowed`);
    }
    
    // Rule 6: Ratchet - suite strength non-decreasing
    const suiteStrength = SUITE_STRENGTH[suite];
    if (suiteStrength < strongestSoFar) {
      errors.push(`Record ${i}: suite ${suite} weaker than previous (ratchet violation)`);
    }
    strongestSoFar = Math.max(strongestSoFar, suiteStrength);
    
    // Rule 7: min_suite policy (chain policy) - checked BEFORE processing CR for this record
    if (!registry.checkMinSuite(suite)) {
      errors.push(`Record ${i}: suite ${suite} below chain min_suite ${registry.minSuite}`);
    }
    
    // Rule 7: require-suite policy (verifier policy)
    if (requireSuite !== null) {
      const requireStrength = SUITE_STRENGTH[requireSuite];
      if (suiteStrength < requireStrength) {
        errors.push(`Record ${i}: suite ${suite} below required min_suite ${requireSuite}`);
      }
    }
    
    // Rule 4: Recompute hash
    const expectedHash = computeRecordHash(record);
    if (record.record_hash !== expectedHash) {
      errors.push(`Record ${i}: hash mismatch (computed ${expectedHash}, got ${record.record_hash})`);
    }
    
    // Chain link (skip genesis)
    if (i > 0) {
      if (record.predecessor_hash !== chain[i - 1].record_hash) {
        errors.push(`Record ${i}: predecessor_hash does not match previous record_hash`);
      }
    }
    
    // Coherence score range
    if (record.coherence_score !== undefined) {
      const score = record.coherence_score;
      if (typeof score !== 'number' || score < 0.0 || score > 1.0 || !isFinite(score)) {
        errors.push(`Record ${i}: coherence_score out of range [0.0, 1.0]`);
      }
    }
    
    // Signature verification (Rule 5)
    const actorKeys = registry.getKeys(record.actor_id);
    if (actorKeys.length === 0) {
      if (registry.hasAnyKeys) {
        errors.push(`Record ${i}: actor ${record.actor_id} has no registered keys`);
      } else {
        warnings.push(`Record ${i}: no keys registered in chain, signatures could not be checked`);
      }
    } else {
      const sigResult = verifySignature(record, actorKeys);
      if (!sigResult.ok) {
        errors.push(`Record ${i}: ${sigResult.error}`);
      }
    }
    
    // Process CR records for key registry updates (after verification)
    // The new min_suite applies to records AFTER this one (§6.2)
    if (record.record_type === 'CR') {
      const crErrors = registry.processCR(record);
      errors.push(...crErrors);
    }
  }
  
  return { valid: errors.length === 0, errors, warnings };
}

// ============================================================================
// CLI
// ============================================================================

function printUsage() {
  console.error(`Usage:
  node firma-verify.mjs verify <chain.json> [--keys <keys.json>] [--genesis-hash <hex>] [--require-suite <suite-id>]
  node firma-verify.mjs canonical <file containing one JSON text>`);
  process.exit(1);
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0) printUsage();
  
  const command = args[0];
  
  if (command === 'canonical') {
    if (args.length !== 2) printUsage();
    const file = args[1];
    const content = readFileSync(file, 'utf8');
    try {
      const canonical = jsonCanonical(content);
      const hash = sha3_512Hex(canonical);
      console.log(canonical);
      console.log(hash);
    } catch (e) {
      console.error('INVALID');
      console.error(e.message);
      process.exit(1);
    }
    return;
  }
  
  if (command === 'verify') {
    if (args.length < 2) printUsage();
    let chainFile = args[1];
    let keysFile = null;
    let genesisHash = null;
    let requireSuite = null;
    
    for (let i = 2; i < args.length; i++) {
      if (args[i] === '--keys' && i + 1 < args.length) {
        keysFile = args[++i];
      } else if (args[i] === '--genesis-hash' && i + 1 < args.length) {
        genesisHash = args[++i];
      } else if (args[i] === '--require-suite' && i + 1 < args.length) {
        requireSuite = args[++i];
      } else {
        printUsage();
      }
    }
    
    try {
      const chainContent = readFileSync(chainFile, 'utf8');
      
      const chainAst = parseJsonPreservingNumbers(chainContent);
      if (chainAst.type !== 'array') throw new Error('Chain must be a JSON array');
      
      const chain = [];
      for (const recordAst of chainAst.value) {
        if (recordAst.type !== 'object') throw new Error('Chain record must be an object');
        const record = evaluateAst(recordAst);
        let contentAst = null;
        for (const { key, value } of recordAst.value) {
          if (key === 'content') {
            contentAst = value;
            break;
          }
        }
        if (!contentAst) throw new Error('Record missing content');
        record.contentCanonical = canonicalize(contentAst);
        chain.push(record);
      }
      
      let pinnedKeys = [];
      if (keysFile) {
        const keysContent = readFileSync(keysFile, 'utf8');
        pinnedKeys = JSON.parse(keysContent);
      }
      
      const result = verifyChain(chain, pinnedKeys, genesisHash, requireSuite);
      
      console.log(result.valid ? 'VALID' : 'INVALID');
      for (const err of result.errors) {
        console.log(err);
      }
      for (const warn of result.warnings) {
        console.log('WARNING: ' + warn);
      }
      
      if (!result.valid) process.exit(1);
    } catch (e) {
      console.log('INVALID');
      console.log(e.message);
      process.exit(1);
    }
    return;
  }
  
  printUsage();
}

main().catch(e => {
  console.error('Fatal error:', e.message);
  process.exit(1);
});
