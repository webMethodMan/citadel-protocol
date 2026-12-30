#!/usr/bin/env node
// Reference implementation of NTI-Strict-JCS/1 in ECMAScript.
//
// This file exists so that "the Python and Node implementations agree" is a test
// result rather than a claim. It is checked against the same expected strings as
// conformance/nti-receipts/verify_wimse_receipt.py, from conformance/jcs-vectors/canonicalization-vectors.json.
//
// Two things it does that a plain JSON.parse/JSON.stringify pair does not:
//
// * JSON.parse silently keeps the last of a set of duplicate keys. This parser
//   refuses them, because a signature over a document whose meaning depends on
//   which duplicate won is not a signature over a document.
// * JSON.parse cannot tell an integer literal from a float literal, so it cannot
//   apply the rule that an integer literal must be within the IEEE-754 safe
//   range. This parser looks at the literal, which is exactly what Python's int
//   and float types do on the other side.
//
// Number formatting is `String(n)`, which is ECMAScript `Number::toString` and
// therefore the definition RFC 8785 points at. The Python side reimplements it;
// this side gets it for free.

import { readFileSync } from "node:fs";

class CanonicalizationError extends Error {
  constructor(message, reason = "not-a-json-value") {
    super(message);
    this.reason = reason;
  }
}

const MAX_SAFE = Number.MAX_SAFE_INTEGER;
const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;
// This profile already carries bare hex in signed artifacts, so bare hex is permitted.
const DIGEST_RE = /^(?:sha256:)?[0-9a-f]{64}$/;
const DECIMAL_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?$/;
const NUMBER_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/;

export function parseStrict(text) {
  let i = 0;
  const n = text.length;
  if (n > 0 && text.charCodeAt(0) === 0xfeff) {
    throw new CanonicalizationError("leading byte-order mark", "byte-order-mark");
  }

  const fail = (message, reason) => {
    throw new CanonicalizationError(message, reason);
  };
  const ws = () => {
    while (i < n && (text[i] === " " || text[i] === "\t" || text[i] === "\n" || text[i] === "\r")) i++;
  };

  function parseString() {
    i++; // opening quote
    let out = "";
    for (;;) {
      if (i >= n) fail("unterminated string", "not-json");
      const c = text[i];
      if (c === '"') {
        i++;
        return out;
      }
      if (c === "\\") {
        const e = text[i + 1];
        i += 2;
        if (e === '"' || e === "\\" || e === "/") out += e;
        else if (e === "b") out += "\b";
        else if (e === "f") out += "\f";
        else if (e === "n") out += "\n";
        else if (e === "r") out += "\r";
        else if (e === "t") out += "\t";
        else if (e === "u") {
          const hex = text.slice(i, i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail("bad \\u escape", "not-json");
          out += String.fromCharCode(parseInt(hex, 16));
          i += 4;
        } else fail("bad escape", "not-json");
        continue;
      }
      if (c.charCodeAt(0) < 0x20) fail("raw control character in string", "not-json");
      out += c;
      i++;
    }
  }

  function parseNumber() {
    const match = NUMBER_RE.exec(text.slice(i));
    if (!match) fail("expected a value", "not-json");
    const token = match[0];
    i += token.length;
    const isIntegerLiteral = !/[.eE]/.test(token);
    const value = Number(token);
    if (!Number.isFinite(value)) fail("not a finite number", "not-json");
    if (isIntegerLiteral && !Number.isSafeInteger(value)) {
      fail(`integer literal ${token} is outside the IEEE-754 safe range`, "unsafe-integer");
    }
    return value;
  }

  function parseObject() {
    i++; // {
    const obj = Object.create(null);
    ws();
    if (text[i] === "}") {
      i++;
      return obj;
    }
    for (;;) {
      ws();
      if (text[i] !== '"') fail("expected an object key", "not-json");
      const key = parseString();
      if (Object.hasOwn(obj, key)) fail(`duplicate object key ${JSON.stringify(key)}`, "duplicate-key");
      ws();
      if (text[i] !== ":") fail("expected ':'", "not-json");
      i++;
      obj[key] = parseValue();
      ws();
      if (text[i] === ",") {
        i++;
        continue;
      }
      if (text[i] === "}") {
        i++;
        return obj;
      }
      fail("expected ',' or '}'", "not-json");
    }
  }

  function parseArray() {
    i++; // [
    const arr = [];
    ws();
    if (text[i] === "]") {
      i++;
      return arr;
    }
    for (;;) {
      arr.push(parseValue());
      ws();
      if (text[i] === ",") {
        i++;
        continue;
      }
      if (text[i] === "]") {
        i++;
        return arr;
      }
      fail("expected ',' or ']'", "not-json");
    }
  }

  function parseValue() {
    ws();
    if (i >= n) fail("unexpected end of input", "not-json");
    const c = text[i];
    if (c === "{") return parseObject();
    if (c === "[") return parseArray();
    if (c === '"') return parseString();
    if (text.startsWith("true", i)) {
      i += 4;
      return true;
    }
    if (text.startsWith("false", i)) {
      i += 5;
      return false;
    }
    if (text.startsWith("null", i)) {
      i += 4;
      return null;
    }
    return parseNumber();
  }

  const value = parseValue();
  ws();
  if (i !== n) fail("trailing content after the JSON value", "not-json");
  return value;
}

function escapeString(value) {
  if (typeof value.isWellFormed === "function" && !value.isWellFormed()) {
    throw new CanonicalizationError("lone surrogate in string", "invalid-unicode");
  }
  let out = '"';
  for (const ch of value) {
    const cp = ch.codePointAt(0);
    if (ch === '"') out += '\\"';
    else if (ch === "\\") out += "\\\\";
    else if (cp === 0x08) out += "\\b";
    else if (cp === 0x09) out += "\\t";
    else if (cp === 0x0a) out += "\\n";
    else if (cp === 0x0c) out += "\\f";
    else if (cp === 0x0d) out += "\\r";
    else if (cp < 0x20) out += "\\u" + cp.toString(16).padStart(4, "0");
    else out += ch;
  }
  return out + '"';
}

function formatNumber(value, strict) {
  if (!Number.isFinite(value)) {
    throw new CanonicalizationError("NaN and Infinity are not JSON values", "not-json");
  }
  // An integer *literal* outside the safe range was already refused by the
  // parser. What reaches here is a float literal, and the strict profile refuses
  // one only when it is not integral: 1e20 is exact in every implementation,
  // 0.1 is not.
  if (strict && !Number.isInteger(value)) {
    throw new CanonicalizationError(
      `non-integral number ${value}: send it as a decimal string`,
      "non-integral-number",
    );
  }
  return String(value); // String(-0) is "0", which is what JCS requires
}

export function canonicalize(value, strict = false) {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "string") return escapeString(value);
  if (typeof value === "number") return formatNumber(value, strict);
  if (Array.isArray(value)) return "[" + value.map((item) => canonicalize(item, strict)).join(",") + "]";
  if (typeof value === "object") {
    const keys = Object.keys(value).sort(); // default sort is UTF-16 code unit order
    return "{" + keys.map((key) => escapeString(key) + ":" + canonicalize(value[key], strict)).join(",") + "}";
  }
  throw new CanonicalizationError(`${typeof value} is not a JSON value`, "not-a-json-value");
}

export const canonicalizeStrict = (value) => canonicalize(value, true);

export function checkFrozen(kind, value) {
  if (kind === "timestamp") {
    if (typeof value !== "string" || !TIMESTAMP_RE.test(value)) {
      throw new CanonicalizationError(`${value} is not a frozen timestamp`, "not-frozen");
    }
    return value;
  }
  if (kind === "digest") {
    if (typeof value !== "string" || !DIGEST_RE.test(value)) {
      throw new CanonicalizationError(`${value} is not a frozen digest`, "not-frozen");
    }
    return value;
  }
  if (kind === "decimal") {
    if (typeof value !== "string" || !DECIMAL_RE.test(value)) {
      throw new CanonicalizationError(`${value} is not a frozen decimal`, "not-frozen");
    }
    return value;
  }
  throw new CanonicalizationError(`unknown frozen kind ${kind}`, "not-a-json-value");
}

function runVectors(vectors) {
  const canonical = vectors.canonicalize.map((test) => {
    try {
      const output = canonicalize(parseStrict(test.input), test.profile !== "jcs");
      return { id: test.id, output, expected: test.expected };
    } catch (err) {
      return { id: test.id, error: err.message, reason: err.reason, expected: test.expected };
    }
  });
  const rejected = vectors.reject.map((test) => {
    try {
      const output = canonicalizeStrict(parseStrict(test.input));
      return { id: test.id, rejected: false, output, expectedReason: test.reason };
    } catch (err) {
      return { id: test.id, rejected: true, reason: err.reason, expectedReason: test.reason };
    }
  });
  const frozen = vectors.frozen.map((test) => {
    try {
      checkFrozen(test.kind, test.value);
      return { id: test.id, ok: true, expectedOk: test.ok };
    } catch (err) {
      return { id: test.id, ok: false, reason: err.reason, expectedOk: test.ok };
    }
  });
  return { canonicalize: canonical, reject: rejected, frozen };
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split("/").pop())) {
  const input = readFileSync(0, "utf8");
  process.stdout.write(JSON.stringify(runVectors(JSON.parse(input))));
}
