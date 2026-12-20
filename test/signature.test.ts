import assert from "node:assert/strict";
import { test } from "node:test";

import {
  computeSignature,
  parseSignatureHeader,
  SignatureError,
  verifySignature,
} from "../src/signature.js";

const SECRET = "whsec_test";
const NEW_SECRET = "whsec_new";
const PAYLOAD = '{"id":"evt_1"}';
const T = 1700000000;
// Vectors computed independently with Python's hmac module (see README).
const SIG = "c89214b5b5da833daed6f0b8c5bb6bd58cea9022bd80ccc78230f3942d632925";
const NEW_SIG = "f3ac0c93c23f69e2e6046d7f0e2c82c93d0403de0f8651457189ab70fbbfcaae";

test("computeSignature matches an independent HMAC-SHA256 vector", () => {
  assert.equal(computeSignature(PAYLOAD, T, SECRET), SIG);
});

test("parseSignatureHeader reads the timestamp and every v1 signature", () => {
  const parsed = parseSignatureHeader(`t=${T},v1=abc,v1=def`);
  assert.deepEqual(parsed, { timestamp: T, signatures: ["abc", "def"] });
});

test("parseSignatureHeader rejects a header with no timestamp", () => {
  assert.throws(() => parseSignatureHeader("v1=abc"), SignatureError);
});

test("parseSignatureHeader rejects an empty header", () => {
  assert.throws(() => parseSignatureHeader(undefined), SignatureError);
});

test("parseSignatureHeader rejects a header with no v1 signature", () => {
  assert.throws(() => parseSignatureHeader(`t=${T}`), SignatureError);
});

test("a correctly signed payload verifies", () => {
  const result = verifySignature(PAYLOAD, `t=${T},v1=${SIG}`, { now: T + 10, secrets: [SECRET] });
  assert.deepEqual(result, { valid: true, matchedSecretIndex: 0, timestamp: T });
});

test("a tampered payload does not verify", () => {
  const result = verifySignature('{"id":"evt_2"}', `t=${T},v1=${SIG}`, { now: T, secrets: [SECRET] });
  assert.deepEqual(result, { valid: false, reason: "bad_signature" });
});

test("the wrong secret does not verify", () => {
  const result = verifySignature(PAYLOAD, `t=${T},v1=${SIG}`, { now: T, secrets: ["whsec_other"] });
  assert.deepEqual(result, { valid: false, reason: "bad_signature" });
});

test("a timestamp outside the tolerance window is rejected", () => {
  const result = verifySignature(PAYLOAD, `t=${T},v1=${SIG}`, {
    now: T + 301,
    toleranceSeconds: 300,
    secrets: [SECRET],
  });
  assert.deepEqual(result, { valid: false, reason: "stale_timestamp" });
});

test("a timestamp in the future is rejected too", () => {
  const result = verifySignature(PAYLOAD, `t=${T},v1=${SIG}`, {
    now: T - 400,
    toleranceSeconds: 300,
    secrets: [SECRET],
  });
  assert.deepEqual(result, { valid: false, reason: "stale_timestamp" });
});

test("a timestamp exactly on the tolerance boundary still verifies", () => {
  const result = verifySignature(PAYLOAD, `t=${T},v1=${SIG}`, {
    now: T + 300,
    toleranceSeconds: 300,
    secrets: [SECRET],
  });
  assert.equal(result.valid, true);
});

test("during a secret rotation either secret is accepted", () => {
  const oldSecretHeader = `t=${T},v1=${SIG}`;
  const newSecretHeader = `t=${T},v1=${NEW_SIG}`;
  const options = { now: T, secrets: [NEW_SECRET, SECRET] };

  assert.deepEqual(verifySignature(PAYLOAD, newSecretHeader, options), {
    valid: true,
    matchedSecretIndex: 0,
    timestamp: T,
  });
  assert.deepEqual(verifySignature(PAYLOAD, oldSecretHeader, options), {
    valid: true,
    matchedSecretIndex: 1,
    timestamp: T,
  });
});

test("a signature signed with the same secret at a different timestamp fails", () => {
  const otherSig = computeSignature(PAYLOAD, T + 1, SECRET);
  const result = verifySignature(PAYLOAD, `t=${T},v1=${otherSig}`, { now: T, secrets: [SECRET] });
  assert.deepEqual(result, { valid: false, reason: "bad_signature" });
});
