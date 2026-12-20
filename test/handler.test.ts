import assert from "node:assert/strict";
import { test } from "node:test";

import { createWebhookHandler } from "../src/handler.js";
import { computeSignature } from "../src/signature.js";

const SECRET = "whsec_test";
const PAYLOAD = '{"id":"evt_1","type":"checkout.session.completed"}';
const T = 1700000000;
const SIGNATURE = computeSignature(PAYLOAD, T, SECRET);

test("a verified request runs the handler and returns 200", async () => {
  const seen: string[] = [];
  const handler = createWebhookHandler(
    (payload) => {
      seen.push(payload);
    },
    { now: () => T, secrets: [SECRET] },
  );

  const response = await handler({
    headers: { "stripe-signature": `t=${T},v1=${SIGNATURE}` },
    rawBody: PAYLOAD,
  });

  assert.deepEqual(response, { status: 200, body: { received: true } });
  assert.deepEqual(seen, [PAYLOAD]);
});

test("an unsigned request is a 400 and the handler never runs", async () => {
  let calls = 0;
  const handler = createWebhookHandler(
    () => {
      calls += 1;
    },
    { now: () => T, secrets: [SECRET] },
  );

  const response = await handler({ headers: {}, rawBody: PAYLOAD });

  assert.equal(response.status, 400);
  assert.equal(calls, 0);
});

test("a tampered body is a 400 and the handler never runs", async () => {
  let calls = 0;
  const handler = createWebhookHandler(
    () => {
      calls += 1;
    },
    { now: () => T, secrets: [SECRET] },
  );

  const response = await handler({
    headers: { "stripe-signature": `t=${T},v1=${SIGNATURE}` },
    rawBody: '{"id":"evt_1","type":"checkout.session.completed","amount":1}',
  });

  assert.deepEqual(response, { status: 400, body: { received: false, error: "bad_signature" } });
  assert.equal(calls, 0);
});

test("a replayed old request is a 400 once it falls outside the window", async () => {
  let calls = 0;
  const handler = createWebhookHandler(
    () => {
      calls += 1;
    },
    { now: () => T + 3600, secrets: [SECRET] },
  );

  const response = await handler({
    headers: { "stripe-signature": `t=${T},v1=${SIGNATURE}` },
    rawBody: PAYLOAD,
  });

  assert.deepEqual(response, { status: 400, body: { received: false, error: "stale_timestamp" } });
  assert.equal(calls, 0);
});
