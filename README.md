# webhook-signature-verifier

Verify Stripe-style webhook signatures in TypeScript: HMAC-SHA256 over
`${timestamp}.${rawBody}`, a timestamp tolerance window to stop replays, and
support for several signing secrets so a secret rotation does not drop events.

Zero runtime dependencies (Node's `crypto` only). Strict TypeScript.

## Why

A webhook endpoint that trusts its body will happily create orders for anyone
who finds the URL. A endpoint that verifies the signature but ignores the
timestamp can be replayed. A endpoint that accepts one secret breaks every
event the moment the signing secret rotates. This module handles all three.

## Use

```ts
import { createWebhookHandler } from "webhook-signature-verifier";

const handleWebhook = createWebhookHandler(
  async (rawBody) => {
    const event = JSON.parse(rawBody);
    // ... your idempotent business logic
  },
  {
    now: () => Math.floor(Date.now() / 1000),
    toleranceSeconds: 300,
    secrets: [process.env.STRIPE_SECRET!, process.env.STRIPE_SECRET_OLD].filter(Boolean) as string[],
  },
);

const response = await handleWebhook({ headers: req.headers, rawBody: raw });
res.statusCode = response.status;
res.end(JSON.stringify(response.body));
```

Pass the **raw body**. Re-serializing JSON changes the bytes and the signature
will not match.

## API

- `parseSignatureHeader(header)` - parses `t=...,v1=...` (multiple `v1` values allowed).
- `computeSignature(payload, timestamp, secret)` - hex HMAC-SHA256 of `${timestamp}.${payload}`.
- `verifySignature(payload, header, { now, secrets, toleranceSeconds })` - returns
  `{ valid: true, matchedSecretIndex, timestamp }` or `{ valid: false, reason }`
  where reason is `bad_signature` or `stale_timestamp`.
- `createWebhookHandler(handle, options)` - framework-agnostic request handler
  returning `{ status, body }`.

Comparison is constant time (`crypto.timingSafeEqual`).

## Tests

    npm install
    npm test

17 tests cover signature parsing, independent HMAC vectors, tampering, wrong
secret, replay windows in both directions, boundary conditions, rotation with
two secrets, and the handler's 200/400 behaviour.
