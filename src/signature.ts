import { createHmac, timingSafeEqual } from "node:crypto";

export interface ParsedSignature {
  timestamp: number;
  signatures: string[];
}

export class SignatureError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SignatureError";
  }
}

/**
 * Parse a `Stripe-Signature` style header: `t=1700000000,v1=abc,v1=def`.
 * Throws SignatureError when the header is missing or malformed.
 */
export function parseSignatureHeader(header: string | undefined | null): ParsedSignature {
  if (!header) throw new SignatureError("missing signature header");

  const signatures: string[] = [];
  let timestamp: number | undefined;

  for (const part of header.split(",")) {
    const [rawKey, rawValue] = part.split("=", 2);
    const key = rawKey?.trim();
    const value = rawValue?.trim();
    if (!key || !value) continue;
    if (key === "t") {
      const parsed = Number(value);
      if (!Number.isInteger(parsed) || parsed <= 0) {
        throw new SignatureError("invalid timestamp in signature header");
      }
      timestamp = parsed;
    } else if (key === "v1") {
      signatures.push(value);
    }
  }

  if (timestamp === undefined) throw new SignatureError("signature header has no timestamp");
  if (signatures.length === 0) throw new SignatureError("signature header has no v1 signature");
  return { timestamp, signatures };
}

/** HMAC-SHA256 of `${timestamp}.${payload}`, hex encoded. */
export function computeSignature(payload: string, timestamp: number, secret: string): string {
  return createHmac("sha256", secret).update(`${timestamp}.${payload}`, "utf8").digest("hex");
}

function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a, "utf8");
  const right = Buffer.from(b, "utf8");
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}

export interface VerifyOptions {
  /** Current time in seconds. Injected so tests never depend on the clock. */
  now: number;
  /** Allowed clock skew in seconds. Stripe's own default is 300. */
  toleranceSeconds?: number;
  /** Accept any of several secrets, so a rotation can overlap. */
  secrets: string[];
}

export type VerifyResult =
  | { valid: true; matchedSecretIndex: number; timestamp: number }
  | { valid: false; reason: "bad_signature" | "stale_timestamp" };

/**
 * Verify a webhook payload against one or more signing secrets.
 * Returns a result object rather than throwing, so a request handler can map
 * the failure to a 400 without a try/catch around the happy path.
 */
export function verifySignature(
  payload: string,
  header: string | undefined | null,
  options: VerifyOptions,
): VerifyResult {
  const { timestamp, signatures } = parseSignatureHeader(header);
  const tolerance = options.toleranceSeconds ?? 300;

  if (Math.abs(options.now - timestamp) > tolerance) {
    return { valid: false, reason: "stale_timestamp" };
  }

  for (let index = 0; index < options.secrets.length; index += 1) {
    const expected = computeSignature(payload, timestamp, options.secrets[index]!);
    for (const candidate of signatures) {
      if (safeEqual(expected, candidate)) {
        return { valid: true, matchedSecretIndex: index, timestamp };
      }
    }
  }

  return { valid: false, reason: "bad_signature" };
}
