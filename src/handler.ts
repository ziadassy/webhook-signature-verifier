import type { IncomingHttpHeaders } from "node:http";
import { verifySignature, type VerifyOptions } from "./signature.js";

export interface WebhookRequest {
  headers: IncomingHttpHeaders;
  /** Raw request body. Must be the bytes the provider signed, not re-serialized JSON. */
  rawBody: string;
}

export interface WebhookResponse {
  status: number;
  body: { received: boolean; error?: string };
}

export interface HandlerOptions extends Omit<VerifyOptions, "now"> {
  now: () => number;
}

/**
 * Minimal framework-agnostic webhook endpoint: verify the signature, then run
 * the handler. A failed verification is a 400 and the handler never runs.
 */
export function createWebhookHandler(
  handle: (payload: string) => void | Promise<void>,
  options: HandlerOptions,
): (request: WebhookRequest) => Promise<WebhookResponse> {
  return async (request) => {
    const header = request.headers["stripe-signature"];
    const headerValue = Array.isArray(header) ? header[0] : header;

    let result;
    try {
      result = verifySignature(request.rawBody, headerValue, {
        now: options.now(),
        toleranceSeconds: options.toleranceSeconds,
        secrets: options.secrets,
      });
    } catch (error) {
      return { status: 400, body: { received: false, error: (error as Error).message } };
    }

    if (!result.valid) {
      return { status: 400, body: { received: false, error: result.reason } };
    }

    await handle(request.rawBody);
    return { status: 200, body: { received: true } };
  };
}
