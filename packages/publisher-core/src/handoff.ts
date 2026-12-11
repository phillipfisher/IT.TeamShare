import { createHmac, timingSafeEqual } from "node:crypto";
import type { Job } from "./jobs.js";

/**
 * TeamShare-side CMS handoff / metadata-return contract (the CMS side does not exist yet; see
 * PUBLISHER.md). The CMS can poll GET /api/jobs/:id (which embeds this payload) or, when the
 * operator configures a callback URL and secret, receive it as an HMAC-signed POST.
 */
export interface HandoffPayload {
  v: 1;
  jobId: string;
  /** Opaque CMS reference supplied at job creation (e.g. the CMS content id). */
  externalRef: string | null;
  status: Job["status"];
  stage: Job["stage"];
  progress: number;
  publication: string | null;
  manifestHash: string | null;
  catalogSeq: number | null;
  private: boolean;
  release: Job["spec"]["release"];
  publishAt: number | null;
  warnings: string[];
  error: string | null;
  at: number;
}

export function handoffPayload(job: Job): HandoffPayload {
  const done = job.status === "done";
  return {
    v: 1,
    jobId: job.id,
    externalRef: job.spec.externalRef ?? null,
    status: job.status,
    stage: job.stage,
    progress: job.progress,
    publication: done ? (job.state.publication ?? null) : null,
    manifestHash: done ? (job.state.manifestHash ?? null) : null,
    catalogSeq: done ? (job.state.catalogSeq ?? null) : null,
    private: job.spec.private,
    release: job.spec.release,
    publishAt: job.spec.publishAt,
    warnings: job.state.warnings ?? [],
    error: job.error,
    at: job.updatedAt,
  };
}

export const HANDOFF_SIGNATURE_HEADER = "x-teamshare-signature";
export const HANDOFF_TIMESTAMP_HEADER = "x-teamshare-timestamp";

export function signHandoff(secret: Uint8Array, ts: number, body: string): string {
  return createHmac("sha256", secret).update(`${ts}.${body}`).digest("hex");
}

/** For the CMS (or tests): constant-time signature check with a freshness window. */
export function verifyHandoff(
  secret: Uint8Array,
  ts: number,
  body: string,
  sig: string,
  now: number,
  skewSeconds = 300,
): boolean {
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > skewSeconds) return false;
  const expected = Buffer.from(signHandoff(secret, ts, body), "hex");
  const got = Buffer.from(/^[0-9a-f]{64}$/.test(sig) ? sig : "", "hex");
  return got.length === expected.length && timingSafeEqual(got, expected);
}

/** Posts the payload to an operator-configured URL (never a caller-supplied one: no SSRF). */
export class HttpHandoffNotifier {
  failures = 0;

  constructor(
    private readonly url: string,
    private readonly secret: Uint8Array,
  ) {
    const u = new URL(url);
    if (u.protocol !== "https:" && !["127.0.0.1", "localhost", "[::1]"].includes(u.hostname))
      throw new Error("handoff callback must use https (loopback excepted)");
  }

  async notify(p: HandoffPayload): Promise<boolean> {
    const body = JSON.stringify(p);
    const ts = Math.floor(Date.now() / 1000);
    try {
      const res = await fetch(this.url, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          [HANDOFF_TIMESTAMP_HEADER]: String(ts),
          [HANDOFF_SIGNATURE_HEADER]: signHandoff(this.secret, ts, body),
        },
        body,
        redirect: "error",
        signal: AbortSignal.timeout(10_000),
      });
      if (!res.ok) this.failures++;
      return res.ok;
    } catch {
      this.failures++;
      return false;
    }
  }
}
