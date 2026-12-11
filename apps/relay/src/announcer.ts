import { hash, keyPairFromSeed, type KeyPair } from "@teamshare/crypto";
import { encode } from "@teamshare/protocol";
import type { HyperDHT } from "@teamshare/native-network";
import {
  ANNOUNCEMENT_LIMITS,
  ANNOUNCEMENT_TYPE,
  createAnnouncement,
  decodeEnvelope,
  encodeEnvelope,
  validateAnnouncement,
  type ServiceAnnouncement,
  type ServiceKind,
  type SignedAnnouncement,
} from "@teamshare/verification";
import { extras } from "./dht.js";

/** DHT topic on which every TeamShare infrastructure service announces its record key. */
export const INFRA_TOPIC = hash(encode(["teamshare/infrastructure/v1"]));

export interface ServiceDescriptor {
  kind: ServiceKind;
  serviceId: string;
  endpoints: string[];
  capabilities?: string[];
  region: string;
  capacity: { maxSessions: number; bandwidthMbps: number };
}

/**
 * Per-service key for the DHT mutable record. It only names the storage slot; authenticity comes
 * from the operator signature inside the stored envelope.
 */
export function serviceRecordKeyPair(operator: KeyPair, serviceId: string): KeyPair {
  return keyPairFromSeed(
    hash(encode(["teamshare/infrastructure-record/v1", operator.secretKey, serviceId])),
  );
}

export interface AnnouncerOptions {
  operator: KeyPair;
  services: ServiceDescriptor[];
  /** Validity of each announcement (default 1 h, max 24 h). */
  lifetimeMs?: number;
  /** Re-announcement interval (default lifetime / 3). */
  intervalMs?: number;
  dht?: HyperDHT;
  /** Development only: sign announcements whose endpoints are private (they will not validate). */
  allowPrivateAddresses?: boolean;
  clock?: () => number;
  log?: (msg: string) => void;
}

/** Signs, re-signs and publishes the relay's service announcements (HTTP + HyperDHT). */
export class Announcer {
  private readonly clock: () => number;
  private readonly lifetimeMs: number;
  private readonly intervalMs: number;
  private lastSeq = 0;
  private envelopes: SignedAnnouncement[] = [];
  private timer: NodeJS.Timeout | null = null;
  private publishing: Promise<void> = Promise.resolve();
  dhtPublishes = 0;
  dhtErrors = 0;

  constructor(private readonly o: AnnouncerOptions) {
    this.clock = o.clock ?? Date.now;
    this.lifetimeMs = Math.min(o.lifetimeMs ?? 3600_000, ANNOUNCEMENT_LIMITS.maxLifetimeMs);
    this.intervalMs = o.intervalMs ?? Math.floor(this.lifetimeMs / 3);
    if (this.intervalMs >= this.lifetimeMs)
      throw new Error("re-announce interval must be < lifetime");
    this.resign();
  }

  /** Latest signed announcements (always unexpired while the announcer runs). */
  current(): SignedAnnouncement[] {
    return [...this.envelopes];
  }

  private resign(): void {
    const now = this.clock();
    // Wall-clock based so a restarted relay never reuses an older sequence.
    const sequence = Math.max(this.lastSeq + 1, now);
    this.lastSeq = sequence;
    this.envelopes = this.o.services.map((s) => {
      const body: ServiceAnnouncement = {
        kind: s.kind,
        serviceId: s.serviceId,
        endpoints: s.endpoints,
        capabilities: s.capabilities ?? [],
        region: s.region,
        capacity: s.capacity,
        issuedAt: now,
        expiresAt: now + this.lifetimeMs,
        sequence,
      };
      const env = createAnnouncement(body, this.o.operator);
      const v = validateAnnouncement(env, {
        now,
        allowPrivateAddresses: this.o.allowPrivateAddresses ?? false,
      });
      if (!v.ok) throw new Error(`announcement for ${s.serviceId} invalid: ${v.reason}`);
      return env;
    });
  }

  /** Re-signs with a fresh sequence/expiry and publishes to the DHT (if configured). */
  publish(): Promise<void> {
    this.resign();
    const envs = this.envelopes;
    this.publishing = this.publishing.then(() => this.publishToDht(envs));
    return this.publishing;
  }

  private async publishToDht(envs: SignedAnnouncement[]): Promise<void> {
    const dht = this.o.dht;
    if (!dht) return;
    await Promise.all(
      envs.map(async (env) => {
        const kp = serviceRecordKeyPair(this.o.operator, env.body.serviceId);
        try {
          await extras(dht).mutablePut(kp, encodeEnvelope(env), { seq: env.body.sequence });
          await dht.announce(INFRA_TOPIC, kp).finished();
          this.dhtPublishes++;
        } catch (e) {
          this.dhtErrors++;
          this.o.log?.(`announce: DHT publish of ${env.body.serviceId} failed: ${String(e)}`);
        }
      }),
    );
  }

  start(): Promise<void> {
    const first = this.publish();
    this.timer = setInterval(() => void this.publish(), this.intervalMs);
    this.timer.unref();
    return first;
  }

  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    await this.publishing;
  }
}

export interface FetchedAnnouncement {
  envelope: SignedAnnouncement;
  /** Where it came from (DHT record key) - used as the pool's abuse-limit source. */
  source: string;
}

/**
 * Collects announcement envelopes from the DHT infrastructure topic. Only decodes; callers must
 * still validate (InfrastructurePool.submit does).
 */
export async function fetchDhtAnnouncements(
  dht: HyperDHT,
  opts: { maxRecords?: number } = {},
): Promise<FetchedAnnouncement[]> {
  const max = opts.maxRecords ?? 256;
  const keys = new Map<string, Uint8Array>();
  for await (const r of dht.lookup(INFRA_TOPIC)) {
    for (const p of r.peers) {
      if (keys.size >= max) break;
      keys.set(Buffer.from(p.publicKey).toString("hex"), p.publicKey);
    }
  }
  const out: FetchedAnnouncement[] = [];
  await Promise.all(
    [...keys].map(async ([hex, pk]) => {
      try {
        const rec = await extras(dht).mutableGet(pk, { latest: true });
        if (!rec) return;
        const envelope = decodeEnvelope<ServiceAnnouncement>(
          rec.value,
          ANNOUNCEMENT_TYPE,
          ANNOUNCEMENT_LIMITS.maxBytes,
        );
        out.push({ envelope, source: `dht:${hex}` });
      } catch {
        // Undecodable or missing records are ignored.
      }
    }),
  );
  return out;
}

/** HTTP/JSON wire form of an envelope. */
export const envelopeToBase64 = (env: SignedAnnouncement): string =>
  Buffer.from(encodeEnvelope(env)).toString("base64");

export function envelopeFromBase64(b64: string): SignedAnnouncement {
  if (b64.length > ANNOUNCEMENT_LIMITS.maxBytes * 2) throw new Error("too large");
  return decodeEnvelope<ServiceAnnouncement>(
    Buffer.from(b64, "base64"),
    ANNOUNCEMENT_TYPE,
    ANNOUNCEMENT_LIMITS.maxBytes,
  );
}
