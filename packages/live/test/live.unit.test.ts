import { afterAll, describe, expect, it } from "vitest";
import { rm } from "node:fs/promises";
import { connect } from "node:net";
import { generateKeyPair, hash, randomBytes, toHex } from "@teamshare/crypto";
import {
  checkLiveEntryShape,
  liveAad,
  liveSlotId,
  signObject,
  TrustError,
  type LiveEntry,
  type Revocation,
} from "@teamshare/protocol";
import {
  admitStream,
  decideLiveCapacity,
  isPastDeadline,
  LiveDvr,
  LiveLogState,
  LiveLogWriter,
  LiveQuota,
  LiveQuotaError,
  LiveRelay,
  parseMediaPlaylist,
  planPushes,
  RtmpClientSniffer,
  startRtmpAuthProxy,
  streamKeyMatches,
  verifyLiveEntry,
  ViewerAdmission,
} from "../src/index.js";
import { dataDir, makeCreator } from "./fixtures.js";

const STREAM = "unit-stream";
const renditions = [
  { name: "hi", width: 1280, height: 720, bandwidth: 3_000_000 },
  { name: "lo", width: 640, height: 360, bandwidth: 1_000_000 },
];
const h = (s: string): Uint8Array => hash(new TextEncoder().encode(s));

function writerFor(c = makeCreator(STREAM)) {
  let t = 1_000_000;
  const w = new LiveLogWriter(c.live, c.root.publicKey, STREAM, () => t++);
  return { c, w };
}

function seg(index: number, extra: Partial<LiveEntry> = {}) {
  return {
    op: "segment" as const,
    rendition: "lo",
    hash: h(`seg${index}`),
    size: 100,
    index,
    durationMs: 2000,
    discontinuity: false,
    pdt: 1000 + index * 2000,
    deadline: 1000 + index * 2000 + 32_000,
    init: h("init"),
    ...extra,
  };
}

const dirs: string[] = [];
afterAll(async () => {
  for (const d of dirs) await rm(d, { recursive: true, force: true });
});

describe("signed live log", () => {
  it("signs, verifies and enforces the per-op shape", () => {
    const { c, w } = writerFor();
    const start = w.append({ op: "start", renditions, segmentMs: 2000, encryption: null });
    const e = verifyLiveEntry(start.bytes, c.trust(), STREAM);
    expect(e).toMatchObject({ op: "start", seq: 1, stream: STREAM });
    expect(() => w.append({ op: "window" } as never)).toThrow(/missing field firstIndex/);
    expect(() => w.append({ op: "window", firstIndex: 1, admitting: true } as never)).toThrow(
      /unexpected field/,
    );
    expect(() => w.append({ ...seg(0), durationMs: 1.5 })).toThrow(/bad duration/);
    expect(() => checkLiveEntryShape({ ...e, seq: 2 })).toThrow(/start must be the first entry/);
  });

  it("rejects tampering, wrong signers, other streams, revoked and unscoped keys", () => {
    const { c, w } = writerFor();
    const trust = c.trust();
    const ok = w.append({ op: "start", renditions, segmentMs: 2000, encryption: null });
    const tampered = ok.bytes.slice();
    const at = tampered.length - 70;
    tampered[at] = (tampered[at] as number) ^ 1;
    expect(() => verifyLiveEntry(tampered, trust, STREAM)).toThrow(TrustError);

    const stranger = generateKeyPair();
    const forged = new LiveLogWriter(stranger, c.root.publicKey, STREAM).append({
      op: "start",
      renditions,
      segmentMs: 2000,
      encryption: null,
    });
    expect(() => verifyLiveEntry(forged.bytes, trust, STREAM)).toThrow(/unauthorized/);
    // A key delegated for one stream cannot write another stream's log.
    const other = new LiveLogWriter(c.live, c.root.publicKey, "other-stream").append({
      op: "start",
      renditions,
      segmentMs: 2000,
      encryption: null,
    });
    expect(() => verifyLiveEntry(other.bytes, trust, "other-stream")).toThrow(/unauthorized/);
    const any = makeCreator(STREAM, false);
    const anyEntry = new LiveLogWriter(any.live, any.root.publicKey, STREAM).append({
      op: "start",
      renditions,
      segmentMs: 2000,
      encryption: null,
    });
    expect(verifyLiveEntry(anyEntry.bytes, any.trust(), STREAM).seq).toBe(1);
    expect(() => verifyLiveEntry(anyEntry.bytes, any.trust(), "other-stream")).toThrow(
      /wrong-stream/,
    );
    // Wrong creator: a log signed under another root is not accepted.
    expect(() => verifyLiveEntry(ok.bytes, makeCreator(STREAM).trust(), STREAM)).toThrow(
      TrustError,
    );

    trust.addRevocation(
      signObject<Revocation>(
        "revocation",
        { creator: c.root.publicKey, delegate: c.live.publicKey, at: 1 },
        c.root,
      ),
    );
    expect(() => verifyLiveEntry(ok.bytes, trust, STREAM)).toThrow(/unauthorized/);
  });

  it("detects forks, replays, rollbacks of the window and entries after the end", () => {
    const { c, w } = writerFor();
    const s = new LiveLogState(c.trust(), STREAM);
    const start = w.append({ op: "start", renditions, segmentMs: 2000, encryption: null });
    const init = w.append({ op: "init", rendition: "lo", hash: h("init"), size: 10 });
    const s0 = w.append(seg(0));
    const s1 = w.append(seg(1));
    const win1 = w.append({ op: "window", firstIndex: 1 });
    const s2 = w.append(seg(2));
    // Out-of-order arrival is fine (late joiners walk backwards from the head).
    expect(s.accept(s2.bytes).outcome).toBe("accepted");
    expect(s.accept(win1.bytes).outcome).toBe("accepted");
    expect(s.accept(start.bytes).outcome).toBe("accepted");
    expect(s.accept(init.bytes).outcome).toBe("accepted");
    expect(s.accept(s1.bytes).outcome).toBe("accepted");
    // Replays are idempotent; an evicted segment is not resurrected.
    expect(s.accept(s1.bytes).outcome).toBe("duplicate");
    expect(() => s.accept(s0.bytes)).toThrow(/evicted/);
    expect(s.firstIndex).toBe(1);
    expect(s.segment("lo", 1)).toBeDefined();

    // Fork: a different entry for an already accepted seq.
    const fork = new LiveLogWriter(c.live, c.root.publicKey, STREAM);
    for (let i = 0; i < 5; i++) fork.append({ op: "policy", allowed: ["lo"], admitting: true });
    const forked = fork.append(seg(9));
    expect(forked.entry.seq).toBe(6);
    expect(() => s.accept(forked.bytes)).toThrow(/fork/);

    // Window rollback: a later window must not move backwards.
    const back = w.append({ op: "window", firstIndex: 1 });
    expect(() => s.accept(back.bytes)).toThrow(/rollback/);

    // Head observation: an old head is stale (rollback by a malicious peer is ignored).
    expect(s.observeHead(s1.bytes)).toBe("stale");
    const end = w.append({ op: "end", reason: "stopped", lastIndex: 2, retainUntil: 9 });
    expect(s.observeHead(end.bytes)).toBe("ahead");
    s.accept(end.bytes);
    const after = w.append(seg(3));
    expect(() => s.accept(after.bytes)).toThrow(/after-end/);
    // Unknown renditions are rejected once the start record is known.
    const { w: w2, c: c2 } = writerFor();
    const s2b = new LiveLogState(c2.trust(), STREAM);
    s2b.accept(w2.append({ op: "start", renditions, segmentMs: 2000, encryption: null }).bytes);
    expect(() => s2b.accept(w2.append(seg(0, { rendition: "xx" })).bytes)).toThrow(
      /unknown rendition/,
    );
  });

  it("derives slot ids and AEAD associated data that bind stream, kind, rendition and index", () => {
    const creator = randomBytes(32);
    expect(toHex(liveSlotId(creator, "a", 1))).not.toBe(toHex(liveSlotId(creator, "a", 2)));
    expect(toHex(liveSlotId(creator, "a", 0))).not.toBe(toHex(liveSlotId(creator, "b", 0)));
    const a = liveAad(creator, "a", "segment", "lo", 1, 0);
    expect(toHex(a)).not.toBe(toHex(liveAad(creator, "a", "segment", "lo", 2, 0)));
    expect(toHex(a)).not.toBe(toHex(liveAad(creator, "a", "segment", "hi", 1, 0)));
    expect(toHex(a)).not.toBe(toHex(liveAad(creator, "a", "init", "lo", 1, 0)));
  });

  it("propagates deadlines and schedules pushes by deadline, dropping stale payloads", () => {
    const { w } = writerFor();
    const e = w.append(seg(0)).entry;
    expect(isPastDeadline(e, (e.deadline as number) - 1)).toBe(false);
    expect(isPastDeadline(e, e.deadline as number)).toBe(true);
    const plan = planPushes(
      [
        { seq: 5, deadline: 300, bytes: 100 },
        { seq: 4, deadline: 200, bytes: 100 },
        { seq: 3, deadline: 50, bytes: 100 },
        { seq: 6, deadline: null, bytes: 10 },
        { seq: 7, deadline: 400, bytes: 100 },
      ],
      100,
      220,
    );
    expect(plan.drop.map((x) => x.seq)).toEqual([3]);
    expect(plan.send.map((x) => x.seq)).toEqual([6, 4, 5]);
    expect(plan.defer.map((x) => x.seq)).toEqual([7]);
  });
});

describe("live DVR and quota", () => {
  const bytes = (n: number, fill: number): Uint8Array => new Uint8Array(n).fill(fill);

  it("evicts whole media sequences oldest-first and never exceeds the quota", async () => {
    const dir = dataDir("dvr");
    dirs.push(dir);
    const quota = new LiveQuota(1000);
    const dvr = new LiveDvr(dir, quota);
    const init = bytes(100, 1);
    await dvr.addInit("lo", toHex(hash(init)), init);
    const add = async (index: number, r: string) => {
      const b = bytes(200, index * 2 + (r === "lo" ? 0 : 1) + 2);
      return dvr.addSegment(
        { index, rendition: r, hash: toHex(hash(b)), init: toHex(hash(init)), durationMs: 2000 },
        b,
      );
    };
    expect(await add(0, "lo")).toEqual([]);
    expect(await add(0, "hi")).toEqual([]);
    expect(await add(1, "lo")).toEqual([]);
    expect(await add(1, "hi")).toEqual([]);
    expect(quota.used).toBe(900);
    // Index 0 (both renditions) goes first.
    expect(await add(2, "lo")).toEqual([0]);
    expect(dvr.firstIndex).toBe(1);
    expect(quota.used).toBeLessThanOrEqual(1000);
    expect(dvr.evictedSegments).toBe(2);
    // A segment that cannot fit even after evicting everything is refused without evicting.
    const huge = bytes(2000, 9);
    await expect(
      dvr.addSegment(
        {
          index: 3,
          rendition: "lo",
          hash: toHex(hash(huge)),
          init: toHex(hash(init)),
          durationMs: 2000,
        },
        huge,
      ),
    ).rejects.toBeInstanceOf(LiveQuotaError);
    expect(dvr.firstIndex).toBe(1);
    expect(dvr.segmentCount).toBe(3);
    expect(await dvr.evictBefore(2)).toEqual([1]);
    expect(dvr.firstIndex).toBe(2);
    expect(dvr.spanMs).toBe(2000);
    await dvr.destroy();
    expect(quota.used).toBe(0);
  });

  it("keeps live and VOD quotas independent; concurrent reservations cannot overshoot", () => {
    const q = new LiveQuota(1000);
    const results = Array.from({ length: 20 }, () => q.tryReserve(100));
    expect(results.filter(Boolean)).toHaveLength(10);
    expect(q.used).toBe(1000);
    q.release(100);
    expect(q.free).toBe(100);
  });

  it("relay stores only payloads matching the signed hash and follows window records", async () => {
    const c = makeCreator(STREAM);
    const w = new LiveLogWriter(c.live, c.root.publicKey, STREAM);
    const dir = dataDir("relay-unit");
    dirs.push(dir);
    const relay = new LiveRelay({
      trust: c.trust(),
      creator: c.root.publicKey,
      stream: STREAM,
      dir,
      quota: 10_000,
    });
    const objects = new Map<string, Uint8Array>();
    const put = (b: Uint8Array): Uint8Array => {
      const d = hash(b);
      objects.set(toHex(d), b);
      return d;
    };
    const fetch = async (hex: string) => objects.get(hex) ?? null;
    const initB = bytes(50, 7);
    const initH = put(initB);
    await relay.offer(
      w.append({ op: "start", renditions, segmentMs: 2000, encryption: null }).bytes,
      fetch,
    );
    await relay.offer(
      w.append({ op: "init", rendition: "lo", hash: initH, size: 50 }).bytes,
      fetch,
    );
    const good = bytes(100, 1);
    const goodH = put(good);
    await relay.offer(w.append(seg(0, { hash: goodH, init: initH })).bytes, fetch);
    // A peer serving corrupted bytes for a signed hash is rejected.
    const badH = hash(bytes(100, 2));
    objects.set(toHex(badH), bytes(100, 3));
    await relay.offer(w.append(seg(1, { hash: badH, init: initH })).bytes, fetch);
    expect(relay.stats.hashMismatches).toBe(1);
    expect(await relay.get(toHex(goodH))).not.toBeNull();
    expect(await relay.get(toHex(badH))).toBeNull();
    // Forged entries are rejected.
    const forged = new LiveLogWriter(generateKeyPair(), c.root.publicKey, STREAM);
    for (let i = 0; i < 5; i++) forged.append({ op: "policy", allowed: ["lo"], admitting: true });
    expect(await relay.offer(forged.append(seg(5)).bytes, fetch)).toBeNull();
    expect(relay.stats.rejected).toBe(1);
    await relay.offer(w.append({ op: "window", firstIndex: 1 }).bytes, fetch);
    expect(await relay.get(toHex(goodH))).toBeNull();
    const head = await relay.get(toHex(liveSlotId(c.root.publicKey, STREAM, 0)));
    expect(head && verifyLiveEntry(head, c.trust(), STREAM).op).toBe("window");
    // Edge mode skips payloads whose deadline already passed.
    const dir2 = dataDir("relay-edge");
    dirs.push(dir2);
    const edge = new LiveRelay({
      trust: c.trust(),
      creator: c.root.publicKey,
      stream: STREAM,
      dir: dir2,
      quota: 10_000,
      mode: "edge",
      clock: () => 10_000_000,
    });
    const w2 = new LiveLogWriter(c.live, c.root.publicKey, STREAM);
    await edge.offer(
      w2.append({ op: "start", renditions, segmentMs: 2000, encryption: null }).bytes,
      fetch,
    );
    await edge.offer(
      w2.append({ op: "init", rendition: "lo", hash: initH, size: 50 }).bytes,
      fetch,
    );
    await edge.offer(w2.append(seg(0, { hash: goodH, init: initH })).bytes, fetch);
    expect(edge.stats.droppedStale).toBe(1);
    await relay.destroy();
    await edge.destroy();
  });
});

describe("overload policy", () => {
  const ladder = [
    { name: "v0", width: 1280, height: 720, bandwidth: 3_000_000 },
    { name: "v1", width: 854, height: 480, bandwidth: 1_500_000 },
    { name: "v2", width: 640, height: 360, bandwidth: 900_000 },
  ];

  it("degrades quality first, then refuses new viewers", () => {
    const cap = 100_000_000; // usable 80 Mbps at 0.8 headroom
    expect(decideLiveCapacity({ capacityBps: cap, viewers: 20, renditions: ladder })).toMatchObject(
      {
        allowed: ["v0", "v1", "v2"],
        level: "normal",
        admitting: true,
      },
    );
    const d = decideLiveCapacity({ capacityBps: cap, viewers: 40, renditions: ladder });
    expect(d).toMatchObject({
      allowed: ["v1", "v2"],
      dropped: ["v0"],
      level: "degraded",
      admitting: true,
    });
    expect(
      decideLiveCapacity({ capacityBps: cap, viewers: 80, renditions: ladder }).allowed,
    ).toEqual(["v2"]);
    const full = decideLiveCapacity({ capacityBps: cap, viewers: 88, renditions: ladder });
    expect(full).toMatchObject({
      allowed: ["v2"],
      admitting: false,
      level: "saturated",
      maxViewers: 88,
    });
    expect(full.warnings.join(" ")).toMatch(/not admitting/);
  });

  it("uses hysteresis before restoring a dropped rendition", () => {
    const cap = 100_000_000;
    // 26 viewers * 3 Mbps = 78 Mbps fits 80 Mbps, but not 90% of it when restoring.
    expect(
      decideLiveCapacity({ capacityBps: cap, viewers: 26, renditions: ladder, currentAllowed: 2 })
        .allowed,
    ).toEqual(["v1", "v2"]);
    expect(
      decideLiveCapacity({ capacityBps: cap, viewers: 26, renditions: ladder }).allowed,
    ).toHaveLength(3);
  });

  it("admits streams only with live storage and spare capacity", () => {
    expect(
      admitStream({ renditions: ladder, liveQuotaFree: 1e9, capacityBps: 1e8, activeDemandBps: 0 })
        .admit,
    ).toBe(true);
    expect(
      admitStream({ renditions: ladder, liveQuotaFree: 1e6, capacityBps: 1e8, activeDemandBps: 0 }),
    ).toMatchObject({ admit: false, reason: expect.stringMatching(/live storage/) });
    expect(
      admitStream({
        renditions: ladder,
        liveQuotaFree: 1e9,
        capacityBps: 1e8,
        activeDemandBps: 8e7,
      }),
    ).toMatchObject({ admit: false, reason: expect.stringMatching(/capacity/) });
  });

  it("tracks viewer leases, refusals and expiry", () => {
    let now = 0;
    const a = new ViewerAdmission({
      renditions: ladder,
      capacityBps: 4_000_000,
      leaseMs: 1000,
      clock: () => now,
    });
    // usable 3.2 Mbps: three viewers at 900 kbps, the fourth is refused.
    expect(a.request("a").admitted).toBe(true);
    expect(a.request("b").admitted).toBe(true);
    expect(a.request("c").admitted).toBe(true);
    expect(a.request("d").admitted).toBe(false);
    expect(a.request("a").admitted).toBe(true);
    expect(a.refused).toBe(1);
    expect(a.decision().allowed).toEqual(["v2"]);
    now = 2000;
    expect(a.viewers).toBe(0);
    expect(a.request("d").admitted).toBe(true);
  });
});

describe("ingest helpers", () => {
  it("parses FFmpeg live playlists (PDT after EXTINF, MAP, ENDLIST)", () => {
    const p = parseMediaPlaylist(
      [
        "#EXTM3U",
        "#EXT-X-VERSION:7",
        "#EXT-X-TARGETDURATION:2",
        '#EXT-X-MAP:URI="init_0.mp4"',
        "#EXTINF:2.000000,",
        "#EXT-X-PROGRAM-DATE-TIME:2025-01-01T00:00:00.000+0000",
        "seg00000.m4s",
        "#EXTINF:1.500000,",
        "seg00001.m4s",
        "#EXTINF:2.0,",
        "../seg00002.m4s",
        "#EXT-X-ENDLIST",
      ].join("\n"),
    );
    expect(p.ended).toBe(true);
    expect(p.segments).toEqual([
      {
        uri: "seg00000.m4s",
        number: 0,
        durationMs: 2000,
        pdt: Date.UTC(2025, 0, 1),
        map: "init_0.mp4",
      },
      { uri: "seg00001.m4s", number: 1, durationMs: 1500, pdt: null, map: "init_0.mp4" },
    ]);
  });

  it("compares stream keys in constant time and rejects bad RTMP framing", () => {
    expect(streamKeyMatches("abc", "abc")).toBe(true);
    expect(streamKeyMatches("abc", "abcd")).toBe(false);
    const s = new RtmpClientSniffer(1024, false);
    // fmt 1 header on a chunk stream that never had a type-0 header.
    expect(() => s.push(Buffer.from([0x43, 0, 0, 0, 0, 0, 10, 20]))).toThrow(/type-0/);
    const big = new RtmpClientSniffer(1024, false);
    expect(() => big.push(Buffer.from([0x03, 0, 0, 0, 0, 0x10, 0, 20, 0, 0, 0, 0]))).toThrow(
      /too large/,
    );
  });

  it(
    "drops unauthenticated RTMP clients without contacting the encoder",
    { timeout: 10_000 },
    async () => {
      let upstreamAsked = 0;
      const rejects: string[] = [];
      const proxy = await startRtmpAuthProxy({
        streamKey: "secret",
        upstream: () => {
          upstreamAsked++;
          return null;
        },
        authTimeoutMs: 300,
        onReject: (r) => rejects.push(r),
      });
      const sock = connect({ host: "127.0.0.1", port: proxy.port }).resume();
      await new Promise<void>((r) => sock.on("connect", () => r()));
      // Valid C0+C1 handshake, then silence: the auth timeout closes the connection.
      sock.write(Buffer.concat([Buffer.from([3]), Buffer.alloc(1536)]));
      await new Promise<void>((r) => sock.on("close", () => r()));
      const bad = connect({ host: "127.0.0.1", port: proxy.port }).resume();
      await new Promise<void>((r) => bad.on("connect", () => r()));
      bad.write(Buffer.concat([Buffer.from([6]), Buffer.alloc(1536)]));
      await new Promise<void>((r) => bad.on("close", () => r()));
      await proxy.close();
      expect(rejects).toEqual(["authentication timeout", "unsupported RTMP version"]);
      expect(upstreamAsked).toBe(0);
      expect(proxy.stats.accepted).toBe(0);
    },
  );
});
