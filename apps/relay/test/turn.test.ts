import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { TurnCredentialIssuer, TurnRelayAuthorizer } from "@teamshare/verification";
import { startTurnService, type TurnService } from "../src/turn.js";
import { createPeerPolicy } from "../src/net-policy.js";
import { TurnClient, TurnError } from "../src/stun.js";
import { freeUdpPort, sleep, udpEcho, waitFor } from "./helpers.js";

const SECRET = "relay-test-secret-0123456789abcdef";
const issuer = new TurnCredentialIssuer({ secret: SECRET });

async function expectTurnError(p: Promise<unknown>, code: number): Promise<void> {
  await expect(p).rejects.toSatisfy((e: unknown) => e instanceof TurnError && e.code === code);
}

describe("TURN service (node-turn + relay policy, real UDP)", () => {
  let turn: TurnService;
  const clients: TurnClient[] = [];
  const client = (username?: string, password?: string): TurnClient => {
    const c = new TurnClient({
      server: { address: "127.0.0.1", port: turn.port },
      ...(username !== undefined ? { username } : {}),
      ...(password !== undefined ? { password } : {}),
    });
    clients.push(c);
    return c;
  };

  beforeAll(async () => {
    turn = await startTurnService({
      secret: SECRET,
      listenHost: "127.0.0.1",
      port: await freeUdpPort(),
      quotas: { maxAllocationsPerUser: 1, maxBytesPerUser: 3000, maxAllocationLifetimeSec: 120 },
      // Loopback is the only reachable "peer" in CI; allow exactly 127.0.0.1 and nothing else.
      peerPolicy: { allowPeers: ["127.0.0.1"] },
    });
  });

  afterAll(async () => {
    for (const c of clients) c.close();
    await turn.close();
  });

  it("allocates with a valid REST credential and relays to an allowed peer", async () => {
    const echo = await udpEcho();
    try {
      const cred = issuer.issue("valid-session", 60);
      const c = client(cred.username, cred.credential);
      const { relayed, lifetime } = await c.allocate();
      expect(relayed.address).toBe("127.0.0.1");
      expect(lifetime).toBeGreaterThan(0);
      expect(lifetime).toBeLessThanOrEqual(60); // capped by the credential's expiry
      await c.createPermission(["127.0.0.1"]);
      const got: Buffer[] = [];
      c.onData((from, data) => {
        expect(from.port).toBe(echo.port);
        got.push(data);
      });
      await c.send({ address: "127.0.0.1", port: echo.port }, Buffer.from("hello via relay"));
      await waitFor(() => got.length === 1);
      expect(got[0]?.toString()).toBe("hello via relay");
      // The peer saw the relay's allocated port, not the client's.
      expect(echo.received[0]?.toString()).toBe("hello via relay");
      expect(turn.usage("valid-session")).toBe(30);
      expect(await c.refresh(100_000)).toBeLessThanOrEqual(60);
    } finally {
      await echo.close();
    }
  });

  it("refuses expired, forged and malformed credentials", async () => {
    const past = new TurnCredentialIssuer({ secret: SECRET, clock: () => Date.now() - 3600_000 });
    const expired = past.issue("expired-session", 600);
    await expectTurnError(client(expired.username, expired.credential).allocate(), 401);

    const forged = new TurnCredentialIssuer({ secret: "attacker-secret-0123456789abcdef" }).issue(
      "forged-session",
    );
    await expectTurnError(client(forged.username, forged.credential).allocate(), 401);

    const good = issuer.issue("tampered-session");
    const tampered = good.username.replace("tampered-session", "other-session");
    await expectTurnError(client(tampered, good.credential).allocate(), 401);
    await expectTurnError(client("admin", "admin").allocate(), 401);
    // No credentials at all: challenge (401) and no allocation.
    await expectTurnError(client().allocate(), 401);
    expect(turn.stats.allocations).toBeLessThanOrEqual(1);
  });

  it("enforces the per-credential allocation quota", async () => {
    const cred = issuer.issue("quota-alloc", 60);
    await client(cred.username, cred.credential).allocate();
    await expectTurnError(client(cred.username, cred.credential).allocate(), 486);
  });

  it("enforces the per-credential byte quota and terminates the allocation", async () => {
    const echo = await udpEcho();
    try {
      const cred = issuer.issue("quota-bytes", 60);
      const c = client(cred.username, cred.credential);
      await c.allocate();
      await c.createPermission(["127.0.0.1"]);
      const before = turn.stats.quotaTerminations;
      for (let i = 0; i < 6; i++) {
        await c.send({ address: "127.0.0.1", port: echo.port }, Buffer.alloc(500, i));
        await sleep(30);
      }
      await waitFor(() => turn.stats.quotaTerminations > before);
      expect(turn.usage("quota-bytes")).toBeLessThanOrEqual(3000);
      const relayedOut = echo.received.reduce((n, b) => n + b.length, 0);
      expect(relayedOut).toBeLessThanOrEqual(3000);
      // The exhausted scope cannot allocate again (a fresh 5-tuple with the same credential).
      await expectTurnError(client(cred.username, cred.credential).allocate(), 486);
    } finally {
      await echo.close();
    }
  });

  it("refuses permissions and channels towards loopback/private/link-local/multicast peers", async () => {
    const cred = issuer.issue("open-proxy", 60);
    const c = client(cred.username, cred.credential);
    await c.allocate();
    for (const peer of [
      "127.0.0.2",
      "10.0.0.1",
      "172.16.5.4",
      "192.168.1.10",
      "169.254.169.254",
      "100.64.0.1",
      "224.0.0.1",
      "255.255.255.255",
      "0.0.0.0",
      "::ffff:127.0.0.2",
      "::127.0.0.2",
      "64:ff9b::a00:1",
      "2002:a00:1::1",
      "::1",
      "fe80::1",
      "fd00::1",
    ]) {
      const err = await c.createPermission([peer]).then(
        () => null,
        (e: unknown) => e,
      );
      expect(err instanceof TurnError ? err.code : err, peer).toBe(403);
    }
    // A single bad address poisons the whole request.
    await expectTurnError(c.createPermission(["127.0.0.1", "10.1.2.3"]), 403);
    await expectTurnError(c.channelBind({ address: "192.168.0.1", port: 53 }, 0x4000), 403);
    expect(turn.stats.permissionsRefused).toBeGreaterThanOrEqual(15);

    // Send indications to a peer without permission are dropped, not relayed.
    const echo = await udpEcho();
    try {
      const dropped = turn.stats.sendsDropped;
      await c.send({ address: "127.0.0.1", port: echo.port }, Buffer.from("no permission yet"));
      await waitFor(() => turn.stats.sendsDropped > dropped);
      expect(echo.received).toHaveLength(0);
    } finally {
      await echo.close();
    }
  });

  it("survives runt peer datagrams that crash unpatched node-turn", async () => {
    const echo = await udpEcho();
    try {
      const cred = issuer.issue("runt", 60);
      const c = client(cred.username, cred.credential);
      await c.allocate();
      await c.createPermission(["127.0.0.1"]);
      const got: Buffer[] = [];
      c.onData((_f, d) => got.push(d));
      // "e2e" (0x6532...) parses as a ChannelData header in node-turn and throws a RangeError in
      // its socket handler; the echoed 3-byte reply must be dropped without crashing the process.
      const before = turn.stats.peerDatagramsDropped;
      await c.send({ address: "127.0.0.1", port: echo.port }, Buffer.from("e2e"));
      await waitFor(() => turn.stats.peerDatagramsDropped > before);
      await c.send({ address: "127.0.0.1", port: echo.port }, Buffer.from("still alive"));
      await waitFor(() => got.length === 1);
      expect(got[0]?.toString()).toBe("still alive");
    } finally {
      await echo.close();
    }
  });

  it("strict mode: destinations must be registered for the signaling session", async () => {
    const authorizer = new TurnRelayAuthorizer({ secret: SECRET, allowPrivatePeers: true });
    const strict = await startTurnService({
      secret: SECRET,
      listenHost: "127.0.0.1",
      port: await freeUdpPort(),
      peerPolicy: { allowPeers: ["127.0.0.1", "127.0.0.3"] },
      authorizer,
    });
    try {
      const unregistered = issuer.issue("not-registered", 60);
      const c1 = new TurnClient({
        server: { address: "127.0.0.1", port: strict.port },
        username: unregistered.username,
        password: unregistered.credential,
      });
      clients.push(c1);
      await expectTurnError(c1.allocate(), 403);

      expect(
        authorizer.registerSession("registered", { peers: ["127.0.0.1"], byteBudget: 1e6 }).ok,
      ).toBe(true);
      const cred = issuer.issue("registered", 60);
      const c2 = new TurnClient({
        server: { address: "127.0.0.1", port: strict.port },
        username: cred.username,
        password: cred.credential,
      });
      clients.push(c2);
      await c2.allocate();
      await c2.createPermission(["127.0.0.1"]);
      await expectTurnError(c2.createPermission(["127.0.0.3"]), 403);
    } finally {
      await strict.close();
    }
  });
});

describe("peer address policy", () => {
  it("allows public unicast and refuses everything else by default", () => {
    const p = createPeerPolicy({ selfAddresses: ["203.0.113.7", "198.51.100.1"] });
    for (const ok of ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "[2606:4700::1111]"])
      expect(p(ok).ok, ok).toBe(true);
    for (const bad of [
      "127.0.0.1",
      "10.2.3.4",
      "192.168.0.1",
      "172.31.255.255",
      "169.254.1.1",
      "100.127.0.1",
      "224.0.0.251",
      "239.255.255.250",
      "0.0.0.0",
      "::",
      "::1",
      "fe80::1%eth0",
      "fc00::1",
      "ff02::1",
      "::ffff:10.0.0.1",
      "0:0:0:0:0:ffff:a00:1",
      "::10.0.0.1",
      "64:ff9b::808:808",
      "2001:0:4136:e378::1",
      "2002:c0a8:101::1",
      "example.com",
      "",
    ])
      expect(p(bad).ok, bad).toBe(false);
  });

  it("denies the relay's own public address and honours explicit deny/allow lists", () => {
    const p = createPeerPolicy({
      selfAddresses: ["8.8.4.4"],
      denyPeers: ["9.9.9.0/24"],
      allowPeers: ["10.9.0.0/16"],
    });
    expect(p("8.8.4.4").ok).toBe(false);
    expect(p("9.9.9.9").ok).toBe(false);
    expect(p("10.9.1.1").ok).toBe(true);
    expect(p("10.8.1.1").ok).toBe(false);
  });

  it("development flag permits private but never multicast/unspecified peers", () => {
    const p = createPeerPolicy({ allowPrivatePeers: true });
    expect(p("192.168.1.1").ok).toBe(true);
    expect(p("224.0.0.1").ok).toBe(false);
    expect(p("0.0.0.0").ok).toBe(false);
    expect(p("ff05::2").ok).toBe(false);
  });
});
