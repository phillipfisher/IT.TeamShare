import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  TurnCredentialIssuer,
  TurnRelayAuthorizer,
  turnPassword,
  verifyTurnCredential,
} from "../src/index.js";
import { T0, manualClock } from "./helpers.js";

const secret = "test-shared-secret-0123456789";

describe("TURN REST API credentials", () => {
  it("matches the coturn use-auth-secret convention", () => {
    const clock = manualClock();
    const c = new TurnCredentialIssuer({ secret, clock }).issue("session-1", 300);
    const expiry = Math.floor(T0 / 1000) + 300;
    expect(c.username).toBe(`${expiry}:session-1`);
    expect(c.credential).toBe(
      createHmac("sha1", secret).update(`${expiry}:session-1`).digest("base64"),
    );
    expect(verifyTurnCredential(secret, c.username, c.credential, { now: T0 })).toEqual({
      ok: true,
      scope: "session-1",
      expiresAt: expiry,
    });
  });

  it("rejects expired, forged, wrong-scope and over-long credentials", () => {
    const clock = manualClock();
    const issuer = new TurnCredentialIssuer({ secret, clock });
    const c = issuer.issue("session-1", 300);
    expect(
      verifyTurnCredential(secret, c.username, c.credential, { now: T0 + 301_000 }),
    ).toMatchObject({ reason: "expired" });
    expect(
      verifyTurnCredential("another-secret-0123456789", c.username, c.credential, { now: T0 }),
    ).toMatchObject({ reason: "bad credential" });
    const extended = `${Math.floor(T0 / 1000) + 99999}:session-1`;
    expect(verifyTurnCredential(secret, extended, c.credential, { now: T0 })).toMatchObject({
      reason: "bad credential",
    });
    expect(
      verifyTurnCredential(secret, c.username, c.credential, {
        now: T0,
        expectedScope: "session-2",
      }),
    ).toMatchObject({ reason: "wrong scope" });
    const longUser = `${Math.floor(T0 / 1000) + 99999}:session-1`;
    expect(
      verifyTurnCredential(secret, longUser, turnPassword(secret, longUser), {
        now: T0,
        maxTtlSeconds: 3600,
      }),
    ).toMatchObject({ reason: "lifetime exceeds maximum" });
    expect(verifyTurnCredential(secret, "garbage", "x", { now: T0 })).toMatchObject({
      reason: "malformed username",
    });
    expect(() => issuer.issue("bad:scope")).toThrow();
    expect(() => issuer.issue("s", 99999)).toThrow();
    expect(() => new TurnCredentialIssuer({ secret: "short" })).toThrow();
  });
});

describe("TURN relay authorization", () => {
  function setup() {
    const clock = manualClock();
    const issuer = new TurnCredentialIssuer({ secret, clock });
    const authz = new TurnRelayAuthorizer({ secret, clock, maxTtlSeconds: 3600 });
    expect(
      authz.registerSession("session-1", {
        peers: ["93.184.216.34", "[2606:4700::1111]"],
        byteBudget: 10_000,
        maxAllocations: 2,
      }).ok,
    ).toBe(true);
    return { clock, issuer, authz, cred: issuer.issue("session-1", 600) };
  }

  it("refuses open-proxy use: only registered peers of the scoped session are reachable", () => {
    const { authz, cred } = setup();
    const { username: u, credential: p } = cred;
    expect(authz.authorizeAllocation(u, p).ok).toBe(true);
    expect(authz.authorizePeer(u, p, "93.184.216.34").ok).toBe(true);
    expect(authz.authorizePeer(u, p, "2606:4700::1111").ok).toBe(true);
    expect(authz.authorizePeer(u, p, "1.1.1.1")).toMatchObject({
      reason: "destination not registered for session",
    });
    expect(authz.authorizePeer(u, p, "127.0.0.1")).toMatchObject({ reason: "non-public peer" });
    expect(authz.authorizePeer(u, p, "169.254.169.254")).toMatchObject({
      reason: "non-public peer",
    });
    expect(authz.authorizePeer(u, p, "metadata.internal")).toMatchObject({
      reason: "peer must be an IP literal",
    });
  });

  it("rejects credentials for unregistered sessions and private peer registration", () => {
    const { authz, issuer } = setup();
    const other = issuer.issue("session-9");
    expect(authz.authorizeAllocation(other.username, other.credential)).toMatchObject({
      reason: "unknown session",
    });
    expect(authz.registerSession("s2", { peers: ["10.0.0.1"], byteBudget: 1 })).toMatchObject({
      reason: "non-public peer",
    });
    const dev = new TurnRelayAuthorizer({ secret, allowPrivatePeers: true });
    expect(dev.registerSession("s2", { peers: ["10.0.0.1"], byteBudget: 1 }).ok).toBe(true);
  });

  it("enforces allocation and byte quotas, and expiry", () => {
    const { authz, cred, clock } = setup();
    const { username: u, credential: p } = cred;
    expect(authz.authorizeAllocation(u, p).ok).toBe(true);
    expect(authz.authorizeAllocation(u, p).ok).toBe(true);
    expect(authz.authorizeAllocation(u, p)).toMatchObject({ reason: "allocation quota exceeded" });
    authz.releaseAllocation(u);
    expect(authz.authorizeAllocation(u, p).ok).toBe(true);
    expect(authz.chargeBytes(u, p, 6000)).toEqual({ ok: true, remaining: 4000 });
    expect(authz.chargeBytes(u, p, 5000)).toMatchObject({
      ok: false,
      reason: "byte quota exceeded",
    });
    expect(authz.chargeBytes(u, p, 1)).toMatchObject({ ok: false });
    clock.advance(601_000);
    expect(authz.authorizePeer(u, p, "93.184.216.34")).toMatchObject({ reason: "expired" });
    authz.endSession("session-1");
  });
});
