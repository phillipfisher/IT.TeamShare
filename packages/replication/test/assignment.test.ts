import { describe, expect, it } from "vitest";
import { sign } from "@teamshare/crypto";
import { decode, encode, signObject, type CborValue, type Revocation } from "@teamshare/protocol";
import {
  AssignmentBook,
  AssignmentError,
  assignmentId,
  chunkBytes,
  chunkCount,
  decodeAssignment,
  encodeAssignment,
  type SignedAssignment,
} from "../src/index.js";
import { NOW, creatorWorld, policy } from "./fixtures.js";

const code = (f: () => unknown): string => {
  try {
    f();
  } catch (e) {
    return (e as AssignmentError).code;
  }
  return "none";
};

function setup(scopes?: string[]) {
  const w = creatorWorld(undefined, scopes);
  let now = NOW;
  const trust = w.trust(() => now);
  const book = new AssignmentBook();
  book.addCreator(trust);
  return { w, book, trust, at: (t: number) => (now = t) };
}

describe("signed publisher assignments", () => {
  it("round-trips through canonical CBOR and is accepted from the server delegate", () => {
    const { w, book } = setup();
    const a = w.assign({
      policies: [policy("p1"), policy("p2", { kind: "live" })],
      tombstones: ["old"],
    });
    const decoded = decodeAssignment(encodeAssignment(a));
    expect(assignmentId(decoded)).toBe(assignmentId(a));
    expect(book.accept(decoded, NOW)).toBe("accepted");
    const cur = book.get(w.hex, NOW);
    expect(cur?.assignment.policies.map((p) => p.publication)).toEqual(["p1", "p2"]);
    expect(cur?.expired).toBe(false);
  });

  it("carries an explicit chunk count for multi-file packages and validates it", () => {
    const { w, book } = setup();
    const multi = policy("pkg", { size: 250, chunkCount: 5 });
    const decoded = decodeAssignment(encodeAssignment(w.assign({ policies: [multi] })));
    expect(book.accept(decoded, NOW)).toBe("accepted");
    const p = decoded.body.policies[0]!;
    expect(chunkCount(p)).toBe(5);
    expect([0, 4, 5].map((i) => chunkBytes(p, i))).toEqual([50, 50, 0]);
    expect(code(() => w.assign({ policies: [policy("x", { size: 400, chunkCount: 3 })] }))).toBe(
      "bad-assignment",
    );
    // Manifest bodies: exact per-file sizes (files of 150 and 30 bytes, chunkSize 100).
    const files = [
      { size: 150, firstChunk: 0, chunkCount: 2 },
      { size: 30, firstChunk: 2, chunkCount: 1 },
    ];
    const m = { size: 180, chunkSize: 100, files };
    expect(chunkCount(m)).toBe(3);
    expect([0, 1, 2].map((i) => chunkBytes(m, i))).toEqual([100, 50, 30]);
  });

  it("rejects tampering, wrong signer roles, missing scope and revoked delegates", () => {
    const { w, book, trust } = setup();
    const a = w.assign({ policies: [policy("p1")] });
    const tampered: SignedAssignment = {
      ...a,
      body: { ...a.body, policies: [policy("p1", { minReplicas: 1 })] },
    };
    expect(code(() => book.accept(tampered, NOW))).toBe("bad-signature");
    expect(code(() => book.accept(w.assign({ policies: [] }, w.desktop), NOW))).toBe(
      "unauthorized",
    );

    const noScope = setup(["catalog", "publish"]);
    expect(code(() => noScope.book.accept(noScope.w.assign({ policies: [] }), NOW))).toBe(
      "unauthorized",
    );

    trust.addRevocation(
      signObject<Revocation>(
        "revocation",
        { creator: w.root.publicKey, delegate: w.server.publicKey, at: NOW },
        w.root,
      ),
    );
    expect(code(() => book.accept(a, NOW))).toBe("unauthorized");
    // The root key itself may always assign.
    expect(book.accept(w.assign({ policies: [] }, w.root), NOW)).toBe("accepted");
  });

  it("is domain separated from other signed objects", () => {
    const { w, book } = setup();
    const a = w.assign({ policies: [policy("p1")] });
    const { sig: _sig, ...unsigned } = decode(encodeAssignment(a)) as { [k: string]: CborValue };
    void _sig;
    const forged = {
      ...a,
      sig: sign("teamshare/v1/catalog-entry", encode(unsigned), w.server.secretKey),
    };
    expect(code(() => book.accept(forged, NOW))).toBe("bad-signature");
    const correct = {
      ...a,
      sig: sign("teamshare/v1/assignment", encode(unsigned), w.server.secretKey),
    };
    expect(book.accept(correct, NOW)).toBe("accepted");
  });

  it("rejects wrong or unenrolled creators", () => {
    const { w, book } = setup();
    const other = creatorWorld();
    expect(code(() => book.accept(other.assign({ policies: [] }), NOW))).toBe("wrong-creator");
    // A delegate of creator A cannot issue an assignment naming creator B.
    const mixed = other.assign({ policies: [] });
    const resigned = w.assign({ creator: other.root.publicKey, policies: [] });
    expect(code(() => book.accept(resigned, NOW))).toBe("wrong-creator");
    book.addCreator(other.trust(() => NOW));
    expect(code(() => book.accept(resigned, NOW))).toBe("unauthorized");
    expect(book.accept(mixed, NOW)).toBe("accepted");
  });

  it("rejects replays and stale sequence numbers; resolves equivocation deterministically", () => {
    const { w } = setup();
    const a1 = w.assign({ seq: 1, policies: [policy("p1")] });
    const a2 = w.assign({ seq: 2, policies: [policy("p1", { minReplicas: 3 })] });
    const b2 = w.assign({ seq: 2, policies: [policy("p1", { minReplicas: 4 })] });

    const run = (order: SignedAssignment[]) => {
      const book = new AssignmentBook();
      book.addCreator(w.trust(() => NOW));
      const results = order.map((x) => book.accept(x, NOW));
      return { results, id: book.get(w.hex, NOW)?.id };
    };
    const x = run([a1, a2, b2]);
    const y = run([a1, b2, a2]);
    expect(x.id).toBe(y.id);
    expect(x.results[2]).toMatch(/^conflict-/);

    const book = new AssignmentBook();
    book.addCreator(w.trust(() => NOW));
    book.accept(a2, NOW);
    expect(code(() => book.accept(a1, NOW))).toBe("replay");
    expect(book.accept(a2, NOW)).toBe("unchanged");
  });

  it("refuses to introduce expired assignments but keeps the last verified policy in force", () => {
    const { w, book } = setup();
    const a = w.assign({ policies: [policy("p1")], issuedAt: NOW - 10, expires: NOW + 100 });
    expect(code(() => book.accept(a, NOW + 100))).toBe("expired");
    expect(code(() => book.accept(w.assign({ policies: [], issuedAt: NOW + 50 }), NOW))).toBe(
      "not-yet-valid",
    );
    expect(book.accept(a, NOW)).toBe("accepted");
    const later = book.get(w.hex, NOW + 10_000);
    expect(later?.expired).toBe(true);
    expect(later?.assignment.policies).toHaveLength(1);
  });

  it("validates structure", () => {
    const { w } = setup();
    expect(code(() => w.assign({ policies: [policy("p"), policy("p")] }))).toBe("bad-assignment");
    expect(code(() => w.assign({ policies: [policy("p")], tombstones: ["p"] }))).toBe(
      "bad-assignment",
    );
    expect(code(() => w.assign({ policies: [policy("p", { minReplicas: 0 })] }))).toBe(
      "bad-assignment",
    );
    expect(code(() => w.assign({ policies: [], seq: 0 }))).toBe("bad-assignment");
    const bytes = encodeAssignment(w.assign({ policies: [policy("p")] }));
    expect(code(() => decodeAssignment(bytes.subarray(0, bytes.length - 1)))).toBe("bad-encoding");
  });
});
