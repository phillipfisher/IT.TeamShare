import { describe, expect, it } from "vitest";
import { generateKeyPair, sign, toHex } from "@teamshare/crypto";
import { verifyAnswerProof } from "@teamshare/browser-core";
import { ANSWER_DOMAIN, answerProofMessage, sdpFingerprint } from "../src/index.js";

const sdp = (fp: string): string => `v=0\r\na=fingerprint:sha-256 ${fp}\r\n`;
const OFFER = sdp("AA:BB:CC");
const ANSWER = sdp("11:22:33");

describe("Agent identity bound to DTLS fingerprints", () => {
  const agent = generateKeyPair();
  const proof = toHex(
    sign(
      ANSWER_DOMAIN,
      answerProofMessage(sdpFingerprint(ANSWER) as string, sdpFingerprint(OFFER) as string),
      agent.secretKey,
    ),
  );

  it("accepts the pinned Agent's proof", () => {
    expect(verifyAnswerProof(toHex(agent.publicKey), OFFER, ANSWER, proof)).toBe(true);
  });

  it("rejects a different key, a swapped answer, a replay to another offer, or no proof", () => {
    const other = toHex(generateKeyPair().publicKey);
    expect(verifyAnswerProof(other, OFFER, ANSWER, proof)).toBe(false);
    expect(verifyAnswerProof(toHex(agent.publicKey), OFFER, sdp("99:99:99"), proof)).toBe(false);
    expect(verifyAnswerProof(toHex(agent.publicKey), sdp("DE:AD"), ANSWER, proof)).toBe(false);
    expect(verifyAnswerProof(toHex(agent.publicKey), OFFER, ANSWER, undefined)).toBe(false);
    expect(verifyAnswerProof(toHex(agent.publicKey), OFFER, "v=0", proof)).toBe(false);
  });
});
