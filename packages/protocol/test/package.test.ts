import { describe, expect, it } from "vitest";
import { generateKeyPair, randomBytes } from "@teamshare/crypto";
import {
  assembleFile,
  checkManifestShape,
  checkPackagePath,
  decodeSigned,
  encodeSigned,
  preparePackage,
  signObject,
  verifySignature,
  type Manifest,
} from "../src/index.js";

const creator = generateKeyPair();
const files = [
  { path: "master.m3u8", contentType: "application/vnd.apple.mpegurl", bytes: randomBytes(300) },
  { path: "v0/init.mp4", contentType: "video/mp4", bytes: randomBytes(1000) },
  { path: "v0/seg0.m4s", contentType: "video/iso.segment", bytes: randomBytes(2500) },
  { path: "empty.txt", contentType: "text/plain", bytes: new Uint8Array(0) },
];
const base = {
  creator: creator.publicKey,
  publication: "pkg",
  kind: "vod" as const,
  now: 1,
  chunkSize: 1024,
};

describe("multi-file packages", () => {
  it("chunks each file independently and reassembles any single file", () => {
    const p = preparePackage(files, base);
    checkManifestShape(p.manifestBody);
    expect(p.manifestBody.files?.map((f) => f.chunkCount)).toEqual([1, 1, 3, 1]);
    const seg = p.manifestBody.files![2]!;
    const chunks = p.chunkData.slice(seg.firstChunk, seg.firstChunk + seg.chunkCount);
    expect(assembleFile(p.manifestBody, "v0/seg0.m4s", chunks)).toEqual(files[2]!.bytes);
    expect(assembleFile(p.manifestBody, "empty.txt", [p.chunkData[5]!])).toEqual(new Uint8Array(0));
  });

  it("round-trips through a signed manifest", () => {
    const p = preparePackage(files, base);
    const signed = signObject<Manifest>("manifest", p.manifestBody, creator);
    const back = decodeSigned<Manifest>(encodeSigned(signed), "manifest");
    expect(verifySignature(back)).toBe(true);
    expect(back.body.files).toEqual(p.manifestBody.files);
  });

  it("encrypts with global chunk indexes so chunks cannot be swapped between files", () => {
    const key = randomBytes(32);
    const p = preparePackage(
      [
        { path: "a", contentType: "x", bytes: randomBytes(10) },
        { path: "b", contentType: "x", bytes: randomBytes(10) },
      ],
      { ...base, key },
    );
    expect(assembleFile(p.manifestBody, "a", [p.chunkData[0]!], key).length).toBe(10);
    expect(() => assembleFile(p.manifestBody, "a", [p.chunkData[1]!], key)).toThrow(/verification/);
    // Even a manifest edited to point "a" at chunk 1 must fail decryption (AAD binds the index).
    const m = structuredClone(p.manifestBody);
    m.chunks[0] = m.chunks[1]!;
    expect(() => assembleFile(m, "a", [p.chunkData[1]!], key)).toThrow(/decryption failed/);
    expect(() => assembleFile(p.manifestBody, "a", [p.chunkData[0]!], randomBytes(32))).toThrow();
  });

  it("rejects traversal and malformed paths", () => {
    for (const bad of ["../x", "a/../b", "/abs", "a\\b", "", "a//b", "./a", "C:x", "a/"]) {
      expect(() => checkPackagePath(bad), bad).toThrow();
    }
    expect(() => preparePackage([files[0]!, files[0]!], base)).toThrow(/duplicate/);
  });

  it("rejects inconsistent file tables", () => {
    const p = preparePackage(files, base);
    const gap = structuredClone(p.manifestBody);
    gap.files![1]!.firstChunk = 2;
    expect(() => checkManifestShape(gap)).toThrow(/contiguous/);
    const size = structuredClone(p.manifestBody);
    size.files![2]!.size = 100;
    expect(() => checkManifestShape(size)).toThrow();
    const sum = structuredClone(p.manifestBody);
    sum.size += 1;
    expect(() => checkManifestShape(sum)).toThrow(/sum/);
  });
});
