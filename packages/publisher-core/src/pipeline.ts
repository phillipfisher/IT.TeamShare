import { mkdir, rm, readFile, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { toHex, type KeyPair } from "@teamshare/crypto";
import {
  encodeHls,
  contentTypeFor,
  packageHls,
  packageLargeFile,
  planLadder,
  probe,
  type LadderPlan,
  type ProbeResult,
  type Tools,
} from "@teamshare/media";
import {
  DEFAULT_CHUNK_SIZE,
  encodeSigned,
  objectId,
  signObject,
  type Manifest,
  type PrepareOptions,
} from "@teamshare/protocol";
import type { ChunkStore } from "@teamshare/storage";
import type { PublicationMeta } from "./catalog.js";
import type { Job, JobContext, JobExecutor } from "./jobs.js";
import type { KeyStore } from "./keys.js";
import { rejectPlaylistInput } from "./paths.js";
import { atomicWriteFile, newId, nowSec, throwIfAborted, type Clock } from "./util.js";

/** Makes a signed manifest authoritative: the server commits locally, a desktop uploads first. */
export interface Committer {
  commit(job: Job, manifestBytes: Uint8Array, ctx: JobContext): Promise<{ catalogSeq: number }>;
  /** Optional post-commit step (e.g. start serving the new chunks to Agents). */
  seed?(publication: string): Promise<void>;
}

export interface PipelineDeps {
  creator: Uint8Array;
  /** Delegated server or desktop key that signs manifests. */
  signer: KeyPair;
  store: ChunkStore;
  keys: KeyStore;
  workDir: string;
  committer: Committer;
  tools?: Tools;
  chunkSize?: number;
  clock?: Clock;
  /** Test/metrics hook: called whenever FFmpeg encoding actually starts. */
  onEncodeStart?: (jobId: string) => void;
}

export const jobDir = (workDir: string, jobId: string): string => join(workDir, jobId);
const MARKER = ".encoded-complete";

/** Package file names must match the protocol path grammar; display names are kept in metadata. */
export function packageFileName(name: string): string {
  const cleaned = name.replace(/[^A-Za-z0-9._-]/g, "_").slice(-120);
  return /^\.*$/.test(cleaned) ? "file" : cleaned.replace(/^\.+/, "");
}

export function metaFromJob(job: Job, origin: PublicationMeta["origin"]): PublicationMeta {
  return {
    title: job.spec.title,
    release: job.spec.release,
    publishAt: job.spec.publishAt,
    access: job.spec.access,
    origin,
  };
}

/** Reads the signed manifest a job produced (survives restarts). */
export async function readJobManifest(workDir: string, jobId: string): Promise<Uint8Array> {
  return new Uint8Array(await readFile(join(jobDir(workDir, jobId), "manifest.cbor")));
}

/**
 * The shared publish pipeline: probe, encode (target-size via planLadder), package (public or
 * per-publication AEAD), store chunks, sign, commit, seed. Each stage persists its result, so
 * a restarted job skips completed stages; an interrupted encode restarts from scratch.
 */
export function createPipeline(deps: PipelineDeps): JobExecutor {
  const clock = deps.clock ?? nowSec;
  const creatorHex = toHex(deps.creator);
  return async (job, ctx) => {
    const dir = jobDir(deps.workDir, job.id);
    const hlsDir = join(dir, "hls");
    await mkdir(dir, { recursive: true });
    let state = ctx.job().state;
    const publication = state.publication ?? newId();
    if (!state.publication) state = ctx.update({ state: { publication } }).state;

    if (!state.manifestHash) {
      let manifest: Manifest;
      const key = job.spec.private ? deps.keys.getOrCreate(publication) : undefined;
      const base: PrepareOptions = {
        creator: deps.creator,
        publication,
        kind: job.spec.kind,
        metadata: job.spec.private ? {} : { title: job.spec.title },
        chunkSize: deps.chunkSize ?? DEFAULT_CHUNK_SIZE,
        now: clock(),
        ...(key ? { key: key.key, keyEpoch: key.epoch } : {}),
      };

      if (job.spec.kind === "vod") {
        ctx.update({ stage: "probe", progress: 0.02 });
        await rejectPlaylistInput(job.spec.source);
        const src: ProbeResult = (state["probe"] as ProbeResult | undefined) ?? {
          ...(await probe(job.spec.source, deps.tools)),
        };
        const plan: LadderPlan =
          (state["plan"] as LadderPlan | undefined) ??
          planLadder(src, {
            ...(job.spec.targetBytes !== undefined ? { targetBytes: job.spec.targetBytes } : {}),
            ...(job.spec.maxRenditions !== undefined
              ? { maxRenditions: job.spec.maxRenditions }
              : {}),
          });
        state = ctx.update({
          state: {
            probe: src,
            plan,
            warnings: plan.warnings,
            estimatedBytes: plan.estimatedBytes,
            targetMet: plan.targetMet,
          },
        }).state;
        throwIfAborted(ctx.signal);

        const done = await stat(join(hlsDir, MARKER)).catch(() => null);
        if (!state.encoded || !done) {
          ctx.update({ stage: "encode", progress: 0.05 });
          await rm(hlsDir, { recursive: true, force: true });
          deps.onEncodeStart?.(job.id);
          await encodeHls(job.spec.source, hlsDir, src, plan, {
            signal: ctx.signal,
            ...(deps.tools ? { tools: deps.tools } : {}),
            ...(job.spec.segmentSeconds ? { segmentSeconds: job.spec.segmentSeconds } : {}),
            onProgress: (s) => {
              ctx.update({ progress: 0.05 + 0.6 * Math.min(1, s / src.durationSec) });
            },
          }).catch((e: unknown) => {
            throwIfAborted(ctx.signal);
            throw e;
          });
          await writeFile(join(hlsDir, MARKER), "");
          state = ctx.update({ state: { encoded: true } }).state;
        }
        throwIfAborted(ctx.signal);

        ctx.update({ stage: "package", progress: 0.7 });
        // A previous attempt may have stored chunks with different nonces: start clean.
        await deps.store.deletePublication(creatorHex, publication);
        const prepared = await packageHls(hlsDir, base);
        ctx.update({ stage: "store", progress: 0.75 });
        for (const c of prepared.chunkData) {
          throwIfAborted(ctx.signal);
          await deps.store.put(creatorHex, publication, c);
        }
        manifest = prepared.manifestBody;
      } else {
        ctx.update({ stage: "package", progress: 0.1 });
        await deps.store.deletePublication(creatorHex, publication);
        const fileName = packageFileName(job.spec.sourceName);
        manifest = await packageLargeFile(
          job.spec.source,
          { ...base, fileName, contentType: contentTypeFor(fileName) },
          async (_i, stored) => {
            throwIfAborted(ctx.signal);
            await deps.store.put(creatorHex, publication, stored);
          },
        );
      }
      throwIfAborted(ctx.signal);

      ctx.update({ stage: "sign", progress: 0.85 });
      const signed = signObject("manifest", manifest, deps.signer);
      await atomicWriteFile(join(dir, "manifest.cbor"), encodeSigned(signed));
      state = ctx.update({
        state: { manifestHash: toHex(objectId(signed)), totalChunks: manifest.chunks.length },
      }).state;
    }

    if (state.catalogSeq === undefined) {
      throwIfAborted(ctx.signal);
      ctx.update({ stage: "commit", progress: 0.9 });
      const bytes = await readJobManifest(deps.workDir, job.id);
      const { catalogSeq } = await deps.committer.commit(job, bytes, ctx);
      ctx.update({ state: { catalogSeq, committed: true } });
    }

    // Committed: a late cancel no longer applies (deleting is a catalog tombstone).
    ctx.update({ stage: "seed", progress: 0.97 });
    await deps.committer.seed?.(publication);
    if (job.spec.kind === "vod") await rm(hlsDir, { recursive: true, force: true });
  };
}

/** Removes uncommitted output of a cancelled job. The source file is never touched. */
export async function discardJobOutput(
  job: Job,
  deps: Pick<PipelineDeps, "store" | "keys" | "workDir" | "creator">,
): Promise<void> {
  if (job.state["committed"]) return;
  const pub = job.state.publication;
  if (pub) {
    await deps.store.deletePublication(toHex(deps.creator), pub);
    deps.keys.delete(pub);
  }
  await rm(jobDir(deps.workDir, job.id), { recursive: true, force: true });
}
