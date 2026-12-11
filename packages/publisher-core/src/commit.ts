import { toHex } from "@teamshare/crypto";
import { objectId } from "@teamshare/protocol";
import type { ChunkStore } from "@teamshare/storage";
import { metaFromJob, type Committer } from "./pipeline.js";
import type { CatalogWriter } from "./catalog.js";
import { verifyManifestForCommit } from "./catalog.js";
import type { KeyStore } from "./keys.js";
import { verifyServerCopy } from "./servercopy.js";
import { ConflictError, nowSec, type Clock } from "./util.js";

/**
 * Server-side commit used by server jobs: the complete copy must already be in the server's
 * chunk store and verify before the catalog entry is written (server-copy invariant).
 */
export function localCommitter(opts: {
  catalog: CatalogWriter;
  store: ChunkStore;
  keys: KeyStore;
  seed?: (publication: string) => Promise<void>;
  clock?: Clock;
}): Committer {
  const clock = opts.clock ?? nowSec;
  return {
    async commit(job, bytes) {
      const m = verifyManifestForCommit(bytes, opts.catalog.trust);
      const existing = opts.catalog.record(m.body.publication);
      if (existing) {
        if (existing.manifestHash === toHex(objectId(m)))
          return { catalogSeq: existing.committedSeq };
        throw new ConflictError("publication id already used by another manifest");
      }
      const report = await verifyServerCopy(
        opts.store,
        toHex(opts.catalog.trust.root),
        m.body,
        clock(),
      );
      if (!report.complete)
        throw new Error(`server copy incomplete: ${report.missing.length} chunks missing`);
      if (m.body.encryption && !opts.keys.get(m.body.publication))
        throw new Error("private publication has no key");
      const rec = opts.catalog.publish(bytes, metaFromJob(job, "server"));
      return { catalogSeq: rec.committedSeq };
    },
    ...(opts.seed ? { seed: opts.seed } : {}),
  };
}
