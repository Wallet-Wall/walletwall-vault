/**
 * Validate a successor designation's canonical rebuild evidence
 * (evidence/zk/sp1-impl/observations/canonical-rebuild-successors/<designation>/, scripts/lib/sp1-canonical-successor.ts).
 *
 *   npm run validate:sp1-canonical-successor [-- --designation <id>] [--min-hosts <n>]
 *
 * The designation defaults to the latest. d1's observation is judged by the existing check
 * (canonicalRebuildEvidenceErrors on CANONICAL_REBUILD_OBSERVATION_REL) and is not touched here. Reads files and git
 * only; no network, no docker. Exits non-zero on REFUSED. Research prototype. Not audited.
 */
import { fileURLToPath } from "node:url";

import {
  canonicalSuccessorDirRel,
  canonicalSuccessorEvidence,
  canonicalSuccessorState,
} from "./lib/sp1-canonical-successor";
import { latestDesignation, readDesignations } from "./lib/sp1-designation";
import { runScript } from "./lib/run-script";

const REPO = fileURLToPath(new URL("..", import.meta.url));

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name);
  if (i === -1) return undefined;
  const v = process.argv[i + 1];
  if (v === undefined || v.startsWith("--")) throw new Error(`${name} needs a value`);
  return v;
}

runScript(async () => {
  const designation = arg("--designation") ?? latestDesignation(readDesignations(REPO))?.id;
  if (designation === undefined) throw new Error("no designation is committed");
  const minimumHosts = Number(arg("--min-hosts") ?? "1");
  if (!Number.isInteger(minimumHosts) || minimumHosts < 1) throw new Error("--min-hosts takes a positive integer");
  const e = canonicalSuccessorEvidence(REPO, designation, { minimumHosts });
  const state = canonicalSuccessorState(e);
  if (state === "REFUSED") throw new Error(`the canonical rebuild evidence is refused:\n - ${e.errors.join("\n - ")}`);
  console.log(
    state === "NO_RECORD"
      ? `OK: ${canonicalSuccessorDirRel(designation)} does not exist; ${designation} has no committed canonical rebuild.`
      : `OK: ${e.observations.length} observation(s) reproduce ${designation} (${minimumHosts}+ host${minimumHosts === 1 ? "" : "s"}), ` +
          "each re-derived from its committed records with this tree's driver and checker, with its recompute provenance, " +
          "committed and append-only. No proving authority is granted.",
  );
});
