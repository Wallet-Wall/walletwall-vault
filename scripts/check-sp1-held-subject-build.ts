/**
 * Compare canonical builds with the subject HEAD is held to: the latest designation's own, or its latest recorded host
 * revision's (scripts/lib/sp1-host-revision.ts; docs/SP1_Implementation_Pin_Designation_Registry.md, "Host revisions").
 *
 * scripts/check-sp1-canonical-build.ts compares a rebuild with the latest designation's own subject, so on a recorded
 * host revision it reports PROCEDURE_DRIFT ("built another subject") even when the ELF and the vkey are reproduced.
 * That script and its library cannot change without re-deriving d1's committed rebuild observation, which names them
 * by sha256 and which other records bind by digest. This script is the revision-aware comparison, with the same
 * arguments, the same derivation (the same library functions, unchanged) and the same exit rule; only the subject the
 * builds are held to differs, and only when a revision is recorded and validates.
 *
 * Usage (as the workflow's compare step would call it):
 *   npx tsx scripts/check-sp1-held-subject-build.ts --build <host-id>=<driver-output-dir> [--build ...]
 *     --recompute <outside-recompute-record> [--recompute ...] --min-hosts <n> [--records <dir>]
 *
 * It is not called by .github/workflows/sp1-canonical-build.yml today: switching the compare step to it is a workflow
 * change. Reads files only; no network, no transactions.
 * Research prototype. Not audited. Testnet/local only. Do not use real funds.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";

import {
  canonicalBuildErrors,
  canonicalBuildVerdict,
  canonicalToolDigests,
  collectBuild,
  deriveCanonicalObservation,
  parseVkeyRecompute,
  writeCanonicalRecords,
} from "./lib/sp1-canonical-build";
import { heldSubjectOf, latestDesignation, readDesignations } from "./lib/sp1-designation";
import { hostRevisionErrors, readHostRevisions } from "./lib/sp1-host-revision";

function args(name: string): string[] {
  const out: string[] = [];
  process.argv.forEach((a, i) => {
    if (a === name && process.argv[i + 1] !== undefined) out.push(process.argv[i + 1]);
  });
  return out;
}

try {
  const designations = readDesignations();
  const d = latestDesignation(designations);
  if (!d) throw new Error("no designation exists");
  // A revision is followed only when every committed revision is what its own evidence derives.
  const invalid = hostRevisionErrors(".", designations);
  if (invalid.length > 0) throw new Error(`the recorded host revisions are invalid:\n - ${invalid.join("\n - ")}`);
  const { subject, revision } = heldSubjectOf(d, readHostRevisions("."));
  const held = { ...d, subject };
  const minimumHosts = Number(args("--min-hosts")[0] ?? "2");
  if (!Number.isInteger(minimumHosts) || minimumHosts < 1) {
    throw new Error(`--min-hosts takes a positive integer, not ${args("--min-hosts")[0]}`);
  }
  const builds = args("--build").map((spec) => {
    const at = spec.indexOf("=");
    if (at <= 0) throw new Error(`--build takes <host-id>=<dir>, not ${spec}`);
    return { hostId: spec.slice(0, at), dir: resolve(spec.slice(at + 1)) };
  });
  const recomputeFiles = args("--recompute")
    .map((file) => resolve(file))
    .sort((a, b) => basename(a).localeCompare(basename(b)));
  const observation = deriveCanonicalObservation({
    designation: d.id,
    builds: builds.map((b) => collectBuild(b.dir, b.hostId)),
    recomputes: recomputeFiles.map((file) => parseVkeyRecompute(readFileSync(file, "utf8"))),
    tools: canonicalToolDigests("."),
  });
  const records = args("--records")[0];
  if (records !== undefined) {
    const dir = resolve(records);
    writeCanonicalRecords(dir, builds, recomputeFiles);
    mkdirSync(dirname(dir), { recursive: true });
    writeFileSync(`${dir}.raw.json`, `${JSON.stringify(observation, null, 2)}\n`);
    console.log(`wrote ${records}.raw.json, derived from the records under ${records}/`);
  }
  const verdict = canonicalBuildVerdict(observation, held, { minimumHosts });
  const errors = canonicalBuildErrors(observation, held, { minimumHosts });
  const whose = revision === null ? `designation ${d.id}` : `designation ${d.id} as host revision ${revision.id}`;
  console.log(`CANONICAL_BUILD_STATUS=${verdict} (${builds.map((b) => b.hostId).join(", ")}; ${whose})`);
  if (verdict !== "REPRODUCED") {
    throw new Error(`${verdict === "PROGRAM_IDENTITY_DRIFT" ? "STOP: " : ""}${verdict}:\n - ${errors.join("\n - ")}`);
  }
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
}
