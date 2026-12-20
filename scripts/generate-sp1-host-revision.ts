/**
 * Record (and validate) an SP1 host revision in evidence/zk/sp1/host-revisions/; see scripts/lib/sp1-host-revision.ts.
 *
 * Usage:
 *   npm run sp1:host-revision -- --observation <canonical-rebuild>.raw.json --reason "<why>"
 *        # from the checker's output for the revised subject (scripts/check-sp1-canonical-build.ts --records, or the
 *        # canonical-rebuild-evidence artifact of .github/workflows/sp1-canonical-build.yml): copies the observation
 *        # and its raw records into the repository, then derives the next revision of the latest designation from
 *        # the copied bytes. Refuses unless the rebuild reproduced the designation's ELF and vkey on two hosts and
 *        # only zkvm/host/Cargo.lock differs from the designation's subject.
 *   npm run validate:sp1-host-revisions
 *        # regenerate every committed revision from its committed evidence and compare
 *
 * A revision and its evidence are written once and never rewritten. No transactions, no deploys, no network.
 * Research prototype. Not audited. Testnet/local only. Do not use real funds.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";

import { CANONICAL_BUILD_RECORDS, recordsDirOf, type CanonicalBuildObservation } from "./lib/sp1-canonical-build";
import { designationSetErrors, latestDesignation, readDesignations } from "./lib/sp1-designation";
import {
  HOST_REVISIONS_DIR,
  HOST_REVISION_OBSERVATIONS_DIR,
  deriveHostRevision,
  designatedSourceManifest,
  hostRevisionErrors,
  hostRevisionIdOf,
  hostRevisionObservationRel,
  readHostRevisions,
  serializeHostRevision,
} from "./lib/sp1-host-revision";
import { createEvidenceOutputDirectory, writeNewFiles } from "./lib/write-once";

const sha256Hex = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");

function arg(name: string): string {
  const i = process.argv.indexOf(name);
  const value = i === -1 ? undefined : process.argv[i + 1];
  if (!value) throw new Error(`${name} is required`);
  return value;
}

const filesUnder = (dir: string): string[] =>
  readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? filesUnder(path) : [path];
  });

function record(): void {
  const from = resolve(arg("--observation"));
  const reason = arg("--reason");
  if (!from.endsWith(".raw.json") || !existsSync(from)) throw new Error(`${from} is no observation (.raw.json)`);
  const fromRecords = recordsDirOf(from);
  if (!existsSync(join(fromRecords, "builds")) || !existsSync(join(fromRecords, "vkey-recompute"))) {
    throw new Error(`the raw records of ${from} are missing (${fromRecords}/builds, ${fromRecords}/vkey-recompute)`);
  }
  const set = readDesignations();
  const invalid = designationSetErrors(set);
  if (invalid.length > 0) throw new Error(`the committed designations are invalid:\n - ${invalid.join("\n - ")}`);
  const d = latestDesignation(set);
  if (!d) throw new Error("no designation exists");
  const earlier = readHostRevisions().filter((r) => r.designation.id === d.id);
  const id = hostRevisionIdOf(d.id, earlier.length + 1);
  const observationRel = hostRevisionObservationRel(id);
  const recordsRel = recordsDirOf(observationRel);

  // Derive first, from the bytes as they will be committed (LF), so nothing is written for a refused observation.
  const observationText = readFileSync(from, "utf8").replace(/\r\n/g, "\n");
  const revision = deriveHostRevision({
    designation: d,
    designatedManifest: designatedSourceManifest(d, "."),
    earlier,
    observation: JSON.parse(observationText) as CanonicalBuildObservation,
    observationRef: { path: observationRel, sha256: sha256Hex(observationText) },
    reason,
  });

  // Only what the checker reads is copied: each build's records and the recompute records (never an ELF or archive).
  const copies: [string, string][] = [[resolve(observationRel), observationText]];
  for (const file of filesUnder(fromRecords)) {
    const rel = relative(fromRecords, file).replace(/\\/g, "/");
    const parts = rel.split("/");
    const isBuildRecord = parts[0] === "builds" && CANONICAL_BUILD_RECORDS.includes(parts.slice(2).join("/"));
    const isRecompute = parts[0] === "vkey-recompute" && parts.length === 2 && rel.endsWith(".txt");
    if (!isBuildRecord && !isRecompute) continue;
    copies.push([resolve(recordsRel, rel), readFileSync(file, "utf8")]);
  }
  for (const dir of new Set(copies.map(([path]) => resolve(path, "..")))) {
    createEvidenceOutputDirectory(dir, process.cwd());
  }
  createEvidenceOutputDirectory(resolve(HOST_REVISIONS_DIR), process.cwd());
  writeNewFiles(
    [...copies, [resolve(HOST_REVISIONS_DIR, `${id}.json`), serializeHostRevision(revision)]],
    "a host revision and its evidence are never rewritten",
    process.cwd(),
  );
  const errors = hostRevisionErrors(".", set);
  if (errors.length > 0) throw new Error(`the recorded revision does not validate:\n - ${errors.join("\n - ")}`);
  console.log(
    `recorded ${id}: host tree ${revision.subject.zkvmHostTree}, ${revision.changed.map((c) => c.path).join(", ")} ` +
      `revised; ${d.id}'s ELF ${d.elf.sha256} and PROGRAM_VKEY ${d.programVKey} reproduced on ` +
      `${revision.rebuild.hosts.join(", ")} (observation under ${HOST_REVISION_OBSERVATIONS_DIR}/)`,
  );
}

function validate(): void {
  const set = readDesignations();
  const errors = hostRevisionErrors(".", set);
  if (errors.length > 0) throw new Error(`the SP1 host revisions are invalid:\n - ${errors.join("\n - ")}`);
  const revisions = readHostRevisions();
  console.log(
    revisions.length === 0
      ? "OK: no host revision is recorded."
      : `OK: ${revisions.map((r) => `${r.id} (host tree ${r.subject.zkvmHostTree})`).join(", ")} regenerate from their committed canonical rebuilds.`,
  );
}

try {
  if (process.argv.includes("--validate")) validate();
  else record();
} catch (error) {
  console.error(error instanceof Error ? error.message : error);
  process.exitCode = 1;
}
