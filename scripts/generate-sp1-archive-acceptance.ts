/**
 * Derive (and validate) a successor designation's archive acceptance record,
 * evidence/zk/sp1-impl/archive-acceptances/<designation>/archive-record.json, from the committed observations of
 * the same directory (scripts/lib/sp1-archive-acceptance.ts).
 *
 *   npm run sp1:archive-acceptance -- --designation <id>             # derive the record and create it (never overwritten)
 *   npm run validate:sp1-archive-acceptance [-- --designation <id>]  # the committed record is what the observations
 *                                                                    # derive, committed, history append-only; or none
 *
 * The designation defaults to the latest in the committed set. d1's record is the PA2B production record under
 * proving-archives and is judged by `validate:sp1-proving-archive-record`; it is not touched here. The acceptance
 * grants no proving authority: the prove gate, the installer and the availability record still read the production
 * anchor only. No network, no download, no archive: the observations are the measurements. Research prototype.
 */
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  acceptanceAnchor,
  acceptanceDesignationError,
  acceptanceExpectations,
  acceptanceRecordRel,
  acceptanceState,
  archiveAcceptanceEvidence,
} from "./lib/sp1-archive-acceptance";
import { acquisitionErrors, deriveArchiveRecord, serializeJson } from "./lib/sp1-circuit-acquisition";
import { ACQUISITION_HOSTS, MIRROR_OBSERVATION_PREFIX } from "./lib/sp1-circuit-acquisition";
import { archiveRecordErrors } from "./lib/sp1-circuit-archive";
import { pinnedGnarkImage } from "./lib/sp1-circuit-tooling";
import { latestDesignation, readDesignations } from "./lib/sp1-designation";
import { runScript } from "./lib/run-script";
import { createEvidenceOutputDirectory, writeNewFiles } from "./lib/write-once";
import { readdirSync, readFileSync } from "node:fs";

const REPO = fileURLToPath(new URL("..", import.meta.url));

function designationArg(): string {
  const i = process.argv.indexOf("--designation");
  if (i !== -1) {
    const v = process.argv[i + 1];
    if (v === undefined || v.startsWith("--")) throw new Error("--designation needs a value");
    return v;
  }
  const latest = latestDesignation(readDesignations(REPO));
  if (latest === undefined) throw new Error("no designation is committed");
  return latest.id;
}

runScript(async () => {
  const designation = designationArg();
  const set = readDesignations(REPO);
  const unsupported = acceptanceDesignationError(set, designation);
  if (unsupported !== null) throw new Error(unsupported);
  const anchor = acceptanceAnchor(REPO, designation);
  const input = { anchor, gnarkImage: pinnedGnarkImage(REPO) };

  if (process.argv.includes("--validate")) {
    const e = archiveAcceptanceEvidence(REPO, designation, input);
    const state = acceptanceState(e);
    if (state === "REFUSED") throw new Error(`the archive acceptance is refused:\n - ${e.errors.join("\n - ")}`);
    console.log(
      state === "NO_RECORD"
        ? `OK: ${acceptanceRecordRel(designation)} does not exist; ${designation} has no archive acceptance (${e.observations.length} observation(s) present).`
        : `OK: ${acceptanceRecordRel(designation)} is what ${e.observations.length} committed observations derive, accepted for ${designation}: ` +
            `${e.record?.archive.bytes} bytes, sha256 ${e.record?.archive.sha256}, ${e.record?.members.length} members, ` +
            `${e.record?.acquisitions.length} hosts, ${e.record?.mirrors.length} mirrors, gnark ${e.record?.gnark.repository}@${e.record?.gnark.digest}. ` +
            "No proving authority is granted.",
    );
    return;
  }

  const dirRel = acceptanceRecordRel(designation).replace(/\/[^/]+$/, "");
  const names = readdirSync(resolve(REPO, dirRel)).sort();
  const read = (name: string) => JSON.parse(readFileSync(resolve(REPO, dirRel, name), "utf8"));
  const acquisitions = ACQUISITION_HOSTS.map((h) => read(`circuit-acquisition-${h}.raw.json`));
  const mirrors = names.filter((n) => n.startsWith(MIRROR_OBSERVATION_PREFIX) && n.endsWith(".raw.json")).map(read);
  const expect = acceptanceExpectations(REPO, input);
  const reasons = acquisitionErrors(acquisitions, mirrors, expect);
  if (reasons.length > 0) {
    throw new Error(
      `the observations derive no archive record:\n - ${reasons.map((r) => `${r.reason}: ${r.detail}`).join("\n - ")}`,
    );
  }
  const record = deriveArchiveRecord(acquisitions, mirrors, expect);
  const refused = archiveRecordErrors(record, anchor);
  if (refused.length > 0) {
    throw new Error(
      `the derived record is refused:\n - ${refused.map((r) => `${r.reason}: ${r.detail}`).join("\n - ")}`,
    );
  }
  const out = resolve(REPO, acceptanceRecordRel(designation));
  createEvidenceOutputDirectory(dirname(out), REPO);
  writeNewFiles([[out, serializeJson(record)]], "an archive acceptance is never overwritten");
  console.log(
    `${acceptanceRecordRel(designation)}: ${record.archive.bytes} bytes, sha256 ${record.archive.sha256}, ${record.members.length} members, ${record.mirrors.length} mirrors. ` +
      "Commit it with its observations; it grants no proving authority.",
  );
});
