/**
 * Designation-scoped archive acceptance (SECURITY-08; docs/SP1_Circuit_Install_And_Archive_Only_Prove_Gate.md,
 * "Archive acceptance for a successor designation").
 *
 * The PA2B production record (evidence/zk/sp1-impl/proving-archives/<circuit>-groth16.json) is d1's. It stays exactly
 * where it is and is judged exactly as before; its observations and measurement scripts are bound to each other byte
 * for byte, so nothing here edits any of them. A successor designation never inherits it: matching bytes are
 * availability, not acceptance. A successor is accepted by its own record, under
 * `evidence/zk/sp1-impl/archive-acceptances/<designation>/`, derived (never written by hand) by the same pure
 * derivation the d1 record uses (`deriveArchiveRecord`, `acquisitionErrors`, `archiveRecordErrors`) from observations
 * measured against THAT designation's anchor by this lane's own two measurement scripts:
 *
 *   - the anchor is the designation's (its circuit, PROGRAM_VKEY, verifier and VERIFIER_HASH), so an observation or a
 *     record made for d1 fails ANCHOR_MISMATCH / SUBJECT_MISMATCH here, and a d2 one fails the same way for d1;
 *   - two distinct hosts that agree with each other and the committed census, the same inspection, the gnark image by
 *     digest, two distinct WalletWall mirrors re-read byte for byte: every PA2B requirement, unchanged;
 *   - the directory holds only the names this module defines (no other file, no link, no nested path);
 *   - the record is byte for byte what its observations derive, and the directory's whole file set is exactly as HEAD
 *     commits it (a record is never accepted uncommitted);
 *   - the directory's git history is append-only: no file it ever committed is later removed or edited. A second
 *     acceptance (another host, another mirror) is a new designation's, never a rewrite.
 *
 * What it establishes: this designation's anchor was measured against the archive on two hosts and two mirrors, and
 * the derivation accepted the result. What it does not: it grants no proving authority. The archive-only prove gate,
 * the installer and the availability record still read the production anchor and the PA2B record only, and refuse a
 * successor (productionAnchor requires proving-availability.json to name the latest designation). SECURITY-12 gave a
 * successor its own tooling contract and installer path (scripts/lib/sp1-successor-circuit.ts), which install from this
 * record only once it is ACCEPTED; the prove gate and the availability record are unchanged, and real proving also
 * stays blocked by the advisory decision. Research prototype. Not audited. Testnet/local only. Do not use real funds.
 */
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";

import { directoryHistoryErrors } from "./append-only-history";
import { uncommittedEvidenceError } from "./committed-evidence";
import {
  ACQUISITION_HOSTS,
  MIRROR_OBSERVATION_PREFIX,
  acquisitionErrors,
  acquisitionExpectations,
  anchorFromDesignation,
  deriveArchiveRecord,
  serializeJson,
  type AcquisitionExpectations,
} from "./sp1-circuit-acquisition";
import { VK_FILE, archiveRecordErrors, refuse, type ArchiveAnchor, type ArchiveRecord } from "./sp1-circuit-archive";
import { DESIGNATIONS_DIR, designationSetErrors, readDesignations, type ProgramDesignation } from "./sp1-designation";
import { successorAvailabilityRel } from "./sp1-successor-scope";

const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");

export const ACCEPTANCES_DIR = "evidence/zk/sp1-impl/archive-acceptances";
/** This lane's own measurement scripts: copies of PA2B's with a designation argument, never edits of them. */
export const ACCEPTANCE_ACQUISITION_SCRIPT_REL = "scripts/measure-sp1-archive-acceptance.ts";
export const ACCEPTANCE_MIRROR_SCRIPT_REL = "scripts/measure-sp1-archive-acceptance-mirror.ts";
export const ACCEPTANCE_RECORD_FILE = "archive-record.json";

const DESIGNATION_ID = /^[a-z0-9][a-z0-9-]{0,80}$/;
const MIRROR_FILE = new RegExp(`^${MIRROR_OBSERVATION_PREFIX}[a-z0-9]+\\.raw\\.json$`);

export const acceptanceDirRel = (designationId: string) => `${ACCEPTANCES_DIR}/${designationId}`;
export const acceptanceRecordRel = (designationId: string) =>
  `${acceptanceDirRel(designationId)}/${ACCEPTANCE_RECORD_FILE}`;
export const acceptanceAcquisitionRel = (designationId: string, host: string) =>
  `${acceptanceDirRel(designationId)}/circuit-acquisition-${host}.raw.json`;
export const acceptanceMirrorRel = (designationId: string, providerId: string) =>
  `${acceptanceDirRel(designationId)}/${MIRROR_OBSERVATION_PREFIX}${providerId}.raw.json`;

/** Why `designationId` cannot have a designation-scoped acceptance, or null. */
export function acceptanceDesignationError(set: readonly ProgramDesignation[], designationId: string): string | null {
  if (!DESIGNATION_ID.test(designationId)) return `${JSON.stringify(designationId)} is not a designation id`;
  const d = set.find((x) => x.id === designationId);
  if (d === undefined) return `${designationId} is not a committed designation`;
  if (d.predecessor === null) {
    return `${designationId} is the first designation: its record is the PA2B production record under proving-archives, judged there`;
  }
  return null;
}

/**
 * The anchor an acceptance (and an installation, scripts/lib/sp1-successor-circuit.ts) for `designationId` is measured
 * and judged against: the designation's own circuit, PROGRAM_VKEY, verifier and VERIFIER_HASH, and the verifying key's
 * length from the designation's OWN proving-availability record (successors/<designation>/proving-availability.json),
 * which must name it alone and agree on the circuit and the key (SECURITY-12: nothing is read from the first
 * designation's records). It does not touch the production anchor, which stays the first designation's and refuses a
 * successor. Everything it reads must be committed; every refusal is a coded CircuitToolingError.
 */
export function acceptanceAnchor(repoRoot: string, designationId: string): ArchiveAnchor {
  const set = readDesignations(repoRoot);
  const malformed = designationSetErrors(set);
  if (malformed.length > 0) {
    throw refuse(
      "RECORD_INVALID",
      "DESIGNATIONS_INVALID",
      `the designations are not a valid set: ${malformed.join("; ")}`,
    );
  }
  const refused = acceptanceDesignationError(set, designationId);
  if (refused !== null) throw refuse("RECORD_INVALID", "NOT_A_SUCCESSOR", refused);
  const availability = successorAvailabilityRel(designationId);
  const bad = uncommittedEvidenceError([DESIGNATIONS_DIR, availability], repoRoot);
  if (bad !== null) {
    throw refuse("EVIDENCE_NOT_COMMITTED", bad.split(" ")[0], `the anchor's evidence is not as committed: ${bad}`);
  }
  const d = set.find((x) => x.id === designationId) as ProgramDesignation;
  const pa = JSON.parse(readFileSync(resolve(repoRoot, availability), "utf8"));
  const vk = (pa?.expectedArtifacts?.members ?? []).find((m: { file?: string }) => m?.file === VK_FILE);
  if (
    JSON.stringify(pa?.designations) !== JSON.stringify([designationId]) ||
    pa?.expectedArtifacts?.circuitVersion !== d.verifier.version ||
    vk?.sha256 !== d.verifier.verifierHash ||
    !Number.isSafeInteger(vk?.bytes)
  ) {
    throw refuse(
      "RECORD_INVALID",
      "ANCHOR_UNAVAILABLE",
      `${availability} and ${designationId} do not name one designation, circuit and verifying key`,
    );
  }
  return anchorFromDesignation(d, vk.bytes);
}

/** The gnark image `designationId`'s own availability record names (repository:tag, as the pinned prover defaults). */
export function acceptanceGnarkImage(repoRoot: string, designationId: string): string {
  const pa = JSON.parse(readFileSync(resolve(repoRoot, successorAvailabilityRel(designationId)), "utf8"));
  const image = pa?.expectedArtifacts?.gnark?.image;
  if (typeof image !== "string" || image.length === 0) {
    throw refuse("RECORD_INVALID", "NO_GNARK_IMAGE", `${successorAvailabilityRel(designationId)} names no gnark image`);
  }
  return image;
}

/** The acquisition expectations for `anchor`, with the observations bound to this lane's scripts as committed. */
export function acceptanceExpectations(
  repoRoot: string,
  input: { anchor: ArchiveAnchor; gnarkImage: string },
): AcquisitionExpectations {
  const base = acquisitionExpectations(repoRoot, input);
  // As PA2B binds a script: the sha256 of its LF bytes, so a checkout that converts line endings still binds.
  const scriptSha = (rel: string): string | null => {
    const p = resolve(repoRoot, rel);
    return existsSync(p) ? sha256(readFileSync(p, "utf8").replace(/\r\n/g, "\n")) : null;
  };
  return {
    ...base,
    scripts: {
      acquisition: scriptSha(ACCEPTANCE_ACQUISITION_SCRIPT_REL),
      mirror: scriptSha(ACCEPTANCE_MIRROR_SCRIPT_REL),
    },
    scriptRels: { acquisition: ACCEPTANCE_ACQUISITION_SCRIPT_REL, mirror: ACCEPTANCE_MIRROR_SCRIPT_REL },
  };
}

export interface AcceptanceEvidence {
  designation: string;
  /** Every file under the designation's directory, repository-relative and sorted. */
  files: string[];
  /** The accepted record, byte for byte what the committed observations derive; else null. */
  record: ArchiveRecord | null;
  /** The observation paths the record derives from (those present). */
  observations: string[];
  errors: string[];
}
export type AcceptanceState = "NO_RECORD" | "ACCEPTED" | "REFUSED";

export function acceptanceState(e: AcceptanceEvidence): AcceptanceState {
  if (!e.files.includes(acceptanceRecordRel(e.designation))) return e.errors.length === 0 ? "NO_RECORD" : "REFUSED";
  return e.record !== null && e.errors.length === 0 ? "ACCEPTED" : "REFUSED";
}

const readJson = (repoRoot: string, rel: string): unknown => JSON.parse(readFileSync(resolve(repoRoot, rel), "utf8"));

/**
 * What the repository holds for `designationId`'s acceptance, judged: no record (the directory absent or holding only
 * observations), or exactly one record that is byte for byte what the committed observations derive, accepted for the
 * designation's anchor, with the directory committed as HEAD has it and its history append-only. Anything else (a file
 * under another name, a link, a record without all its observations, a hand-edited record, an uncommitted file, a
 * rewritten history) is REFUSED with every reason, never read as "no record".
 */
export function archiveAcceptanceEvidence(
  repoRoot: string,
  designationId: string,
  input: { anchor: ArchiveAnchor; gnarkImage: string },
): AcceptanceEvidence {
  const dirRel = acceptanceDirRel(designationId);
  const dir = resolve(repoRoot, dirRel);
  const out: AcceptanceEvidence = { designation: designationId, files: [], record: null, observations: [], errors: [] };
  const err = (e: string) => out.errors.push(e);
  if (input.anchor.designation !== designationId) {
    err(`the anchor is ${input.anchor.designation}'s, not ${designationId}'s`);
    return out;
  }
  if (!existsSync(dir)) return out;
  if (!lstatSync(dir).isDirectory() || lstatSync(dir).isSymbolicLink()) {
    err(`${dirRel} is not a directory`);
    return out;
  }
  const hostFiles = new Set(ACQUISITION_HOSTS.map((h) => `circuit-acquisition-${h}.raw.json`));
  for (const name of readdirSync(dir).sort()) {
    const rel = `${dirRel}/${name}`;
    out.files.push(rel);
    const regular =
      lstatSync(resolve(dir, name)).isFile() && dirname(realpathSync(resolve(dir, name))) === realpathSync(dir);
    if (!regular) err(`${rel} is not a regular file directly in ${dirRel}`);
    if (name !== ACCEPTANCE_RECORD_FILE && !hostFiles.has(name) && !MIRROR_FILE.test(name)) {
      err(
        `${rel} is no file an acceptance holds (${ACCEPTANCE_RECORD_FILE}, one acquisition per host, one mirror per provider)`,
      );
    }
  }
  out.observations = out.files.filter((f) => f !== acceptanceRecordRel(designationId));
  // Uncommitted or rewritten evidence is refused whether or not a record exists: an attempt that is not as HEAD
  // commits it is nobody's reviewed claim.
  const dirty = uncommittedEvidenceError(out.files, repoRoot);
  if (dirty !== null) err(`the acceptance evidence is not as committed: ${dirty}`);
  for (const h of directoryHistoryErrors(repoRoot, dirRel)) err(h);
  if (!out.files.includes(acceptanceRecordRel(designationId))) return out;
  if (out.errors.length > 0) return out;

  const expect = acceptanceExpectations(repoRoot, input);
  const acquisitions: unknown[] = [];
  for (const host of ACQUISITION_HOSTS) {
    const rel = acceptanceAcquisitionRel(designationId, host);
    if (!out.files.includes(rel)) {
      err(`the acquisition observation of ${host} is missing: ${rel}`);
      continue;
    }
    const o = readJson(repoRoot, rel) as { host?: unknown };
    if (o?.host !== host) err(`${rel} claims host ${String(o?.host)}, not ${host}`);
    acquisitions.push(o);
  }
  const mirrors = out.files
    .filter((f) => MIRROR_FILE.test(f.slice(dirRel.length + 1)))
    .map((rel) => readJson(repoRoot, rel));
  if (out.errors.length > 0) return out;
  const agreement = acquisitionErrors(acquisitions, mirrors, expect);
  if (agreement.length > 0) {
    for (const e of agreement) err(`${e.reason}: ${e.detail}`);
    return out;
  }
  const derived = deriveArchiveRecord(acquisitions, mirrors, expect);
  for (const e of archiveRecordErrors(derived, input.anchor)) err(`derived record refused: ${e.reason}: ${e.detail}`);
  const text = readFileSync(resolve(repoRoot, acceptanceRecordRel(designationId)), "utf8").replace(/\r\n/g, "\n");
  if (text !== serializeJson(derived)) {
    err(`${acceptanceRecordRel(designationId)} is not the record the committed observations derive: regenerate it`);
  }
  if (out.errors.length === 0) out.record = derived;
  return out;
}
