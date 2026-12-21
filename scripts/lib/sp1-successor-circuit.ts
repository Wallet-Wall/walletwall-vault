/**
 * The circuit tooling and the installer for a successor designation (SECURITY-12;
 * docs/SP1_Circuit_Install_And_Archive_Only_Prove_Gate.md, "A successor designation").
 *
 * The first designation's tooling contract (evidence/zk/sp1-impl/circuit-tooling.json) is derived for the production
 * anchor and is history once a successor holds HEAD. A successor gets its own, from its own evidence, under
 * `evidence/zk/sp1-impl/successors/<designation>/`:
 *
 *   its anchor: its designation (circuit, PROGRAM_VKEY, verifier, VERIFIER_HASH) and the verifying key's length from
 *     its OWN proving-availability record, which must name it and validate; nothing is read from the first
 *     designation's records;
 *   its upstream observation: what the pinned SP1 crates of the checkout's host lockfile do with the circuit
 *     directory, the gnark image and the prover mode, and every environment variable they read, measured by its own
 *     script (scripts/measure-sp1-successor-circuit-upstream.ts) from the exact lockfile HEAD holds;
 *   the archive-only gate's coverage of those variables, and the tooling's self-test over the synthetic fixtures with
 *     this designation's anchor refusing every fixture (the same code the first designation's contract runs);
 *   the census of the upstream archive's structure (designation-independent: it describes the archive's bytes, which
 *     are the same for every designation of circuit v6.1.0, and fixes the AppleDouble and provenance policies);
 *   its archive evidence: its own designation-scoped acceptance (scripts/lib/sp1-archive-acceptance.ts), never the
 *     first designation's PA2B record.
 *
 * Its state is TOOLING_READY_NO_ARTIFACT until its own acceptance is ACCEPTED, then ARCHIVED_VERIFIED_UNEXERCISED;
 * there is no exercised state for a successor, because no lane exercises one. The installer installs from the
 * successor's accepted acceptance record only, against the successor's anchor, and refuses everything else (no record,
 * a record not accepted, a record at another path, uncommitted evidence). The archive-only prove gate is NOT extended:
 * it reads the production anchor, which serves no successor, and real proving stays blocked by the advisory
 * assessment's MUST_FIX finding. Research prototype. Not audited. Testnet/local only. Do not use real funds.
 */
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync, realpathSync } from "node:fs";
import { relative, resolve, sep } from "node:path";

import {
  acceptanceAnchor,
  acceptanceGnarkImage,
  acceptanceRecordRel,
  acceptanceState,
  archiveAcceptanceEvidence,
} from "./sp1-archive-acceptance";
import { anchorFromDesignation } from "./sp1-circuit-acquisition";
import { VK_FILE, refuse, type ArchiveAnchor, type ArchiveRecord } from "./sp1-circuit-archive";
import {
  CENSUS_OBSERVATIONS_REL,
  censusObservationErrors,
  gateCoverageErrors,
  productionAnchor,
  runSelfTest,
  serializeCensus,
  uncommittedEvidenceError,
  upstreamObservationErrors,
  type UpstreamObservation,
} from "./sp1-circuit-tooling";
import { DESIGNATIONS_DIR, designationSetErrors, readDesignations, type ProgramDesignation } from "./sp1-designation";
import { HOST_LOCK_REL } from "./sp1-proving-availability";
import { successorAvailabilityRel, successorDirRel } from "./sp1-successor-scope";

export const SUCCESSOR_TOOLING_SCHEMA = "walletwall.sp1-successor-circuit-tooling.v1";
export const SUCCESSOR_UPSTREAM_SCRIPT_REL = "scripts/measure-sp1-successor-circuit-upstream.ts";
export const successorToolingRel = (id: string) => `${successorDirRel(id)}/circuit-tooling.json`;
export const successorUpstreamObservationRel = (id: string) =>
  `${successorDirRel(id)}/circuit-upstream-developer-workstation.raw.json`;

const sha256 = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const lf = (b: Buffer) => b.toString("utf8").replace(/\r\n/g, "\n");
const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

export type SuccessorToolingState = "TOOLING_READY_NO_ARTIFACT" | "ARCHIVED_VERIFIED_UNEXERCISED";

/** The committed successor `id` from a valid set; the first designation and an unknown id are refused. */
function successorOf(repoRoot: string, id: string): ProgramDesignation {
  const set = readDesignations(repoRoot);
  const malformed = designationSetErrors(set);
  if (malformed.length > 0) throw refuse("RECORD_INVALID", "DESIGNATIONS_INVALID", malformed.join("; "));
  const d = set.find((x) => x.id === id);
  if (!d) throw refuse("RECORD_INVALID", "UNKNOWN_DESIGNATION", `${id} is not a committed designation`);
  if (d.predecessor === null) {
    throw refuse(
      "RECORD_INVALID",
      "FIRST_DESIGNATION",
      `${id} is the first designation: its circuit is installed from the production record, without --designation`,
    );
  }
  return d;
}

/**
 * The anchor of successor `id`, from committed evidence only: its designation and its own proving-availability record
 * (acceptanceAnchor: the acceptance is measured against the same anchor the installer checks).
 */
export function successorAnchor(repoRoot: string, id: string): ArchiveAnchor {
  successorOf(repoRoot, id);
  return acceptanceAnchor(repoRoot, id);
}

/** The gnark image successor `id`'s own availability record names. */
export const successorGnarkImage = (repoRoot: string, id: string): string => acceptanceGnarkImage(repoRoot, id);

/** Successor `id`'s archive acceptance, judged for its own anchor and gnark image. */
export function successorArchiveEvidence(repoRoot: string, id: string) {
  return archiveAcceptanceEvidence(repoRoot, id, {
    anchor: successorAnchor(repoRoot, id),
    gnarkImage: successorGnarkImage(repoRoot, id),
  });
}

/**
 * The record an installation of successor `id` may use: exactly its committed, ACCEPTED acceptance record, given by
 * its path. A record anywhere else, or one its observations do not derive, is not authoritative.
 */
export function successorAuthoritativeRecord(repoRoot: string, id: string, recordPath: string): ArchiveRecord {
  // The designation first: the first designation and an unknown one are refused whatever the path names.
  successorOf(repoRoot, id);
  const want = acceptanceRecordRel(id);
  let rel: string;
  try {
    if (!lstatSync(recordPath).isFile()) throw new Error("not a regular file");
    rel = relative(realpathSync(repoRoot), realpathSync(recordPath)).split(sep).join("/");
  } catch {
    throw refuse("RECORD_NOT_AUTHORITATIVE", "ABSENT", `${recordPath} is not a regular file`);
  }
  if (rel !== want) {
    throw refuse(
      "RECORD_NOT_AUTHORITATIVE",
      "NOT_THE_ACCEPTANCE_RECORD",
      `${id} installs from ${want} only, not ${rel}`,
    );
  }
  const e = successorArchiveEvidence(repoRoot, id);
  if (acceptanceState(e) !== "ACCEPTED" || e.record === null) {
    throw refuse(
      "RECORD_NOT_AUTHORITATIVE",
      "NOT_ACCEPTED",
      `${want} is not an accepted archive record of ${id}: ${e.errors.join("; ") || "no acceptance record is committed"}`,
    );
  }
  return e.record;
}

export const PROVE_GATE_REFUSAL =
  "the archive-only prove gate reads the production anchor (the first designation's), which does not serve this designation";

/** Whether the archive-only prove gate would serve successor `id`: only if the production anchor were its. */
export function proveGateServes(repoRoot: string, id: string): boolean {
  try {
    return productionAnchor(repoRoot).designation === id;
  } catch {
    return false;
  }
}

/** The tooling contract successor `id`'s committed evidence derives (throws when it derives none). */
export async function successorToolingRecord(repoRoot: string, id: string): Promise<Record<string, unknown>> {
  const body = successorToolingBody(repoRoot, id);
  const selfTest = await runSelfTest(repoRoot, body.anchor as ArchiveAnchor);
  const { tail, ...head } = body;
  return {
    ...head,
    selfTest: {
      fixtures: selfTest.fixtures,
      safe: selfTest.safe,
      hostile: selfTest.hostile,
      gate: selfTest.gate,
      anchorRefusesFixtures: selfTest.productionAnchorRefusesFixtures,
    },
    ...tail,
  };
}

/**
 * Everything of the contract but the self-test, derived synchronously: the anchor, the upstream observation and the
 * gate's coverage of it, the census, the availability record and its consistency with the archive state, the
 * installer and the prove gate. `tail` holds the fields that follow the self-test in the contract.
 */
export function successorToolingBody(
  repoRoot: string,
  id: string,
): Record<string, unknown> & { tail: Record<string, unknown> } {
  const at = (rel: string) => resolve(repoRoot, rel);
  const d = successorOf(repoRoot, id);
  const anchor = successorAnchor(repoRoot, id);
  const obsRel = successorUpstreamObservationRel(id);
  if (!existsSync(at(obsRel))) throw new Error(`${obsRel} is missing: measure it (${SUCCESSOR_UPSTREAM_SCRIPT_REL})`);
  const obsBytes = readFileSync(at(obsRel));
  const obs = JSON.parse(obsBytes.toString("utf8")) as UpstreamObservation;
  const obsErrors = upstreamObservationErrors(obs, repoRoot, SUCCESSOR_UPSTREAM_SCRIPT_REL);
  // A successor's observation is of the lockfile HEAD holds, itself: no revision of another designation stands between.
  if (obs?.lockfile?.sha256 !== sha256(readFileSync(at(HOST_LOCK_REL)))) {
    obsErrors.push(`${obsRel} measured another ${HOST_LOCK_REL}: re-measure`);
  }
  if (obsErrors.length > 0) throw new Error(obsErrors.join("; "));
  const coverage = gateCoverageErrors(obs.facts, obs.environment, anchor);
  if (coverage.length > 0) throw new Error(coverage.join("; "));
  if (obs.facts.circuitVersion !== anchor.circuitVersion) {
    throw new Error(
      `${obsRel}: the pinned prover's circuit is ${obs.facts.circuitVersion}, not ${id}'s ${anchor.circuitVersion}`,
    );
  }
  const censusErrors = censusObservationErrors(repoRoot);
  if (censusErrors.length > 0) throw new Error(censusErrors.join("; "));
  const census = JSON.parse(readFileSync(at(CENSUS_OBSERVATIONS_REL[0]), "utf8"));
  const availabilityRel = successorAvailabilityRel(id);
  const paBytes = readFileSync(at(availabilityRel));
  const pa = JSON.parse(paBytes.toString("utf8"));
  const acceptance = successorArchiveEvidence(repoRoot, id);
  const accepted = acceptanceState(acceptance);
  if (accepted === "REFUSED") {
    throw new Error(`${id}'s archive acceptance is refused, so no state is derivable: ${acceptance.errors.join("; ")}`);
  }
  const state: SuccessorToolingState =
    accepted === "ACCEPTED" ? "ARCHIVED_VERIFIED_UNEXERCISED" : "TOOLING_READY_NO_ARTIFACT";
  const consistent =
    state === "ARCHIVED_VERIFIED_UNEXERCISED"
      ? ["ARCHIVED_VERIFIED_UNEXERCISED"]
      : ["OWNER_DOWNLOAD_REQUIRED", "LOCAL_COPY_NOT_ARCHIVED"];
  if (!consistent.includes(String(pa?.status))) {
    throw new Error(
      `${availabilityRel} is ${String(pa?.status)}, but ${id}'s archive evidence derives ${state}: regenerate it (npm run sp1:successor)`,
    );
  }
  const record = acceptance.record;
  return {
    schema: SUCCESSOR_TOOLING_SCHEMA,
    note: `The circuit tooling contract of successor designation ${id}, derived by scripts/generate-sp1-successor.ts from its own committed evidence; never hand-edit it. It reads nothing measured for the first designation, installs nothing, downloads nothing and grants no proving authority. See docs/SP1_Circuit_Install_And_Archive_Only_Prove_Gate.md.`,
    designation: { id: d.id, programVKey: d.programVKey, identity: d.identity, predecessor: d.predecessor?.id },
    state,
    anchor,
    availability: { path: availabilityRel, sha256: sha256(lf(paBytes)), status: pa.status },
    upstream: {
      observation: { path: obsRel, sha256: sha256(obsBytes), measuredAtUtc: obs.measuredAtUtc },
      tool: obs.tool,
      lockfile: obs.lockfile,
      crates: obs.crates.length,
      circuitVersion: obs.facts.circuitVersion,
      gnark: { env: obs.facts.gnark.env, defaultImage: obs.facts.gnark.defaultImage },
      environmentVariables: Object.keys(obs.environment).length,
      gateCoversEveryVariable: true,
    },
    census: {
      designationIndependent:
        "the census describes the upstream archive's bytes (circuit v6.1.0), which are the same for every designation of that circuit: it fixes the AppleDouble and provenance policies, and accepts nothing for any designation",
      observations: CENSUS_OBSERVATIONS_REL.map((path) => ({ path, sha256: sha256(serializeCensus(census)) })),
    },
    tail: {
      acquisition:
        record === null
          ? {
              state: accepted,
              record: null,
              dir: acceptanceRecordRel(id).replace(/\/[^/]+$/, ""),
              observations: acceptance.observations,
            }
          : {
              state: accepted,
              record: acceptanceRecordRel(id),
              derivedFrom: acceptance.observations,
              archive: { file: record.archive.file, bytes: record.archive.bytes, sha256: record.archive.sha256 },
              members: record.members.length,
              gnark: { repository: record.gnark.repository, digest: record.gnark.digest },
              mirrors: record.mirrors.map((m) => m.location),
            },
      installer: {
        command: `npm run sp1:circuit-install -- --designation ${id} --archive <archive> --record ${acceptanceRecordRel(id)} --destination-root <dir>`,
        authoritativeRecord: acceptanceRecordRel(id),
        refuses: [
          "any record but the designation's committed, accepted acceptance record (RECORD_NOT_AUTHORITATIVE)",
          "an anchor whose evidence is not committed, or an availability record that does not name the designation alone (EVIDENCE_NOT_COMMITTED, RECORD_INVALID)",
          "the first designation and an unknown one (RECORD_INVALID)",
          "every archive, entry and destination rule the first designation's installation refuses (the same installer)",
        ],
        available: record !== null,
      },
      proveGate: {
        servesThisDesignation: proveGateServes(repoRoot, id),
        refusal: PROVE_GATE_REFUSAL,
        why: "the archive-only prove gate reads the production anchor, which names the first designation only; extending it to a successor is an owner-reviewed gate change, and real proving stays blocked by the advisory assessment's MUST_FIX_BEFORE_REAL_PROVING finding",
      },
      exercise: { state: "NO_EXERCISE_LANE", records: 0 },
      notEstablished: [
        "that the archive is accepted for this designation: that needs its own two-host acquisition and two mirrors",
        "that the circuit is installed anywhere for this designation",
        "that this designation proves at all: no proof of its program has been made",
        "the Groth16 trusted setup behind the v6.1.0 key: an upstream assumption",
      ],
    },
  };
}

export const serializeSuccessorTooling = (r: Record<string, unknown>) => `${JSON.stringify(r, null, 2)}\n`;

/** Every reason successor `id`'s committed tooling contract is not what its evidence derives. */
export async function successorToolingErrors(repoRoot: string, id: string): Promise<string[]> {
  const rel = successorToolingRel(id);
  let expected: string;
  try {
    expected = serializeSuccessorTooling(await successorToolingRecord(repoRoot, id));
  } catch (error) {
    return [messageOf(error)];
  }
  const path = resolve(repoRoot, rel);
  if (!existsSync(path)) return [`${rel} is missing: generate it (npm run sp1:successor)`];
  return lf(readFileSync(path)) === expected
    ? []
    : [`${rel} is not what ${id}'s evidence derives: regenerate it (npm run sp1:successor)`];
}

/**
 * Every reason successor `id`'s committed tooling contract is not what today's evidence derives, read synchronously:
 * every field but the self-test is re-derived (successorToolingBody) and compared, and the self-test is held to its
 * fixtures' digests and to its anchor refusing them. The self-test's own case lists are re-derived only by the full,
 * asynchronous successorToolingErrors, which `npm run validate:sp1-successor`, the circuit-tooling check in CI
 * (scripts/lib/sp1-history-replay.ts) and the operational judge (scripts/lib/sp1-successor-judge.ts) all run.
 */
export function successorToolingBindingErrors(repoRoot: string, id: string): string[] {
  const rel = successorToolingRel(id);
  const path = resolve(repoRoot, rel);
  if (!existsSync(path)) return [`${rel} is missing: generate it (npm run sp1:successor)`];
  try {
    const committed = JSON.parse(readFileSync(path, "utf8")) as Record<string, any>;
    const { tail, ...head } = successorToolingBody(repoRoot, id);
    const expected: Record<string, any> = { ...head, selfTest: committed.selfTest, ...tail };
    const errors: string[] = [];
    for (const key of new Set([...Object.keys(expected), ...Object.keys(committed)])) {
      if (JSON.stringify(expected[key]) !== JSON.stringify(committed[key])) {
        errors.push(`${rel}: ${key} is not what today's evidence derives`);
      }
    }
    if (JSON.stringify(Object.keys(expected)) !== JSON.stringify(Object.keys(committed))) {
      errors.push(`${rel}: its fields are not the contract's, in order`);
    }
    const st = committed.selfTest ?? {};
    const fixtures: { path?: string; sha256?: string }[] = Array.isArray(st.fixtures) ? st.fixtures : [];
    if (
      fixtures.length === 0 ||
      fixtures.some((f) => typeof f?.path !== "string" || f.sha256 !== sha256(readFileSync(resolve(repoRoot, f.path))))
    ) {
      errors.push(`${rel}: the self-test's fixtures are not the committed fixtures`);
    }
    const refused: unknown[] = Array.isArray(st.anchorRefusesFixtures) ? st.anchorRefusesFixtures : [];
    if (!refused.includes("SUBJECT_MISMATCH") || !refused.includes("VK_MISMATCH")) {
      errors.push(`${rel}: the self-test does not show ${id}'s anchor refusing the fixtures`);
    }
    for (const k of ["safe", "hostile", "gate"]) {
      if (!Array.isArray(st[k]) || st[k].length === 0) errors.push(`${rel}: the self-test's ${k} cases are missing`);
    }
    return errors;
  } catch (error) {
    return [messageOf(error)];
  }
}
