/**
 * A successor designation's own evidence, gate by gate (SECURITY-11;
 * docs/SP1_Implementation_Pin_Designation_Registry.md, "History under a successor designation").
 *
 * A successor designation is another program: another ELF, another PROGRAM_VKEY, another identity. Nothing measured
 * for its predecessor is evidence for it, and this module reads none of it. For each gate the first designation
 * passed, the successor either has evidence of its own, derived here from its own committed measurements, or it has a
 * blocker that says what is missing and whose decision, resource or proof it needs:
 *
 *   the canonical build and the program identity: its designation, the evidence bundle the designation regenerates
 *     from, and its own committed canonical rebuild (scripts/lib/sp1-canonical-successor.ts);
 *   the advisory assessment: its own observation, claims and record (scripts/lib/sp1-host-advisories.ts,
 *     successorAssessmentProfile), with no deferral and no acceptance inherited;
 *   proving availability: its own measurement of the host it would prove on, and the record that derives
 *     (deriveProvingAvailability, the first designation's derivation, scoped to this designation's paths);
 *   archive acceptance: its own acquisition and mirror observations (scripts/lib/sp1-archive-acceptance.ts);
 *   the circuit tooling contract, the proof exercise, the PA3D prerequisites and the receipt: no derivation exists
 *     for a successor yet, and each needs a real proof or an owner-reviewed gate change first. They are BLOCKED, and
 *     the status says by what.
 *
 * The status record (`successors/<designation>/status.json`) is derived, never typed, and a check re-derives it byte
 * for byte. It grants nothing: REAL_PROVING is BLOCKED in every status this module can derive, the archive-only prove
 * gate refuses the designation (the production anchor does not name it), and the installer installs its circuit only
 * from an accepted archive of its own. Operational tooling (the wrapper deployment, the registration and the
 * verifier-binding gate) reads this status through scripts/lib/sp1-operational.ts and refuses the designation until
 * every gate here has evidence of its own and no blocker. Research prototype. Not audited. Testnet/local only. Do not
 * use real funds.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";

import {
  acceptanceAcquisitionRel,
  acceptanceDirRel,
  acceptanceRecordRel,
  acceptanceState,
  archiveAcceptanceEvidence,
} from "./sp1-archive-acceptance";
import { canonicalSuccessorEvidence, canonicalSuccessorState } from "./sp1-canonical-successor";
import { ACQUISITION_HOSTS, anchorFromDesignation, type ArchiveEvidence } from "./sp1-circuit-acquisition";
import { productionAnchor } from "./sp1-circuit-tooling";
import {
  DESIGNATIONS_DIR,
  designationSetErrors,
  latestDesignation,
  readDesignations,
  subjectFreshnessErrors,
  type ProgramDesignation,
} from "./sp1-designation";
import { advisoryStateFromRepo, hostAdvisoryVerdict } from "./sp1-host-advisories";
import {
  deriveProvingAvailability,
  provingArtifactsObservationErrors,
  serializeProvingAvailability,
  type ProvingArtifactsObservation,
  type ProvingAvailabilityRecord,
} from "./sp1-proving-availability";
import {
  SUCCESSOR_GATES,
  type SuccessorGate,
  SUCCESSOR_ARTIFACTS_SCRIPT_REL,
  successorAvailabilityScope,
  successorExercisesDirRel,
  successorStatusRel,
} from "./sp1-successor-scope";
import {
  PROVE_GATE_REFUSAL,
  successorToolingBindingErrors,
  successorToolingRel,
  successorUpstreamObservationRel,
} from "./sp1-successor-circuit";

export const SUCCESSOR_STATUS_SCHEMA = "walletwall.sp1-successor-status.v1";
const TD1_RECEIPT_REL = "evidence/zk/sp1-td1/decision-receipt.json";

const sha256 = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const lf = (b: Buffer) => b.toString("utf8").replace(/\r\n/g, "\n");
const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** The committed successor designation `id`, from a valid designation set; throws for anything else. */
export function successorDesignation(repoRoot: string, id: string): ProgramDesignation {
  const set = readDesignations(repoRoot);
  const malformed = designationSetErrors(set);
  if (malformed.length > 0) throw new Error(`the designations are not a valid set: ${malformed.join("; ")}`);
  const d = set.find((x) => x.id === id);
  if (!d) throw new Error(`${id} is not a committed designation`);
  if (d.predecessor === null) {
    throw new Error(`${id} is the first designation: its evidence is at the repository's own paths, judged there`);
  }
  return d;
}

/** The latest designation when it is a successor, else null (the first designation needs none of this). */
export function latestSuccessor(repoRoot = "."): ProgramDesignation | null {
  const latest = latestDesignation(readDesignations(repoRoot));
  return latest && latest.predecessor !== null ? latest : null;
}

// ---------------------------------------------------------------------------------------------------------------
// Proving availability, for this designation only
// ---------------------------------------------------------------------------------------------------------------

function readObservation(repoRoot: string, id: string): { obs: ProvingArtifactsObservation; sha256: string } | null {
  const path = resolve(repoRoot, successorAvailabilityScope(id).observationRel);
  if (!existsSync(path)) return null;
  const bytes = readFileSync(path);
  return { obs: JSON.parse(bytes.toString("utf8")) as ProvingArtifactsObservation, sha256: sha256(bytes) };
}

/** The successor's archive acceptance, as the availability derivation reads archive evidence. */
function successorArchiveEvidence(
  repoRoot: string,
  d: ProgramDesignation,
  obs: ProvingArtifactsObservation,
): ArchiveEvidence {
  const e = archiveAcceptanceEvidence(repoRoot, d.id, {
    anchor: anchorFromDesignation(d, obs.source.groth16Vk.bytes),
    gnarkImage: obs.source.gnarkImage,
  });
  const recordRel = acceptanceRecordRel(d.id);
  return {
    records: e.files.includes(recordRel) ? [recordRel] : [],
    record: e.record,
    observations: e.record === null ? [] : e.observations,
    errors: e.errors,
  };
}

/** The files under the successor's proof-exercise directory. No lane derives one yet, so any file is refused. */
function successorExerciseFiles(repoRoot: string, id: string): string[] {
  const dir = resolve(repoRoot, successorExercisesDirRel(id));
  return existsSync(dir)
    ? readdirSync(dir)
        .sort()
        .map((f) => `${successorExercisesDirRel(id)}/${f}`)
    : [];
}

/** The availability record the successor's own committed evidence derives (throws when it derives none). */
export function successorAvailabilityFromRepo(repoRoot: string, id: string): ProvingAvailabilityRecord {
  const d = successorDesignation(repoRoot, id);
  const scope = successorAvailabilityScope(id);
  const read = readObservation(repoRoot, id);
  if (read === null)
    throw new Error(`${scope.observationRel} is missing: measure it (${SUCCESSOR_ARTIFACTS_SCRIPT_REL})`);
  const exercises = successorExerciseFiles(repoRoot, id);
  if (exercises.length > 0) {
    throw new Error(
      `${exercises.join(", ")}: no lane derives a proof-exercise record for a successor designation yet, so none counts`,
    );
  }
  const td1Bytes = readFileSync(resolve(repoRoot, TD1_RECEIPT_REL));
  const archive = successorArchiveEvidence(repoRoot, d, read.obs);
  return deriveProvingAvailability({
    observation: read.obs,
    observationSha256: read.sha256,
    designations: [d],
    td1Receipt: { sha256: sha256(td1Bytes), doc: JSON.parse(td1Bytes.toString("utf8")) },
    archiveRecords: archive.records,
    archive,
    exerciseRecords: [],
    exercise: null,
    scope,
  });
}

/** Every reason the successor's committed availability record is not what its own evidence derives. */
export function successorAvailabilityErrors(repoRoot: string, id: string): string[] {
  let d: ProgramDesignation;
  try {
    d = successorDesignation(repoRoot, id);
  } catch (error) {
    return [messageOf(error)];
  }
  const scope = successorAvailabilityScope(id);
  const read = readObservation(repoRoot, id);
  if (read === null) return [`${scope.observationRel} is missing: measure it (${SUCCESSOR_ARTIFACTS_SCRIPT_REL})`];
  const errors = provingArtifactsObservationErrors(read.obs, [d], repoRoot, scope.measureScriptRel);
  // A successor's observation is of the lockfile the checkout holds, itself: no revision of another designation
  // stands between what was measured and what would prove.
  const lock = sha256(readFileSync(resolve(repoRoot, "zkvm/host/Cargo.lock")));
  if (read.obs?.lockfile?.sha256 !== lock) errors.push(`${scope.observationRel} measured another zkvm/host/Cargo.lock`);
  if (errors.length > 0) return errors;
  let expected: string;
  try {
    expected = serializeProvingAvailability(successorAvailabilityFromRepo(repoRoot, id));
  } catch (error) {
    return [messageOf(error)];
  }
  const recordPath = resolve(repoRoot, scope.recordRel);
  if (!existsSync(recordPath) || lf(readFileSync(recordPath)) !== expected) {
    errors.push(`${scope.recordRel} is not what ${id}'s evidence derives: regenerate it (npm run sp1:successor)`);
  }
  return errors;
}

// ---------------------------------------------------------------------------------------------------------------
// The status, gate by gate
// ---------------------------------------------------------------------------------------------------------------

export { SUCCESSOR_GATES, type SuccessorGate };

/**
 * EVIDENCE: the designation's own committed evidence for the gate derives and validates (its blockers, if any, are
 * what that evidence itself says stands between it and proving). BLOCKED: no such evidence exists, and `blockers` say
 * why. INVALID: evidence is present and does not validate; a status with an INVALID gate fails its check.
 */
export type GateState = "EVIDENCE" | "BLOCKED" | "INVALID";
export type Need = "OWNER_DECISION" | "EXTERNAL_RESOURCE" | "REAL_PROVING" | "UPSTREAM_RELEASE";

export interface GateStatus {
  gate: SuccessorGate;
  state: GateState;
  /** What the designation's own evidence establishes for this gate. */
  established: string[];
  evidence: { path: string; sha256: string }[];
  blockers: string[];
  needs: Need[];
}

export interface SuccessorStatus {
  schema: string;
  note: string;
  designation: {
    id: string;
    sequence: number;
    path: string;
    sha256: string;
    predecessor: string;
    identity: string;
    programVKey: string;
    elfSha256: string;
    zkvmGuestTree: string;
    zkvmHostTree: string;
    guestCargoLockSha256: string;
  };
  inheritedFromPredecessor: "NOTHING";
  provingPath: "NOT_ESTABLISHED";
  realProving: "BLOCKED";
  /** Whether the archive-only prove gate and the installer would serve this designation (they read this anchor). */
  productionAnchor: { servesThisDesignation: boolean; refusal: string | null };
  gates: GateStatus[];
  counts: Record<GateState, number>;
  ownerDecisions: string[];
}

const NOTE = (id: string) =>
  `What successor designation ${id} has evidence for, gate by gate, and what blocks each gate it has none for. Derived by scripts/generate-sp1-successor.ts from this designation's own committed evidence; never hand-edit it. It reads nothing measured for the predecessor and grants no proving authority. See docs/SP1_Implementation_Pin_Designation_Registry.md.`;

function digestOf(repoRoot: string, rel: string): { path: string; sha256: string } {
  return { path: rel, sha256: sha256(lf(readFileSync(resolve(repoRoot, rel)))) };
}

/** The status the successor's committed evidence derives. Always derivable: a gate that fails is INVALID, not absent. */
export function deriveSuccessorStatus(repoRoot: string, id: string): SuccessorStatus {
  const d = successorDesignation(repoRoot, id);
  const designationRel = `${DESIGNATIONS_DIR}/${id}.json`;
  const gates: GateStatus[] = [];
  const gate = (g: GateStatus) => gates.push(g);

  // 1. The canonical build and the program identity.
  {
    const stale = subjectFreshnessErrors(d, repoRoot);
    const rebuild = canonicalSuccessorEvidence(repoRoot, id, { minimumHosts: 1 });
    const state = canonicalSuccessorState(rebuild);
    const bundleRel = `evidence/zk/sp1/designation-evidence/${id}.json`;
    const invalid = [...stale, ...(state === "REFUSED" ? rebuild.errors : [])];
    gate({
      gate: "CANONICAL_BUILD_AND_PROGRAM_IDENTITY",
      state: invalid.length > 0 ? "INVALID" : "EVIDENCE",
      established:
        invalid.length > 0
          ? []
          : [
              `the designation binds ELF sha256 ${d.elf.sha256} (${d.elf.bytes} bytes), PROGRAM_VKEY ${d.programVKey} and identity ${d.identity}, measured on ${d.hosts.join(" and ")} and recomputed outside the build (${d.vkeyRecomputed.agreeing} agreeing, ${d.vkeyRecomputed.conflicting} conflicting)`,
              "the zkvm subject at HEAD and on disk is this designation's (guest tree, host tree, source manifest, guest lockfile)",
              state === "ACCEPTED"
                ? `${rebuild.observations.length} committed canonical rebuild observation(s) of this designation reproduce it, re-derived from their committed records`
                : "no canonical rebuild observation of this designation is committed beside the evidence bundle the designation regenerates from",
              "the hosted two-runner rebuild compares every push with this designation (.github/workflows/sp1-canonical-build.yml); its result is the workflow run's, not this record's",
            ],
      evidence:
        invalid.length > 0
          ? []
          : [designationRel, bundleRel, ...rebuild.observations]
              .filter((rel) => existsSync(resolve(repoRoot, rel)))
              .map((rel) => digestOf(repoRoot, rel)),
      blockers: invalid,
      needs: [],
    });
  }

  // 2. The advisory assessment: this designation's own profile, or nothing.
  {
    let invalid: string[] = [];
    let established: string[] = [];
    let blockers: string[] = [];
    const evidence: { path: string; sha256: string }[] = [];
    try {
      const state = advisoryStateFromRepo(repoRoot);
      if (state.profile.kind !== "SUCCESSOR_DESIGNATION" || state.profile.designation !== id) {
        invalid = [`the checkout's advisory assessment is ${state.profile.id}'s, not ${id}'s`];
      } else {
        const v = hostAdvisoryVerdict(state);
        if (v.assessment !== "ASSESSMENT_VALID" || v.derived === null) {
          invalid = v.issues.map((i) => `[${i.code}] ${i.message}`);
        } else {
          const r = v.derived;
          const mustFix = r.buckets.MUST_FIX_BEFORE_REAL_PROVING;
          established = [
            `${state.profile.recordRel} is what this designation's own observation and reviewed claims derive: ASSESSMENT_VALID, dependency status ${v.dependencyStatus}`,
            `zkvm/host/Cargo.lock: ${r.assessment.counts.vulnerabilities} vulnerabilities and ${r.assessment.counts.warnings} warnings (${r.assessment.counts.byKind.unsound} unsound, ${r.assessment.counts.byKind.unmaintained} unmaintained, ${r.assessment.counts.byKind.yanked} yanked)`,
            ...r.companionLockfiles.map(
              (c) => `${c.path}: ${c.vulnerabilities} vulnerabilities and ${c.warnings} warnings`,
            ),
            `risk acceptance ${String(r.ownerDecision.riskAcceptance)}; inherited from the predecessor ${String(r.ownerDecision.inherited)}`,
          ];
          blockers = [
            ...mustFix.map(
              (k) =>
                `${k} is MUST_FIX_BEFORE_REAL_PROVING: it is locked, reachable and not accepted, so it blocks real proving`,
            ),
            ...r.remediation.upstreamBlocked.map(
              (u) => `${u.crate} ${u.version} has no compatible fix: ${u.blockedBy}`,
            ),
            ...(v.dependencyStatus === "DEPENDENCY_SAFE"
              ? []
              : [
                  `the dependency status is ${v.dependencyStatus}: a valid assessment never makes a locked finding safe`,
                ]),
          ];
          evidence.push(digestOf(repoRoot, state.profile.recordRel), digestOf(repoRoot, state.profile.observationRel));
        }
      }
    } catch (error) {
      invalid = [messageOf(error)];
    }
    gate({
      gate: "ADVISORY_ASSESSMENT",
      state: invalid.length > 0 ? "INVALID" : "EVIDENCE",
      established,
      evidence,
      blockers: invalid.length > 0 ? invalid : blockers,
      needs: invalid.length > 0 || blockers.length === 0 ? [] : ["UPSTREAM_RELEASE", "OWNER_DECISION"],
    });
  }

  // 3. Proving availability, and 4. archive acceptance: one measurement, two questions.
  const scope = successorAvailabilityScope(id);
  let availability: ProvingAvailabilityRecord | null = null;
  {
    const invalid = successorAvailabilityErrors(repoRoot, id);
    if (invalid.length === 0) availability = successorAvailabilityFromRepo(repoRoot, id);
    gate({
      gate: "PROVING_AVAILABILITY",
      state: availability === null ? "INVALID" : "EVIDENCE",
      established:
        availability === null
          ? []
          : [
              `${scope.recordRel} is what this designation's own measurement derives: ${availability.status}`,
              ...availability.basis,
            ],
      evidence:
        availability === null ? [] : [digestOf(repoRoot, scope.recordRel), digestOf(repoRoot, scope.observationRel)],
      blockers: availability === null ? invalid : [...availability.ownerAction],
      needs: availability === null ? [] : ["OWNER_DECISION", "EXTERNAL_RESOURCE", "REAL_PROVING"],
    });
  }
  {
    const invalid: string[] = [];
    let state: "NO_RECORD" | "ACCEPTED" | "REFUSED" = "NO_RECORD";
    let observations: string[] = [];
    const read = readObservation(repoRoot, id);
    if (read === null) invalid.push(`${scope.observationRel} is missing, so this designation's anchor cannot be read`);
    else {
      const e = archiveAcceptanceEvidence(repoRoot, id, {
        anchor: anchorFromDesignation(d, read.obs.source.groth16Vk.bytes),
        gnarkImage: read.obs.source.gnarkImage,
      });
      state = acceptanceState(e);
      observations = e.observations;
      if (state === "REFUSED") invalid.push(...e.errors);
    }
    gate({
      gate: "ARCHIVE_ACCEPTANCE",
      state: invalid.length > 0 ? "INVALID" : state === "ACCEPTED" ? "EVIDENCE" : "BLOCKED",
      established:
        state === "ACCEPTED" && invalid.length === 0
          ? [
              `${acceptanceRecordRel(id)} is what ${observations.length} committed observations of this designation's anchor derive`,
            ]
          : [],
      evidence:
        state === "ACCEPTED" && invalid.length === 0
          ? [acceptanceRecordRel(id), ...observations].map((rel) => digestOf(repoRoot, rel))
          : [],
      blockers:
        invalid.length > 0
          ? invalid
          : state === "ACCEPTED"
            ? []
            : [
                `${acceptanceDirRel(id)} holds no acceptance record: no acquisition of the circuit archive was measured against this designation's anchor (${observations.length} observation(s) present)`,
                `it needs the archive read in full on ${ACQUISITION_HOSTS.join(" and ")} (${ACQUISITION_HOSTS.map((h) => acceptanceAcquisitionRel(id, h)).join(", ")}) by scripts/measure-sp1-archive-acceptance.ts, and two WalletWall mirrors re-read byte for byte by scripts/measure-sp1-archive-acceptance-mirror.ts: a download of about 6.2 GB per host, which no lane is authorized to make for this designation`,
                "the first designation's archive record is that designation's: matching bytes are availability, never acceptance",
              ],
      needs: invalid.length > 0 || state === "ACCEPTED" ? [] : ["OWNER_DECISION", "EXTERNAL_RESOURCE"],
    });
  }

  // 5..8. No derivation exists for a successor: each is blocked, and says by what.
  let anchorRefusal: string | null = null;
  try {
    const a = productionAnchor(repoRoot);
    if (a.designation !== id) anchorRefusal = `the production anchor is ${a.designation}'s, not ${id}'s`;
  } catch (error) {
    anchorRefusal = messageOf(error);
  }
  const exercises = successorExerciseFiles(repoRoot, id);
  {
    // The successor's own tooling contract (scripts/lib/sp1-successor-circuit.ts): its bindings are checked here; its
    // full re-derivation, self-test included, is `npm run validate:sp1-successor`'s (asynchronous).
    const invalid = successorToolingBindingErrors(repoRoot, id);
    const rel = successorToolingRel(id);
    const contract =
      invalid.length === 0 ? (JSON.parse(readFileSync(resolve(repoRoot, rel), "utf8")) as Record<string, any>) : null;
    gate({
      gate: "CIRCUIT_TOOLING",
      state: contract === null ? "INVALID" : "EVIDENCE",
      established:
        contract === null
          ? []
          : [
              `${rel} is ${id}'s own tooling contract: ${String(contract.state)}, its anchor from its own availability record, its own upstream observation of the pinned crates (${String(contract.upstream?.crates)} crates, every circuit, prover and gnark variable frozen or refused by the gate), and the self-test with this anchor refusing every synthetic fixture`,
              `the installer installs ${id}'s circuit only from its committed, accepted acceptance record (${acceptanceRecordRel(id)}), and refuses everything else`,
            ],
      evidence: contract === null ? [] : [rel, successorUpstreamObservationRel(id)].map((r) => digestOf(repoRoot, r)),
      blockers:
        contract === null
          ? invalid
          : [
              ...(contract.state === "TOOLING_READY_NO_ARTIFACT"
                ? [
                    `no archive is accepted for ${id}, so the installer refuses to install its circuit (RECORD_NOT_AUTHORITATIVE)`,
                  ]
                : []),
              `${PROVE_GATE_REFUSAL}; extending it to a successor is an owner-reviewed gate change`,
            ],
      needs: contract === null ? [] : ["OWNER_DECISION", "EXTERNAL_RESOURCE"],
    });
  }
  gate({
    gate: "PROOF_EXERCISE",
    state: exercises.length > 0 ? "INVALID" : "BLOCKED",
    established: [],
    evidence: [],
    blockers:
      exercises.length > 0
        ? [
            `${exercises.join(", ")}: no lane derives a proof-exercise record for a successor designation yet, so none counts`,
          ]
        : [
            `no proof of ${id}'s program has been made: PROGRAM_VKEY ${d.programVKey} has never been proved under, and the first designation's exercises are proofs of another program`,
            "an exercise needs an accepted archive of this designation's own, the circuit installed from it, the digest-pinned gnark image, and one real Groth16 proof through the archive-only gate, verified by the designated verifier",
            "real proving stays blocked while the advisory assessment holds a MUST_FIX_BEFORE_REAL_PROVING finding",
          ],
    needs: exercises.length > 0 ? [] : ["OWNER_DECISION", "EXTERNAL_RESOURCE", "REAL_PROVING"],
  });
  gate({
    gate: "PA3D_PREREQUISITES",
    state: "BLOCKED",
    established: [],
    evidence: [],
    blockers: [
      "the PA3D manifest, pre-proof observation and record are the first designation's exercise: none is derived for a successor",
      "an attributed exercise needs the egress observer qualified on the proving host for this designation's run (a privileged operation that interrupts the host's network), the host binary of this designation's canonical build, and the owner's authorization of one proof",
    ],
    needs: ["OWNER_DECISION", "EXTERNAL_RESOURCE", "REAL_PROVING"],
  });
  gate({
    gate: "RECEIPT",
    state: "BLOCKED",
    established: [],
    evidence: [],
    blockers: [
      "the implementation receipt and SP1-TD1's decision receipt are derived from the first designation's lane and subject: no receipt is derived for a successor",
      "a receipt for this designation follows its own proof exercise, which does not exist",
    ],
    needs: ["OWNER_DECISION", "REAL_PROVING"],
  });

  const counts: Record<GateState, number> = { EVIDENCE: 0, BLOCKED: 0, INVALID: 0 };
  for (const g of gates) counts[g.state] += 1;
  return {
    schema: SUCCESSOR_STATUS_SCHEMA,
    note: NOTE(id),
    designation: {
      id: d.id,
      sequence: d.sequence,
      path: designationRel,
      sha256: sha256(lf(readFileSync(resolve(repoRoot, designationRel)))),
      predecessor: d.predecessor?.id ?? "",
      identity: d.identity,
      programVKey: d.programVKey,
      elfSha256: d.elf.sha256,
      zkvmGuestTree: d.subject.zkvmGuestTree,
      zkvmHostTree: d.subject.zkvmHostTree,
      guestCargoLockSha256: d.subject.guestCargoLockSha256,
    },
    inheritedFromPredecessor: "NOTHING",
    provingPath: "NOT_ESTABLISHED",
    realProving: "BLOCKED",
    productionAnchor: {
      servesThisDesignation: anchorRefusal === null,
      refusal: anchorRefusal === null ? null : PROVE_GATE_REFUSAL,
    },
    gates,
    counts,
    ownerDecisions: [
      `whether to merge ${id}: a committed designation is the one HEAD is held to and is recognized by every validator; operational tooling (the wrapper deployment, the registration and the verifier-binding gate) still refuses it, even when it is named, until its own evidence authorizes it, and real proving stays blocked`,
      "whether to authorize the circuit archive acquisition for this designation (two hosts, two mirrors), and on which hosts",
      "whether to extend the archive-only prove gate to a successor designation (a gate change); its tooling contract and installer path exist, and install only from an accepted archive of its own",
      "what to do about the MUST_FIX_BEFORE_REAL_PROVING finding that has no compatible fix: wait for an upstream release, or decide otherwise; nothing here accepts it",
      "whether and when to authorize one real proof of this designation, after the gates above",
    ],
  };
}

export function serializeSuccessorStatus(s: SuccessorStatus): string {
  return `${JSON.stringify(s, null, 2)}\n`;
}

/**
 * Every reason the successor's committed evidence does not stand: a gate whose evidence is present and invalid, an
 * availability record or a status record that is not what the evidence derives, a status that claims anything but
 * blocked proving. A BLOCKED gate is no error: it is the explicit blocker the status exists to state.
 */
export function successorStatusErrors(repoRoot: string, id: string): string[] {
  let derived: SuccessorStatus;
  try {
    derived = deriveSuccessorStatus(repoRoot, id);
  } catch (error) {
    return [messageOf(error)];
  }
  const errors: string[] = [];
  for (const g of derived.gates) {
    if (g.state === "INVALID") errors.push(...g.blockers.map((b) => `${g.gate}: ${b}`));
  }
  if (derived.productionAnchor.servesThisDesignation) {
    errors.push(`the production anchor serves ${id}: this status is derived only while the prove gate refuses it`);
  }
  const rel = successorStatusRel(id);
  const path = resolve(repoRoot, rel);
  if (!existsSync(path)) errors.push(`${rel} is missing: generate it (npm run sp1:successor)`);
  else if (lf(readFileSync(path)) !== serializeSuccessorStatus(derived)) {
    errors.push(`${rel} is not what ${id}'s evidence derives: regenerate it (npm run sp1:successor)`);
  }
  return errors;
}

/** One line per gate, for a check's output: the state, and the first blocker of a gate that has one. */
export function successorSummary(s: SuccessorStatus): string[] {
  return [
    `${s.designation.id}: ${s.counts.EVIDENCE} gate(s) with evidence of its own, ${s.counts.BLOCKED} blocked, ${s.counts.INVALID} invalid; REAL_PROVING = ${s.realProving}; proving path ${s.provingPath}; inherited ${s.inheritedFromPredecessor}.`,
    ...s.gates.map(
      (g) =>
        ` - ${g.gate}: ${g.state}${g.blockers.length > 0 ? ` (${g.blockers.length} blocker(s); needs ${g.needs.join(", ") || "nothing recorded"})` : ""}`,
    ),
  ];
}
