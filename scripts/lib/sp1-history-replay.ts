/**
 * Replays the first designation's gates where they were true, and says what a superseded gate now reports
 * (SECURITY-11; scripts/lib/sp1-history.ts explains the rule, this module applies it gate by gate).
 *
 * While the first designation is the latest, every gate is judged in place and this module adds nothing. Once a
 * successor designation holds HEAD, a gate over the first designation's evidence is judged in three parts, each of
 * which can fail on its own:
 *
 *   1. the historical subject is what the repository's history holds (historicalSubjectErrors), and the historical
 *      evidence is, at HEAD and on disk, byte for byte what that commit holds (legacyEvidenceErrors): a modified or
 *      removed file fails, and so does a file added among it that no successor path explains;
 *   2. the gate's own validator, unchanged, accepts the evidence in a detached checkout of that commit (the replay);
 *   3. the successor has a status of its own that derives and holds no invalid gate (scripts/lib/sp1-successor.ts),
 *      so the absence of successor evidence is stated as a blocker, never read off the predecessor's record.
 *
 * Research prototype. Not audited. Testnet/local only. Do not use real funds.
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { ACCEPTANCES_DIR } from "./sp1-archive-acceptance";
import { CANONICAL_SUCCESSORS_DIR } from "./sp1-canonical-successor";
import { archiveEvidenceState } from "./sp1-circuit-acquisition";
import { productionArchiveEvidenceOf, toolingErrors } from "./sp1-circuit-tooling";
import { validateDesignationsInRepo } from "./sp1-designation";
import {
  HISTORICAL_SUBJECTS,
  historicalCheckout,
  historicalSubjectErrors,
  supersessionOf,
  type HistoricalSubject,
  type Supersession,
} from "./sp1-history";
import { advisoryStateFromRepo, hostAdvisoryVerdict } from "./sp1-host-advisories";
import { implReceiptErrors } from "./sp1-impl-receipt";
import { MANIFEST_REL, manifestContextFromRepo, validateRecordedManifest } from "./sp1-pa3d-exercise";
import {
  RECORD_REL,
  pa3dInputsFromRepo,
  pa3dRecordErrors,
  pa3dRecordFrom,
  serializePa3dRecord,
} from "./sp1-pa3d-record";
import { exerciseEvidenceState, productionExerciseEvidence } from "./sp1-proof-exercise";
import { committedProductionAnchor } from "./sp1-circuit-tooling";
import { provingAvailabilityErrors } from "./sp1-proving-availability";
import { deriveSuccessorStatus, successorStatusErrors, successorSummary } from "./sp1-successor";
import { successorToolingErrors } from "./sp1-successor-circuit";
import { SUCCESSORS_DIR } from "./sp1-successor-scope";
import { TD1_RECEIPT_REL, readDecisionContext, validateCommittedDecisionReceipt } from "./sp1-td1-decision";

/** The evidence trees that are history once the first designation is superseded. */
export const HISTORICAL_EVIDENCE_ROOTS: readonly string[] = [
  "evidence/zk/sp1",
  "evidence/zk/sp1-impl",
  "evidence/zk/sp1-p1",
  "evidence/zk/sp1-td1",
  "evidence/zk/sp1-td2",
];

/**
 * Where new files may appear among the historical evidence: records that are a successor's own by path, and the
 * append-only registries every designation extends. Nothing here may modify or remove a file history holds.
 */
export const SUCCESSOR_EVIDENCE_PREFIXES: readonly string[] = [
  `${SUCCESSORS_DIR}/`,
  `${ACCEPTANCES_DIR}/`,
  `${CANONICAL_SUCCESSORS_DIR}/`,
  "evidence/zk/sp1-impl/advisories/",
  "evidence/zk/sp1/designations/",
  "evidence/zk/sp1/designation-evidence/",
  "evidence/zk/sp1/host-revisions/",
  "evidence/zk/sp1/wrapper-builds/",
  "evidence/zk/sp1-impl/observations/host-revisions/",
  "evidence/zk/sp1-impl/host-revisions/",
];

const git = (repoRoot: string, args: string[]) =>
  spawnSync("git", ["-C", repoRoot, "--no-optional-locks", ...args], {
    encoding: "utf8",
    shell: false,
    maxBuffer: 64 * 1024 * 1024,
  });

/**
 * Why the historical evidence is not, at HEAD and on disk, what `commit` holds: every file the commit holds under the
 * historical roots must be there unchanged, and a file added since must be under a successor's own path.
 */
export function legacyEvidenceErrors(repoRoot: string, commit: string): string[] {
  const errors: string[] = [];
  const diff = git(repoRoot, [
    "diff",
    "--name-status",
    "--no-renames",
    "-z",
    commit,
    "HEAD",
    "--",
    ...HISTORICAL_EVIDENCE_ROOTS,
  ]);
  if (diff.status !== 0) return [`git could not compare the historical evidence at ${commit} with HEAD`];
  const fields = diff.stdout.split("\0").filter((f) => f !== "");
  for (let i = 0; i + 1 < fields.length; i += 2) {
    const [status, path] = [fields[i], fields[i + 1]];
    if (status !== "A") {
      errors.push(
        `historical evidence changed since ${commit}: ${status} ${path} (history is superseded, never rewritten)`,
      );
    } else if (!SUCCESSOR_EVIDENCE_PREFIXES.some((p) => path.startsWith(p))) {
      errors.push(
        `${path} was added among the historical evidence since ${commit}, outside every successor's own path`,
      );
    }
  }
  const status = git(repoRoot, [
    "status",
    "--porcelain",
    "--untracked-files=all",
    "-z",
    "--",
    ...HISTORICAL_EVIDENCE_ROOTS,
  ]);
  if (status.status !== 0) return [...errors, "git status failed for the historical evidence"];
  for (const entry of status.stdout.split("\0").filter((e) => e.trim() !== "")) {
    const path = entry.slice(3);
    // An uncommitted file under a successor's own path is that successor's gate to judge (a record counts only as
    // committed where its gate says so); anywhere else it is an edit of history.
    if (!SUCCESSOR_EVIDENCE_PREFIXES.some((p) => path.startsWith(p))) {
      errors.push(`historical evidence is not as committed: ${entry.trim()}`);
    }
  }
  return errors;
}

export const LEGACY_GATES = [
  "designations",
  "host-advisories",
  "proving-availability",
  "archive-record",
  "proof-exercise",
  "circuit-tooling",
  "td1-receipt",
  "pa3d-manifest",
  "pa3d-record",
  "impl-receipt",
] as const;
export type LegacyGate = (typeof LEGACY_GATES)[number];

const text = (root: string, rel: string) => readFileSync(resolve(root, rel), "utf8");

/** Each gate's validator, exactly as its own check runs it, against the checkout `root`. */
const VALIDATORS: Record<LegacyGate, (root: string) => Promise<string[]> | string[]> = {
  designations: (root) => validateDesignationsInRepo(root),
  "host-advisories": (root) => {
    const v = hostAdvisoryVerdict(advisoryStateFromRepo(root));
    return v.assessment === "ASSESSMENT_VALID" ? [] : v.issues.map((i) => `[${i.code}] ${i.message}`);
  },
  "proving-availability": (root) => provingAvailabilityErrors(root),
  "archive-record": (root) => {
    const e = productionArchiveEvidenceOf(root);
    return archiveEvidenceState(e) === "REFUSED" ? e.errors : [];
  },
  "proof-exercise": (root) => {
    const e = productionExerciseEvidence(root, {
      anchor: committedProductionAnchor(root),
      archive: productionArchiveEvidenceOf(root),
    });
    return exerciseEvidenceState(e) === "REFUSED" ? e.errors : [];
  },
  "circuit-tooling": (root) => toolingErrors(root),
  "td1-receipt": (root) =>
    validateCommittedDecisionReceipt(JSON.parse(text(root, TD1_RECEIPT_REL)), readDecisionContext(root)),
  "pa3d-manifest": (root) => validateRecordedManifest(text(root, MANIFEST_REL), manifestContextFromRepo(root)).errors,
  "pa3d-record": (root) => {
    const inputs = pa3dInputsFromRepo(root);
    const committed = text(root, RECORD_REL).replace(/\r\n/g, "\n");
    const errors = pa3dRecordErrors(JSON.parse(committed), inputs);
    if (errors.length === 0 && committed !== serializePa3dRecord(pa3dRecordFrom(inputs))) {
      errors.push("RECORD_BYTES_DIFFER: the committed text is not the derivation's serialization");
    }
    return errors;
  },
  "impl-receipt": (root) => implReceiptErrors(root),
};

/** The gate's validator against `root`; a throw is an error, never a pass. */
export async function gateErrorsAt(root: string, gate: LegacyGate): Promise<string[]> {
  try {
    return await VALIDATORS[gate](root);
  } catch (error) {
    return [error instanceof Error ? error.message : String(error)];
  }
}

/** The gate replayed at one historical subject: the subject, then the validator in a checkout of its commit. */
export async function replayGate(repoRoot: string, gate: LegacyGate, subject: HistoricalSubject): Promise<string[]> {
  const bad = historicalSubjectErrors(repoRoot, subject);
  if (bad.length > 0) return bad;
  let root: string;
  try {
    root = historicalCheckout(repoRoot, subject.commit);
  } catch (error) {
    return [error instanceof Error ? error.message : String(error)];
  }
  return (await gateErrorsAt(root, gate)).map((e) => `replayed at ${subject.commit} (${subject.id}): ${e}`);
}

export interface SupersededGateReport {
  supersession: Supersession;
  errors: string[];
  /** What the check prints when it passes: the history it replayed, and the successor's own status. */
  lines: string[];
}

/**
 * The verdict of `gate` when a successor designation holds `repoRoot`; null while the first designation is the latest
 * (the caller then judges the gate in place, as always). `alsoReplay` names earlier subjects whose own record the gate
 * also holds (the advisory gate replays the first designation's own assessment as well as its host revision's).
 */
export async function supersededGateReport(
  repoRoot: string,
  gate: LegacyGate,
  alsoReplay: readonly string[] = [],
): Promise<SupersededGateReport | null> {
  const s = supersessionOf(repoRoot);
  if (s === null) return null;
  const errors: string[] = [];
  const lines: string[] = [];
  errors.push(...legacyEvidenceErrors(repoRoot, s.history.commit));
  const subjects = [
    ...HISTORICAL_SUBJECTS.filter((h) => alsoReplay.includes(h.id) && h.id !== s.history.id),
    s.history,
  ];
  for (const subject of subjects) {
    const replayed = await replayGate(repoRoot, gate, subject);
    errors.push(...replayed);
    if (replayed.length === 0) {
      lines.push(
        `HISTORY: ${gate} of ${subject.id} is valid as replayed at ${subject.commit}, and its evidence is unchanged since.`,
      );
    }
  }
  // The circuit-tooling check (which CI runs) also re-derives the successor's own tooling contract, self-test included.
  const successorErrors = [
    ...successorStatusErrors(repoRoot, s.latest.id),
    ...(gate === "circuit-tooling" ? await successorToolingErrors(repoRoot, s.latest.id) : []),
  ];
  errors.push(...successorErrors.map((e) => `${s.latest.id}: ${e}`));
  if (successorErrors.length === 0) lines.push(...successorSummary(deriveSuccessorStatus(repoRoot, s.latest.id)));
  return { supersession: s, errors, lines };
}

/**
 * A check's entry point: false while the first designation is the latest (the caller judges the gate in place); else
 * the superseded verdict, printed when it passes and thrown when it does not.
 */
export async function checkSupersededGate(
  repoRoot: string,
  gate: LegacyGate,
  what: string,
  alsoReplay: readonly string[] = [],
): Promise<boolean> {
  const report = await supersededGateReport(repoRoot, gate, alsoReplay);
  if (report === null) return false;
  if (report.errors.length > 0) throw new Error(`${what} does not stand:\n - ${report.errors.join("\n - ")}`);
  const { first, latest } = report.supersession;
  console.log(
    [
      `OK: ${what} is ${first.id}'s, which ${latest.id} supersedes: it is history, judged where it was true, and it is not ${latest.id}'s evidence.`,
      ...report.lines,
    ].join("\n"),
  );
  return true;
}

/** Refuses to generate the first designation's evidence once it is history: history is replayed, never re-derived. */
export function refuseGenerationUnderSuccessor(repoRoot: string, what: string): void {
  const s = supersessionOf(repoRoot);
  if (s === null) return;
  throw new Error(
    `${what} is ${s.first.id}'s, and ${s.latest.id} supersedes it: it is history (replayed at ${s.history.commit}) and is never regenerated. ${s.latest.id}'s own evidence is derived by npm run sp1:successor`,
  );
}
