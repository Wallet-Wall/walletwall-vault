/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION. NOT AUDITED. NO DEPLOYMENT.
 *
 * THE POST-QUANTUM AUTHORITY-PATH COVERAGE MATRIX, DERIVED AND NOT WRITTEN.
 *
 * docs/GEN2_POST_QUANTUM_REQUIREMENT.md requires a post-quantum signature, verified on chain in the same call, on
 * every independently sufficient path that can move protected assets or change effective authority (PQR-1). This
 * tool asks one question of every Generation-2 kernel the repository holds or has been offered: for each
 * state-changing function, can any post-quantum signature verification stand between a caller and the effect?
 *
 * It answers from three things the repository's own authority checker observes in source, and from nothing typed in:
 *
 *   1. the gate primitives reached before the first effect (authority/trace.ts, unmodified);
 *   2. whether the function has a call edge to the verifier interface at all (generation-2/authority/census.ts);
 *   3. what the one verifier class the provenance root creates does with the call: the type of the message argument
 *      it is handed, and the primitives its `verify` reaches.
 *
 * The only thing declared is which row of the requirement's section 2 a function belongs to (path-classes.json), and
 * that declaration is checked for completeness in both directions.
 *
 * WHAT IT DOES NOT ESTABLISH. It is a static reading: an edge to the verifier says a check CAN be made, never that
 * it is made in every state, and never what the check is worth. It executes nothing; the executed witnesses are in
 * test/Gen2PqAuthorityCoverage.test.ts. It is not an admission record and changes no verdict: GEN2_NOT_ADMITTED
 * stands. A row that reads covered here would be a claim about source structure only, and no row does.
 *
 * Run: npx tsx prototype/vnext-kernel/generation-2-pq-coverage/coverage.ts [--write] [--check]
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { buildCompiledSources, findContract, type AstNode, type CompiledSources } from "../authority/ast.js";
import { GEN1_FACTORY, GEN1_KERNEL } from "../erc20-spend-plane/compile.js";
import { compiledForChecker, functionFacts, runGen2Census } from "../generation-2/authority/census.js";
import {
  compileGen2,
  GEN1_CONTRACTS_DIR,
  GEN2_CONTRACTS,
  GEN2_FACTORY,
  GEN2_KERNEL,
  GEN2_ROOT_CONTRACT,
  GEN2_VERIFIER_CLASS,
} from "../generation-2/compile.js";
import { LAPSE_KERNEL, LAPSE_SOURCE } from "../generation-2-binding-lapse/compile.js";

export const COVERAGE_ROOT = "prototype/vnext-kernel/generation-2-pq-coverage";
export const CLASSES_PATH = `${COVERAGE_ROOT}/path-classes.json`;
export const RECEIPT_PATH = `${COVERAGE_ROOT}/PQ_AUTHORITY_COVERAGE.json`;
export const TABLE_PATH = `${COVERAGE_ROOT}/PQ_AUTHORITY_COVERAGE_TABLE.md`;
export const REQUIREMENT_PATH = "docs/GEN2_POST_QUANTUM_REQUIREMENT.md";
export const CRITERIA_PATH = "prototype/vnext-kernel/generation-2/ADMISSION_CRITERIA.json";

const KERNEL_FILE = "VaultKernelGen2Prototype.sol";
const VERIFIER_INTERFACE = "IKernelPQVerifier";
const VERIFIER_EDGE = `interface.${VERIFIER_INTERFACE}.verify`;

const lf = (s: string): string => s.split("\r\n").join("\n");
const sha256 = (s: string | Buffer): string => createHash("sha256").update(s).digest("hex");

// ------------------------------------------------------------------------------------------------------------------
// Subjects
// ------------------------------------------------------------------------------------------------------------------

export type SubjectSource =
  | { readonly kind: "worktree"; readonly path: string }
  | { readonly kind: "pinned"; readonly pullRequest: number; readonly commit: string; readonly path: string };

export interface SubjectSpec {
  readonly id: string;
  readonly title: string;
  readonly kernelContract: string;
  readonly source: SubjectSource;
  /** Where the subject stands in the repository. None is admitted. */
  readonly standing: string;
  /**
   * Whether a vault of this kernel can be born with the second factor not required. Not derivable from the call graph:
   * it is declared here with its basis, and the on-disk subjects' answers are executed by the test suite.
   */
  readonly secondFactor: { readonly mandatoryFromGenesis: boolean; readonly basis: string };
}

/**
 * The four Generation-2 kernels. Two are in this tree. Two are offered by open draft pull requests and are read at
 * the exact commit named, so the matrix cannot drift with a branch; where that commit is not in the local object
 * store the subject is reported unavailable and nothing about it is recomputed.
 */
export const SUBJECTS: readonly SubjectSpec[] = [
  {
    id: "gen2-admission-candidate",
    title: "Generation-2 admission candidate",
    kernelContract: GEN2_KERNEL,
    source: { kind: "worktree", path: `${GEN2_CONTRACTS}/${KERNEL_FILE}` },
    standing: "Measured by GEN2_ADMISSION.md: GEN2_NOT_ADMITTED, classified transitional-classical",
    secondFactor: {
      mandatoryFromGenesis: false,
      basis: "executed: a vault is born on an ECDSA-only floor and spends with no second factor",
    },
  },
  {
    id: "gen2-binding-lapse",
    title: "Binding-lapse successor",
    kernelContract: LAPSE_KERNEL,
    source: { kind: "worktree", path: LAPSE_SOURCE },
    standing: "Successor candidate, merged as research, not admitted",
    secondFactor: {
      mandatoryFromGenesis: false,
      basis: "executed: a vault is born on an ECDSA-only floor and spends with no second factor",
    },
  },
  {
    id: "gen2-committed-authority",
    title: "Committed-authority successor",
    kernelContract: "VaultKernelGen2CommittedPrototype",
    source: {
      kind: "pinned",
      pullRequest: 252,
      commit: "4635e5c97f1a1048ff4dcaabfcb25a37b5470917",
      path: "prototype/vnext-kernel/generation-2-committed-authority/contracts/VaultKernelGen2CommittedPrototype.sol",
    },
    standing: "Open draft pull request, not merged, not admitted",
    secondFactor: {
      mandatoryFromGenesis: false,
      basis:
        "that pull request's own record at the pinned commit (its successor lists the genesis mandate as an addition); not executed here",
    },
  },
  {
    id: "gen2-authority-closure",
    title: "Authority-closure successor",
    kernelContract: "VaultKernelGen2ClosurePrototype",
    source: {
      kind: "pinned",
      pullRequest: 253,
      commit: "a0044980aa17bb4796d2c0b9d7f82d737bfe5829",
      path: "prototype/vnext-kernel/generation-2-authority-closure/contracts/VaultKernelGen2ClosurePrototype.sol",
    },
    standing: "Open draft pull request stacked on the committed-authority one, not merged, not admitted",
    secondFactor: {
      mandatoryFromGenesis: true,
      basis:
        "that pull request's own record at the pinned commit (declared delta 1: initialize refuses a floor that does not mandate the second factor); not executed here",
    },
  },
];

export class SubjectUnavailable extends Error {}

/** The subject's kernel source, LF-normalised. A pinned subject is read from the object store and nowhere else. */
export function readSubjectSource(spec: SubjectSpec): string {
  if (spec.source.kind === "worktree") return lf(fs.readFileSync(spec.source.path, "utf8"));
  try {
    return lf(
      execFileSync("git", ["show", `${spec.source.commit}:${spec.source.path}`], {
        encoding: "utf8",
        maxBuffer: 1 << 26,
        stdio: ["ignore", "pipe", "ignore"],
      }),
    );
  } catch {
    throw new SubjectUnavailable(
      `${spec.id}: commit ${spec.source.commit} (pull request ${spec.source.pullRequest}) is not in the local object store`,
    );
  }
}

// ------------------------------------------------------------------------------------------------------------------
// The declared part: which row of section 2 a function belongs to
// ------------------------------------------------------------------------------------------------------------------

export type PathKind = "NOT_A_PATH" | "GENESIS" | "SUFFICIENT" | "DERIVED" | "REFUSAL";

export interface PathClass {
  readonly kind: PathKind;
  readonly section2: string;
  readonly effect: string;
  readonly rows: string[];
  readonly derivedFrom?: string;
}

export interface PathClasses {
  readonly classes: Record<string, PathClass>;
  readonly kernelFunctions: Record<string, string>;
  readonly creationFunctions: Record<string, string>;
}

export function loadPathClasses(): PathClasses {
  return JSON.parse(fs.readFileSync(CLASSES_PATH, "utf8")) as PathClasses;
}

// ------------------------------------------------------------------------------------------------------------------
// The derived part
// ------------------------------------------------------------------------------------------------------------------

/** What the one admissible verifier class is, read from the compilation the kernels are judged in. */
export interface VerifierFacts {
  readonly interfaceSignature: string;
  /** The type of the first argument of the interface's `verify`: what a kernel can hand a verifier to check. */
  readonly messageArgumentType: string;
  readonly root: string;
  /** Every contract the provenance root's source creates with `new`. */
  readonly rootCreates: string[];
  readonly className: string;
  readonly classVerifySignature: string;
  /** Every external call and precompile the class's `verify` reaches. */
  readonly classVerifyPrimitives: string[];
  /** True only for a class registered in SOUND_POST_QUANTUM_CLASSES. No class is. */
  readonly soundPostQuantumClass: boolean;
  /**
   * True for a class named in EXPERIMENTAL_POST_QUANTUM_CLASSES: it runs a real post-quantum signature verification,
   * and nobody independent has reviewed it. Never the same thing as sound.
   */
  readonly experimentalPostQuantumClass?: boolean;
}

/**
 * Verifier classes accepted as verifying a post-quantum signature themselves (PQR-3). EMPTY, and meant to be hard to
 * fill: adding a name is a reviewed change that needs the evidence PQR-3 and PQR-10 name, not a line edit. Section 6
 * of the requirement lists what never qualifies, and a class whose `verify` reaches only `ecrecover` is the first
 * entry on that list.
 */
export const SOUND_POST_QUANTUM_CLASSES: ReadonlySet<string> = new Set<string>();

/**
 * The least digest, in bits, that may stand for the authorization message at NIST category 3 (requirement section
 * 5b: at least 192 bits of collision strength, from a digest of at least 384 bits).
 */
export const MINIMUM_MESSAGE_COMMITMENT_BITS = 384;

/** A dynamic `bytes` argument can carry the whole message; a fixed `bytesN` carries at most 8N bits of a digest. */
export function messageArgumentCarriesTheMessage(type: string): boolean {
  if (type === "bytes") return true;
  const fixed = /^bytes(\d+)$/.exec(type);
  // The EVM has no fixed type wider than bytes32, so no fixed type can reach the minimum.
  return fixed !== null && Number(fixed[1]) * 8 >= MINIMUM_MESSAGE_COMMITMENT_BITS;
}

/**
 * Verifier classes that run an actual post-quantum signature verification and are NOT reviewed. A path gated by one
 * is reported as EXPERIMENTAL_PQ_CHECK_UNREVIEWED: implemented and executed, and neither assured nor counted as
 * verified. Moving a class from here to SOUND_POST_QUANTUM_CLASSES takes the review PQR-3 and PQR-10 name.
 */
export const EXPERIMENTAL_POST_QUANTUM_CLASSES: Readonly<Record<string, string>> = {
  ZKNOX_dilithium65:
    "ML-DSA-65 (FIPS 204), the third-party verifier pinned in pq-verifier-spike/; partial conformance evidence, no independent review",
};

export type Coverage =
  | "NOT_AN_AUTHORITY_PATH"
  | "EXPERIMENTAL_PQ_CHECK_UNREVIEWED"
  | "UNSIGNED_GENESIS"
  | "NO_PQ_LEG"
  | "VERIFIER_LEG_NOT_PQ"
  | "PQ_SIGNATURE_VERIFIED"
  | "CLASSICAL_REFUSAL"
  | "REFUSAL_VERIFIER_LEG_NOT_PQ"
  | "REFUSAL_EXPERIMENTAL_PQ_CHECK_UNREVIEWED"
  | "REFUSAL_PQ_SIGNATURE_VERIFIED";

export interface CoverageInputs {
  readonly kind: Exclude<PathKind, "DERIVED">;
  /** Gate primitives the checker saw satisfied before the first effect. */
  readonly mechanisms: readonly string[];
  readonly reachesVerifier: boolean;
  readonly verifier: VerifierFacts;
  readonly secondFactorMandatoryFromGenesis: boolean;
}

/**
 * The whole judgement, as a pure function, so that each disqualifier can be removed alone and seen to matter
 * (test/Gen2PqAuthorityCoverage.test.ts). A path counts as verifying a post-quantum signature only when ALL hold:
 * it has an edge to the verifier, the vault cannot be born without the second factor, the only admissible class is a
 * registered post-quantum class, and what the kernel hands that class can carry the message or a commitment of the
 * required strength.
 */
export function coverageOf(i: CoverageInputs): { coverage: Coverage; reasons: string[] } {
  if (i.kind === "NOT_A_PATH") return { coverage: "NOT_AN_AUTHORITY_PATH", reasons: [] };

  const reasons: string[] = [];
  if (!i.reachesVerifier)
    reasons.push("no call edge to the verifier interface: no post-quantum material can be consulted");
  if (i.reachesVerifier && !i.secondFactorMandatoryFromGenesis)
    reasons.push("the verifier is consulted only on an armed floor, and a vault can be born unarmed");
  if (i.reachesVerifier && !i.verifier.soundPostQuantumClass)
    reasons.push(
      i.verifier.experimentalPostQuantumClass === true
        ? // An experimental class does verify a post-quantum signature. What it lacks is review, not a check.
          `the only admissible verifier class (${i.verifier.className}) is not a registered post-quantum class: it is an experimental one that verifies a signature and that nobody independent has reviewed, so it is not in the sound register`
        : `the only admissible verifier class (${i.verifier.className}) is not a registered post-quantum class: its verify reaches ${
            i.verifier.classVerifyPrimitives.join(", ") || "nothing"
          }`,
    );
  if (i.reachesVerifier && !messageArgumentCarriesTheMessage(i.verifier.messageArgumentType))
    reasons.push(
      `the verifier is handed a ${i.verifier.messageArgumentType}, which cannot carry the authorization message or a commitment of at least ${MINIMUM_MESSAGE_COMMITMENT_BITS} bits`,
    );
  const verified = reasons.length === 0;
  // Everything that is code holds, the check is a real post-quantum verification, and only its review is missing.
  const experimentalOnly =
    (i.kind === "SUFFICIENT" || i.kind === "REFUSAL") &&
    reasons.length === 1 &&
    i.reachesVerifier &&
    !i.verifier.soundPostQuantumClass &&
    i.verifier.experimentalPostQuantumClass === true &&
    i.secondFactorMandatoryFromGenesis &&
    messageArgumentCarriesTheMessage(i.verifier.messageArgumentType);
  if (experimentalOnly)
    return {
      coverage: i.kind === "REFUSAL" ? "REFUSAL_EXPERIMENTAL_PQ_CHECK_UNREVIEWED" : "EXPERIMENTAL_PQ_CHECK_UNREVIEWED",
      reasons,
    };

  if (i.kind === "GENESIS") {
    if (i.mechanisms.length === 0) {
      return {
        coverage: "UNSIGNED_GENESIS",
        reasons: ["no signature of any kind is checked: the authority is whatever the creation call names", ...reasons],
      };
    }
    return verified ? { coverage: "PQ_SIGNATURE_VERIFIED", reasons } : { coverage: "NO_PQ_LEG", reasons };
  }
  if (i.kind === "REFUSAL") {
    if (verified) return { coverage: "REFUSAL_PQ_SIGNATURE_VERIFIED", reasons };
    return { coverage: i.reachesVerifier ? "REFUSAL_VERIFIER_LEG_NOT_PQ" : "CLASSICAL_REFUSAL", reasons };
  }
  if (verified) return { coverage: "PQ_SIGNATURE_VERIFIED", reasons };
  return { coverage: i.reachesVerifier ? "VERIFIER_LEG_NOT_PQ" : "NO_PQ_LEG", reasons };
}

export type VerifierCall = "DIRECT" | "THROUGH_INTERNAL" | "NONE";
export type WhatAnswers =
  | "NOTHING"
  | "CLASSICAL_ATTESTATION"
  | "POST_QUANTUM_SIGNATURE_UNREVIEWED"
  | "POST_QUANTUM_SIGNATURE"
  | "UNCLASSIFIED_CLASS";
/**
 * A function with no call to the verifier may still be bound by one, through state another function wrote under a
 * check. The call graph alone cannot say, so this is recorded apart from it:
 *
 *   NOT_APPLICABLE           the function reaches a verifier itself, or is not an authority path;
 *   NONE_POSSIBLE            no function that reaches a verifier writes any state this one reads;
 *   NOT_EXCLUDED_STATICALLY  some do, and nothing here executed the path: the source does not settle it;
 *   EXCLUDED_BY_EXECUTION    the path was carried out on classical signatures alone, on an armed vault, by a test.
 */
export type TransitiveEnforcement =
  "NOT_APPLICABLE" | "NONE_POSSIBLE" | "NOT_EXCLUDED_STATICALLY" | "EXCLUDED_BY_EXECUTION";

/** What a verifier of the one admissible class is, from what its `verify` reaches. */
export function whatAnswersOf(v: VerifierFacts): Exclude<WhatAnswers, "NOTHING"> {
  if (v.soundPostQuantumClass) return "POST_QUANTUM_SIGNATURE";
  if (v.experimentalPostQuantumClass === true) return "POST_QUANTUM_SIGNATURE_UNREVIEWED";
  const p = v.classVerifyPrimitives;
  return p.length > 0 && p.every((x) => x === "precompile.ecrecover") ? "CLASSICAL_ATTESTATION" : "UNCLASSIFIED_CLASS";
}

/**
 * The executed tests (test/Gen2PqAuthorityCoverage.test.ts) that carry a path out on classical signatures alone, by
 * subject and function. Only the kernels in this tree have any: nothing here executes a pinned kernel. The suite
 * requires each title to exist in the test file.
 */
const WITNESSES_IN_THIS_TREE: Readonly<Record<string, string>> = {
  initialize: "a vault can also be born with no second factor at all, and spends on one ECDSA signature",
  bindMigration:
    "armed, real root: the quorum and the credential's ECDSA key bind a destination, and a stranger moves the whole balance there",
  egress:
    "armed, real root: the quorum and the credential's ECDSA key bind a destination, and a stranger moves the whole balance there",
  initiateRecovery:
    "armed, real root: a party holding ONLY the guardian keys installs its own credential under its own attestor, and spends everything",
  setGuardians: "armed, real root: the current quorum alone replaces the roster, and the credential is not asked",
  enterContainment: "per window the quorum holds the vault for 6 days of 30; across windows nothing bounds the total",
};
export const EXECUTED_WITNESSES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  "gen2-admission-candidate": WITNESSES_IN_THIS_TREE,
  "gen2-binding-lapse": WITNESSES_IN_THIS_TREE,
};

interface Anatomy {
  readonly directVerifierCall: boolean;
  readonly via: string[];
  readonly stateRead: string[];
}

function walk(node: unknown, visit: (n: AstNode) => void): void {
  if (node === null || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const child of node) walk(child, visit);
    return;
  }
  if (typeof (node as AstNode).nodeType === "string") visit(node as AstNode);
  for (const value of Object.values(node as Record<string, unknown>)) walk(value, visit);
}

/**
 * For every function of a kernel: whether its OWN body calls the verifier, which internal functions it reaches that
 * do, and every state variable it or they read. A second reading of the same AST, independent of the census's edge
 * list, and deriveSubject requires the two to agree.
 */
function kernelAnatomy(
  compiled: CompiledSources,
  contractName: string,
  isVerifierCall: (n: AstNode) => boolean = (n) =>
    n.nodeType === "MemberAccess" &&
    n.memberName === "verify" &&
    String(n.expression?.typeDescriptions?.typeString ?? "").includes(VERIFIER_INTERFACE),
): Map<string, Anatomy> {
  const contract = findContract(compiled, contractName);
  const stateVars = new Map<number, string>();
  const defs = new Map<number, AstNode>();
  for (const node of contract.nodes as AstNode[]) {
    if (node.nodeType === "VariableDeclaration" && node.stateVariable && !node.constant)
      stateVars.set(node.id, node.name);
    if (node.nodeType === "FunctionDefinition" || node.nodeType === "ModifierDefinition") defs.set(node.id, node);
  }
  const local = new Map<number, { direct: boolean; callees: Set<number>; reads: Set<string> }>();
  for (const [id, def] of defs) {
    const facts = { direct: false, callees: new Set<number>(), reads: new Set<string>() };
    walk(def, (n) => {
      if (isVerifierCall(n)) facts.direct = true;
      const ref = n.referencedDeclaration as number | undefined;
      if (ref === undefined) return;
      if (stateVars.has(ref)) facts.reads.add(stateVars.get(ref)!);
      if (defs.has(ref) && ref !== id) facts.callees.add(ref);
    });
    local.set(id, facts);
  }
  const out = new Map<string, Anatomy>();
  for (const [id, def] of defs) {
    if (def.nodeType !== "FunctionDefinition") continue;
    const seen = new Set<number>([id]);
    const queue = [id];
    while (queue.length > 0)
      for (const c of local.get(queue.pop()!)!.callees) if (!seen.has(c)) (seen.add(c), queue.push(c));
    const reached = [...seen].filter((x) => x !== id);
    out.set(def.name || def.kind, {
      directVerifierCall: local.get(id)!.direct,
      via: reached
        .filter((x) => local.get(x)!.direct)
        .map((x) => defs.get(x)!.name as string)
        .sort(),
      stateRead: [...new Set([...seen].flatMap((x) => [...local.get(x)!.reads]))].sort(),
    });
  }
  return out;
}

export interface CoverageRow {
  readonly contract: string;
  readonly function: string;
  readonly signature: string;
  readonly selector: string;
  readonly pathClass: string;
  readonly kind: PathKind;
  readonly section2: string;
  readonly effect: string;
  /** Gate primitives, in the order first satisfied. Empty means permissionless. */
  readonly gate: string[];
  /** True when the verifier is called in the function's own body or in an internal function it reaches. */
  readonly reachesVerifier: boolean;
  /** Where the call to the verifier is: in this function's own body, in an internal function it reaches, or nowhere. */
  readonly verifierCall: VerifierCall;
  /** For THROUGH_INTERNAL, the internal functions that hold the call. */
  readonly verifierCallVia: string[];
  /** What a reached verifier is, by the class the provenance root creates. NOTHING when no verifier is reached. */
  readonly whatAnswers: WhatAnswers;
  /**
   * The other way a check could bind this function: through state. `stateRead` is the state this function reads and
   * does not write; `verifierReachingWriters` are the other functions that write any of it and reach a verifier.
   */
  readonly upstream: { readonly stateRead: string[]; readonly verifierReachingWriters: string[] };
  readonly transitiveEnforcement: TransitiveEnforcement;
  /** The executed test that carried this path out on classical signatures alone, on an armed vault. */
  readonly executedWitness: string | null;
  /** Classical checks the function reaches: the kernel's own ecrecover, and a guardian contract's ERC-1271 answer. */
  readonly classicalChecks: string[];
  readonly stateEffects: string[];
  readonly coverage: Coverage;
  /** For a DERIVED path, the function whose authorization it completes. */
  readonly authorizedBy: string | null;
  readonly reasons: string[];
  readonly admissionRows: string[];
}

export interface SubjectCoverage {
  readonly id: string;
  readonly title: string;
  readonly kernelContract: string;
  readonly source: SubjectSource;
  readonly sourceSha256: string;
  readonly standing: string;
  readonly secondFactor: SubjectSpec["secondFactor"];
  readonly rows: CoverageRow[];
  readonly summary: {
    readonly stateChangingFunctions: number;
    readonly authorityPaths: number;
    readonly byCoverage: Record<string, number>;
    /** Asset-moving or authority-changing paths (genesis included) that reach no verifier, directly or through an internal function. */
    readonly noVerifierReached: string[];
    /** Of those, the ones an executed test carried out on classical signatures alone. */
    readonly classicalCompletionExecuted: string[];
    /** Of those, the ones the source does not settle and nothing here executed. */
    readonly transitiveNotExcluded: string[];
    /** Paths that reach a verifier, by where the call is. */
    readonly verifierCalledDirectly: string[];
    readonly verifierCalledThroughInternal: string[];
    /** Paths on which a post-quantum signature is verified. */
    readonly postQuantumSignatureVerified: string[];
  };
}

export class UnclassifiedEntryPoint extends Error {}
export class StaleClassification extends Error {}

const CLASSICAL_EDGES: Readonly<Record<string, string>> = {
  "precompile.ecrecover": "ecrecover (secp256k1)",
  "yul.staticcall:_attests": "ERC-1271 guardian answer (staticcall)",
};

function classOf(classes: PathClasses, table: Record<string, string>, key: string, where: string): [string, PathClass] {
  const name = table[key];
  if (name === undefined)
    throw new UnclassifiedEntryPoint(
      `${where}: state-changing function "${key}" has no entry in ${CLASSES_PATH}. A new entry point is a new authority path until it is classified.`,
    );
  const cls = classes.classes[name];
  if (cls === undefined) throw new StaleClassification(`${CLASSES_PATH}: "${key}" names an unknown class "${name}"`);
  return [name, cls];
}

/** DERIVED rows take the coverage of the function that authorizes them; a class with no such function is a defect. */
function resolveDerived(rows: CoverageRow[], classes: PathClasses, where: string): CoverageRow[] {
  return rows.map((row) => {
    if (row.kind !== "DERIVED") return row;
    const from = classes.classes[row.pathClass]!.derivedFrom;
    const parents = rows.filter((r) => r.pathClass === from);
    if (parents.length !== 1)
      throw new StaleClassification(
        `${where}: ${row.function} derives from ${from}, which ${parents.length} functions hold`,
      );
    const parent = parents[0]!;
    return {
      ...row,
      coverage: parent.coverage,
      authorizedBy: parent.function,
      reasons: [
        `permissionless: it completes what ${parent.function} authorized, so it is exactly as covered as ${parent.function}`,
        ...parent.reasons,
      ],
    };
  });
}

/** The verifier interface, the provenance root and the one class it creates, from the compilation under judgement. */
export function verifierFacts(): VerifierFacts {
  const compiled = compiledForChecker();
  const verify = functionFacts(compiled, VERIFIER_INTERFACE).filter((f) => f.name === "verify");
  if (verify.length !== 1) throw new Error(`${VERIFIER_INTERFACE} does not declare exactly one verify`);
  const messageArgumentType = /^verify\(([^,)]*)/.exec(verify[0]!.signature)![1]!;

  findContract(compiled, GEN2_ROOT_CONTRACT);
  const rootSource = lf(fs.readFileSync(`${GEN1_CONTRACTS_DIR}/${GEN2_ROOT_CONTRACT}.sol`, "utf8"));
  const rootCreates = [
    ...new Set([...rootSource.matchAll(/\bnew\s+([A-Za-z_][A-Za-z0-9_]*)/g)].map((m) => m[1]!)),
  ].sort();

  const classVerify = functionFacts(compiled, GEN2_VERIFIER_CLASS).filter((f) => f.name === "verify");
  if (classVerify.length !== 1) throw new Error(`${GEN2_VERIFIER_CLASS} does not define exactly one verify`);
  return {
    interfaceSignature: verify[0]!.signature,
    messageArgumentType,
    root: GEN2_ROOT_CONTRACT,
    rootCreates,
    className: GEN2_VERIFIER_CLASS,
    classVerifySignature: classVerify[0]!.signature,
    classVerifyPrimitives: classVerify[0]!.externalCalls,
    soundPostQuantumClass: rootCreates.length === 1 && SOUND_POST_QUANTUM_CLASSES.has(rootCreates[0]!),
  };
}

export interface DeriveOptions {
  /** Replacement kernel source for a subject: how a mutant is judged. */
  readonly sourceOverride?: string;
  readonly classes?: PathClasses;
  readonly verifier?: VerifierFacts;
}

/** One subject's matrix. Throws UnclassifiedEntryPoint on any state-changing function the classification omits. */
export function deriveSubject(spec: SubjectSpec, options: DeriveOptions = {}): SubjectCoverage {
  const classes = options.classes ?? loadPathClasses();
  const verifier = options.verifier ?? verifierFacts();
  const source = options.sourceOverride ?? readSubjectSource(spec);
  const asCandidate = source.split(spec.kernelContract).join(GEN2_KERNEL);
  const census = runGen2Census({ overrides: { [KERNEL_FILE]: asCandidate } });
  const anatomy = kernelAnatomy(compiledForChecker({ [KERNEL_FILE]: asCandidate }), GEN1_KERNEL);
  const witnesses = options.sourceOverride === undefined ? (EXECUTED_WITNESSES[spec.id] ?? {}) : {};

  const raw: CoverageRow[] = [];
  for (const r of census.comparisonWithGeneration1) {
    if (r.signatureGen2 === null) continue;
    const name = r.signatureGen2.slice(0, r.signatureGen2.indexOf("("));
    const [pathClass, cls] = classOf(classes, classes.kernelFunctions, name, spec.id);
    const reachesVerifier = r.externalCallsGen2.includes(VERIFIER_EDGE);
    const parts = anatomy.get(name);
    if (!parts) throw new Error(`${spec.id}: no anatomy for ${name}`);
    const verifierCall: VerifierCall = parts.directVerifierCall
      ? "DIRECT"
      : parts.via.length > 0
        ? "THROUGH_INTERNAL"
        : "NONE";
    if ((verifierCall !== "NONE") !== reachesVerifier)
      throw new Error(
        `${spec.id}.${name}: the census's edge list and the anatomy disagree on whether a verifier is reached`,
      );
    const judged =
      cls.kind === "DERIVED"
        ? { coverage: "NO_PQ_LEG" as Coverage, reasons: [] as string[] }
        : coverageOf({
            kind: cls.kind,
            mechanisms: r.mechanismsGen2,
            reachesVerifier,
            verifier,
            secondFactorMandatoryFromGenesis: spec.secondFactor.mandatoryFromGenesis,
          });
    raw.push({
      contract: spec.kernelContract,
      function: name,
      signature: r.signatureGen2,
      selector: r.selector,
      pathClass,
      kind: cls.kind,
      section2: cls.section2,
      effect: cls.effect,
      gate: [...r.mechanismsGen2],
      reachesVerifier,
      verifierCall,
      verifierCallVia: parts.directVerifierCall ? [] : parts.via,
      whatAnswers: reachesVerifier ? whatAnswersOf(verifier) : "NOTHING",
      upstream: {
        stateRead: parts.stateRead.filter((v) => !r.stateEffectsGen2.includes(v)),
        verifierReachingWriters: [],
      },
      transitiveEnforcement: "NOT_APPLICABLE",
      executedWitness: null,
      classicalChecks: Object.entries(CLASSICAL_EDGES)
        .filter(([edge]) => r.externalCallsGen2.includes(edge))
        .map(([, label]) => label),
      stateEffects: [...r.stateEffectsGen2],
      coverage: judged.coverage,
      authorizedBy: null,
      reasons: judged.reasons,
      admissionRows: [...cls.rows],
    });
  }
  const rows = resolveDerived(raw, classes, spec.id)
    .map((row): CoverageRow => {
      // Who else writes what this function reads, under a check? Genesis is not "another act": it is the birth.
      const writers = raw
        .filter(
          (o) => o.function !== row.function && o.kind !== "NOT_A_PATH" && o.kind !== "GENESIS" && o.reachesVerifier,
        )
        .filter((o) => o.stateEffects.some((v) => row.upstream.stateRead.includes(v)))
        .map((o) => o.function)
        .sort();
      const witness = Object.hasOwn(witnesses, row.function) ? witnesses[row.function]! : null;
      const transitiveEnforcement: TransitiveEnforcement =
        row.kind === "NOT_A_PATH" || row.reachesVerifier
          ? "NOT_APPLICABLE"
          : witness !== null
            ? "EXCLUDED_BY_EXECUTION"
            : writers.length === 0
              ? "NONE_POSSIBLE"
              : "NOT_EXCLUDED_STATICALLY";
      const note =
        transitiveEnforcement === "NOT_EXCLUDED_STATICALLY"
          ? [
              `it reads state that ${writers.join(", ")} write under a verifier call, so the source alone does not exclude a check through state; any such check would be answered by the same class (${whatAnswersOf(verifier)})`,
            ]
          : transitiveEnforcement === "EXCLUDED_BY_EXECUTION"
            ? ["carried out on classical signatures alone, on an armed vault, by an executed test"]
            : [];
      return {
        ...row,
        upstream: { stateRead: row.upstream.stateRead, verifierReachingWriters: writers },
        transitiveEnforcement,
        executedWitness: witness,
        reasons: [...row.reasons, ...note],
      };
    })
    .sort((a, b) => a.signature.localeCompare(b.signature));

  const paths = rows.filter((r) => r.kind !== "NOT_A_PATH");
  /** A derived path reaches a verifier exactly when the function that authorizes it does. */
  const reaches = (r: CoverageRow): boolean =>
    r.authorizedBy === null ? r.reachesVerifier : rows.find((p) => p.function === r.authorizedBy)!.reachesVerifier;
  const unreached = paths.filter((r) => r.kind !== "REFUSAL" && !reaches(r));
  const byCoverage: Record<string, number> = {};
  for (const r of rows) byCoverage[r.coverage] = (byCoverage[r.coverage] ?? 0) + 1;
  return {
    id: spec.id,
    title: spec.title,
    kernelContract: spec.kernelContract,
    source: spec.source,
    sourceSha256: sha256(source),
    standing: spec.standing,
    secondFactor: spec.secondFactor,
    rows,
    summary: {
      stateChangingFunctions: rows.length,
      authorityPaths: paths.length,
      byCoverage: Object.fromEntries(Object.entries(byCoverage).sort(([a], [b]) => a.localeCompare(b))),
      noVerifierReached: unreached.map((r) => r.function).sort(),
      classicalCompletionExecuted: unreached
        .filter((r) => r.transitiveEnforcement === "EXCLUDED_BY_EXECUTION")
        .map((r) => r.function)
        .sort(),
      transitiveNotExcluded: unreached
        .filter((r) => r.transitiveEnforcement === "NOT_EXCLUDED_STATICALLY")
        .map((r) => r.function)
        .sort(),
      verifierCalledDirectly: paths
        .filter((r) => r.verifierCall === "DIRECT")
        .map((r) => r.function)
        .sort(),
      verifierCalledThroughInternal: paths
        .filter((r) => r.verifierCall === "THROUGH_INTERNAL")
        .map((r) => r.function)
        .sort(),
      postQuantumSignatureVerified: paths
        .filter((r) => r.coverage === "PQ_SIGNATURE_VERIFIED" || r.coverage === "REFUSAL_PQ_SIGNATURE_VERIFIED")
        .map((r) => r.function)
        .sort(),
    },
  };
}

/** The factory and the provenance root: who can create a vault, and who can create a verifier a vault will admit. */
export function deriveCreationRows(classes: PathClasses, verifier: VerifierFacts): CoverageRow[] {
  const compiled = compiledForChecker();
  const rows: CoverageRow[] = [];
  const contracts: [string, string][] = [
    [GEN1_FACTORY, GEN2_FACTORY],
    [GEN2_ROOT_CONTRACT, GEN2_ROOT_CONTRACT],
  ];
  for (const [compiledName, shownName] of contracts) {
    for (const f of functionFacts(compiled, compiledName)) {
      const external = f.visibility === "external" || f.visibility === "public" || f.kind === "constructor";
      const changing = f.stateMutability === "nonpayable" || f.stateMutability === "payable";
      if (!external || !changing) continue;
      const [pathClass, cls] = classOf(classes, classes.creationFunctions, `${shownName}.${f.name}`, shownName);
      if (cls.kind === "DERIVED")
        throw new StaleClassification(`${shownName}.${f.name}: a creation function cannot be DERIVED`);
      const judged = coverageOf({
        kind: cls.kind,
        mechanisms: [],
        reachesVerifier: f.externalCalls.includes(VERIFIER_EDGE),
        verifier,
        secondFactorMandatoryFromGenesis: false,
      });
      rows.push({
        contract: shownName,
        function: f.name,
        signature: f.signature.split(GEN1_KERNEL).join(GEN2_KERNEL),
        selector: f.selector !== "" ? f.selector : f.kind,
        pathClass,
        kind: cls.kind,
        section2: cls.section2,
        effect: cls.effect,
        gate: [],
        reachesVerifier: f.externalCalls.includes(VERIFIER_EDGE),
        verifierCall: "NONE",
        verifierCallVia: [],
        whatAnswers: "NOTHING",
        upstream: { stateRead: [], verifierReachingWriters: [] },
        transitiveEnforcement: cls.kind === "NOT_A_PATH" ? "NOT_APPLICABLE" : "NONE_POSSIBLE",
        executedWitness: null,
        classicalChecks: [],
        stateEffects: f.writes,
        coverage: judged.coverage,
        authorizedBy: null,
        reasons: judged.reasons,
        admissionRows: [...cls.rows],
      });
    }
  }
  return rows.sort((a, b) => `${a.contract}.${a.signature}`.localeCompare(`${b.contract}.${b.signature}`));
}

// ------------------------------------------------------------------------------------------------------------------
// Experimental closures: paths with an actual post-quantum check on them, outside every kernel
// ------------------------------------------------------------------------------------------------------------------

export interface ClosureSpec {
  readonly id: string;
  readonly title: string;
  readonly contract: string;
  readonly source: string;
  readonly test: string;
  /** The state variable holding the verifier a low-level call is made to. */
  readonly verifierVariable: string;
  readonly verifierClass: string;
  /** The verifier entry point the contract calls, and the type of its message argument. */
  readonly verifierEntryPoint: string;
  /** Which functions, by name, belong to which section 2 path. Complete, or the derivation refuses. */
  readonly functions: Readonly<Record<string, string>>;
  /**
   * True where the call to the verifier carries call options (a gas allowance). The repository's checker, used
   * unmodified, labels an edge with any call options ":value"; it is the same call, and it sends no value.
   */
  readonly verifierCallHasOptions?: boolean;
  /** What a reader must know that the columns cannot say: which verifier is asked on which path, and what else a path does. */
  readonly notes?: readonly string[];
  /** What decides which verifier this closure can have, where it is not simply fixed at construction. */
  readonly verifierRoot?: string;
  /** For each function that can refuse on classical signatures alone: what bounds it. Required for every such one. */
  readonly classicalRefusalBounds?: Readonly<Record<string, string>>;
  /** For each authority path, the executed tests that show it enforced: a refusal and an acceptance. */
  readonly executed: Readonly<
    Record<string, { readonly classicalOnlyRefused: string; readonly validAccepted: string }>
  >;
}

export const CLOSURES: readonly ClosureSpec[] = [
  {
    id: "gen2-pq-spend-closure",
    title: "Post-quantum spend closure",
    contract: "VaultPqSpendClosurePrototype",
    source: "prototype/vnext-kernel/generation-2-pq-spend-closure/contracts/VaultPqSpendClosurePrototype.sol",
    test: "prototype/vnext-kernel/generation-2-pq-spend-closure/test/Gen2PqSpendClosure.test.ts",
    verifierVariable: "pqVerifier",
    verifierClass: "ZKNOX_dilithium65",
    verifierEntryPoint: "verify(bytes,bytes,bytes,bytes)",
    functions: { constructor: "GENESIS", spend: "SPEND" },
    executed: {
      spend: {
        classicalOnlyRefused: "a VALID ML-DSA-65 signature over the same message by a different ML-DSA key: refused",
        validAccepted:
          "ECDSA by the credential AND an ML-DSA-65 signature over the whole message: the asset moves, once",
      },
    },
  },
  {
    id: "gen2-pq-credential-closure",
    title: "Post-quantum credential closure",
    contract: "VaultPqCredentialClosurePrototype",
    source: "prototype/vnext-kernel/generation-2-pq-credential-closure/contracts/VaultPqCredentialClosurePrototype.sol",
    test: "prototype/vnext-kernel/generation-2-pq-credential-closure/test/Gen2PqCredentialClosure.test.ts",
    verifierVariable: "pqVerifier",
    verifierClass: "ZKNOX_dilithium65",
    verifierEntryPoint: "verify(bytes,bytes,bytes,bytes)",
    functions: { constructor: "GENESIS", spend: "SPEND", rotateCredential: "CREDENTIAL_ROTATION" },
    executed: {
      spend: {
        classicalOnlyRefused: "spend: ECDSA valid and no ML-DSA-65 signature is refused by the post-quantum check",
        validAccepted: "spend: both factors of the credential over the whole message move the asset",
      },
      rotateCredential: {
        classicalOnlyRefused:
          "both ECDSA signatures valid and NO outgoing ML-DSA-65 signature: refused by the outgoing post-quantum check",
        validAccepted:
          "signed by both factors of the outgoing credential and both of the incoming one: the credential is replaced, the generation advances, and the new one spends",
      },
    },
  },
  {
    id: "gen2-pq-guardian-closure",
    title: "Post-quantum guardian closure",
    contract: "VaultPqGuardianClosurePrototype",
    source: "prototype/vnext-kernel/generation-2-pq-guardian-closure/contracts/VaultPqGuardianClosurePrototype.sol",
    test: "prototype/vnext-kernel/generation-2-pq-guardian-closure/test/Gen2PqGuardianClosure.test.ts",
    verifierVariable: "pqVerifier",
    verifierClass: "ZKNOX_dilithium65",
    verifierEntryPoint: "verify(bytes,bytes,bytes,bytes)",
    functions: {
      constructor: "GENESIS",
      spend: "SPEND",
      // One call: this closure has no recovery delay, so initiation and execution are the same act.
      recover: "RECOVERY_EXECUTION",
      rotateGuardians: "ROSTER_REPLACEMENT",
    },
    executed: {
      spend: {
        classicalOnlyRefused: "spend: ECDSA valid and no ML-DSA-65 signature is refused by the post-quantum check",
        validAccepted: "spend: both factors of the credential over the whole message move the asset",
      },
      recover: {
        classicalOnlyRefused:
          "recover: every ECDSA signature valid and NO guardian ML-DSA-65 signature is refused by the guardian post-quantum check",
        validAccepted:
          "two guardian seats with both factors each and the incoming credential's proof of possession: the credential is replaced, its generation advances, and the recovered credential spends",
      },
      rotateGuardians: {
        classicalOnlyRefused:
          "rotateGuardians: every ECDSA signature valid and NO approving ML-DSA-65 signature is refused by the guardian post-quantum check",
        validAccepted:
          "two seats of the current roster with both factors each and all three incoming seats' proofs of possession: the roster is replaced, its generation advances, and the new roster recovers",
      },
    },
  },
  {
    id: "gen2-pq-recovery-closure",
    title: "Post-quantum delayed recovery closure",
    contract: "VaultPqDelayedRecoveryClosurePrototype",
    source:
      "prototype/vnext-kernel/generation-2-pq-recovery-closure/contracts/VaultPqDelayedRecoveryClosurePrototype.sol",
    test: "prototype/vnext-kernel/generation-2-pq-recovery-closure/test/Gen2PqRecoveryClosure.test.ts",
    verifierVariable: "pqVerifier",
    verifierClass: "ZKNOX_dilithium65",
    verifierEntryPoint: "verify(bytes,bytes,bytes,bytes)",
    functions: {
      constructor: "GENESIS",
      spend: "SPEND",
      initiateRecovery: "RECOVERY_INITIATION",
      executeRecovery: "RECOVERY_EXECUTION",
      // The credential's cancellation is CLASSICAL here, on purpose, and counted. The quorum's takes both factors.
      cancelRecovery: "REFUSAL_RECOVERY_CANCELLATION",
      cancelRecoveryByQuorum: "REFUSAL_RECOVERY_CANCELLATION",
      rotateGuardians: "ROSTER_REPLACEMENT",
    },
    classicalRefusalBounds: {
      cancelRecovery:
        "counted in the contract: at most challengeLimit per epoch, and an epoch ends only when a recovery executes, which takes post-quantum signatures. challengeLimit is an experimental constructor parameter, not the requirement's admitted cumulative bound, which no decision has selected",
    },
    executed: {
      spend: {
        classicalOnlyRefused: "spend: ECDSA valid and no ML-DSA-65 signature is refused by the post-quantum check",
        validAccepted: "spend: both factors of the credential over the whole message move the asset",
      },
      initiateRecovery: {
        classicalOnlyRefused:
          "initiateRecovery: every ECDSA signature valid and NO guardian ML-DSA-65 signature is refused by the guardian post-quantum check",
        validAccepted:
          "two guardian seats with both factors each record a request: nobody's authority changes, and it is executable only after the delay",
      },
      executeRecovery: {
        classicalOnlyRefused:
          "executeRecovery: the incoming ECDSA signature valid and NO incoming ML-DSA-65 signature is refused by the incoming post-quantum check",
        validAccepted:
          "after the delay, on the incoming credential's proof of possession with both factors: the credential is replaced, its generation advances, and the recovered credential spends",
      },
      cancelRecoveryByQuorum: {
        classicalOnlyRefused:
          "cancelRecoveryByQuorum: every ECDSA signature valid and NO guardian ML-DSA-65 signature is refused by the guardian post-quantum check",
        validAccepted: "two seats with both factors each withdraw the request, and it costs the credential none of its count",
      },
      rotateGuardians: {
        classicalOnlyRefused:
          "rotateGuardians: every ECDSA signature valid and NO approving ML-DSA-65 signature is refused by the guardian post-quantum check",
        validAccepted:
          "two seats of the current roster with both factors each and all three incoming seats' proofs of possession: the roster is replaced, and the superseded roster can neither initiate nor withdraw",
      },
    },
  },  {
    id: "gen2-pq-verifier-closure",
    title: "Post-quantum verifier replacement closure",
    contract: "VaultPqVerifierClosurePrototype",
    source: "prototype/vnext-kernel/generation-2-pq-verifier-closure/contracts/VaultPqVerifierClosurePrototype.sol",
    test: "prototype/vnext-kernel/generation-2-pq-verifier-closure/test/Gen2PqVerifierClosure.test.ts",
    verifierVariable: "pqVerifier",
    verifierClass: "ZKNOX_dilithium65",
    verifierEntryPoint: "verify(bytes,bytes,bytes,bytes)",
    verifierRoot:
      "the vault itself: the verifier is replaceable, to an address whose runtime code hash is one of two fixed at construction (admissibleVerifierCodeHash0, admissibleVerifierCodeHash1). Admissibility is a code hash named at an unsigned genesis, not a finding that the code is sound",
    functions: { constructor: "GENESIS", spend: "SPEND", replaceVerifier: "VERIFIER_REPLACEMENT" },
    executed: {
      spend: {
        classicalOnlyRefused: "spend: ECDSA valid and no ML-DSA-65 signature is refused by the post-quantum check",
        validAccepted: "spend: both factors of the credential over the whole message move the asset",
      },
      replaceVerifier: {
        classicalOnlyRefused:
          "replaceVerifier: the ECDSA signature valid and NO ML-DSA-65 signature under the verifier in place is refused by the post-quantum check",
        validAccepted:
          "the credential's ECDSA signature, its ML-DSA-65 signature under the verifier in place and its ML-DSA-65 signature under the incoming verifier: the verifier is replaced, its generation advances, and the credential spends under the new one",
      },
    },
  },  {
    id: "gen2-pq-verifier-recovery-closure",
    title: "Post-quantum verifier-independent recovery closure",
    contract: "VaultPqVerifierRecoveryClosurePrototype",
    source:
      "prototype/vnext-kernel/generation-2-pq-verifier-recovery-closure/contracts/VaultPqVerifierRecoveryClosurePrototype.sol",
    test: "prototype/vnext-kernel/generation-2-pq-verifier-recovery-closure/test/Gen2PqVerifierRecoveryClosure.test.ts",
    // One internal function holds the call, to whichever verifier it is handed: the one in place or the incoming one.
    verifierVariable: "verifier_",
    verifierCallHasOptions: true,
    verifierClass: "ZKNOX_dilithium65",
    verifierEntryPoint: "verify(bytes,bytes,bytes,bytes)",
    verifierRoot:
      "the vault itself: an executed recovery can replace the verifier, with one whose runtime code hash is one of two fixed at construction (eligibleVerifierCodeHash0, eligibleVerifierCodeHash1), only on a request that was opened while the verifier in place failed a known answer committed at construction, and only if the incoming one then accepted that answer and refused it damaged. Neither is tested again when the request executes. Eligibility is a code hash named at an unsigned genesis and two known answers are a sanity check: neither is a finding that the code is sound",
    functions: {
      constructor: "GENESIS",
      spend: "SPEND",
      initiateRecovery: "RECOVERY_INITIATION",
      initiateVerifierRecovery: "RECOVERY_INITIATION",
      executeRecovery: "RECOVERY_EXECUTION",
      cancelRecovery: "REFUSAL_RECOVERY_CANCELLATION",
      cancelRecoveryByQuorum: "REFUSAL_RECOVERY_CANCELLATION",
    },
    classicalRefusalBounds: {
      cancelRecovery:
        "counted in the contract: at most challengeLimit per epoch, and an epoch ends only when a recovery executes, which takes post-quantum signatures. challengeLimit is an experimental constructor parameter, not the requirement's admitted cumulative bound, which no decision has selected",
    },
    notes: [
      "`initiateVerifierRecovery` and the execution of the request it records are also the section 2 path \"Verifier replacement and arming\": that execution writes the verifier with the credential, in one call",
      "On `initiateVerifierRecovery` every post-quantum check is made by the INCOMING verifier, which therefore validates its own installation. The verifier in place is asked one thing, a known answer, and must fail it. On every other path the verifier in place is the one asked; at execution it is the verifier the request names",
      "`cancelRecoveryByQuorum` is checked by the verifier in place, so it cannot succeed while that verifier is unavailable",
    ],
    executed: {
      spend: {
        classicalOnlyRefused: "spend: ECDSA valid and no ML-DSA-65 signature is refused by the post-quantum check",
        validAccepted: "spend: both factors of the credential over the whole message move the asset",
      },
      initiateRecovery: {
        classicalOnlyRefused:
          "initiateRecovery: every ECDSA signature valid and NO guardian ML-DSA-65 signature is refused by the guardian post-quantum check",
        validAccepted:
          "an ordinary recovery, two guardian seats with both factors each, replaces the credential after the delay and leaves the verifier where it was",
      },
      initiateVerifierRecovery: {
        classicalOnlyRefused:
          "initiateVerifierRecovery: every ECDSA signature valid and NO guardian ML-DSA-65 signature is refused by the incoming verifier's check",
        validAccepted:
          "two guardian seats with both factors each, checked by the incoming verifier, record a request that installs nothing; after the delay the incoming credential's proof installs the credential and the verifier in one call, and the vault spends again",
      },
      executeRecovery: {
        classicalOnlyRefused:
          "executeRecovery: the incoming ECDSA signature valid and NO incoming ML-DSA-65 signature is refused by the check of the verifier the request names",
        validAccepted:
          "two guardian seats with both factors each, checked by the incoming verifier, record a request that installs nothing; after the delay the incoming credential's proof installs the credential and the verifier in one call, and the vault spends again",
      },
      cancelRecoveryByQuorum: {
        classicalOnlyRefused:
          "cancelRecoveryByQuorum: every ECDSA signature valid and NO guardian ML-DSA-65 signature is refused by the guardian post-quantum check",
        validAccepted: "two seats with both factors each withdraw the request, and it costs the credential none of its count",
      },
    },
  },
];

export interface ClosureRow {
  readonly function: string;
  readonly signature: string;
  readonly pathClass: string;
  readonly kind: PathKind;
  readonly section2: string;
  readonly verifierCall: VerifierCall;
  readonly verifierCallVia: string[];
  readonly whatAnswers: WhatAnswers;
  readonly classicalChecks: string[];
  readonly stateEffects: string[];
  readonly coverage: Coverage;
  readonly reasons: string[];
  /** IMPLEMENTED_AND_EXECUTED only where both named tests exist; a row is never "enforced" on source alone. */
  readonly enforcement: "IMPLEMENTED_AND_EXECUTED" | "NOT_EXECUTED" | "NOT_APPLICABLE";
  readonly executed: { readonly classicalOnlyRefused: string; readonly validAccepted: string } | null;
}

export interface ClosureCoverage {
  readonly id: string;
  readonly title: string;
  readonly contract: string;
  readonly source: string;
  readonly sourceSha256: string;
  readonly maturity: string;
  readonly ciCoverage: string;
  readonly verifierClass: string;
  readonly verifierClassStanding: string;
  readonly verifierEntryPoint: string;
  readonly notes?: string[];
  readonly rows: ClosureRow[];
  readonly summary: {
    readonly authorityPaths: number;
    readonly experimentalPostQuantumCheckUnreviewed: string[];
    readonly postQuantumSignatureVerified: string[];
    readonly noVerifierReached: string[];
    readonly refusalsUnderUnreviewedCheck: string[];
    readonly classicalRefusals: { readonly function: string; readonly bound: string }[];
  };
}

/** The workflow that can run the closures' isolated suites. Whether it does is read from it, never asserted. */
export const CLOSURE_CI_WORKFLOW = ".github/workflows/vnext-kernel-assurance.yml";
/** The one entry point that runs every closure's suite (run-closure-suites.ts iterates CLOSURES). */
export const CLOSURE_SUITE_RUNNER = "prototype/vnext-kernel/generation-2-pq-coverage/run-closure-suites.ts";

/** The directory holding a closure's own isolated Hardhat config. */
export const closureDirectory = (spec: ClosureSpec): string => path.posix.dirname(path.posix.dirname(spec.test));

function readClosureWorkflow(): string | null {
  try {
    return lf(fs.readFileSync(CLOSURE_CI_WORKFLOW, "utf8"));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
}

/**
 * What CI runs of a closure's suite, READ FROM THE WORKFLOW FILE. A suite counts as run only where a `run:` step
 * (not a comment) invokes the closure runner, or names this closure's own Hardhat config in a test command. The
 * receipt carries the answer, so a workflow that starts or stops running the suites changes the receipt's bytes.
 */
export function ciCoverageOf(spec: ClosureSpec, workflow: string | null = readClosureWorkflow()): string {
  const none = `none: ${spec.test} has its own isolated build and no CI job runs it`;
  if (workflow === null) return none;
  const ownConfig = `${closureDirectory(spec)}/hardhat.config.ts`;
  let job = "";
  let inRun = false;
  let runIndent = 0;
  for (const line of workflow.split("\n")) {
    const indent = line.length - line.trimStart().length;
    const text = line.trim();
    if (text === "" || text.startsWith("#")) continue;
    const jobName = /^ {4}name:\s*(.+)$/.exec(line);
    if (jobName) job = jobName[1]!.replace(/^["']|["']$/g, "");
    if (inRun && indent <= runIndent) inRun = false;
    const run = /^(?:- )?run:\s*(.*)$/.exec(text);
    if (run) {
      inRun = true;
      runIndent = indent;
    }
    if (!inRun) continue;
    const command = run ? run[1]! : text;
    const runsIt =
      command.includes(CLOSURE_SUITE_RUNNER) || (command.includes(ownConfig) && /\bhardhat\b.*\btest\b/.test(command));
    if (runsIt)
      return `the "${job}" job of ${CLOSURE_CI_WORKFLOW} runs ${spec.test}: regression coverage of an experimental prototype, which is not review and not assurance`;
  }
  return none;
}

/** One closure's rows, from its source. It is compiled here, in memory, by the candidates' own compiler path. */
export function deriveClosure(spec: ClosureSpec, classes: PathClasses = loadPathClasses()): ClosureCoverage {
  const source = lf(fs.readFileSync(spec.source, "utf8"));
  const built = compileGen2({ extraSources: { [spec.source]: source }, only: [spec.contract], ast: true });
  if (!built.asts) throw new Error("ast output was not produced");
  const compiled = buildCompiledSources(built.asts as Record<string, { ast: unknown }>);
  const facts = functionFacts(compiled, spec.contract);
  const edge = `lowlevel.staticcall:${spec.verifierVariable}${spec.verifierCallHasOptions ? ":value" : ""}`;
  const messageArgumentType = /^verify\(bytes,([^,)]*)/.exec(spec.verifierEntryPoint)?.[1] ?? "?";
  const experimental = Object.hasOwn(EXPERIMENTAL_POST_QUANTUM_CLASSES, spec.verifierClass);
  const verifier: VerifierFacts = {
    interfaceSignature: spec.verifierEntryPoint,
    messageArgumentType,
    root: spec.verifierRoot ?? "none: the verifier is named at construction and is immutable",
    rootCreates: [spec.verifierClass],
    className: spec.verifierClass,
    classVerifySignature: spec.verifierEntryPoint,
    classVerifyPrimitives: [],
    soundPostQuantumClass: SOUND_POST_QUANTUM_CLASSES.has(spec.verifierClass),
    experimentalPostQuantumClass: experimental,
  };
  // A second reading of the same AST, per function: whether its own body holds the low-level call to the verifier,
  // and which internal functions it reaches that do. It must agree with the census's edge, row by row.
  const anatomy = kernelAnatomy(
    compiled,
    spec.contract,
    (n) =>
      n.nodeType === "MemberAccess" &&
      n.memberName === "staticcall" &&
      n.expression?.nodeType === "Identifier" &&
      n.expression?.name === spec.verifierVariable,
  );

  const rows: ClosureRow[] = [];
  for (const f of facts) {
    const external = f.visibility === "external" || f.visibility === "public" || f.kind === "constructor";
    const changing = f.stateMutability === "nonpayable" || f.stateMutability === "payable";
    if (!external || !changing) continue;
    const [pathClass, cls] = classOf(classes, spec.functions as Record<string, string>, f.name, spec.id);
    if (cls.kind === "DERIVED")
      throw new StaleClassification(`${spec.id}.${f.name}: a closure function cannot be DERIVED`);
    const reachesVerifier = f.externalCalls.includes(edge);
    const judged = coverageOf({
      kind: cls.kind,
      mechanisms: [],
      reachesVerifier,
      verifier,
      // No floor flag exists in a closure: a function that reaches the verifier requires it in every state.
      secondFactorMandatoryFromGenesis: true,
    });
    const tests = Object.hasOwn(spec.executed, f.name) ? spec.executed[f.name]! : null;
    const shape = anatomy.get(f.name || f.kind);
    if (!shape) throw new Error(`${spec.id}.${f.name}: no anatomy`);
    if ((shape.directVerifierCall || shape.via.length > 0) !== reachesVerifier)
      throw new Error(`${spec.id}.${f.name}: the two readings of the verifier call disagree`);
    rows.push({
      function: f.name,
      signature: f.signature,
      pathClass,
      kind: cls.kind,
      section2: cls.section2,
      verifierCall: !reachesVerifier ? "NONE" : shape.directVerifierCall ? "DIRECT" : "THROUGH_INTERNAL",
      verifierCallVia: reachesVerifier && !shape.directVerifierCall ? shape.via : [],
      whatAnswers: reachesVerifier ? whatAnswersOf(verifier) : "NOTHING",
      classicalChecks: Object.entries(CLASSICAL_EDGES)
        .filter(([e]) => f.externalCalls.includes(e))
        .map(([, label]) => label),
      stateEffects: f.writes,
      coverage: judged.coverage,
      reasons: judged.reasons,
      enforcement: !reachesVerifier ? "NOT_APPLICABLE" : tests ? "IMPLEMENTED_AND_EXECUTED" : "NOT_EXECUTED",
      executed: reachesVerifier ? tests : null,
    });
  }
  const stale = Object.keys(spec.functions).filter((name) => !rows.some((r) => r.function === name));
  if (stale.length > 0)
    throw new StaleClassification(`${spec.id}: no state-changing function named ${stale.join(", ")}`);
  const paths = rows.filter((r) => r.kind !== "NOT_A_PATH");
  return {
    id: spec.id,
    title: spec.title,
    contract: spec.contract,
    source: spec.source,
    sourceSha256: sha256(source),
    maturity:
      "Experimental: code outside any admitted candidate. Not Implemented in a candidate, not Enforced, not Assured.",
    ciCoverage: ciCoverageOf(spec),
    verifierClass: spec.verifierClass,
    verifierClassStanding: experimental
      ? EXPERIMENTAL_POST_QUANTUM_CLASSES[spec.verifierClass]!
      : "not a registered class of any kind",
    verifierEntryPoint: spec.verifierEntryPoint,
    ...(spec.notes ? { notes: [...spec.notes] } : {}),
    rows: rows.sort((a, b) => a.signature.localeCompare(b.signature)),
    summary: {
      authorityPaths: paths.length,
      experimentalPostQuantumCheckUnreviewed: paths
        .filter((r) => r.coverage === "EXPERIMENTAL_PQ_CHECK_UNREVIEWED")
        .map((r) => r.function),
      postQuantumSignatureVerified: paths.filter((r) => r.coverage === "PQ_SIGNATURE_VERIFIED").map((r) => r.function),
      noVerifierReached: paths.filter((r) => r.verifierCall === "NONE").map((r) => r.function),
      // Refusal authority is listed apart, and a classical one only with the bound the closure states for it.
      refusalsUnderUnreviewedCheck: paths
        .filter((r) => r.coverage === "REFUSAL_EXPERIMENTAL_PQ_CHECK_UNREVIEWED")
        .map((r) => r.function),
      classicalRefusals: paths
        .filter((r) => r.coverage === "CLASSICAL_REFUSAL")
        .map((r) => {
          const bound = spec.classicalRefusalBounds?.[r.function];
          if (!bound)
            throw new StaleClassification(
              `${spec.id}.${r.function}: a classical refusal in a closure must state what bounds it`,
            );
          return { function: r.function, bound };
        }),
    },
  };
}

export interface CoverageReceipt {
  readonly _WARNING: string;
  readonly schema: string;
  readonly question: string;
  readonly inputs: {
    readonly requirementSha256: string;
    readonly admissionCriteriaSha256: string;
    readonly pathClassesSha256: string;
  };
  readonly verifier: VerifierFacts;
  readonly creation: CoverageRow[];
  readonly subjects: SubjectCoverage[];
  /** Paths outside every kernel that carry an actual, unreviewed post-quantum check. Counted apart, always. */
  readonly experimentalClosures: ClosureCoverage[];
  readonly totals: {
    readonly subjects: number;
    readonly authorityPaths: number;
    readonly postQuantumSignatureVerified: number;
    /** Closure paths with an implemented, executed, UNREVIEWED post-quantum check. Not part of the count above. */
    readonly experimentalClosurePathsWithUnreviewedCheck: number;
  };
  readonly doesNotEstablish: string[];
}

export interface BuildResult {
  readonly receipt: CoverageReceipt;
  /** Pinned subjects whose commit is not in the local object store. Their committed rows were carried, not recomputed. */
  readonly unavailable: string[];
}

const file256 = (p: string): string => sha256(lf(fs.readFileSync(p, "utf8")));

/**
 * The receipt. Where a pinned subject's commit is absent, its rows are taken from `carried` (the committed receipt)
 * and the subject is named in `unavailable`; with nothing to carry the build refuses.
 */
export function buildReceipt(carried?: CoverageReceipt, declared?: PathClasses): BuildResult {
  const classes = declared ?? loadPathClasses();
  const verifier = verifierFacts();
  const unavailable: string[] = [];
  const subjects: SubjectCoverage[] = [];
  for (const spec of SUBJECTS) {
    try {
      subjects.push(deriveSubject(spec, { classes, verifier }));
    } catch (e) {
      if (!(e instanceof SubjectUnavailable)) throw e;
      const kept = carried?.subjects.find((s) => s.id === spec.id);
      if (!kept) throw e;
      unavailable.push(spec.id);
      subjects.push(kept);
    }
  }

  // Every classification must be used by some subject: a stale entry would claim a path nothing has.
  const used = new Set(subjects.flatMap((s) => s.rows.map((r) => r.function)));
  const stale = Object.keys(classes.kernelFunctions).filter((name) => !used.has(name));
  if (stale.length > 0)
    throw new StaleClassification(
      `${CLASSES_PATH}: no subject has a state-changing function named ${stale.join(", ")}`,
    );

  const paths = subjects.flatMap((s) => s.rows.filter((r) => r.kind !== "NOT_A_PATH"));
  const closures = CLOSURES.map((c) => deriveClosure(c, classes));
  const receipt: CoverageReceipt = {
    _WARNING:
      "EXPERIMENTAL PROTOTYPE EVIDENCE. NOT AUDITED. NOT PRODUCTION. NO DEPLOYMENT. A static reading of prototype source. It changes no admission verdict: GEN2_NOT_ADMITTED stands, and no row here is evidence that any requirement is met.",
    schema: "vnext-kernel-gen2-pq-authority-coverage.v1",
    question:
      "For each state-changing function of each Generation-2 kernel, can a post-quantum signature verification stand between a caller and the effect?",
    inputs: {
      requirementSha256: file256(REQUIREMENT_PATH),
      admissionCriteriaSha256: file256(CRITERIA_PATH),
      pathClassesSha256: file256(CLASSES_PATH),
    },
    verifier,
    creation: deriveCreationRows(classes, verifier),
    subjects,
    experimentalClosures: closures,
    totals: {
      subjects: subjects.length,
      authorityPaths: paths.length,
      postQuantumSignatureVerified: subjects.reduce((n, s) => n + s.summary.postQuantumSignatureVerified.length, 0),
      experimentalClosurePathsWithUnreviewedCheck: closures.reduce(
        (n, c) => n + c.summary.experimentalPostQuantumCheckUnreviewed.length,
        0,
      ),
    },
    doesNotEstablish: [
      "That a path with a call to the verifier consults it in every state. The call is syntactic; when the check applies is argued by executed tests.",
      "That a path with no call to the verifier is unenforced. A missing call is not proof: the path is reported as classical only where an executed test carried it out on classical signatures, and otherwise as not settled.",
      "Anything about a pinned subject beyond its source at the named commit. Those two kernels are not in this tree and nothing here executes them.",
      "That an experimental closure meets any requirement. EXPERIMENTAL_PQ_CHECK_UNREVIEWED says a real post-quantum verification runs on that path and an executed test shows it refusing and accepting; the verifier is unreviewed, its keys are unchecked on chain, and a passing run of that test, in CI or out of it, is regression coverage and not review.",
      "That a path is safe. A row reading PQ_SIGNATURE_VERIFIED would say only that the structure allows a sound check, and no row reads so.",
      "Verifier correctness, protocol assurance, an independent assessment or production readiness (requirement section 7).",
      "Any Quantum Lab result as assurance of this repository's code: research conformance is recorded apart, in this folder's README.",
    ],
  };
  return { receipt, unavailable };
}

// ------------------------------------------------------------------------------------------------------------------
// The table: the same rows, for reading
// ------------------------------------------------------------------------------------------------------------------

const list = (names: readonly string[]): string => names.map((f) => `\`${f}\``).join(", ") || "none";
const cell = (s: string): string => s.split("|").join("\\|");

const ANSWER_WORDS: Readonly<Record<WhatAnswers, string>> = {
  NOTHING: "nothing",
  CLASSICAL_ATTESTATION: "a classical attestation",
  POST_QUANTUM_SIGNATURE: "a post-quantum signature check",
  POST_QUANTUM_SIGNATURE_UNREVIEWED: "an ML-DSA-65 verification, unreviewed",
  UNCLASSIFIED_CLASS: "an unclassified class",
};
const STATE_WORDS: Readonly<Record<TransitiveEnforcement, string>> = {
  NOT_APPLICABLE: "n/a",
  NONE_POSSIBLE: "none possible",
  NOT_EXCLUDED_STATICALLY: "not excluded by source; not executed",
  EXCLUDED_BY_EXECUTION: "excluded by execution",
};

function rowsTable(rows: readonly CoverageRow[], withContract: boolean): string[] {
  const out = [
    `| ${withContract ? "Contract | " : ""}Function | Section 2 path | Gate observed | Verifier call | What answers | Enforcement through state | Coverage | Admission rows |`,
    `| ${withContract ? "--- | " : ""}--- | --- | --- | --- | --- | --- | --- | --- |`,
  ];
  for (const r of rows) {
    const gate =
      r.gate.length > 0 ? r.gate.join(" + ") : r.authorizedBy ? `permissionless, after \`${r.authorizedBy}\`` : "none";
    out.push(
      `| ${withContract ? `\`${r.contract}\` | ` : ""}\`${cell(r.function)}\` | ${cell(r.section2)} | ${gate} | ${
        r.verifierCall === "DIRECT"
          ? "direct"
          : r.verifierCall === "THROUGH_INTERNAL"
            ? `through ${r.verifierCallVia.map((v) => `\`${v}\``).join(", ")}`
            : "none"
      } | ${ANSWER_WORDS[r.whatAnswers]} | ${STATE_WORDS[r.transitiveEnforcement]} | \`${r.coverage}\` | ${r.admissionRows.join(", ") || "none"} |`,
    );
  }
  return out;
}

export function renderTable(receipt: CoverageReceipt): string {
  const v = receipt.verifier;
  const lines: string[] = [
    "# Post-quantum authority-path coverage: the generated table",
    "",
    "> # EXPERIMENTAL · NOT AUDITED · NOT PRODUCTION · NO DEPLOYMENT · NOT ADMITTED",
    ">",
    "> Generated by `coverage.ts --write` from prototype source, and compared byte for byte by",
    "> `test/Gen2PqAuthorityCoverage.test.ts`. Do not edit it. It changes no verdict: `GEN2_NOT_ADMITTED` stands.",
    "",
    `**Paths on which a post-quantum signature is verified, over all ${receipt.totals.subjects} kernels: ${receipt.totals.postQuantumSignatureVerified} of ${receipt.totals.authorityPaths}.**`,
    "",
    `Outside every kernel, experimental closure paths with an implemented, executed and **unreviewed** post-quantum check: ${receipt.totals.experimentalClosurePathsWithUnreviewedCheck}. They are not part of the count above.`,
    "",
    "## What a kernel can ask, and what answers",
    "",
    "| Fact | Read from source |",
    "| --- | --- |",
    `| The verifier interface | \`${v.interfaceSignature}\` |`,
    `| What the kernel hands it | a \`${v.messageArgumentType}\`: ${
      messageArgumentCarriesTheMessage(v.messageArgumentType)
        ? "can carry the message"
        : `cannot carry the authorization message, or a commitment of ${MINIMUM_MESSAGE_COMMITMENT_BITS} bits`
    } |`,
    `| The provenance root | \`${v.root}\`, which creates: ${v.rootCreates.map((c) => `\`${c}\``).join(", ")} |`,
    `| What that class's \`verify\` reaches | ${v.classVerifyPrimitives.map((c) => `\`${c}\``).join(", ") || "nothing"} |`,
    `| A registered post-quantum class | ${v.soundPostQuantumClass ? "yes" : "no"} |`,
    `| So what answers a kernel that asks | ${ANSWER_WORDS[whatAnswersOf(v)]} |`,
    "",
    "## Four things kept apart",
    "",
    "| Column | What it records | How it is known |",
    "| --- | --- | --- |",
    "| Verifier call | Whether the call is in the function's own body (direct), in an internal function it reaches, or nowhere | Two independent readings of the AST, required to agree |",
    "| What answers | What a reached verifier is: a classical attestation, or a post-quantum signature check | The primitives the one admissible class's `verify` reaches |",
    "| Enforcement through state | Whether a function that reaches no verifier could still be bound by one, through state another function wrote under a check | Excluded only by an executed test. Where nothing was executed, the source is reported as not settling it |",
    "| Coverage | The judgement: a post-quantum signature is verified on this path, or which condition fails | `coverageOf`, a pure function with a positive control and four ablations |",
    "",
    "## Coverage values",
    "",
    "| Value | Meaning |",
    "| --- | --- |",
    "| `NO_PQ_LEG` | Asset-moving or authority-changing, and reaching no verifier, directly or through an internal function. Whether a check binds it through state is the next column, and is never inferred from the missing call |",
    "| `VERIFIER_LEG_NOT_PQ` | Has an edge to the verifier, and what answers is not a post-quantum signature check |",
    "| `UNSIGNED_GENESIS` | Creation: no signature of any kind is checked |",
    "| `CLASSICAL_REFUSAL` | Can only refuse, on classical signatures alone |",
    "| `REFUSAL_VERIFIER_LEG_NOT_PQ` | Can only refuse, with an edge to the verifier that is not a post-quantum check |",
    "| `REFUSAL_EXPERIMENTAL_PQ_CHECK_UNREVIEWED` | Can only refuse, and takes a real post-quantum verification by an unreviewed class to do it: not classical refusal authority. Only an experimental closure has it |",
    "| `EXPERIMENTAL_PQ_CHECK_UNREVIEWED` | Every condition that is code holds and a real post-quantum verification runs, by a class nobody independent has reviewed. Only an experimental closure has it. **Not counted as verified** |",
    "| `PQ_SIGNATURE_VERIFIED` | Structure allows a sound post-quantum check. **No row has it** |",
    "| `NOT_AN_AUTHORITY_PATH` | Authorizes nothing |",
    "",
    "## Creation: the factory and the provenance root (shared by every kernel below)",
    "",
    ...rowsTable(receipt.creation, true),
    "",
  ];
  for (const s of receipt.subjects) {
    const src =
      s.source.kind === "worktree"
        ? `in this tree, \`${s.source.path}\``
        : `pull request ${s.source.pullRequest} at commit \`${s.source.commit}\`, **not in this tree and not executed here**`;
    lines.push(
      `## ${s.title} (\`${s.kernelContract}\`)`,
      "",
      `- Source: ${src}; SHA-256 of the LF-normalised text \`${s.sourceSha256}\`.`,
      `- Standing: ${s.standing}.`,
      `- Second factor mandatory from genesis: **${s.secondFactor.mandatoryFromGenesis ? "yes" : "no"}** (${s.secondFactor.basis}).`,
      `- Authority paths: ${s.summary.authorityPaths}. Post-quantum signature verified on: **${s.summary.postQuantumSignatureVerified.length}**.`,
      `- Verifier called in the function's own body: ${list(s.summary.verifierCalledDirectly)}. Through an internal function: ${list(s.summary.verifierCalledThroughInternal)}.`,
      `- Reaching no verifier, directly or through an internal function: ${list(s.summary.noVerifierReached)}.`,
      `- Of those, carried out on classical signatures alone by an executed test: ${list(s.summary.classicalCompletionExecuted)}.`,
      `- Of those, not settled by the source and not executed here: ${list(s.summary.transitiveNotExcluded)}.`,
      "",
      ...rowsTable(s.rows, false),
      "",
    );
  }
  lines.push(
    "## Experimental closures: an actual post-quantum check, implemented and executed, unreviewed",
    "",
    "These are not kernels and not candidates. They are counted apart from everything above, and none is counted as verified.",
    "",
  );
  for (const c of receipt.experimentalClosures) {
    lines.push(
      `### ${c.title} (\`${c.contract}\`)`,
      "",
      `- Source: \`${c.source}\`; SHA-256 of the LF-normalised text \`${c.sourceSha256}\`.`,
      `- Maturity: ${c.maturity}`,
      `- Verifier: \`${c.verifierClass}\`, entry point \`${c.verifierEntryPoint}\`. ${c.verifierClassStanding}.`,
      `- CI: ${c.ciCoverage}.`,
      "",
      "| Function | Section 2 path | Verifier call | What answers | Coverage | Enforcement | Shown by |",
      "| --- | --- | --- | --- | --- | --- | --- |",
      ...c.rows.map(
        (r) =>
          `| \`${r.function}\` | ${cell(r.section2)} | ${r.verifierCall === "NONE" ? "none" : r.verifierCall === "DIRECT" ? "direct" : `through ${list(r.verifierCallVia)}`} | ${ANSWER_WORDS[r.whatAnswers]} | \`${r.coverage}\` | ${r.enforcement === "IMPLEMENTED_AND_EXECUTED" ? "implemented and executed" : r.enforcement === "NOT_EXECUTED" ? "implemented, not executed" : "n/a"} | ${r.executed ? `refusal: "${cell(r.executed.classicalOnlyRefused)}"; acceptance: "${cell(r.executed.validAccepted)}"` : "nothing"} |`,
      ),
      "",
      ...c.summary.classicalRefusals.map((r) => `- Classical refusal \`${r.function}\`: ${r.bound}.`),
      ...(c.notes ?? []).map((n) => `- ${n}`),
      ...(c.summary.classicalRefusals.length + (c.notes ?? []).length > 0 ? [""] : []),
    );
  }
  lines.push("## What this table does not establish", "", ...receipt.doesNotEstablish.map((d) => `- ${d}`), "");
  return lines.join("\n");
}

export const receiptText = (receipt: CoverageReceipt): string => JSON.stringify(receipt, null, 2) + "\n";

export function loadCommittedReceipt(): CoverageReceipt {
  return JSON.parse(fs.readFileSync(RECEIPT_PATH, "utf8")) as CoverageReceipt;
}

function main(): void {
  const write = process.argv.includes("--write");
  // Read, and treat only "no such file" as absence: a check followed by a read would race with the file system.
  let carried: CoverageReceipt | undefined;
  try {
    carried = loadCommittedReceipt();
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
  }
  const { receipt, unavailable } = buildReceipt(write ? undefined : carried);
  for (const s of receipt.subjects) {
    console.log(
      `${s.id}: ${s.summary.authorityPaths} authority paths, ${s.summary.postQuantumSignatureVerified.length} with a post-quantum signature verified; ${JSON.stringify(s.summary.byCoverage)}`,
    );
  }
  for (const id of unavailable) console.log(`UNAVAILABLE (carried from the committed receipt, not recomputed): ${id}`);
  if (write) {
    fs.writeFileSync(RECEIPT_PATH, receiptText(receipt));
    fs.writeFileSync(TABLE_PATH, renderTable(receipt));
    console.log(`Wrote ${RECEIPT_PATH} and ${TABLE_PATH}`);
    return;
  }
  if (process.argv.includes("--check")) {
    const stale = [
      [RECEIPT_PATH, receiptText(receipt)],
      [TABLE_PATH, renderTable(receipt)],
    ].filter(([p, text]) => lf(fs.readFileSync(p!, "utf8")) !== text);
    if (stale.length > 0) {
      console.error(`FAIL: stale: ${stale.map(([p]) => p).join(", ")}. Regenerate with --write.`);
      process.exit(1);
    }
    console.log("The committed receipt and table are byte-identical to a fresh run.");
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main();
}
