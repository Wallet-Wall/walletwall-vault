/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * THE POST-QUANTUM AUTHORITY-PATH COVERAGE MATRIX: THAT IT IS DERIVED, THAT IT IS COMPLETE, AND THAT WHAT IT SAYS
 * IS TRUE OF RUNNING CODE.
 *
 * generation-2-pq-coverage/coverage.ts reads, from source, whether any post-quantum signature verification can stand
 * between a caller and each state-changing function of each Generation-2 kernel. This suite does three things with it.
 *
 *   PART A, THE MATRIX. The committed receipt and table are a fresh derivation, byte for byte. Every state-changing
 *   function is classified and no classification is stale, each shown by a control that breaks it. The judgement can
 *   say yes (a positive control), and each of its four disqualifiers alone makes it say no. A kernel edited to drop
 *   its verifier call moves exactly the rows that call gated. No admission row the matrix cites reads anything but
 *   FAIL.
 *
 *   PART B, EXECUTED WITNESSES, on both kernels in this tree, on a vault ARMED under the REAL provenance root. For
 *   each path the matrix calls classical, the act is carried out with classical signatures alone: the whole balance
 *   leaves, the credential and its verifier are replaced by a party holding only guardian keys, the roster is
 *   replaced. A control shows the vault really is armed, and what the second factor is: one more secp256k1 signature.
 *
 *   PART C, THE REFUSAL BOUND, MEASURED. Classical containment is bounded per window and unbounded in total.
 *
 * WHAT IT DOES NOT ESTABLISH. Nothing here meets a requirement. Every witness is a FAILURE of
 * docs/GEN2_POST_QUANTUM_REQUIREMENT.md, recorded so that a later candidate has something exact to turn around. The
 * two kernels offered by open pull requests are read at pinned commits and never executed here. GEN2_NOT_ADMITTED
 * stands.
 */
import { expect } from "chai";
import fs from "node:fs";

import { ethers } from "./connection.js";
import { gen2Unit, GEN2_KERNEL } from "../generation-2/compile.js";
import { lapseUnit } from "../generation-2-binding-lapse/compile.js";
import {
  CLOSURES,
  CLOSURE_CI_WORKFLOW,
  CLOSURE_SUITE_RUNNER,
  CRITERIA_PATH,
  EXPERIMENTAL_POST_QUANTUM_CLASSES,
  MINIMUM_MESSAGE_COMMITMENT_BITS,
  RECEIPT_PATH,
  SOUND_POST_QUANTUM_CLASSES,
  SUBJECTS,
  StaleClassification,
  TABLE_PATH,
  UnclassifiedEntryPoint,
  buildReceipt,
  ciCoverageOf,
  closureDirectory,
  coverageOf,
  deriveClosure,
  deriveSubject,
  loadCommittedReceipt,
  loadPathClasses,
  messageArgumentCarriesTheMessage,
  readSubjectSource,
  receiptText,
  renderTable,
  verifierFacts,
  type CoverageInputs,
  type CoverageReceipt,
  type CoverageRow,
  type PathClasses,
  type SubjectCoverage,
  type VerifierFacts,
} from "../generation-2-pq-coverage/coverage.js";
import {
  DEFAULT_MINT,
  RECOVERY_DELAY_SECONDS,
  UNIT,
  addrOf,
  advanceTime,
  assetBalance,
  bindDestination,
  containmentCalldata,
  deployGen2World,
  executeRecoveryCalldata,
  keyOf,
  pqHash,
  pqLegOf,
  proposeRecovery,
  refusal,
  send,
  sendArmedSpend,
  sendSpend,
  setGuardiansCalldata,
  spendDigest,
  type Gen2World,
} from "../generation-2/world.js";

const PROBE_GAS = 1_500_000n;
const AMOUNT = 250n * UNIT;
const DAY = 86_400;
const EPISODE = 3 * DAY;
const WINDOW = 30 * DAY;
const BIND_DELAY = 7 * DAY;

const lf = (s: string): string => s.split("\r\n").join("\n");
const spec = (id: string) => SUBJECTS.find((s) => s.id === id)!;
const rowOf = (s: SubjectCoverage, fn: string): CoverageRow => {
  const row = s.rows.find((r) => r.function === fn);
  if (!row) throw new Error(`${s.id} has no row for ${fn}`);
  return row;
};
const coverageByFunction = (s: SubjectCoverage): Record<string, string> =>
  Object.fromEntries(s.rows.map((r) => [r.function, r.coverage]));

/** One exact-once textual edit. An anchor that is missing or repeated throws: such a mutant proves nothing. */
function editOnce(source: string, from: string, to: string): string {
  const at = source.indexOf(from);
  if (at < 0 || source.indexOf(from, at + 1) >= 0) throw new Error("not exactly one occurrence: " + from);
  return source.slice(0, at) + to + source.slice(at + from.length);
}

describe("Generation-2 post-quantum authority-path coverage — the matrix", function () {
  this.timeout(600_000);

  let committed: CoverageReceipt;
  let fresh: CoverageReceipt;
  let unavailable: string[];
  let classes: PathClasses;
  let verifier: VerifierFacts;

  before(function () {
    committed = loadCommittedReceipt();
    ({ receipt: fresh, unavailable } = buildReceipt(committed));
    classes = loadPathClasses();
    verifier = verifierFacts();
  });

  describe("A1: it is derived", function () {
    it("the committed receipt and table are byte-identical to a fresh derivation from this tree", function () {
      expect(receiptText(fresh)).to.equal(lf(fs.readFileSync(RECEIPT_PATH, "utf8")));
      expect(renderTable(fresh)).to.equal(lf(fs.readFileSync(TABLE_PATH, "utf8")));
    });

    it("both kernels in this tree were recomputed, never carried from the committed receipt", function () {
      const onDisk = SUBJECTS.filter((s) => s.source.kind === "worktree").map((s) => s.id);
      expect(onDisk).to.deep.equal(["gen2-admission-candidate", "gen2-binding-lapse"]);
      for (const id of onDisk) expect(unavailable, id).to.not.include(id);
    });

    it("the two kernels offered by pull requests are recomputed from their pinned commits, where those commits are present", function () {
      const pinned = SUBJECTS.filter((s) => s.source.kind === "pinned");
      expect(pinned.map((s) => s.id)).to.deep.equal(["gen2-committed-authority", "gen2-authority-closure"]);
      const missing = pinned.filter((s) => unavailable.includes(s.id));
      if (missing.length > 0) {
        // A shallow checkout of main does not hold another pull request's commits. Then the committed rows stand
        // as recorded, bound to the source digest they name, and this test says so instead of passing quietly.
        console.log(`      (not recomputed here: ${missing.map((s) => s.id).join(", ")}; pinned commits absent)`);
        this.skip();
      }
      for (const s of pinned) {
        const again = deriveSubject(s, { classes, verifier });
        expect(again, s.id).to.deep.equal(committed.subjects.find((c) => c.id === s.id));
      }
    });

    it("the folder's README quotes the receipt's own counts, for every kernel and in total", function () {
      const readme = lf(fs.readFileSync("prototype/vnext-kernel/generation-2-pq-coverage/README.md", "utf8"));
      expect(readme).to.include(
        `a post-quantum signature is verified on ${fresh.totals.postQuantumSignatureVerified} of ${fresh.totals.authorityPaths} authority paths.**`,
      );
      for (const s of fresh.subjects) {
        const n = (c: string): number => s.summary.byCoverage[c] ?? 0;
        const legRefusals = n("REFUSAL_VERIFIER_LEG_NOT_PQ");
        const cells = [
          s.summary.authorityPaths,
          s.summary.noVerifierReached.length,
          `${n("VERIFIER_LEG_NOT_PQ")}${legRefusals > 0 ? `, and ${legRefusals} refusal` : ""}`,
          n("CLASSICAL_REFUSAL"),
          `**${s.summary.postQuantumSignatureVerified.length}**`,
        ];
        expect(readme, s.id).to.include(`| ${cells.join(" | ")} |`);
        expect(
          n("NO_PQ_LEG") + n("UNSIGNED_GENESIS"),
          `${s.id}: the paths with no verifier edge are the NO_PQ_LEG rows and genesis`,
        ).to.equal(s.summary.noVerifierReached.length);
      }
    });

    it("a pinned subject is bound to a full commit id and to the digest of the source it was read from", function () {
      for (const s of committed.subjects) {
        expect(s.sourceSha256, s.id).to.match(/^[0-9a-f]{64}$/);
        if (s.source.kind === "pinned") expect(s.source.commit, s.id).to.match(/^[0-9a-f]{40}$/);
      }
    });
  });

  describe("A2: it is complete, in both directions", function () {
    it("every state-changing function of every kernel has exactly one row, and the two kernels here differ only at retire", function () {
      const [candidate, lapse] = fresh.subjects;
      for (const s of fresh.subjects) {
        expect(new Set(s.rows.map((r) => r.selector)).size, s.id).to.equal(s.rows.length);
        expect(s.summary.stateChangingFunctions, s.id).to.equal(s.rows.length);
      }
      const strip = (s: SubjectCoverage) =>
        s.rows.filter((r) => r.function !== "retire").map(({ contract: _c, upstream: _u, ...rest }) => rest);
      expect(strip(lapse!)).to.deep.equal(strip(candidate!));
      // What each function reads differs only in the binding: the successor consults its age everywhere, and its egress the safe state.
      for (const r of lapse!.rows.filter((x) => x.function !== "retire")) {
        const before_ = rowOf(candidate!, r.function).upstream;
        expect(["migration", "safeState"], r.function).to.include.members(
          r.upstream.stateRead.filter((v) => !before_.stateRead.includes(v)),
        );
        expect(r.upstream.verifierReachingWriters, r.function).to.deep.equal(before_.verifierReachingWriters);
      }
      expect(rowOf(candidate!, "retire").gate, "the candidate's retire is permissionless").to.deep.equal([]);
      expect(rowOf(lapse!, "retire").gate, "the successor's takes both principals").to.deep.equal([
        "QUORUM",
        "FLOOR_ONLY",
      ]);
      expect(rowOf(lapse!, "retire").coverage, "and is exactly as classical").to.equal("NO_PQ_LEG");
    });

    it("CONTROL: with one classification removed, the derivation refuses and names the function", function () {
      const { setGuardians: _removed, ...rest } = classes.kernelFunctions;
      expect(() =>
        deriveSubject(spec("gen2-admission-candidate"), { classes: { ...classes, kernelFunctions: rest }, verifier }),
      ).to.throw(UnclassifiedEntryPoint, /"setGuardians"/);
    });

    it("CONTROL: a kernel given a new state-changing entry point is refused until that entry point is classified", function () {
      const subject = spec("gen2-admission-candidate");
      const mutant = editOnce(
        readSubjectSource(subject),
        "    function retire() external {",
        "    function sweep(address to) external {\n        ecdsaSigner = to;\n    }\n\n    function retire() external {",
      );
      expect(() => deriveSubject(subject, { classes, verifier, sourceOverride: mutant })).to.throw(
        UnclassifiedEntryPoint,
        /"sweep"/,
      );
    });

    it("CONTROL: a classification no kernel uses is refused as stale", function () {
      const padded = { ...classes, kernelFunctions: { ...classes.kernelFunctions, emergencyExit: "SPEND" } };
      expect(() => buildReceipt(committed, padded)).to.throw(StaleClassification, /emergencyExit/);
    });

    it("every row of the requirement's section 2 that names a path is held by a class some kernel uses", function () {
      const requirement = fs.readFileSync("docs/GEN2_POST_QUANTUM_REQUIREMENT.md", "utf8");
      const table = requirement.split("## 2. Which paths")[1]!.split("Acts that can only **refuse**")[0]!;
      const named = [...table.matchAll(/^\| ([^|]+?) \| /gm)]
        .map((m) => m[1]!)
        .filter((n) => n !== "Path" && n !== "---");
      expect(named).to.deep.equal([
        "Spend (`execute`)",
        "Credential rotation",
        "Recovery initiation and execution",
        "Guardian roster replacement",
        "Verifier replacement and arming",
        "Policy-plane change",
        "Migration binding and retirement, and the egress a binding authorises",
        "Upgrade",
        "Any emergency escape",
      ]);
      const used = new Set(fresh.subjects.flatMap((s) => s.rows.map((r) => r.section2)));
      for (const path of named.slice(0, 7))
        expect(
          [...used].some((u) => u.startsWith(path)),
          `no kernel function is classified under "${path}"`,
        ).to.equal(true);
      // The last two have no function to classify, and the matrix must not pretend otherwise.
      const functions = new Set(fresh.subjects.flatMap((s) => s.rows.map((r) => r.function)));
      expect(
        [...functions].filter((f) => /upgrade|escape|emergency/i.test(f)),
        "no upgrade and no emergency entry point exists",
      ).to.deep.equal([]);
    });
  });

  describe("A3: the judgement can say yes, and each disqualifier alone makes it say no", function () {
    const sound: VerifierFacts = {
      interfaceSignature: "verify(bytes,bytes,bytes)",
      messageArgumentType: "bytes",
      root: "AHypotheticalRoot",
      rootCreates: ["AHypotheticalPostQuantumVerifier"],
      className: "AHypotheticalPostQuantumVerifier",
      classVerifySignature: "verify(bytes,bytes,bytes)",
      classVerifyPrimitives: [],
      soundPostQuantumClass: true,
    };
    const good: CoverageInputs = {
      kind: "SUFFICIENT",
      mechanisms: ["HYBRID"],
      reachesVerifier: true,
      verifier: sound,
      secondFactorMandatoryFromGenesis: true,
    };

    it("POSITIVE CONTROL: with every condition met, a path reads PQ_SIGNATURE_VERIFIED, with no reason against it", function () {
      expect(coverageOf(good)).to.deep.equal({ coverage: "PQ_SIGNATURE_VERIFIED", reasons: [] });
      expect(coverageOf({ ...good, kind: "REFUSAL" }).coverage).to.equal("REFUSAL_PQ_SIGNATURE_VERIFIED");
    });

    const ablations: [string, CoverageInputs, string, RegExp][] = [
      ["no call edge to the verifier", { ...good, reachesVerifier: false }, "NO_PQ_LEG", /no call edge/],
      [
        "a vault that can be born unarmed",
        { ...good, secondFactorMandatoryFromGenesis: false },
        "VERIFIER_LEG_NOT_PQ",
        /born unarmed/,
      ],
      [
        "a class that is not a registered post-quantum class",
        { ...good, verifier: { ...sound, soundPostQuantumClass: false } },
        "VERIFIER_LEG_NOT_PQ",
        /not a registered post-quantum class/,
      ],
      [
        "a 32-byte digest handed to the verifier",
        { ...good, verifier: { ...sound, messageArgumentType: "bytes32" } },
        "VERIFIER_LEG_NOT_PQ",
        /handed a bytes32/,
      ],
    ];
    for (const [name, inputs, expected, why] of ablations) {
      it(`ABLATION: ${name} alone is enough to deny it`, function () {
        const judged = coverageOf(inputs);
        expect(judged.coverage).to.equal(expected);
        expect(judged.reasons, "exactly one reason, the one removed").to.have.length(1);
        expect(judged.reasons[0]).to.match(why);
      });
    }

    it("no fixed-width EVM type can stand for the message at category 3, and nothing is registered as a post-quantum class", function () {
      expect(MINIMUM_MESSAGE_COMMITMENT_BITS).to.equal(384);
      for (let n = 1; n <= 32; n++) expect(messageArgumentCarriesTheMessage(`bytes${n}`), `bytes${n}`).to.equal(false);
      expect(messageArgumentCarriesTheMessage("bytes")).to.equal(true);
      expect(messageArgumentCarriesTheMessage("uint256")).to.equal(false);
      expect([...SOUND_POST_QUANTUM_CLASSES]).to.deep.equal([]);
    });
  });

  describe("A4: what answers a kernel's question, read from source", function () {
    it("the verifier is handed a bytes32, the root creates one class, and that class's verify reaches ecrecover and nothing else", function () {
      expect(verifier.interfaceSignature).to.equal("verify(bytes32,bytes,bytes)");
      expect(verifier.messageArgumentType).to.equal("bytes32");
      expect(verifier.rootCreates).to.deep.equal(["ImmutableAttestationPQCVerifier"]);
      expect(verifier.classVerifyPrimitives).to.deep.equal(["precompile.ecrecover"]);
      expect(verifier.soundPostQuantumClass).to.equal(false);
    });

    it("no path of any kernel has a post-quantum signature verified, and the count is not vacuous", function () {
      expect(fresh.totals.postQuantumSignatureVerified).to.equal(0);
      expect(fresh.totals.subjects).to.equal(4);
      expect(fresh.totals.authorityPaths).to.be.greaterThan(50);
      for (const s of fresh.subjects) {
        expect(s.summary.postQuantumSignatureVerified, s.id).to.deep.equal([]);
        expect(s.summary.authorityPaths, s.id).to.be.greaterThan(10);
      }
    });

    it("on both kernels here, six paths reach no verifier, directly or through an internal function", function () {
      for (const s of fresh.subjects.slice(0, 2)) {
        expect(s.summary.noVerifierReached, s.id).to.deep.equal([
          "bindMigration",
          "egress",
          "initialize",
          "initiateRecovery",
          "retire",
          "setGuardians",
        ]);
        expect(rowOf(s, "egress").authorizedBy).to.equal("bindMigration");
        for (const f of ["cancelRecovery", "cancelRecoveryByQuorum", "enterContainment"])
          expect(rowOf(s, f).coverage, f).to.equal("CLASSICAL_REFUSAL");
        for (const f of ["execute", "rotateCredential", "setVerifier", "setPolicy", "executeRecovery"])
          expect(rowOf(s, f).coverage, f).to.equal("VERIFIER_LEG_NOT_PQ");
      }
    });

    it("where the verifier call is: never in an entry point's own body, always through one of two internal functions", function () {
      for (const s of fresh.subjects) {
        expect(s.summary.verifierCalledDirectly, s.id).to.deep.equal([]);
        for (const r of s.rows) {
          expect(r.reachesVerifier, `${s.id}.${r.function}`).to.equal(r.verifierCall !== "NONE");
          if (r.verifierCall === "THROUGH_INTERNAL")
            expect(["_authorise", "_requireIncomingPossession"], `${s.id}.${r.function}`).to.include.members(
              r.verifierCallVia,
            );
          expect(r.whatAnswers, `${s.id}.${r.function}`).to.equal(
            r.reachesVerifier ? "CLASSICAL_ATTESTATION" : "NOTHING",
          );
        }
      }
      expect(rowOf(fresh.subjects[0]!, "execute").verifierCallVia).to.deep.equal(["_authorise"]);
      expect(rowOf(fresh.subjects[0]!, "executeRecovery").verifierCallVia).to.deep.equal([
        "_requireIncomingPossession",
      ]);
      expect(rowOf(fresh.subjects[0]!, "rotateCredential").verifierCallVia).to.deep.equal([
        "_authorise",
        "_requireIncomingPossession",
      ]);
    });

    it("CONTROL: a verifier call written into an entry point's own body is reported as DIRECT", function () {
      const subject = spec("gen2-admission-candidate");
      const mutant = editOnce(
        readSubjectSource(subject),
        "    function retire() external {",
        '    function retire() external {\n        if (!IKernelPQVerifier(pqVerifier).verify(bytes32(0), "", "")) revert VerifierDenied();',
      );
      const row = rowOf(deriveSubject(subject, { classes, verifier, sourceOverride: mutant }), "retire");
      expect(row.verifierCall).to.equal("DIRECT");
      expect(row.verifierCallVia).to.deep.equal([]);
      expect(row.coverage, "and a direct call to a classical attestation is still not a post-quantum check").to.equal(
        "VERIFIER_LEG_NOT_PQ",
      );
      expect(row.whatAnswers).to.equal("CLASSICAL_ATTESTATION");
    });

    it("a missing call is never taken as proof: a path that reaches no verifier is classical only where a test executed it", function () {
      const self = lf(fs.readFileSync("prototype/vnext-kernel/test/Gen2PqAuthorityCoverage.test.ts", "utf8"));
      for (const s of fresh.subjects) {
        const inTree = s.source.kind === "worktree";
        for (const r of s.rows) {
          if (r.kind === "NOT_A_PATH" || r.reachesVerifier) {
            expect(r.transitiveEnforcement, `${s.id}.${r.function}`).to.equal("NOT_APPLICABLE");
            continue;
          }
          if (r.transitiveEnforcement === "EXCLUDED_BY_EXECUTION") {
            expect(inTree, `${s.id}.${r.function}: only a kernel in this tree is executed`).to.equal(true);
            expect(self, `${s.id}.${r.function}: its witness must exist`).to.include(`it("${r.executedWitness}"`);
          } else {
            expect(r.executedWitness, `${s.id}.${r.function}`).to.equal(null);
            expect(r.upstream.verifierReachingWriters.length > 0, `${s.id}.${r.function}`).to.equal(
              r.transitiveEnforcement === "NOT_EXCLUDED_STATICALLY",
            );
          }
        }
      }
      // The case the distinction exists for: the closure kernel's quorum trigger calls no verifier, and reads the
      // exit commitments that only a verifier-gated act writes. The source does not say it is unenforced.
      const closure = fresh.subjects.find((s) => s.id === "gen2-authority-closure")!;
      const trigger = rowOf(closure, "bindMigration");
      expect(trigger.verifierCall).to.equal("NONE");
      expect(trigger.transitiveEnforcement).to.equal("NOT_EXCLUDED_STATICALLY");
      expect(trigger.upstream.stateRead).to.include("exitCommitments");
      expect(trigger.upstream.verifierReachingWriters).to.include("commitExit");
      // And whatever such a check would be, the same class would answer it.
      expect(trigger.reasons.join(" ")).to.include("CLASSICAL_ATTESTATION");
      // On the two kernels here, execution settles all but the lapse successor's signed retire.
      expect(fresh.subjects[0]!.summary.transitiveNotExcluded).to.deep.equal([]);
      expect(fresh.subjects[1]!.summary.transitiveNotExcluded).to.deep.equal(["retire"]);
      expect(fresh.subjects[0]!.summary.classicalCompletionExecuted).to.deep.equal([
        "bindMigration",
        "egress",
        "initialize",
        "initiateRecovery",
        "setGuardians",
      ]);
    });

    it("the matrix follows the source, not the names: with the verifier call cut from _authorise, exactly the paths it gated lose their edge", function () {
      const subject = spec("gen2-admission-candidate");
      const mutant = editOnce(
        readSubjectSource(subject),
        "if (!IKernelPQVerifier(pqVerifier).verify(digest, pqKey, pqSig)) revert VerifierDenied();",
        "if (pqSig.length == 0) revert VerifierDenied();",
      );
      const before_ = coverageByFunction(fresh.subjects[0]!);
      const after = coverageByFunction(deriveSubject(subject, { classes, verifier, sourceOverride: mutant }));
      const moved = Object.keys(before_)
        .filter((f) => before_[f] !== after[f])
        .sort();
      expect(moved).to.deep.equal(["execute", "setPolicy", "setVerifier"]);
      for (const f of moved) expect(after[f], f).to.equal("NO_PQ_LEG");
      // Rotation keeps its edge through the incoming credential's possession proof, which the cut did not touch.
      expect(after.rotateCredential).to.equal("VERIFIER_LEG_NOT_PQ");
    });
  });

  describe("A6: experimental closures are counted apart, and never as verified", function () {
    it("one closure path carries an implemented, executed, unreviewed post-quantum check, and the kernels' count does not move", function () {
      expect(fresh.totals.experimentalClosurePathsWithUnreviewedCheck).to.equal(16);
      const independent = fresh.experimentalClosures.find((c) => c.id === "gen2-pq-verifier-recovery-closure")!;
      const of = (name: string) => independent.rows.find((r) => r.function === name)!;
      expect(independent.summary.experimentalPostQuantumCheckUnreviewed.sort()).to.deep.equal([
        "executeRecovery",
        "initiateRecovery",
        "initiateVerifierRecovery",
        "spend",
      ]);
      // An initiation, of either kind, installs nothing: the credential and the verifier are written by one function.
      for (const name of ["initiateRecovery", "initiateVerifierRecovery"])
        expect(of(name).stateEffects, name).to.deep.equal(["guardianNonce", "recovery"]);
      expect(of("executeRecovery").stateEffects, "the credential and the verifier, together").to.include.members([
        "credential",
        "credentialGeneration",
        "pqVerifier",
        "pqVerifierCodeHash",
        "verifierGeneration",
      ]);
      for (const r of independent.rows) {
        if (r.function !== "constructor")
          expect(r.stateEffects.filter((e) => e.startsWith("eligibleVerifierCodeHash") || e.startsWith("knownAnswer")), r.function).to.deep.equal([]);
        if (r.function !== "constructor" && r.function !== "executeRecovery") expect(r.stateEffects, r.function).to.not.include("pqVerifier");
        if (r.verifierCall !== "NONE") expect(r.verifierCallVia, r.function).to.deep.equal(["_pqUnder"]);
      }
      expect(of("cancelRecovery").coverage, "the classical cancellation reaches no verifier, so a dead one cannot stop it").to.equal("CLASSICAL_REFUSAL");
      expect(of("cancelRecoveryByQuorum").coverage).to.equal("REFUSAL_EXPERIMENTAL_PQ_CHECK_UNREVIEWED");
      expect(independent.notes!.join(" "), "the entry says which verifier is asked").to.match(/validates its own installation/);
      const replaceable = fresh.experimentalClosures.find((c) => c.id === "gen2-pq-verifier-closure")!;
      const replaceVerifier = replaceable.rows.find((r) => r.function === "replaceVerifier")!;
      expect(replaceVerifier.pathClass).to.equal("VERIFIER_REPLACEMENT");
      expect(replaceVerifier.coverage).to.equal("EXPERIMENTAL_PQ_CHECK_UNREVIEWED");
      expect(replaceVerifier.verifierCallVia, "the authorization is checked by the verifier in place").to.deep.equal(["_pqBy"]);
      expect(replaceVerifier.stateEffects, "it writes the verifier, and nothing writes the admissible set").to.include.members([
        "pqVerifier",
        "pqVerifierCodeHash",
        "verifierGeneration",
      ]);
      for (const r of replaceable.rows)
        if (r.function !== "constructor")
          expect(r.stateEffects.filter((e) => e.startsWith("admissibleVerifierCodeHash")), r.function).to.deep.equal([]);
      // In every other closure the verifier is written at construction and by nothing else.
      for (const c of fresh.experimentalClosures)
        for (const r of c.rows)
          if (!["gen2-pq-verifier-closure", "gen2-pq-verifier-recovery-closure"].includes(c.id) && r.function !== "constructor")
            expect(r.stateEffects, c.id + "." + r.function).to.not.include("pqVerifier");
      const delayed = fresh.experimentalClosures.find((c) => c.id === "gen2-pq-recovery-closure")!;
      const row = (name: string) => delayed.rows.find((r) => r.function === name)!;
      expect(delayed.summary.experimentalPostQuantumCheckUnreviewed.sort()).to.deep.equal([
        "executeRecovery",
        "initiateRecovery",
        "rotateGuardians",
        "spend",
      ]);
      expect(row("initiateRecovery").pathClass).to.equal("RECOVERY_INITIATION");
      expect(row("initiateRecovery").stateEffects, "initiation writes a request and no authority").to.deep.equal([
        "guardianNonce",
        "recovery",
      ]);
      expect(row("executeRecovery").pathClass).to.equal("RECOVERY_EXECUTION");
      expect(row("executeRecovery").stateEffects, "the credential, and the one reset of the cancellation count").to.include.members([
        "challengesUsed",
        "credential",
        "credentialGeneration",
      ]);
      // The two cancellations are kept apart: one is classical and must state its bound, the other is not classical.
      expect(row("cancelRecovery").coverage).to.equal("CLASSICAL_REFUSAL");
      expect(row("cancelRecovery").verifierCall).to.equal("NONE");
      expect(row("cancelRecovery").stateEffects, "a classical cancellation writes no authority").to.not.include.members([
        "credential",
        "guardians",
      ]);
      expect(delayed.summary.classicalRefusals.map((r) => r.function)).to.deep.equal(["cancelRecovery"]);
      expect(delayed.summary.classicalRefusals[0]!.bound).to.match(/not the requirement's admitted cumulative bound/);
      expect(row("cancelRecoveryByQuorum").coverage).to.equal("REFUSAL_EXPERIMENTAL_PQ_CHECK_UNREVIEWED");
      expect(delayed.summary.refusalsUnderUnreviewedCheck).to.deep.equal(["cancelRecoveryByQuorum"]);
      // A refusal is never counted among the paths with a check, and no other closure has a classical refusal.
      expect(delayed.summary.experimentalPostQuantumCheckUnreviewed).to.not.include("cancelRecoveryByQuorum");
      for (const c of fresh.experimentalClosures)
        if (!["gen2-pq-recovery-closure", "gen2-pq-verifier-recovery-closure"].includes(c.id))
          expect(c.summary.classicalRefusals, c.id).to.deep.equal([]);
      const guardian = fresh.experimentalClosures.find((c) => c.id === "gen2-pq-guardian-closure")!;
      expect(guardian.summary.experimentalPostQuantumCheckUnreviewed.sort()).to.deep.equal([
        "recover",
        "rotateGuardians",
        "spend",
      ]);
      const recover = guardian.rows.find((r) => r.function === "recover")!;
      expect(recover.pathClass).to.equal("RECOVERY_EXECUTION");
      expect(recover.stateEffects, "a recovery writes the credential and never the roster").to.deep.equal([
        "credential",
        "credentialGeneration",
        "guardianNonce",
      ]);
      const roster = guardian.rows.find((r) => r.function === "rotateGuardians")!;
      expect(roster.pathClass).to.equal("ROSTER_REPLACEMENT");
      expect(roster.stateEffects, "a roster replacement writes the roster and never the credential").to.deep.equal([
        "guardianGeneration",
        "guardianNonce",
        "guardians",
      ]);
      // The contract has three internal functions on the way to the verifier. Only the one whose own body holds the
      // call is named, and for the spend path too, which never passes through the guardian checks.
      expect(guardian.rows.find((r) => r.function === "spend")!.verifierCallVia).to.deep.equal(["_pqBy"]);
      for (const r of [recover, roster]) {
        expect(r.verifierCall, r.function).to.equal("THROUGH_INTERNAL");
        expect(r.verifierCallVia, r.function).to.deep.equal(["_pqBy"]);
        expect(r.whatAnswers, r.function).to.equal("POST_QUANTUM_SIGNATURE_UNREVIEWED");
        expect(r.classicalChecks.length, `${r.function}: the contract's own ECDSA check is on the path too`).to.be.greaterThan(0);
        expect(r.enforcement, r.function).to.equal("IMPLEMENTED_AND_EXECUTED");
      }
      const rotation = fresh.experimentalClosures.find((c) => c.id === "gen2-pq-credential-closure")!;
      expect(rotation.summary.experimentalPostQuantumCheckUnreviewed.sort()).to.deep.equal([
        "rotateCredential",
        "spend",
      ]);
      const rotate = rotation.rows.find((r) => r.function === "rotateCredential")!;
      expect(rotate.pathClass, "the first authority-changing path under an actual post-quantum check").to.equal(
        "CREDENTIAL_ROTATION",
      );
      expect(rotate.verifierCall, "through the one internal function that holds the call").to.equal("THROUGH_INTERNAL");
      expect(rotate.verifierCallVia).to.deep.equal(["_pqBy"]);
      expect(rotate.stateEffects).to.deep.equal(["credential", "credentialGeneration", "credentialNonce"]);
      expect(rotate.enforcement).to.equal("IMPLEMENTED_AND_EXECUTED");
      expect(fresh.totals.postQuantumSignatureVerified, "not counted as verified").to.equal(0);
      expect(fresh.totals.authorityPaths, "and not counted among the kernels' paths").to.equal(59);
      const closure = fresh.experimentalClosures.find((c) => c.id === "gen2-pq-spend-closure")!;
      expect(closure.summary.experimentalPostQuantumCheckUnreviewed).to.deep.equal(["spend"]);
      expect(closure.summary.postQuantumSignatureVerified).to.deep.equal([]);
      expect(closure.maturity).to.match(/^Experimental/);
      const spend = closure.rows.find((r) => r.function === "spend")!;
      expect(spend.whatAnswers).to.equal("POST_QUANTUM_SIGNATURE_UNREVIEWED");
      expect(spend.verifierCall).to.equal("DIRECT");
      // Its genesis is as unsigned as every kernel's.
      expect(closure.rows.find((r) => r.function === "constructor")!.coverage).to.equal("UNSIGNED_GENESIS");
    });

    it("a closure row reads enforced only where the two executed tests it names exist", function () {
      for (const c of fresh.experimentalClosures) {
        const spec_ = CLOSURES.find((x) => x.id === c.id)!;
        const suite = lf(fs.readFileSync(spec_.test, "utf8"));
        for (const r of c.rows) {
          if (r.enforcement !== "IMPLEMENTED_AND_EXECUTED") continue;
          expect(suite, `${c.id}.${r.function}: refusal`).to.include(`it("${r.executed!.classicalOnlyRefused}"`);
          expect(suite, `${c.id}.${r.function}: acceptance`).to.include(`it("${r.executed!.validAccepted}"`);
        }
      }
    });

    it("what CI runs of a closure's suite is read from the workflow file, and the receipt carries that reading", function () {
      let workflow: string | null = null;
      try {
        workflow = lf(fs.readFileSync(CLOSURE_CI_WORKFLOW, "utf8"));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
      for (const c of fresh.experimentalClosures) {
        const spec_ = CLOSURES.find((x) => x.id === c.id)!;
        expect(c.ciCoverage, c.id).to.equal(ciCoverageOf(spec_, workflow));
        // Whichever it is, it never reads as more than regression coverage.
        expect(
          c.ciCoverage.startsWith("none: ") || c.ciCoverage.endsWith("which is not review and not assurance"),
          `${c.id}: ${c.ciCoverage}`,
        ).to.equal(true);
      }
    });

    it("CONTROL: the reading answers none unless a run step really invokes the suite, and names the job when one does", function () {
      const spec_ = CLOSURES.find((x) => x.id === "gen2-pq-spend-closure")!;
      const other = CLOSURES.find((x) => x.id === "gen2-pq-credential-closure")!;
      const job = (body: string): string => `jobs:\n  closures:\n    name: Experimental PQ Closures\n    steps:\n${body}`;
      expect(ciCoverageOf(spec_, null), "no workflow file").to.match(/^none: /);
      expect(ciCoverageOf(spec_, job("      - run: npx hardhat test\n")), "another suite").to.match(/^none: /);
      expect(ciCoverageOf(spec_, job(`      # - run: npx tsx ${CLOSURE_SUITE_RUNNER}\n`)), "a comment").to.match(/^none: /);
      expect(ciCoverageOf(spec_, job(`      - name: ${CLOSURE_SUITE_RUNNER}\n        run: echo no\n`)), "a step's name").to.match(
        /^none: /,
      );
      expect(
        ciCoverageOf(spec_, job(`      - run: npx hardhat --config ${closureDirectory(other)}/hardhat.config.ts test\n`)),
        "the other closure's config",
      ).to.match(/^none: /);
      expect(
        ciCoverageOf(spec_, job(`      - run: npx hardhat --config ${closureDirectory(spec_)}/hardhat.config.ts compile\n`)),
        "compiled, not tested",
      ).to.match(/^none: /);
      const named = `the "Experimental PQ Closures" job of ${CLOSURE_CI_WORKFLOW} runs ${spec_.test}`;
      for (const body of [
        `      - run: npx tsx ${CLOSURE_SUITE_RUNNER}\n`,
        `      - name: Run them\n        run: >-\n          npx tsx\n          ${CLOSURE_SUITE_RUNNER}\n`,
        `      - run: npx hardhat --config ${closureDirectory(spec_)}/hardhat.config.ts test\n`,
      ])
        expect(ciCoverageOf(spec_, job(body)), body).to.include(named);
    });

    it("the closure runner runs every closure the matrix carries, after the verifier they all call", async function () {
      const { suiteDirectories } = await import("../generation-2-pq-coverage/run-closure-suites.js");
      const directories = suiteDirectories();
      expect(directories[0]).to.equal("prototype/vnext-kernel/pq-verifier-spike");
      expect(directories.slice(1).sort()).to.deep.equal(
        fresh.experimentalClosures.map((c) => c.source.split("/contracts/")[0]!).sort(),
      );
      for (const directory of directories)
        expect(fs.existsSync(`${directory}/hardhat.config.ts`), directory).to.equal(true);
    });

    it("CONTROL: a closure with a classical refusal that states no bound for it is refused", function () {
      const spec_ = CLOSURES.find((x) => x.id === "gen2-pq-recovery-closure")!;
      expect(() => deriveClosure({ ...spec_, classicalRefusalBounds: {} })).to.throw(StaleClassification, /must state what bounds it/);
      expect(() => deriveClosure(spec_)).to.not.throw();
    });

    it("a refusal under an experimental class is its own value, and with the class unregistered it falls back to a leg that is not post-quantum", function () {
      const verifier_: VerifierFacts = {
        interfaceSignature: "verify(bytes,bytes,bytes,bytes)",
        messageArgumentType: "bytes",
        root: "none",
        rootCreates: ["ZKNOX_dilithium65"],
        className: "ZKNOX_dilithium65",
        classVerifySignature: "verify(bytes,bytes,bytes,bytes)",
        classVerifyPrimitives: [],
        soundPostQuantumClass: false,
        experimentalPostQuantumClass: true,
      };
      const base: CoverageInputs = { kind: "REFUSAL", mechanisms: [], reachesVerifier: true, verifier: verifier_, secondFactorMandatoryFromGenesis: true };
      expect(coverageOf(base).coverage).to.equal("REFUSAL_EXPERIMENTAL_PQ_CHECK_UNREVIEWED");
      expect(coverageOf({ ...base, verifier: { ...verifier_, experimentalPostQuantumClass: false } }).coverage).to.equal(
        "REFUSAL_VERIFIER_LEG_NOT_PQ",
      );
      expect(coverageOf({ ...base, reachesVerifier: false }).coverage).to.equal("CLASSICAL_REFUSAL");
      expect(coverageOf({ ...base, verifier: { ...verifier_, messageArgumentType: "bytes32" } }).coverage).to.equal(
        "REFUSAL_VERIFIER_LEG_NOT_PQ",
      );
    });

    it("the sound register is still empty, and the experimental one is not it", function () {
      expect([...SOUND_POST_QUANTUM_CLASSES]).to.deep.equal([]);
      expect(Object.keys(EXPERIMENTAL_POST_QUANTUM_CLASSES)).to.deep.equal(["ZKNOX_dilithium65"]);
      expect(EXPERIMENTAL_POST_QUANTUM_CLASSES.ZKNOX_dilithium65).to.match(/no independent review/);
    });

    it("CONTROL: a closure given a second state-changing function is refused until it is classified", function () {
      const spec_ = CLOSURES[0]!;
      expect(() => deriveClosure({ ...spec_, functions: { constructor: "GENESIS" } })).to.throw(
        UnclassifiedEntryPoint,
        /"spend"/,
      );
      expect(() => deriveClosure({ ...spec_, functions: { ...spec_.functions, sweep: "SPEND" } })).to.throw(
        StaleClassification,
        /sweep/,
      );
    });
  });

  describe("A5: the matrix and the admission record cannot disagree", function () {
    it("every admission row a path cites is registered, and reads FAIL on the candidate", function () {
      const criteria = JSON.parse(fs.readFileSync(CRITERIA_PATH, "utf8")) as { criteria: { id: string }[] };
      const evidence = JSON.parse(fs.readFileSync("prototype/vnext-kernel/GEN2_ADMISSION_EVIDENCE.json", "utf8")) as {
        verdict: string;
        matrix: { id: string; measuredOnCandidate: string }[];
      };
      const registered = new Set(criteria.criteria.map((c) => c.id));
      const measured = new Map(evidence.matrix.map((r) => [r.id, r.measuredOnCandidate]));
      const cited = new Set<string>();
      const groups: [string, CoverageRow[]][] = [
        ["creation", fresh.creation],
        ...fresh.subjects.map((s): [string, CoverageRow[]] => [s.id, s.rows]),
      ];
      for (const [where, rows] of groups) {
        for (const r of rows) {
          if (r.kind === "NOT_A_PATH") continue;
          expect(r.coverage, `${where}.${r.function}`).to.not.match(/PQ_SIGNATURE_VERIFIED$/);
          expect(r.admissionRows.length, `${where}.${r.function} cites no row`).to.be.greaterThan(0);
          for (const id of r.admissionRows) cited.add(id);
        }
      }
      for (const id of cited) {
        expect(registered.has(id), `${id} is not a registered criterion`).to.equal(true);
        expect(measured.get(id), `${id} is cited by an uncovered path`).to.equal("FAIL");
      }
      expect(evidence.verdict).to.equal("GEN2_NOT_ADMITTED");
      // The rows no function can answer for are the ones about properties of the whole, and they are not dropped.
      const all = [...registered].filter((id) => id.startsWith("G2-PQ-"));
      expect(all.filter((id) => !cited.has(id)).sort()).to.deep.equal(["G2-PQ-CONSTRUCTION-PER-ROLE"]);
    });
  });
});

// ----------------------------------------------------------------------------------------------------------------
// PART B and PART C: executed, on both kernels in this tree
// ----------------------------------------------------------------------------------------------------------------

const KERNELS: { id: string; name: string; unit: () => ReturnType<typeof gen2Unit> | undefined }[] = [
  { id: "gen2-admission-candidate", name: "the admission candidate", unit: () => undefined },
  { id: "gen2-binding-lapse", name: "the binding-lapse successor", unit: () => lapseUnit() },
];

for (const kernel of KERNELS) {
  describe(`Generation-2 post-quantum authority-path coverage — executed on ${kernel.name}`, function () {
    this.timeout(600_000);

    /** A vault born ARMED under the REAL provenance root: the strongest configuration this kernel has. */
    const armed = (label: string, more: Partial<Parameters<typeof deployGen2World>[0]> = {}): Promise<Gen2World> => {
      const unit = kernel.unit();
      return deployGen2World({
        label: `pqcov-${kernel.id}-${label}`,
        authority: "root",
        ...(unit ? { implOverride: unit } : {}),
        ...more,
      });
    };

    describe("CONTROL: the vault is armed, and the second factor is one more secp256k1 signature", function () {
      it("a spend on the credential's ECDSA key alone is refused; with the attestor's statement it settles; under another attestor's statement it is refused", async function () {
        const w = await armed("control");
        const floor = (await w.vault.securityFloor()) as { requirePq: boolean };
        expect(floor.requirePq, "born armed").to.equal(true);
        expect(
          await w.root!.isAdmissibleVerifier(await w.vault.pqVerifier()),
          "under a root-created verifier",
        ).to.equal(true);

        expect(
          await refusal(w, () => sendSpend(w, { to: w.recipient, amount: AMOUNT, gasLimit: PROBE_GAS })),
          "ECDSA alone",
        ).to.equal("BadSignature");

        // What the second factor is, byte for byte: an ABI tuple whose first member is a 65-byte ECDSA signature.
        const verifierAddress = (await w.vault.pqVerifier()) as string;
        const digest = spendDigest(w, { to: w.recipient, amount: AMOUNT, nonce: 0n });
        const leg = pqLegOf(w, digest, verifierAddress, w.pqKey);
        const [attestation] = ethers.AbiCoder.defaultAbiCoder().decode(
          ["bytes", "uint256", "bytes32", "bytes32"],
          leg.sig,
        );
        expect(
          ethers.getBytes(attestation as string).length,
          "the whole of the cryptography in the second factor",
        ).to.equal(65);

        // The same act under a statement by a different secp256k1 key is refused: the attestor's key is what decides.
        const stranger: Gen2World = {
          ...w,
          attestors: { [verifierAddress.toLowerCase()]: keyOf("pqcov-not-the-attestor") },
        };
        expect(
          await refusal(w, () =>
            sendSpend(w, {
              to: w.recipient,
              amount: AMOUNT,
              pq: pqLegOf(stranger, digest, verifierAddress, w.pqKey),
              gasLimit: PROBE_GAS,
            }),
          ),
          "another attestor",
        ).to.equal("VerifierDenied");

        await (await sendArmedSpend(w, { to: w.recipient, amount: AMOUNT })).wait();
        expect(await assetBalance(w, w.recipient)).to.equal(AMOUNT);
      });

      it("a vault can also be born with no second factor at all, and spends on one ECDSA signature", async function () {
        const w = await armed("unarmed", { ecdsaOnlyFloor: true });
        const floor = (await w.vault.securityFloor()) as { requirePq: boolean };
        expect(floor.requirePq).to.equal(false);
        await (await sendSpend(w, { to: w.recipient, amount: AMOUNT })).wait();
        expect(await assetBalance(w, w.recipient)).to.equal(AMOUNT);
        expect(spec(kernel.id).secondFactor.mandatoryFromGenesis, "which is what the matrix declares").to.equal(false);
      });
    });

    describe("WITNESS, asset exit (bindMigration then egress: NO_PQ_LEG)", function () {
      it("armed, real root: the quorum and the credential's ECDSA key bind a destination, and a stranger moves the whole balance there", async function () {
        const w = await armed("exit", { fundEth: ethers.parseEther("1") });
        await (await bindDestination(w)).wait();
        await advanceTime(BIND_DELAY + 1);
        const asStranger = w.vault.connect(w.outsider) as ethers.Contract;
        await (await asStranger.getFunction("egress")(w.token)).wait();
        await (await asStranger.getFunction("egress")(ethers.ZeroAddress)).wait();
        expect(await assetBalance(w, w.destination), "every unit of the admitted asset").to.equal(DEFAULT_MINT);
        expect(await assetBalance(w, w.vaultAddress)).to.equal(0n);
        expect(await ethers.provider.getBalance(w.destination), "and the native balance").to.equal(
          ethers.parseEther("1"),
        );
      });
    });

    describe("WITNESS, takeover (initiateRecovery: NO_PQ_LEG; executeRecovery: a verifier the quorum chose)", function () {
      it("armed, real root: a party holding ONLY the guardian keys installs its own credential under its own attestor, and spends everything", async function () {
        const w = await armed("takeover");
        // The attacker's whole equipment: k guardian ECDSA keys (the harness's quorum), and keys it generates itself.
        const attackerAttestor = keyOf(`pqcov-${kernel.id}-attacker-attestor`);
        const attackerCred = keyOf(`pqcov-${kernel.id}-attacker-cred`);
        const attackerPq = keyOf(`pqcov-${kernel.id}-attacker-pq`);
        const asAttacker = w.root!.connect(w.outsider) as ethers.Contract;
        const itsVerifier = (await asAttacker.deployVerifier.staticCall(addrOf(attackerAttestor))) as string;
        await (await asAttacker.deployVerifier(addrOf(attackerAttestor))).wait();
        const attackerWorld: Gen2World = {
          ...w,
          attestors: { ...w.attestors, [itsVerifier.toLowerCase()]: attackerAttestor },
        };

        const credentialBefore = (await w.vault.ecdsaSigner()) as string;
        await (await proposeRecovery(attackerWorld, addrOf(attackerCred), pqHash(attackerPq), itsVerifier)).wait();
        await advanceTime(RECOVERY_DELAY_SECONDS + 1);
        await (
          await send(attackerWorld, await executeRecoveryCalldata(attackerWorld, attackerCred, attackerPq, itsVerifier))
        ).wait();

        expect(await w.vault.ecdsaSigner(), "the credential is the attacker's").to.equal(addrOf(attackerCred));
        expect(await w.vault.ecdsaSigner()).to.not.equal(credentialBefore);
        expect(await w.vault.pqVerifier(), "and so is what checks the second factor").to.equal(itsVerifier);
        const floor = (await w.vault.securityFloor()) as { requirePq: boolean };
        expect(floor.requirePq, "the floor still reads armed").to.equal(true);

        const loot = addrOf(keyOf(`pqcov-${kernel.id}-loot`));
        await (
          await sendArmedSpend(attackerWorld, {
            to: loot,
            amount: DEFAULT_MINT,
            signer: attackerCred,
            pqKey: attackerPq,
          })
        ).wait();
        expect(await assetBalance(w, loot), "the whole balance").to.equal(DEFAULT_MINT);
        expect(await assetBalance(w, w.vaultAddress)).to.equal(0n);
      });
    });

    describe("WITNESS, roster replacement (setGuardians: NO_PQ_LEG)", function () {
      it("armed, real root: the current quorum alone replaces the roster, and the credential is not asked", async function () {
        const w = await armed("roster");
        const members = [0, 1, 2]
          .map((i) => addrOf(keyOf(`pqcov-${kernel.id}-new-guardian-${i}`)))
          .sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1));
        const generation = (await w.vault.guardianGeneration()) as bigint;
        const commitment = (await w.vault.guardianCommitment()) as string;
        await (await send(w, await setGuardiansCalldata(w, 2n, members, [false, false, false]))).wait();
        expect(await w.vault.guardianGeneration()).to.equal(generation + 1n);
        expect(await w.vault.guardianCommitment()).to.not.equal(commitment);
      });
    });

    describe("PART C, the refusal bound, measured (enterContainment: CLASSICAL_REFUSAL)", function () {
      it("per window the quorum holds the vault for 6 days of 30; across windows nothing bounds the total", async function () {
        const w = await armed("containment");
        expect(Number(await w.vault.CONTAINMENT_MAX())).to.equal(EPISODE);
        expect(Number(await w.vault.CONTAINMENT_WINDOW())).to.equal(WINDOW);
        expect(Number(await w.vault.CONTAINMENT_BUDGET())).to.equal(2 * EPISODE);

        await (await send(w, await containmentCalldata(w))).wait();
        const first = Number(await w.vault.containedUntil()) - EPISODE;
        const starts = [first];
        const EPISODES = 8;
        for (let i = 1; i < EPISODES; i++) {
          // The earliest instants the rolling rule allows: two episodes back to back, then one window on.
          const at = first + Math.floor(i / 2) * WINDOW + (i % 2) * EPISODE;
          const data = await containmentCalldata(w);
          await ethers.provider.send("evm_setNextBlockTimestamp", [at]);
          await (await send(w, data)).wait();
          expect(Number(await w.vault.containedUntil()), `episode ${i + 1}`).to.equal(at + EPISODE);
          starts.push(at);
          if (i === 1) {
            // CONTROL: the per-window budget is real. A third episode inside the window is refused.
            const third = await containmentCalldata(w);
            await ethers.provider.send("evm_setNextBlockTimestamp", [at + EPISODE]);
            expect(await refusal(w, () => send(w, third, undefined, PROBE_GAS)), "a third in one window").to.equal(
              "ContainmentBudget",
            );
          }
        }
        // Spending is refused for the whole of every episode: this is a refusal, and it moves nothing.
        expect(
          await refusal(w, () => sendSpend(w, { to: w.recipient, amount: AMOUNT, gasLimit: PROBE_GAS })),
          "contained",
        ).to.equal("BadState");
        expect(await assetBalance(w, w.vaultAddress)).to.equal(DEFAULT_MINT);

        const contained = EPISODES * EPISODE;
        const horizon = starts[EPISODES - 1]! + EPISODE - first;
        expect(contained, "24 days contained, on guardian ECDSA signatures alone").to.equal(24 * DAY);
        expect(horizon, "inside 96 days").to.equal(3 * WINDOW + 2 * EPISODE);
        // Every further window buys another 6 days. The total grows without limit: 4x a window's budget already.
        expect(contained).to.equal(4 * Number(await w.vault.CONTAINMENT_BUDGET()));
        for (let k = 0; k < EPISODES / 2; k++)
          expect(starts[2 * k]! - first, `window ${k + 1} opens on schedule`).to.equal(k * WINDOW);
      });
    });
  });
}

describe("Generation-2 post-quantum authority-path coverage — what the executed kernels are", function () {
  it("the witnesses ran on the kernels the matrix names, by contract name", function () {
    expect(spec("gen2-admission-candidate").kernelContract).to.equal(GEN2_KERNEL);
    expect(lapseUnit().abi.length).to.be.greaterThan(0);
    expect(gen2Unit(GEN2_KERNEL).abi.length).to.be.greaterThan(0);
  });
});
