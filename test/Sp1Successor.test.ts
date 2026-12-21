/**
 * A successor designation's own evidence (SECURITY-11; scripts/lib/sp1-successor.ts).
 *
 * Runs against the checkout while a successor designation holds it; while the first designation is the latest there
 * is nothing to judge and the suite says so. Every gate must have evidence that is the successor's own, or a blocker
 * that says what is missing. Nothing of the predecessor's may count, real proving must stay blocked, and the finding
 * that blocks it must stay stated.
 */
import { assert, expect } from "chai";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { acceptanceDirRel } from "../scripts/lib/sp1-archive-acceptance";
import { productionAnchor } from "../scripts/lib/sp1-circuit-tooling";
import { PROVE_GATE_REFUSAL } from "../scripts/lib/sp1-successor-circuit";
import { CANONICAL_SUCCESSORS_DIR } from "../scripts/lib/sp1-canonical-successor";
import { readDesignations, type ProgramDesignation } from "../scripts/lib/sp1-designation";
import {
  D1_ASSESSMENT,
  advisoryStateFromRepo,
  currentAssessmentProfile,
  hostAdvisoryVerdict,
  successorAssessmentProfile,
  type AdvisoryState,
} from "../scripts/lib/sp1-host-advisories";
import {
  MEASURE_SCRIPT_REL,
  PROVING_ARTIFACTS_OBSERVATION_REL,
  PROVING_AVAILABILITY_REL,
  provingArtifactsObservationErrors,
} from "../scripts/lib/sp1-proving-availability";
import {
  SUCCESSOR_GATES,
  deriveSuccessorStatus,
  latestSuccessor,
  serializeSuccessorStatus,
  successorAvailabilityErrors,
  successorAvailabilityFromRepo,
  successorDesignation,
  successorStatusErrors,
  type SuccessorStatus,
} from "../scripts/lib/sp1-successor";
import {
  SUCCESSORS_DIR,
  SUCCESSOR_ARTIFACTS_SCRIPT_REL,
  successorAdvisoryObservationRel,
  successorAdvisoryRecordRel,
  successorArtifactsObservationRel,
  successorAvailabilityRel,
  successorAvailabilityScope,
  successorExercisesDirRel,
  successorStatusRel,
} from "../scripts/lib/sp1-successor-scope";

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-c", "core.autocrlf=false", ...args], { cwd, stdio: ["ignore", "pipe", "pipe"] })
    .toString()
    .trim();
const json = (root: string, rel: string) => JSON.parse(readFileSync(join(root, rel), "utf8"));

describe("SP1 successor designation — its own evidence, gate by gate", function () {
  this.timeout(600_000);
  const d = latestSuccessor(".") as ProgramDesignation;
  let status: SuccessorStatus;

  before(function () {
    if (d === null) this.skip(); // the first designation is the latest: there is no successor to judge
    status = deriveSuccessorStatus(".", d.id);
  });

  it("the committed status is exactly what the successor's evidence derives, and no gate is invalid", function () {
    expect(successorStatusErrors(".", d.id)).to.deep.equal([]);
    expect(readFileSync(successorStatusRel(d.id), "utf8").replace(/\r\n/g, "\n")).to.equal(
      serializeSuccessorStatus(status),
    );
    expect(status.counts.INVALID).to.equal(0);
    expect(status.gates.map((g) => g.gate)).to.deep.equal([...SUCCESSOR_GATES]);
  });

  it("grants nothing: proving blocked, no proving path, nothing inherited, and the prove gate's anchor does not serve it", function () {
    expect(status.realProving).to.equal("BLOCKED");
    expect(status.provingPath).to.equal("NOT_ESTABLISHED");
    expect(status.inheritedFromPredecessor).to.equal("NOTHING");
    expect(status.productionAnchor.servesThisDesignation).to.equal(false);
    expect(status.productionAnchor.refusal).to.equal(PROVE_GATE_REFUSAL);
    assert.throws(() => productionAnchor("."), /do not name one circuit and verifying key/);
    expect(status.designation.id).to.equal(d.id);
    expect(status.designation.programVKey).to.equal(d.programVKey);
    expect(status.designation.predecessor).to.equal(d.predecessor?.id);
    expect(status.ownerDecisions.length).to.be.greaterThan(0);
  });

  it("every gate has evidence of its own or says what blocks it; none is silent", function () {
    for (const g of status.gates) {
      if (g.state === "EVIDENCE") {
        expect(g.evidence.length, g.gate).to.be.greaterThan(0);
        expect(g.established.length, g.gate).to.be.greaterThan(0);
      } else {
        expect(g.state, g.gate).to.equal("BLOCKED");
        expect(g.evidence, g.gate).to.deep.equal([]);
        expect(g.blockers.length, g.gate).to.be.greaterThan(0);
        expect(g.needs.length, g.gate).to.be.greaterThan(0);
      }
    }
    const state = Object.fromEntries(status.gates.map((g) => [g.gate, g.state]));
    expect(state).to.deep.equal({
      CANONICAL_BUILD_AND_PROGRAM_IDENTITY: "EVIDENCE",
      ADVISORY_ASSESSMENT: "EVIDENCE",
      PROVING_AVAILABILITY: "EVIDENCE",
      ARCHIVE_ACCEPTANCE: "BLOCKED",
      CIRCUIT_TOOLING: "EVIDENCE",
      PROOF_EXERCISE: "BLOCKED",
      PA3D_PREREQUISITES: "BLOCKED",
      RECEIPT: "BLOCKED",
    });
    // Whatever needs a real proof is blocked, and says so.
    for (const gate of ["PROOF_EXERCISE", "PA3D_PREREQUISITES", "RECEIPT"]) {
      expect(status.gates.find((g) => g.gate === gate)?.needs, gate).to.include("REAL_PROVING");
    }
  });

  it("no evidence it cites is the predecessor's: every path is this designation's own, with the digest of its bytes", function () {
    const own = [
      `${SUCCESSORS_DIR}/${d.id}/`,
      `${acceptanceDirRel(d.id)}/`,
      `${CANONICAL_SUCCESSORS_DIR}/${d.id}/`,
      `evidence/zk/sp1/designations/${d.id}.json`,
      `evidence/zk/sp1/designation-evidence/${d.id}.json`,
    ];
    const cited = status.gates.flatMap((g) => g.evidence);
    expect(cited.length).to.be.greaterThan(4);
    for (const e of cited) {
      expect(
        own.some((p) => e.path.startsWith(p)),
        e.path,
      ).to.equal(true);
      expect(e.sha256, e.path).to.match(/^[0-9a-f]{64}$/);
    }
    for (const legacy of [PROVING_AVAILABILITY_REL, PROVING_ARTIFACTS_OBSERVATION_REL, D1_ASSESSMENT.recordRel]) {
      expect(cited.map((e) => e.path)).to.not.include(legacy);
    }
  });

  it("the hosted comparison holds a rebuild to the successor: the predecessor's committed rebuild is refused as another subject", function () {
    // What .github/workflows/sp1-canonical-build.yml runs on every push. The first designation's host revision was
    // rebuilt on two runners and its records are committed; compared here, they are not this designation's program.
    const h1 = "evidence/zk/sp1-impl/observations/host-revisions/mldsa65-withdrawal-d1-h1";
    const hosts = ["github-ubuntu-22.04", "github-ubuntu-24.04"];
    const args = hosts.flatMap((h) => ["--build", `${h}=${join(h1, "builds", h)}`]);
    for (const h of hosts) {
      args.push("--recompute", join(h1, "vkey-recompute", `canonical-build-${h.replace("github-", "")}.txt`));
    }
    const r = spawnSync(
      process.execPath,
      ["--import", "tsx", "scripts/check-sp1-held-subject-build.ts", ...args, "--min-hosts", "2"],
      { encoding: "utf8" },
    );
    const text = `${r.stdout}\n${r.stderr}`;
    expect(r.status, text).to.equal(1);
    expect(text).to.match(
      new RegExp(`CANONICAL_BUILD_STATUS=(PROCEDURE_DRIFT|PROGRAM_IDENTITY_DRIFT) \\(.*; designation ${d.id}\\)`),
    );
    expect(text).to.not.include("CANONICAL_BUILD_STATUS=REPRODUCED");
  });

  describe("the advisory assessment", function () {
    let state: AdvisoryState;
    before(function () {
      state = advisoryStateFromRepo(".");
    });

    it("is the successor's own profile: its own record, observation and availability record, no deferral, no premise", function () {
      const p = currentAssessmentProfile(".");
      expect(p).to.deep.equal(successorAssessmentProfile(d));
      expect(p.kind).to.equal("SUCCESSOR_DESIGNATION");
      expect(p.recordRel).to.equal(successorAdvisoryRecordRel(d.id));
      expect(p.observationRel).to.equal(successorAdvisoryObservationRel(d.id));
      expect(p.provingAvailabilityRel).to.equal(successorAvailabilityRel(d.id));
      expect(p.hostRevision).to.equal(null);
      expect(p.premiseMustFix).to.equal(null);
      expect(p.ownerDecision).to.include({ riskAcceptance: "NONE", inherited: "NOTHING", realProving: "BLOCKED" });
      expect(p.ownerDecision).to.not.have.property("premise");
      expect(p.hostDisposition).to.not.equal(D1_ASSESSMENT.hostDisposition);
      assert.throws(() => successorAssessmentProfile(readDesignations(".")[0]), /is the first designation/);
    });

    it("validates, never as safe: the crypto-bigint finding stays reachable, unaccepted and a blocker of real proving", function () {
      const v = hostAdvisoryVerdict(state);
      expect(v.issues, JSON.stringify(v.issues)).to.deep.equal([]);
      expect(v.assessment).to.equal("ASSESSMENT_VALID");
      expect(v.dependencyStatus).to.equal("NOT_DEPENDENCY_SAFE");
      const r = v.derived!;
      expect(r.buckets.MUST_FIX_BEFORE_REAL_PROVING).to.deep.equal(["RUSTSEC-2026-0387 crypto-bigint@0.5.5"]);
      const finding = r.findings.find((f) => f.id === "RUSTSEC-2026-0387")!;
      expect(finding.reachability).to.equal("REACHABLE");
      expect(finding.disposition).to.equal("OPEN_IN_SUCCESSOR_NOT_ACCEPTED");
      expect(finding.fix.lockfileOnly).to.equal(false);
      const gate = status.gates.find((g) => g.gate === "ADVISORY_ASSESSMENT")!;
      expect(gate.blockers.join("\n")).to.match(
        /RUSTSEC-2026-0387 crypto-bigint@0\.5\.5 is MUST_FIX_BEFORE_REAL_PROVING: it is locked, reachable and not accepted/,
      );
      // What the rebuild fixed is gone from the guest and the relation tests; what remains there is recorded.
      for (const c of r.companionLockfiles) expect(c.vulnerabilities, c.path).to.equal(0);
      expect(r.subject.designation.id).to.equal(d.id);
      expect(r.subject.boundEvidence.map((b) => b.path)).to.not.include(PROVING_AVAILABILITY_REL);
      expect(r.build.circuit.provingAvailability).to.equal("OWNER_DOWNLOAD_REQUIRED");
      expect(r.build.circuit.walletWallProofExercises).to.equal(0);
    });

    const rewrites: [string, (r: Record<string, any>) => void, string][] = [
      ["a risk acceptance", (r) => (r.ownerDecision.riskAcceptance = "ACCEPTED"), "RECORD_DECISION_REWRITTEN"],
      ["proving unblocked", (r) => (r.ownerDecision.realProving = "AUTHORIZED"), "RECORD_DECISION_REWRITTEN"],
      [
        "an inherited deferral",
        (r) => (r.ownerDecision.inherited = "DEFER_TO_NEXT_PROGRAM_REBUILD"),
        "RECORD_DECISION_REWRITTEN",
      ],
      ["a fixed remediation status", (r) => (r.remediation.status = "FIXED"), "RECORD_DECISION_REWRITTEN"],
      [
        "the predecessor's disposition on a finding",
        (r) => (r.findings[0].disposition = D1_ASSESSMENT.hostDisposition),
        "RECORD_DECISION_REWRITTEN",
      ],
      [
        "the must-fix finding moved out of its bucket",
        (r) => {
          r.buckets.NOT_REACHABLE_OR_UPSTREAM_ONLY.push(...r.buckets.MUST_FIX_BEFORE_REAL_PROVING);
          r.buckets.MUST_FIX_BEFORE_REAL_PROVING = [];
        },
        "RECORD_BUCKET_NOT_DERIVED",
      ],
      [
        "the must-fix finding declared unreachable",
        (r) =>
          (r.findings.find((f: { id: string }) => f.id === "RUSTSEC-2026-0387").reachability = "PRECONDITION_ABSENT"),
        "RECORD_REACHABILITY_UNSUPPORTED",
      ],
      ["a finding deleted", (r) => r.findings.pop(), "RECORD_FINDING_OMITTED"],
      [
        "a safe dependency status",
        (r) => (r.assessment.dependencyStatus = "DEPENDENCY_SAFE"),
        "RECORD_DEPENDENCY_STATUS_NOT_DERIVED",
      ],
      [
        "another designation bound",
        (r) => (r.subject.designation.programVKey = `0x${"00".repeat(32)}`),
        "RECORD_DESIGNATION_MISMATCH",
      ],
    ];
    for (const [label, change, code] of rewrites) {
      it(`refuses a record that states ${label}`, function () {
        const s = structuredClone(state);
        const r = JSON.parse(s.recordText as string) as Record<string, any>;
        change(r);
        s.recordText = `${JSON.stringify(r, null, 2)}\n`;
        const v = hostAdvisoryVerdict(s);
        expect(v.assessment).to.not.equal("ASSESSMENT_VALID");
        expect(v.issues.map((i) => i.code)).to.include(code);
      });
    }

    it("a successor nobody reviewed has no claims, so its findings are unassessed and its record cannot be valid", function () {
      const s = structuredClone(state);
      s.profile = { ...s.profile, claims: [] };
      const v = hostAdvisoryVerdict(s);
      expect(v.assessment).to.equal("RECORD_INVALID");
      expect(v.issues.map((i) => i.code)).to.include("CLAIM_UNASSESSED");
    });

    it("the predecessor's assessment is not the successor's: judged under the first designation's profile it is superseded", function () {
      const s = structuredClone(state);
      s.profile = structuredClone(D1_ASSESSMENT);
      const v = hostAdvisoryVerdict(s);
      expect(v.assessment).to.not.equal("ASSESSMENT_VALID");
      expect(v.issues.map((i) => i.code)).to.include("SUBJECT_DESIGNATION_SUPERSEDED");
    });
  });

  describe("proving availability", function () {
    it("is derived from the successor's own measurement, for the successor alone, and is not availability", function () {
      expect(successorAvailabilityErrors(".", d.id)).to.deep.equal([]);
      const scope = successorAvailabilityScope(d.id);
      const record = successorAvailabilityFromRepo(".", d.id);
      expect(record.status).to.equal("OWNER_DOWNLOAD_REQUIRED");
      expect(record.designations).to.deep.equal([d.id]);
      expect(record.observation.path).to.equal(scope.observationRel);
      expect(record.archives).to.deep.equal({ dir: acceptanceDirRel(d.id), records: 0 });
      expect(record.exercises).to.deep.equal({ dir: successorExercisesDirRel(d.id), records: 0 });
      expect(record.selfHostedPath.exercised).to.equal(false);
      const obs = json(".", scope.observationRel);
      expect(obs.tool.script).to.equal(SUCCESSOR_ARTIFACTS_SCRIPT_REL);
      expect(obs.local.groth16DirPresent).to.equal(false);
    });

    it("the first designation's observation is refused as the successor's, and the successor's as the first designation's", function () {
      const first = json(".", PROVING_ARTIFACTS_OBSERVATION_REL);
      expect(provingArtifactsObservationErrors(first, [d], ".", SUCCESSOR_ARTIFACTS_SCRIPT_REL).join("\n")).to.match(
        /was not made by scripts\/measure-sp1-successor-proving-artifacts\.ts as committed/,
      );
      const own = json(".", successorArtifactsObservationRel(d.id));
      expect(provingArtifactsObservationErrors(own, [d], ".", MEASURE_SCRIPT_REL).join("\n")).to.match(
        /was not made by scripts\/measure-sp1-proving-artifacts\.ts as committed/,
      );
    });
  });

  describe("on a private checkout, each rewrite is refused on its own", function () {
    let copy: string;
    before(function () {
      copy = mkdtempSync(join(tmpdir(), "vault-sp1-successor-"));
      git(".", "clone", "--quiet", "--shared", "--no-checkout", ".", copy);
      git(copy, "checkout", "--quiet", "--detach", git(".", "rev-parse", "HEAD"));
    });
    after(function () {
      rmSync(copy, { recursive: true, force: true });
    });
    const restore = () => {
      git(copy, "reset", "--quiet", "--hard", "HEAD");
      git(copy, "clean", "--quiet", "-fd", "--", "evidence");
    };
    const edit = (rel: string, change: (doc: Record<string, any>) => void) => {
      const doc = json(copy, rel);
      change(doc);
      writeFileSync(join(copy, rel), `${JSON.stringify(doc, null, 2)}\n`);
    };

    it("the private checkout validates as committed (the control for the edits below)", function () {
      expect(successorStatusErrors(copy, d.id)).to.deep.equal([]);
    });

    const cases: [string, (id: string) => void, RegExp][] = [
      [
        "a status that says proving is authorized",
        (id) => edit(successorStatusRel(id), (s) => (s.realProving = "AUTHORIZED")),
        /status\.json is not what .* evidence derives/,
      ],
      [
        "a status with a blocked gate marked as evidence",
        (id) =>
          edit(
            successorStatusRel(id),
            (s) => (s.gates.find((g: any) => g.gate === "PROOF_EXERCISE").state = "EVIDENCE"),
          ),
        /status\.json is not what .* evidence derives/,
      ],
      [
        "a status with a blocker removed",
        (id) =>
          edit(successorStatusRel(id), (s) =>
            s.gates.find((g: any) => g.gate === "ADVISORY_ASSESSMENT").blockers.shift(),
          ),
        /status\.json is not what .* evidence derives/,
      ],
      [
        "an availability record that claims an exercised path",
        (id) => edit(successorAvailabilityRel(id), (r) => (r.status = "SELF_HOSTED_PATH_EXERCISED")),
        /PROVING_AVAILABILITY: .*proving-availability\.json is not what .* evidence derives/,
      ],
      [
        "the first designation's observation put in the successor's place",
        (id) =>
          writeFileSync(
            join(copy, successorArtifactsObservationRel(id)),
            readFileSync(join(copy, PROVING_ARTIFACTS_OBSERVATION_REL)),
          ),
        /PROVING_AVAILABILITY: the observation was not made by scripts\/measure-sp1-successor-proving-artifacts\.ts/,
      ],
      [
        "an observation that says a local copy of the circuit exists",
        (id) =>
          edit(successorArtifactsObservationRel(id), (o) => {
            o.local.circuitsRootPresent = true;
            o.local.groth16DirPresent = true;
          }),
        /proving-availability\.json is not what .* evidence derives/,
      ],
      [
        "a proof-exercise record dropped into the successor's directory",
        (id) => {
          mkdirSync(join(copy, successorExercisesDirRel(id)), { recursive: true });
          writeFileSync(join(copy, successorExercisesDirRel(id), "exercise.json"), "{}\n");
        },
        /no lane derives a proof-exercise record for a successor designation yet, so none counts/,
      ],
      [
        "an advisory record that records a risk acceptance",
        (id) => edit(successorAdvisoryRecordRel(id), (r) => (r.ownerDecision.riskAcceptance = "ACCEPTED")),
        /ADVISORY_ASSESSMENT: \[RECORD_DECISION_REWRITTEN\]/,
      ],
      [
        "an archive acceptance record without its observations",
        (id) => {
          mkdirSync(join(copy, acceptanceDirRel(id)), { recursive: true });
          writeFileSync(join(copy, acceptanceDirRel(id), "archive-record.json"), "{}\n");
        },
        /ARCHIVE_ACCEPTANCE: /,
      ],
    ];
    for (const [label, change, refusal] of cases) {
      it(`refuses ${label}`, function () {
        try {
          change(d.id);
          expect(successorStatusErrors(copy, d.id).join("\n")).to.match(refusal);
        } finally {
          restore();
        }
      });
    }

    it("the first designation has no successor status: it is judged at its own paths", function () {
      assert.throws(() => successorDesignation(copy, "mldsa65-withdrawal-d1"), /is the first designation/);
      assert.throws(() => successorDesignation(copy, "mldsa65-withdrawal-d9"), /is not a committed designation/);
    });
  });
});
