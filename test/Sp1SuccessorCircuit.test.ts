/**
 * A successor designation's circuit tooling and installer (SECURITY-12; scripts/lib/sp1-successor-circuit.ts).
 *
 * The successor's tooling contract is derived from its own evidence only, and its installer path takes its own
 * accepted acceptance record only. Every rule is shown with its positive control: the committed contract re-derives,
 * then each rewrite of what it binds is refused on its own. The archive-only prove gate is not extended.
 */
import { assert, expect } from "chai";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { acceptanceRecordRel } from "../scripts/lib/sp1-archive-acceptance";
import { UPSTREAM_OBSERVATION_REL, productionAnchor } from "../scripts/lib/sp1-circuit-tooling";
import { readDesignations, type ProgramDesignation } from "../scripts/lib/sp1-designation";
import { deriveSuccessorStatus, latestSuccessor } from "../scripts/lib/sp1-successor";
import {
  PROVE_GATE_REFUSAL,
  SUCCESSOR_TOOLING_SCHEMA,
  SUCCESSOR_UPSTREAM_SCRIPT_REL,
  successorAnchor,
  successorToolingBindingErrors,
  successorToolingErrors,
  successorToolingRel,
  successorUpstreamObservationRel,
} from "../scripts/lib/sp1-successor-circuit";
import { successorAvailabilityRel } from "../scripts/lib/sp1-successor-scope";

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-c", "core.autocrlf=false", ...args], { cwd, stdio: ["ignore", "pipe", "pipe"] })
    .toString()
    .trim();
const tsx = (args: string[], cwd = ".") =>
  spawnSync(process.execPath, ["--import", "tsx", ...args], { cwd, encoding: "utf8", timeout: 120_000 });

describe("SP1 successor circuit tooling and installer", function () {
  this.timeout(300_000);
  const d = latestSuccessor(".") as ProgramDesignation;
  const first = readDesignations(".").find((x) => x.predecessor === null) as ProgramDesignation;

  before(function () {
    if (d === null) this.skip(); // the first designation is the latest: its own contract is judged in place
  });

  describe("the committed contract", function () {
    it("is exactly what the successor's own evidence derives, self-test included", async function () {
      expect(await successorToolingErrors(".", d.id)).to.deep.equal([]);
      expect(successorToolingBindingErrors(".", d.id)).to.deep.equal([]);
    });

    it("binds the successor's anchor, its own availability record and its own upstream observation", function () {
      const c = JSON.parse(readFileSync(successorToolingRel(d.id), "utf8"));
      expect(c.schema).to.equal(SUCCESSOR_TOOLING_SCHEMA);
      expect(c.designation).to.include({ id: d.id, programVKey: d.programVKey, predecessor: first.id });
      expect(c.anchor).to.deep.equal(successorAnchor(".", d.id));
      expect(c.anchor.designation).to.equal(d.id);
      expect(c.anchor.programVKey).to.not.equal(first.programVKey);
      expect(c.availability.path).to.equal(successorAvailabilityRel(d.id));
      expect(c.upstream.observation.path).to.equal(successorUpstreamObservationRel(d.id));
      expect(c.upstream.tool.script).to.equal(SUCCESSOR_UPSTREAM_SCRIPT_REL);
      expect(c.upstream.gateCoversEveryVariable).to.equal(true);
      expect(c.selfTest.anchorRefusesFixtures).to.include.members(["SUBJECT_MISMATCH", "VK_MISMATCH"]);
      expect(c.selfTest.hostile.length).to.be.greaterThan(0);
    });

    it("is TOOLING_READY_NO_ARTIFACT: no archive of its own is accepted, so the installer has nothing to install", function () {
      const c = JSON.parse(readFileSync(successorToolingRel(d.id), "utf8"));
      expect(c.state).to.equal("TOOLING_READY_NO_ARTIFACT");
      expect(c.acquisition).to.include({ state: "NO_RECORD", record: null });
      expect(c.installer).to.include({ authoritativeRecord: acceptanceRecordRel(d.id), available: false });
      expect(c.exercise).to.deep.equal({ state: "NO_EXERCISE_LANE", records: 0 });
    });

    it("does not widen the prove gate: it still reads the production anchor, which refuses the successor", function () {
      const c = JSON.parse(readFileSync(successorToolingRel(d.id), "utf8"));
      expect(c.proveGate.servesThisDesignation).to.equal(false);
      assert.throws(() => productionAnchor("."), /do not name one circuit and verifying key/);
      expect(c.proveGate.refusal).to.equal(PROVE_GATE_REFUSAL);
      expect(c.proveGate.why).to.match(/MUST_FIX_BEFORE_REAL_PROVING/);
    });

    it("the status gives the tooling gate the contract's evidence and its two blockers", function () {
      const g = deriveSuccessorStatus(".", d.id).gates.find((x) => x.gate === "CIRCUIT_TOOLING")!;
      expect(g.state).to.equal("EVIDENCE");
      expect(g.evidence.map((e) => e.path)).to.deep.equal([
        successorToolingRel(d.id),
        successorUpstreamObservationRel(d.id),
      ]);
      expect(g.blockers.join("\n")).to.match(
        /the installer refuses to install its circuit \(RECORD_NOT_AUTHORITATIVE\)/,
      );
      expect(g.blockers.join("\n")).to.match(
        /the archive-only prove gate reads the production anchor \(the first designation's\), which does not serve this designation; extending it to a successor is an owner-reviewed gate change/,
      );
    });
  });

  describe("on a private checkout, each rewrite of what the contract binds is refused on its own", function () {
    let copy: string;
    before(function () {
      copy = mkdtempSync(join(tmpdir(), "vault-sp1-successor-circuit-"));
      git(".", "clone", "--quiet", "--shared", "--no-checkout", ".", copy);
      git(copy, "checkout", "--quiet", "--detach", git(".", "rev-parse", "HEAD"));
    });
    after(function () {
      if (copy) rmSync(copy, { recursive: true, force: true });
    });
    const restore = () => git(copy, "checkout", "--quiet", "--", "evidence");
    const editJson = (rel: string, change: (x: Record<string, any>) => void) => {
      const x = JSON.parse(readFileSync(join(copy, rel), "utf8"));
      change(x);
      writeFileSync(join(copy, rel), `${JSON.stringify(x, null, 2)}\n`);
    };

    it("the private checkout binds as committed (the control)", function () {
      expect(successorToolingBindingErrors(copy, d.id)).to.deep.equal([]);
    });

    const cases: [string, () => void, RegExp][] = [
      [
        "the first designation's upstream observation in the successor's place",
        () =>
          writeFileSync(
            join(copy, successorUpstreamObservationRel(d.id)),
            readFileSync(join(copy, UPSTREAM_OBSERVATION_REL)),
          ),
        /was not made by scripts\/measure-sp1-successor-circuit-upstream\.ts as committed/,
      ],
      [
        "a contract that claims an archived state",
        () => editJson(successorToolingRel(d.id), (c) => (c.state = "ARCHIVED_VERIFIED_UNEXERCISED")),
        /circuit-tooling\.json: state is not what today's evidence derives/,
      ],
      [
        "a contract with the first designation's program key",
        () => editJson(successorToolingRel(d.id), (c) => (c.anchor.programVKey = first.programVKey)),
        /circuit-tooling\.json: anchor is not what today's evidence derives/,
      ],
      [
        "a contract that says the prove gate serves the successor",
        () => editJson(successorToolingRel(d.id), (c) => (c.proveGate.servesThisDesignation = true)),
        /circuit-tooling\.json: proveGate is not what today's evidence derives/,
      ],
      [
        "a contract whose upstream summary was edited",
        () => editJson(successorToolingRel(d.id), (c) => (c.upstream.crates = 999)),
        /circuit-tooling\.json: upstream is not what today's evidence derives/,
      ],
      [
        "a contract whose self-test lost its hostile cases",
        () => editJson(successorToolingRel(d.id), (c) => (c.selfTest.hostile = [])),
        /the self-test's hostile cases are missing/,
      ],
      [
        "a contract whose installer refuses nothing",
        () => editJson(successorToolingRel(d.id), (c) => (c.installer.refuses = [])),
        /circuit-tooling\.json: installer is not what today's evidence derives/,
      ],
      [
        "an availability record that changed under the contract",
        () => editJson(successorAvailabilityRel(d.id), (pa) => (pa.basis = [...pa.basis, "changed"])),
        /binds another availability record|not as committed/,
      ],
    ];
    for (const [label, change, refusal] of cases) {
      it(`refuses ${label}`, function () {
        try {
          change();
          expect(successorToolingBindingErrors(copy, d.id).join("\n")).to.match(refusal);
        } finally {
          restore();
        }
        expect(successorToolingBindingErrors(copy, d.id)).to.deep.equal([]);
      });
    }
  });

  describe("the commands", function () {
    it("the installer installs a successor from its accepted acceptance record only, and has none to take", function () {
      const root = mkdtempSync(join(tmpdir(), "vault-sp1-successor-install-"));
      try {
        const install = (...args: string[]) =>
          tsx([
            "scripts/sp1-circuit-install.ts",
            "--archive",
            join(root, "absent.tar.gz"),
            "--destination-root",
            root,
            ...args,
          ]);
        const own = install("--designation", d.id, "--record", acceptanceRecordRel(d.id));
        expect(own.status, own.stdout).to.equal(1);
        expect(own.stderr).to.match(/RECORD_NOT_AUTHORITATIVE \(ABSENT\)/);
        const firstsRecord = install(
          "--designation",
          d.id,
          "--record",
          "evidence/zk/sp1-impl/proving-archives/v6.1.0-groth16.json",
        );
        expect(firstsRecord.status).to.equal(1);
        expect(firstsRecord.stderr).to.match(/RECORD_NOT_AUTHORITATIVE \(NOT_THE_ACCEPTANCE_RECORD\)/);
        const asFirst = install("--designation", first.id, "--record", acceptanceRecordRel(d.id));
        expect(asFirst.status).to.equal(1);
        expect(asFirst.stderr).to.match(/RECORD_INVALID \(FIRST_DESIGNATION\)/);
        // Without --designation it is the first designation's installer, which this checkout's anchor refuses.
        const plain = install("--record", "evidence/zk/sp1-impl/proving-archives/v6.1.0-groth16.json");
        expect(plain.status).to.equal(1);
        expect(plain.stderr).to.match(/do not name one circuit and verifying key/);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });

    it("the upstream measurement measures the latest successor only, and never the first designation", function () {
      const r = tsx([SUCCESSOR_UPSTREAM_SCRIPT_REL, "--designation", first.id, "--cargo-home", tmpdir()]);
      expect(r.status).to.equal(1);
      expect(r.stderr).to.match(/is the first designation: it is measured by its own script/);
    });
  });
});
