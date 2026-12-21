/**
 * Recognition and operational authorization, kept apart (SECURITY-12; scripts/lib/sp1-operational.ts).
 *
 * A committed designation is recognized: it validates, it replays, research tools and the registry's own rules read
 * it. Operational tooling (the wrapper deployment, the registration, the verifier-binding gate behind every deployment
 * and rotation) acts only on a designation authorized for operational use. The first designation is authorized; a
 * successor only by its own evidence. Each boundary below is shown with its positive control.
 */
import { assert, expect } from "chai";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { getAddress } from "ethers";

import { registryFromProfiles } from "./helpers/registryHelpers";
import {
  latestDesignation,
  readDesignations as recognizedDesignations,
  validateDesignationsInRepo,
  type ProgramDesignation,
} from "../scripts/lib/sp1-designation";
import {
  authorizedDesignations,
  firstDesignationAuthorization,
  judgedOperationalAuthorization,
  isAuthorized,
  operationalAuthorization,
  standingOf,
} from "../scripts/lib/sp1-operational";
import { readRegistry, validateRegistryInRepo } from "../scripts/lib/sp1-registry";
import { planWrapperDeployment, type PlanInput } from "../scripts/lib/zk-verifier-deployment";
import { judgeSuccessor } from "../scripts/lib/sp1-successor-judge";
import { successorStatusRel } from "../scripts/lib/sp1-successor-scope";
import { readWrapperBuilds } from "../scripts/lib/sp1-wrapper-build";
import {
  ZK_ALGORITHM_ID,
  bindingRefusals,
  readDesignations as acceptedByTheGate,
  readHaltScope,
  readUnauthorizedDesignations,
  type BindingRequest,
  type Designation,
  type VerifierProfile,
} from "../scripts/lib/verifier-binding";

const SEPOLIA = 11155111n;
const LOCAL = 31337n;
const HALT_PRINCIPAL = getAddress("0x2222222222222222222222222222222222222222");
const SIGNER = getAddress("0x1111111111111111111111111111111111111111");
const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", ["-c", "core.autocrlf=false", ...args], { cwd, stdio: ["ignore", "pipe", "pipe"] })
    .toString()
    .trim();

const set = recognizedDesignations(".");
const first = set.find((d) => d.predecessor === null) as ProgramDesignation;
const successors = set.filter((d) => d.predecessor !== null);

describe("SP1 operational authorization — recognition and authorization are separate", function () {
  this.timeout(300_000);

  it("every committed designation is recognized; the first is authorized; a successor only by its own evidence", function () {
    const a = operationalAuthorization(".");
    expect(a.recognized).to.deep.equal(set.map((d) => d.id));
    expect(standingOf(a, first.id)).to.include({ authorized: true });
    expect(standingOf(a, first.id).basis.join("\n")).to.match(/the first designation/);
    expect(authorizedDesignations(".", a).map((d) => d.id)).to.deep.equal([first.id]);
    // Recognition is untouched: the designations validate, the registry validates against all of them.
    expect(validateDesignationsInRepo(".")).to.deep.equal([]);
    expect(validateRegistryInRepo(".")).to.deep.equal([]);
    for (const d of successors) {
      const s = standingOf(a, d.id);
      expect(s.authorized, d.id).to.equal(false);
      expect(s.basis, d.id).to.deep.equal([]);
      expect(s.refusals.length, d.id).to.be.greaterThan(0);
    }
  });

  it("the latest successor's refusal names what blocks it: its blocked gates, the must-fix finding, blocked proving", function () {
    const d = latestDesignation(set) as ProgramDesignation;
    if (d.predecessor === null) this.skip();
    const why = standingOf(operationalAuthorization("."), d.id).refusals.join("\n");
    for (const gate of ["ARCHIVE_ACCEPTANCE", "PROOF_EXERCISE", "PA3D_PREREQUISITES", "RECEIPT"]) {
      expect(why).to.match(new RegExp(`^${gate}: BLOCKED`, "m"));
    }
    expect(why).to.include("RUSTSEC-2026-0387 crypto-bigint@0.5.5 is MUST_FIX_BEFORE_REAL_PROVING");
    expect(why).to.match(/^real proving is BLOCKED$/m);
    expect(why).to.match(/^the proving path is NOT_ESTABLISHED$/m);
  });

  it("a caller that judges no evidence authorizes nothing of an invalid set, the first designation included", function () {
    const forged = { ...structuredClone(first), id: "mldsa65-withdrawal-d2x", sequence: 2 };
    const a = firstDesignationAuthorization([first, forged]);
    for (const s of a.standings) {
      expect(s.authorized, s.designation).to.equal(false);
      expect(s.refusals[0]).to.match(/the designations are not a valid set/);
    }
  });

  it("the judged authorization of the checkout is the unjudged one: no successor claims authorization today", async function () {
    expect(await judgedOperationalAuthorization(".", judgeSuccessor)).to.deep.equal(operationalAuthorization("."));
  });

  it("an unknown designation has no standing, and a caller that judges no evidence never authorizes more", function () {
    const a = operationalAuthorization(".");
    expect(isAuthorized(a, "mldsa65-withdrawal-d9")).to.equal(false);
    expect(standingOf(a, "mldsa65-withdrawal-d9").refusals[0]).to.match(/no operational standing/);
    const assumed = firstDesignationAuthorization(set);
    for (const d of set) {
      if (isAuthorized(assumed, d.id)) expect(isAuthorized(a, d.id), d.id).to.equal(true);
    }
    for (const d of successors) expect(isAuthorized(assumed, d.id)).to.equal(false);
  });

  describe("on a private checkout, a successor's status cannot authorize it beyond its evidence", function () {
    let copy: string;
    before(function () {
      if (successors.length === 0) this.skip();
      copy = mkdtempSync(join(tmpdir(), "vault-sp1-operational-"));
      git(".", "clone", "--quiet", "--shared", "--no-checkout", ".", copy);
      git(copy, "checkout", "--quiet", "--detach", git(".", "rev-parse", "HEAD"));
    });
    after(function () {
      if (copy) rmSync(copy, { recursive: true, force: true });
    });
    const restore = () => git(copy, "checkout", "--quiet", "--", "evidence");
    const d = () => latestDesignation(set) as ProgramDesignation;
    const editStatus = (change: (s: Record<string, any>) => void) => {
      const p = join(copy, successorStatusRel(d().id));
      const s = JSON.parse(readFileSync(p, "utf8"));
      change(s);
      writeFileSync(p, `${JSON.stringify(s, null, 2)}\n`);
    };

    it("the private checkout refuses the successor as committed (the control)", function () {
      expect(isAuthorized(operationalAuthorization(copy), d().id)).to.equal(false);
      expect(isAuthorized(operationalAuthorization(copy), first.id)).to.equal(true);
    });

    it("refuses a status edited to claim every gate, authorized proving and an established path", async function () {
      try {
        editStatus((s) => {
          for (const g of s.gates) {
            g.state = "EVIDENCE";
            g.blockers = [];
          }
          s.realProving = "AUTHORIZED";
          s.provingPath = "ESTABLISHED";
        });
        // Judged against its evidence (as the operational scripts judge it): the evidence does not derive it.
        const judgedA = await judgedOperationalAuthorization(copy, judgeSuccessor);
        const judged = standingOf(judgedA, d().id);
        expect(judged.authorized).to.equal(false);
        expect(judged.refusals.join("\n")).to.match(
          /^the status does not stand: .*status\.json is not what .* evidence derives/m,
        );
        // Unjudged (a library default): a claim of authorization is refused, never trusted.
        const unjudged = standingOf(operationalAuthorization(copy), d().id);
        expect(unjudged.authorized).to.equal(false);
        expect(unjudged.refusals.join("\n")).to.match(
          /claims authorization and was not judged against its evidence here/,
        );
        expect(isAuthorized(judgedA, first.id)).to.equal(true);
      } finally {
        restore();
      }
    });

    it("refuses a missing status, a status of another designation, and an unreadable one", function () {
      const p = join(copy, successorStatusRel(d().id));
      const cases: [string, () => void, RegExp][] = [
        ["missing", () => rmSync(p), /status\.json is missing/],
        ["another designation's", () => editStatus((s) => (s.designation.id = first.id)), /is not .*'s status/],
        ["unreadable", () => writeFileSync(p, "{ not json"), /cannot be read/],
      ];
      for (const [label, change, refusal] of cases) {
        try {
          change();
          const st = standingOf(operationalAuthorization(copy), d().id);
          expect(st.authorized, label).to.equal(false);
          expect(st.refusals.join("\n"), label).to.match(refusal);
        } finally {
          restore();
        }
      }
    });

    it("refuses every designation of a set that does not validate, the first included", function () {
      try {
        const rel = `evidence/zk/sp1/designations/${d().id}.json`;
        const doc = JSON.parse(readFileSync(join(copy, rel), "utf8"));
        doc.sequence = 7;
        writeFileSync(join(copy, rel), `${JSON.stringify(doc, null, 2)}\n`);
        const a = operationalAuthorization(copy);
        for (const s of a.standings) expect(s.authorized, s.designation).to.equal(false);
        expect(a.standings[0].refusals.join("\n")).to.match(/not a valid set|cannot be read/);
      } finally {
        restore();
      }
    });
  });
});

describe("SP1 operational authorization — the verifier-binding gate never admits an unauthorized identity", function () {
  const builds = readWrapperBuilds(".");
  const build = builds[builds.length - 1];
  const wrapper = (n: number) => getAddress(`0x${String(n).repeat(40)}`);
  const asGateDesignation = (d: ProgramDesignation): Designation => ({
    source: d.id,
    sp1VerifierCodeKeccak: d.verifier.runtimeCodeKeccak,
    sp1VerifierCodeKeccakByChain: Object.fromEntries(d.verifier.measuredChains.map((c) => [c.chainId, c.codeKeccak])),
    programVKey: d.programVKey,
  });
  /** A genuine, ACTIVE, haltable wrapper of `d`'s identity, as the gate would measure it. */
  const profileOf = (d: ProgramDesignation, address: string): VerifierProfile => ({
    address,
    hasCode: true,
    genuineWrapper: true,
    wrapperBuild: build.id,
    pinnedSp1VerifierCodehash: build.pins.sp1VerifierCodehash,
    algorithmId: ZK_ALGORITHM_ID,
    sp1Verifier: d.verifier.address,
    sp1VerifierCodeKeccak: d.verifier.runtimeCodeKeccak,
    programVKey: d.programVKey,
    haltPrincipal: HALT_PRINCIPAL,
    halted: false,
    identity: d.identity,
  });
  const request = (target: VerifierProfile, over: Partial<BindingRequest> = {}): BindingRequest => {
    const chainId = over.chainId ?? SEPOLIA;
    return {
      consumer: "WalletWallVault",
      target,
      chainId,
      signer: SIGNER,
      allowMockSp1: false,
      current: null,
      currentIdentity: null,
      targetIdentityRecordedHalted: false,
      scope: readHaltScope("."),
      designations: acceptedByTheGate("."),
      unauthorized: readUnauthorizedDesignations("."),
      registered: [target],
      registry: registryFromProfiles(chainId, [target]),
      ...over,
    };
  };
  const refusalOf = (d: ProgramDesignation) =>
    new RegExp(`identity is designation ${d.id}'s, which is recognized but not authorized for operational use`);

  it("the gate accepts only authorized designations and knows every unauthorized one", function () {
    expect(acceptedByTheGate(".").map((d) => d.source)).to.deep.equal([first.id]);
    expect(readUnauthorizedDesignations(".").map((d) => d.source)).to.deep.equal(successors.map((d) => d.id));
    for (const u of readUnauthorizedDesignations(".")) expect(u.refusals.length, u.source).to.be.greaterThan(0);
  });

  it("binds a registered wrapper of the first designation (the positive control)", function () {
    expect(bindingRefusals(request(profileOf(first, wrapper(3))))).to.deep.equal([]);
  });

  it("refuses a registered wrapper of an unauthorized successor's identity, off and on a local chain", function () {
    if (successors.length === 0) this.skip();
    for (const d of successors) {
      const t = profileOf(d, wrapper(4));
      expect(bindingRefusals(request(t)).join("\n"), d.id).to.match(refusalOf(d));
      // The local test override admits mock and undesignated identities; never a refused designation's.
      const local = request(t, { chainId: LOCAL, allowMockSp1: true });
      expect(bindingRefusals(local).join("\n"), d.id).to.match(refusalOf(d));
      // ... while it still admits the first designation's (the control).
      expect(
        bindingRefusals(request(profileOf(first, wrapper(3)), { chainId: LOCAL, allowMockSp1: true })),
      ).to.deep.equal([]);
    }
  });

  it("refuses the successor even when a caller names it among the designations to accept", function () {
    if (successors.length === 0) this.skip();
    for (const d of successors) {
      const t = profileOf(d, wrapper(5));
      const named = request(t, { designations: [...acceptedByTheGate("."), asGateDesignation(d)] });
      expect(bindingRefusals(named).join("\n"), d.id).to.match(refusalOf(d));
    }
  });

  it("with an empty unauthorized list the successor's identity still matches no accepted designation", function () {
    if (successors.length === 0) this.skip();
    for (const d of successors) {
      const t = profileOf(d, wrapper(6));
      expect(bindingRefusals(request(t, { unauthorized: [] })).join("\n"), d.id).to.match(
        /matches no designation \(mldsa65-withdrawal-d1\): a recovery identity needs a successor designation/,
      );
    }
  });
});

describe("SP1 operational authorization — the local mock path deploys no refused designation", function () {
  const input = (env: Record<string, string>): PlanInput => ({
    chainId: LOCAL,
    env,
    deployer: SIGNER,
    localHaltPrincipal: HALT_PRINCIPAL,
    designations: set,
    authorization: operationalAuthorization("."),
    builds: readWrapperBuilds("."),
    currentBuildErrors: [],
    registry: readRegistry("."),
  });

  it("plans a mock with its own key, and with any key no designation holds (the positive control)", function () {
    expect(planWrapperDeployment(input({ ALLOW_MOCK_SP1: "true" })).mode).to.equal("LOCAL_TEST_MOCK");
    const other = `0x${"5a".repeat(32)}`;
    expect(planWrapperDeployment(input({ ALLOW_MOCK_SP1: "true", PROGRAM_VKEY: other })).programVKey).to.equal(other);
  });

  it("refuses a named designation, and the key of a designation operational use may not have", function () {
    assert.throws(
      () => planWrapperDeployment(input({ ALLOW_MOCK_SP1: "true", SP1_DESIGNATION_ID: first.id })),
      /SP1_DESIGNATION_ID names a designation, but the local mock path \(ALLOW_MOCK_SP1\) deploys none/,
    );
    for (const d of successors) {
      assert.throws(
        () => planWrapperDeployment(input({ ALLOW_MOCK_SP1: "true", PROGRAM_VKEY: d.programVKey })),
        new RegExp(`PROGRAM_VKEY is designation ${d.id} is recognized but not authorized for operational use`),
      );
      assert.throws(
        () =>
          planWrapperDeployment(
            input({ ALLOW_MOCK_SP1: "true", PROGRAM_VKEY: d.programVKey.toUpperCase().replace("0X", "0x") }),
          ),
        /recognized but not authorized for operational use/,
      );
    }
  });
});

describe("SP1 operational authorization — the operational tools read authorization, the validators recognition", function () {
  const source = (rel: string) => readFileSync(rel, "utf8");

  it("the deployment tool passes the repository's authorization to the planner, and prints it", function () {
    const s = source("scripts/deploy-zk-verifier.ts");
    expect(s).to.include(`const authorization = await judgedOperationalAuthorization(".", judgeSuccessor);`);
    expect(s).to.match(/planWrapperDeployment\(\{[\s\S]*?\n\s+authorization,\n/);
    expect(s).to.include("authorizationSummary(authorization)");
  });

  it("the registration tool admits only authorized designations' identities", function () {
    const s = source("scripts/register-sp1-wrapper.ts");
    // The registry is validated against every recognized designation; the new fact must be an authorized one's.
    expect(s).to.include("designations: readDesignations(),");
    expect(s).to.include(
      `authorizedDesignations: authorizedDesignations(".", await judgedOperationalAuthorization(".", judgeSuccessor)),`,
    );
  });

  it("the binding tools pass nothing of their own: the gate's default authorization is judged", function () {
    expect(source("scripts/lib/verifier-binding.ts")).to.include('await import("./sp1-successor-judge")');
    for (const rel of ["scripts/deploy.ts", "scripts/propose-verifier-update.ts"]) {
      const s = source(rel);
      expect(s, rel).to.match(/check(Deployment|Rotation)Binding\(/);
      expect(s, rel).to.not.match(/authorization\s*:/);
      expect(s, rel).to.not.match(/designations\s*:/);
      expect(s, rel).to.not.match(/unauthorized\s*:/);
    }
  });

  it("a planner input without an authorization does not typecheck; the planner reads no repository", function () {
    const s = source("scripts/lib/zk-verifier-deployment.ts");
    expect(s).to.match(/^\s+authorization: OperationalAuthorization;$/m);
    expect(s).to.not.match(/operationalAuthorization\(/);
  });
});
