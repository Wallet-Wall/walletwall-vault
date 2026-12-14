/**
 * GENERATION-2 POST-QUANTUM REQUIREMENT: SPECIFICATION GUARD.
 *
 * The owner's direction of 14 December 2026 makes post-quantum authorization a requirement for Generation-2
 * readiness (docs/GEN2_POST_QUANTUM_REQUIREMENT.md). This guard keeps that requirement stated in every place the
 * repository records requirements, keeps superseded text in place with its notice, and keeps every surface saying
 * that nothing meets it. It reads documents and data only: it proves nothing about any kernel, and a passing run
 * means the words are where they must be, never that the requirement is met.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { expect } from "chai";

const raw = (path: string): string => readFileSync(resolve(path), "utf8").split("\r\n").join("\n");
const flat = (path: string): string => raw(path).replace(/\s+/g, " ");

const REQUIREMENT = "docs/GEN2_POST_QUANTUM_REQUIREMENT.md";
const GATES = "docs/BASE_MAINNET_PRODUCTION_GATES.md";
const CUSTODY = "docs/BASE_MAINNET_CUSTODY_ADJUDICATION.md";
const ARCHITECTURE = "docs/Vault_vNext_Architecture.md";
const CRITERIA = "prototype/vnext-kernel/generation-2/ADMISSION_CRITERIA.json";
const ADMISSION = "prototype/vnext-kernel/GEN2_ADMISSION.md";
const SPIKE_README = "prototype/vnext-kernel/pq-verifier-spike/README.md";

/** The owner's direction, as recorded verbatim in the requirement document. */
const DIRECTION = [
  "Generation-2 readiness requires mandatory post-quantum authorization across every independently sufficient path capable of moving protected assets or changing effective authority.",
  "This requirement applies to both admission criteria and production gates.",
  "Adopt the six distinct maturity states:",
  "",
  "* Specified",
  "* Experimental",
  "* Implemented",
  "* Enforced",
  "* Assured",
  "* Production-ready",
  "",
  "The requirement does not establish that any existing implementation satisfies it.",
].join("\n");

const PQ_ROWS = [
  "G2-PQ-GENESIS",
  "G2-PQ-SCOPE",
  "G2-PQ-SOUND-CLASS",
  "G2-PQ-FAIL-CLOSED",
  "G2-PQ-NO-DOWNGRADE",
  "G2-PQ-MIGRATION-FLOOR",
  "G2-PQ-GUARDIAN",
  "G2-PQ-EMERGENCY",
  "G2-PQ-KEY",
  "G2-PQ-PROFILE",
  "G2-PQ-INDEPENDENCE",
];

const INVARIANTS = [
  "I-PQ-AUTHORIZATION-MANDATORY",
  "I-PQ-CHECK-IS-SIGNATURE-VERIFICATION",
  "I-PQ-FAIL-CLOSED",
  "I-PQ-NO-DOWNGRADE",
  "I-PQ-PROFILE-BOUND",
  "I-PQ-EMERGENCY-INDEPENDENT",
  "I-PQ-KEY-WELL-FORMED",
  "I-NO-INDISPENSABLE-OPERATOR",
];

/** A gate table row's cells, trimmed; fails if the gate has no row. */
function gateCells(doc: string, rowStart: string): string[] {
  const line = doc.split("\n").find((l) => l.startsWith(rowStart));
  expect(line, `a row starting ${rowStart}`).to.be.a("string");
  return line!
    .split("|")
    .slice(1, -1)
    .map((c) => c.trim());
}

describe("Generation-2 post-quantum requirement — specification guard", function () {
  describe("the requirement is on record, in the repository itself", function () {
    const doc = raw(REQUIREMENT);
    const text = flat(REQUIREMENT);

    it("records the owner's direction of 14 December 2026 verbatim, in a block no formatter rewrites", function () {
      expect(doc).to.include("```text\n" + DIRECTION + "\n```");
    });

    it("defines the six maturity states, and places Generation-2 post-quantum authorization at Specified only", function () {
      for (const state of ["Specified", "Experimental", "Implemented", "Enforced", "Assured", "Production-ready"])
        expect(doc, state).to.include(`| **${state}** |`);
      expect(text).to.include(
        "| Generation-2 post-quantum authorization (this requirement) | **Specified.** Nothing implements it |",
      );
      expect(text).to.include(
        "| Implemented, Enforced, Assured or Production-ready post-quantum authorization | none |",
      );
    });

    it("names what is never evidence of post-quantum verification", function () {
      expect(text).to.include("Keccak-256, SHA-256, SHA-512 or any other digest");
      expect(text).to.include("An attestation signed with a classical key");
      expect(text).to.include("a pairing-based SNARK");
      expect(text).to.include("A hash-preimage authorization");
    });

    it("classifies the existing candidate as transitional-classical, and authorises nothing by doing so", function () {
      expect(text).to.include("It is therefore classified **transitional-classical**.");
      expect(text).to.include("It does not qualify as Generation-2 ready.");
      expect(text).to.include("This classification authorises no real-value deployment.");
    });

    it("binds one profile per generation at NIST category 3 minimum, with agility only by migration", function () {
      expect(text).to.include("Each admitted generation binds exactly **one** security profile");
      expect(text).to.include("minimum target is **NIST security category 3**");
      expect(text).to.include("never by selecting an algorithm at run time");
      expect(text).to.include("The security category of an algorithm is not the achieved security of the vault.");
    });

    it("sets the emergency direction's conditions, selects no mechanism, and keeps the generation blocked without one", function () {
      expect(text).to.include("independently verifiable post-quantum signature");
      expect(text).to.include("No recovery algorithm or implementation is selected here.");
      expect(text).to.include("A hash-preimage exit is a research candidate, not an admitted exception.");
      expect(text).to.include("If no compliant recovery architecture is available, the generation stays blocked");
    });

    it("claims no certification, validation, audit or readiness, and keeps the NSA verification note", function () {
      expect(text).to.include("no CNSA 2.0 compliance is claimed");
      expect(text).to.include(
        "| Formal certification | FIPS 140 / CMVP validation, CNSA 2.0 compliance or similar | no |",
      );
      expect(text).to.include("*Verification note:*");
    });

    it("rests on no record outside the repository", function () {
      expect(doc).to.not.match(/C:\/dev\/|GEN2-PQ-FEASIBILITY|OD-G2PQ/);
    });
  });

  describe("the production gates", function () {
    const doc = raw(GATES);

    it("PG-16 exists and reads OPEN, with its evidence and sign-off", function () {
      const cells = gateCells(doc, "| **PG-16** |");
      expect(cells[cells.length - 1]).to.equal("OPEN");
      expect(cells[2]).to.include("the admission rows `G2-PQ-*` pass by execution on the production artifact");
      expect(cells[2]).to.include(
        "A hash commitment, a classical attestation or a pairing-based proof is never evidence here.",
      );
      expect(cells[4]).to.equal("independent cryptographic reviewer + independent reviewer + owner");
    });

    it("PG-01, PG-04 and PG-05 now require the post-quantum generation, and say which text they superseded", function () {
      const pg01 = gateCells(doc, "| **PG-01** |")[2]!;
      const pg04 = gateCells(doc, "| **PG-04** |")[2]!;
      const pg05 = gateCells(doc, "| **PG-05** |")[2]!;
      expect(pg01).to.include(
        "post-quantum authorization in force from genesis on every independently sufficient path",
      );
      expect(pg01).to.include("_Amended 14 December 2026: the earlier `requirePq = false` floor is superseded._");
      expect(pg04).to.include("refuses any genesis without the post-quantum leg");
      expect(pg04).to.include("_Amended 14 December 2026:");
      expect(pg05).to.include("what its post-quantum authorization verifies, on which paths");
      expect(pg05).to.include('no "quantum-proof" or equivalent claim');
      expect(pg05).to.include("`test/Gen2PostQuantumRequirement.test.ts`");
      expect(pg05).to.not.include("describe the production generation truthfully: ECDSA-only floor");
    });

    it("PG-13 keeps the quantum-proof ban and adds the post-quantum disclosures", function () {
      const pg13 = gateCells(doc, "| **PG-13** |")[2]!;
      expect(pg13).to.include('**no "quantum-proof" or equivalent claim**');
      expect(pg13).to.include("the post-quantum authorization's scope, maturity state and declared exceptions");
    });

    it("ST-11 stops anyone counting a hash commitment, an attestation or a classical proof as post-quantum verification", function () {
      const st11 = gateCells(doc, "| ST-11 |");
      expect(st11[1]).to.include(
        "counts a hash commitment (of any digest), a classical-key attestation or a classically sound proof as post-quantum verification",
      );
      expect(st11[2]).to.equal("owner");
    });

    it("every hard and supporting gate still reads OPEN: the specification passes no gate", function () {
      const rows = doc.split("\n").filter((l) => /^\| \*\*PG-\d+\*\* \|/.test(l) || /^\| SG-\d+ +\|/.test(l));
      expect(rows.length, "16 hard gates and 13 supporting gates").to.equal(29);
      for (const row of rows) {
        const cells = row
          .split("|")
          .slice(1, -1)
          .map((c) => c.trim());
        expect(cells[cells.length - 1], cells[0]).to.equal("OPEN");
      }
    });
  });

  describe("the admission criteria and record", function () {
    const criteria = JSON.parse(raw(CRITERIA)) as {
      criteria: { id: string; measuredVariantA: string; statement: string; addedAfterRegistration?: string }[];
    };

    it("end with the eleven post-quantum rows, appended and marked, none measured as passing", function () {
      const ids = criteria.criteria.map((c) => c.id);
      expect(ids.slice(-PQ_ROWS.length)).to.deep.equal(PQ_ROWS);
      for (const c of criteria.criteria.slice(-PQ_ROWS.length)) {
        expect(c.addedAfterRegistration, c.id).to.include("Owner direction of 14 December 2026");
        expect(c.measuredVariantA, c.id).to.equal("FAIL");
      }
    });

    it("narrow K-14 by an appended row, leaving K-14 as registered", function () {
      const k14 = criteria.criteria.find((c) => c.id === "K-14")!;
      expect(k14.statement).to.equal(
        "Only a root-created verifier can become active, at all three edges; the escape from a dead or hostile verifier is guardian recovery and does not need that verifier.",
      );
      const emergency = criteria.criteria.find((c) => c.id === "G2-PQ-EMERGENCY")!;
      expect(emergency.statement).to.include("Narrows K-14, whose registered statement is unchanged");
      expect(emergency.statement).to.include("a hash-preimage authorization is not an admitted exception");
    });

    it("the admission record reads GEN2_NOT_ADMITTED, with every post-quantum row an implementation failure that names no decision", function () {
      const doc = raw(ADMISSION);
      expect(/## Verdict\s+```text\s+GEN2_NOT_ADMITTED\s+```/.test(doc)).to.equal(true);
      expect(doc).to.include("**These bytes are transitional-classical.**");
      for (const id of PQ_ROWS)
        expect(doc, id).to.match(
          new RegExp(
            `\\| ${id} \\(appended 14 Dec 2026\\) \\|[^\\n]*\\| \\*\\*FAIL\\*\\*, an implementation failure \\|`,
          ),
        );
      expect(doc, "no post-quantum row is decision-blocked").to.not.include("blocked on OD-PQ-CANDIDATE");
    });

    it("keeps the owner's four states apart: the verdict, the development program, the requirement's maturity, production", function () {
      for (const path of [ADMISSION, REQUIREMENT]) {
        const doc = raw(path);
        expect(doc, path).to.include("admission verdict | `GEN2_NOT_ADMITTED`");
        expect(doc, path).to.include(
          "| The Generation-2 development program | BLOCKED, pending a compliant implementation, its verification and its assurance |",
        );
        expect(doc, path).to.include("| Production authorization | Not granted |");
      }
      expect(raw(REQUIREMENT)).to.include("| This requirement's maturity | Specified |");
      expect(raw(ADMISSION)).to.include("| The architectural requirement's maturity | Specified (");
    });
  });

  describe("superseded text is kept in place, with its notice", function () {
    it("the custody adjudication keeps section 7.2 and section 10 item 2 as written, marked superseded", function () {
      const doc = raw(CUSTODY);
      expect(doc).to.include(
        "### 7.2 Floor for v1: `requirePq = false` (REQUIRED for the operational-independence goal)",
      );
      expect(doc).to.include("> **SUPERSEDED FOR GENERATION 2 (owner direction, 14 December 2026;");
      expect(doc).to.include("2. Ship v1 with `requirePq = false` (recommended: **yes**;");
      expect(doc).to.include("**Superseded for Generation 2 (owner direction, 14 December 2026):**");
      expect(flat(CUSTODY)).to.include(
        "No mandatory authorization or emergency recovery path may depend on the availability",
      );
    });

    it("the architecture names the invariants and keeps the superseded default posture with its notice", function () {
      const doc = raw(ARCHITECTURE);
      for (const inv of INVARIANTS) expect(doc, inv).to.include(`| **${inv}** |`);
      expect(doc).to.include("**Hybrid authorization** is the default posture during transition.");
      expect(doc).to.include("> **Superseded for Generation 2 (owner direction, 14 December 2026).**");
    });

    it("the verifier spike rests on the repository's own requirement, not on a record outside it", function () {
      const doc = raw(SPIKE_README);
      expect(doc).to.include("docs/GEN2_POST_QUANTUM_REQUIREMENT.md");
      expect(doc).to.not.include("owner record `GEN2-PQ-FEASIBILITY-1`");
      expect(doc).to.not.include("OD-G2PQ-01..25");
    });
  });

  describe("every surface that states the requirement also says nothing meets it", function () {
    const surfaces: readonly (readonly [path: string, notMet: string])[] = [
      [REQUIREMENT, "Nothing implements it"],
      ["docs/THREAT_MODEL.md", "The requirement is stated, not met."],
      ["SECURITY.md", "not implemented |"],
      ["docs/ZK_PQ_Status_Matrix.md", "as a requirement and not a capability"],
      ["docs/Security_Assumptions.md", "Does not meet the Generation-2 post-quantum requirement"],
      ["README.md", "Nothing in this repository meets it yet."],
      [GATES, "It is a requirement, and nothing meets it today."],
      [ADMISSION, "**Every one FAILs on these bytes,**"],
    ];

    it("each points at the requirement and states, in its own words, that it is not met", function () {
      for (const [path, notMet] of surfaces) {
        const text = flat(path);
        // The requirement document is the thing pointed at; every other surface must point at it.
        if (path !== REQUIREMENT) expect(text, path).to.include("GEN2_POST_QUANTUM_REQUIREMENT.md");
        expect(text, path).to.include(notMet);
      }
    });

    it("none says Generation 2 is post-quantum secure, safe, resistant, verified, enforced or ready", function () {
      const overclaim =
        /Generation[- ]2[^.|]{0,60}\b(?:is|are)\s+(?:now\s+)?(?:post-quantum|quantum)[- ](?:secure|safe|resistant|ready|verified|enforced)\b/i;
      // Positive controls: the pattern fires on the sentences it exists to refuse, so a pass below means something.
      expect(overclaim.test("Generation 2 is now post-quantum secure.")).to.equal(true);
      expect(overclaim.test("The Generation-2 kernel is quantum-resistant.")).to.equal(true);
      for (const [path] of surfaces) expect(overclaim.test(flat(path)), path).to.equal(false);
    });
  });
});
