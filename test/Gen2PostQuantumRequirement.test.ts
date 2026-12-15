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
  "G2-PQ-MESSAGE-BINDING",
  "G2-PQ-DEPLOYMENT-IDENTITY",
  "G2-PQ-CONSTRUCTION-PER-ROLE",
];

const INVARIANTS = [
  "I-PQ-AUTHORIZATION-MANDATORY",
  "I-PQ-MESSAGE-BINDING",
  "I-PQ-DEPLOYMENT-IDENTITY",
  "I-PQ-CONSTRUCTION-PER-ROLE",
  "I-PQ-CHECK-IS-SIGNATURE-VERIFICATION",
  "I-PQ-FAIL-CLOSED",
  "I-PQ-NO-DOWNGRADE",
  "I-PQ-PROFILE-BOUND",
  "I-PQ-EMERGENCY-INDEPENDENT",
  "I-PQ-KEY-WELL-FORMED",
  "I-NO-INDISPENSABLE-OPERATOR",
];

/**
 * The surfaces whose words are normative for this requirement, and the admission criteria's statements. The appended
 * row G2-PQ-SCOPE keeps its registered words ("over that act's digest") and is narrowed by G2-PQ-MESSAGE-BINDING, so
 * the digest detector skips that one row and nothing else.
 */
const NORMATIVE = [
  REQUIREMENT,
  ARCHITECTURE,
  GATES,
  "docs/THREAT_MODEL.md",
  "SECURITY.md",
  "docs/ZK_PQ_Status_Matrix.md",
  "docs/Security_Assumptions.md",
  "README.md",
  ADMISSION,
];

/** Rough sentences: split at sentence ends, blank lines and table bars, so that a table cell is its own unit. */
const units = (text: string): string[] =>
  text
    .split(/(?<=[.!?])\s+|\n\s*\n|\|/)
    .map((s) => s.replace(/\s+/g, " ").trim())
    .filter((s) => s.length > 0);

const NEGATION = /\b(?:not|never|no|none|nothing|cannot|insufficient|below|neither|nor)\b/i;

/**
 * Detectors for the defects the owner's decision of 14 December 2026 names. Each takes one unit and says whether it
 * asserts the defect. A negated unit ("MUST NOT", "never", "no") asserts nothing. Every detector has positive and
 * negative controls below, so a clean scan means the detector could have fired.
 */
const DETECT = {
  unconstrainedDigest: (s: string): boolean =>
    /\bsignature\b.{0,120}?\bover (?:that act's|the act's|an act's|its|the) digest\b/i.test(s) &&
    /post-quantum|ML-DSA|\bPQ\b/i.test(s) &&
    !/Corrected 14 December 2026|as first written|first required|first read/i.test(s),
  weakExternalHash: (s: string): boolean =>
    (/(?:\b(?:SHA-256|SHA3-256|Keccak-256|keccak256|SHA-224|SHAKE128)\b|\b(?:256|224|160|128)-bit (?:digest|hash)\b|\b32-byte (?:digest|hash)\b|\b128 bits of (?:classical )?(?:collision|second-preimage)).{0,120}?\b(?:suffic\w*|acceptable|is enough|meets?|satisf\w*|qualif\w*|may (?:serve|be used|bind|stand))\b/i.test(
      s,
    ) ||
      /\b(?:suffic\w*|acceptable|enough|satisf\w*)\b.{0,60}\b(?:SHA-256|Keccak-256|256-bit digest|32-byte digest)\b/i.test(
        s,
      )) &&
    !NEGATION.test(s),
  truncatedCommitment: (s: string): boolean =>
    /\btruncat\w*/i.test(s) &&
    /\b(?:may|can|is permitted|are permitted|allowed|acceptable)\b/i.test(s) &&
    !NEGATION.test(s),
  ambiguousModes: (s: string): boolean =>
    /pure ML-DSA|HashML-DSA|pure SLH-DSA|HashSLH-DSA|pre-hash|message representative|digest signing/i.test(s) &&
    /\b(?:interchangeab\w*|equivalent|the same (?:thing|construction|signature)|either (?:one|construction|mode) (?:may|can|will))\b/i.test(
      s,
    ) &&
    !NEGATION.test(s),
  sha512Establishes: (s: string): boolean =>
    /\bSHA-?512\b/i.test(s) &&
    /(?:post-quantum|quantum)[- ](?:authori[sz]ation|secur\w*|verification|safe|resistant|proof|ready)/i.test(s) &&
    /\b(?:establish\w*|provid\w*|is|are|gives?|ensur\w*|achiev\w*|makes?|guarantee\w*|counts? as)\b/i.test(s) &&
    !NEGATION.test(s),
  // RQ-1: a construction "per profile" rather than per signature scheme and authorization role.
  unscopedOneConstruction: (s: string): boolean =>
    /\bprofile (?:names|binds) exactly one\b/i.test(s) &&
    !/(?:each|per) signature scheme and authorization role/i.test(s) &&
    !/Interpreted 14 December 2026|as first written/i.test(s),
  // RQ-1: negotiation, substitution, cross-role reuse or fallback allowed for a signing construction.
  negotiationPermitted: (s: string): boolean =>
    /\b(?:construction|scheme|mode|signature|algorithm|profile|verifier)s?\b/i.test(s) &&
    /\b(?:negotiat\w*|fall(?:s|ing)? back|fallback|substitut\w*|cross-role|re-?us(?:e|ed|es|ing)\b|accept\w* a signature (?:made )?(?:under|for) another)/i.test(
      s,
    ) &&
    /\b(?:may|can|is permitted|are permitted|allowed|acceptable|supported|permits?)\b/i.test(s) &&
    !NEGATION.test(s),
  // RQ-2: the vault address treated as the deployment identity.
  vaultAddressSuffices: (s: string): boolean =>
    /\b(?:vault(?:'s)? (?:160-bit )?address\b|address\(this\)|160-bit (?:vault )?address\b).{0,100}\b(?:suffic\w*|is enough|identifies the deployment|is the deployment identity|stands for the deployment)\b/i.test(
      s,
    ) && !NEGATION.test(s),
  // RQ-2: an authorization that outlives a migration or an implementation change.
  obsoleteAuthorizationSurvives: (s: string): boolean =>
    (/\b(?:remain|stay|continue to be)s?\b[^.]{0,40}\bvalid\b.{0,80}\b(?:migration|implementation change|upgrade)\b/i.test(
      s,
    ) ||
      /\b(?:migration|implementation change)\b.{0,80}\b(?:remain|stay)s? valid\b/i.test(s) ||
      /\bsurviv\w*\b.{0,60}\b(?:migration|implementation change)\b/i.test(s)) &&
    !NEGATION.test(s),
  // RQ-3: SLH-DSA described in ML-DSA's terms.
  slhInMlDsaTerms: (s: string): boolean =>
    /SLH-DSA/.test(s) &&
    /HashML-DSA|FIPS 204 §5\.4|\bλ\b|external(?:ly computed)? message representative|ML-DSA\.Sign/.test(s) &&
    !/FIPS 205/.test(s) &&
    !NEGATION.test(s),
  // RQ-3: SLH-DSA's internal hash requirements taken for its external message binding.
  slhInternalAsExternal: (s: string): boolean =>
    /SLH-DSA(?:'s)? internal hash/i.test(s) &&
    /\b(?:satisf\w*|meets?|suffic\w*|provides?|establish\w*|covers?)\b/i.test(s) &&
    /\b(?:message[- ]binding|external)\b/i.test(s) &&
    !NEGATION.test(s),
  // RQ-3: SLH-DSA presented as the selected emergency scheme.
  slhSelected: (s: string): boolean =>
    (/SLH-DSA\b[^.]{0,80}\b(?:is|has been|was) (?:selected|chosen|the (?:selected|chosen|final))\b/i.test(s) ||
      /\bselect\w* SLH-DSA as (?:the )?(?:final )?emergency/i.test(s)) &&
    !NEGATION.test(s),
};

/**
 * Every unit of every normative surface and of every criteria statement that fires, except in the appended rows named:
 * those keep their registered words and are narrowed by later rows.
 */
function scan(detector: (s: string) => boolean, exempt: readonly string[] = []): string[] {
  const criteria = (JSON.parse(raw(CRITERIA)) as { criteria: { id: string; statement: string }[] }).criteria;
  const hits: string[] = [];
  for (const path of NORMATIVE) for (const u of units(raw(path))) if (detector(u)) hits.push(`${path}: ${u}`);
  for (const c of criteria)
    if (!exempt.includes(c.id))
      for (const u of units(c.statement)) if (detector(u)) hits.push(`criteria ${c.id}: ${u}`);
  return hits;
}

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

    it("end with the fourteen post-quantum rows, appended and marked, none measured as passing", function () {
      const ids = criteria.criteria.map((c) => c.id);
      expect(ids.slice(-PQ_ROWS.length)).to.deep.equal(PQ_ROWS);
      for (const c of criteria.criteria.slice(-PQ_ROWS.length)) {
        expect(c.addedAfterRegistration, c.id).to.match(/^Owner (?:direction|decision) of 14 December 2026/);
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

  describe("the authorization message and the signing construction (corrected 14 December 2026)", function () {
    const req = flat(REQUIREMENT);
    const criteria = (JSON.parse(raw(CRITERIA)) as { criteria: { id: string; statement: string }[] }).criteria;
    const binding = criteria.find((c) => c.id === "G2-PQ-MESSAGE-BINDING")!;
    const MESSAGE = "complete, canonical, domain-separated authorization message";

    it("PQR-1 and I-PQ-AUTHORIZATION-MANDATORY require the complete, canonical, domain-separated authorization message, and keep the old words only in a correction notice", function () {
      const pqr1 = req.slice(req.indexOf("| **PQR-1** "), req.indexOf("| **PQR-2** "));
      expect(pqr1).to.include(`over that act's ${MESSAGE}`);
      expect(pqr1).to.include(
        '_Corrected 14 December 2026: as first written, this requirement read "over that act\'s digest"',
      );
      const inv = gateCells(raw(ARCHITECTURE), "| **I-PQ-AUTHORIZATION-MANDATORY** |")[2]!;
      expect(inv).to.include(`over that act's ${MESSAGE}`);
      expect(inv).to.include('_Corrected 14 December 2026: as first written, it read "over that act\'s digest"._');
    });

    it("an appended row narrows G2-PQ-SCOPE, whose registered statement is left as it was", function () {
      const scope = criteria.find((c) => c.id === "G2-PQ-SCOPE")!;
      expect(scope.statement).to.include("a post-quantum signature verified on chain over that act's digest");
      expect(binding.statement).to.include("Narrows G2-PQ-SCOPE, whose registered statement is unchanged");
      expect(binding.statement).to.include(MESSAGE);
      const at = (id: string): number => criteria.findIndex((c) => c.id === id);
      expect(at("G2-PQ-MESSAGE-BINDING"), "appended after the row it narrows").to.be.greaterThan(at("G2-PQ-SCOPE"));
    });

    it("no normative statement requires a post-quantum signature over an unconstrained digest", function () {
      // Positive controls: the detector fires on the defect, including the registered words it narrows.
      expect(
        DETECT.unconstrainedDigest("Every path verifies a post-quantum signature over that act's digest."),
      ).to.equal(true);
      expect(scan(DETECT.unconstrainedDigest).some((h) => h.startsWith("criteria G2-PQ-SCOPE:"))).to.equal(true);
      // Negative controls: a classical signature over a digest, the corrected words, and the correction notice.
      expect(DETECT.unconstrainedDigest("An ECDSA signature over the digest is the possession test.")).to.equal(false);
      expect(DETECT.unconstrainedDigest(`A post-quantum signature over the act's ${MESSAGE}.`)).to.equal(false);
      expect(scan(DETECT.unconstrainedDigest, ["G2-PQ-SCOPE"])).to.deep.equal([]);
    });

    it("states FIPS 204 section 5.4's external-hash strength rule, 192 bits for category 3, and nothing weakens it", function () {
      expect(req).to.include("FIPS 204 §5.4 requires an approved hash function or XOF");
      // The whole sentence of the FIPS 204 rule: the same words also appear in the deployment-identity rule, so a
      // fragment would still be found if this rule alone were weakened (mutation control H4 showed it).
      expect(req).to.include(
        "The external hash MUST provide **at least 192 bits of classical collision and second-preimage strength**, from a digest of **at least 384 bits**.",
      );
      expect(req).to.include("MUST NOT be the sole binding to the authorization message");
      expect(binding.statement).to.include("at least 192 bits, from a digest of at least 384 bits, for category 3");
      expect(binding.statement).to.include("A generic 256-bit digest is never the sole binding to the message");
      expect(DETECT.weakExternalHash("A 256-bit digest suffices for category 3.")).to.equal(true);
      expect(DETECT.weakExternalHash("SHA-256 is acceptable as the external hash.")).to.equal(true);
      expect(DETECT.weakExternalHash("Category 3 is satisfied by a 32-byte digest.")).to.equal(true);
      expect(DETECT.weakExternalHash("A generic 256-bit digest MUST NOT be the sole binding.")).to.equal(false);
      expect(DETECT.weakExternalHash("SHA-512 MAY be evaluated as an external hashing candidate.")).to.equal(false);
      expect(scan(DETECT.weakExternalHash)).to.deep.equal([]);
    });

    it("lets no authorization-message commitment be truncated", function () {
      expect(req).to.include("No authorization-message commitment MAY be truncated");
      expect(binding.statement).to.include("no commitment is truncated");
      expect(DETECT.truncatedCommitment("The commitment may be truncated to 32 bytes.")).to.equal(true);
      expect(DETECT.truncatedCommitment("A truncated digest is acceptable.")).to.equal(true);
      expect(DETECT.truncatedCommitment("No authorization-message commitment MAY be truncated.")).to.equal(false);
      expect(scan(DETECT.truncatedCommitment)).to.deep.equal([]);
    });

    it("names pure ML-DSA, HashML-DSA, an external message representative and digest signing apart, and never as interchangeable", function () {
      for (const name of [
        "| **Pure ML-DSA** (FIPS 204 ML-DSA.Sign, with a context string) |",
        "| **External message-representative computation** (",
        "| **HashML-DSA** (FIPS 204 §5.4.1:",
        "| **Application-level digest signing** (",
      ])
        expect(raw(REQUIREMENT), name).to.include(name);
      expect(req).to.include("**Preferred where feasible.**");
      expect(req).to.include("They are not interchangeable");
      expect(binding.statement).to.include(
        "distinct constructions, not interchangeable, and the bound profile names exactly one",
      );
      expect(DETECT.ambiguousModes("Pure ML-DSA and HashML-DSA are interchangeable.")).to.equal(true);
      expect(DETECT.ambiguousModes("HashML-DSA is equivalent to pure ML-DSA.")).to.equal(true);
      expect(DETECT.ambiguousModes("They are not interchangeable: each signs a different input.")).to.equal(false);
      expect(DETECT.ambiguousModes("Binds as pure ML-DSA does only when computed exactly as specified.")).to.equal(
        false,
      );
      expect(scan(DETECT.ambiguousModes)).to.deep.equal([]);
    });

    it("binds the signature mode and algorithm, the security profile, the generation and the authority, against replay", function () {
      for (const property of [
        "Unambiguous canonical encoding",
        "Complete authorization-message binding",
        "Explicit domain separation",
        "Signature-mode and algorithm binding",
        "Security-profile binding",
        "Generation and authority binding",
        "Replay resistance",
        "Collision and second-preimage resistance",
      ])
        expect(raw(REQUIREMENT), property).to.include(`| ${property} |`);
      for (const bound of [
        "the signature mode and algorithm",
        "the security profile",
        "the generation",
        "the acting authority",
        "one-time nonce domain against replay",
        "one unambiguous canonical encoding",
      ])
        expect(binding.statement, bound).to.include(bound);
      const inv = gateCells(raw(ARCHITECTURE), "| **I-PQ-MESSAGE-BINDING** |")[2]!;
      expect(inv).to.include("names the signature mode and algorithm, the security profile");
    });

    it("never says SHA-512, or any hash, establishes post-quantum authorization by itself", function () {
      expect(req).to.include("**A hash establishes no post-quantum authorization by itself**, SHA-512 included");
      expect(req).to.include(
        "**SHA-512 MAY be evaluated** as an external hashing candidate. This specification does not select the final signing",
      );
      expect(DETECT.sha512Establishes("SHA-512 establishes post-quantum authorization.")).to.equal(true);
      expect(DETECT.sha512Establishes("Hashing with SHA-512 makes the vault quantum-resistant.")).to.equal(true);
      expect(
        DETECT.sha512Establishes("A hash establishes no post-quantum authorization by itself, SHA-512 included."),
      ).to.equal(false);
      expect(DETECT.sha512Establishes("SHA-512 MAY be evaluated as an external hashing candidate.")).to.equal(false);
      expect(scan(DETECT.sha512Establishes)).to.deep.equal([]);
    });

    it("PG-16 requires the same message binding", function () {
      const pg16 = gateCells(raw(GATES), "| **PG-16** |")[2]!;
      expect(pg16).to.include(`over each act's ${MESSAGE} with the signing construction its bound profile names`);
      expect(pg16).to.include("never a generic 256-bit digest as the sole binding");
    });
  });

  describe("how section 5b reads: one construction per role, the deployment identity, SLH-DSA (14 December 2026)", function () {
    const req = flat(REQUIREMENT);
    const criteria = (JSON.parse(raw(CRITERIA)) as { criteria: { id: string; statement: string }[] }).criteria;
    const identity = criteria.find((c) => c.id === "G2-PQ-DEPLOYMENT-IDENTITY")!;
    const perRole = criteria.find((c) => c.id === "G2-PQ-CONSTRUCTION-PER-ROLE")!;
    const invariant = (name: string): string => gateCells(raw(ARCHITECTURE), `| **${name}** |`)[2]!;

    it("two appended rows narrow G2-PQ-MESSAGE-BINDING, whose statement is left as it was", function () {
      const binding = criteria.find((c) => c.id === "G2-PQ-MESSAGE-BINDING")!;
      expect(binding.statement).to.include("and the bound profile names exactly one.");
      for (const row of [identity, perRole])
        expect(row.statement, row.id).to.include("Narrows G2-PQ-MESSAGE-BINDING, whose statement is unchanged");
      expect(criteria.slice(-2).map((c) => c.id)).to.deep.equal([
        "G2-PQ-DEPLOYMENT-IDENTITY",
        "G2-PQ-CONSTRUCTION-PER-ROLE",
      ]);
    });

    it("binds exactly one signing construction per signature scheme and authorization role, with no negotiation, substitution, reuse, fallback or downgrade", function () {
      expect(req).to.include(
        "For each signature scheme and authorization role, the profile binds exactly one signing construction, with its parameter set, encoding and domain",
      );
      expect(req).to.include("Different roles may use different approved schemes and constructions.");
      expect(req).to.include(
        "There is no runtime negotiation, no implicit substitution, no cross-role signature reuse, no silent fallback and no security-profile downgrade.",
      );
      expect(req).to.include("It does not select the final emergency verification scheme.");
      expect(req).to.include("for each signature scheme and authorization role the bound profile names exactly one");
      expect(perRole.statement).to.include(
        "exactly one signing construction for each signature scheme and authorization role",
      );
      expect(perRole.statement).to.include(
        "There is no runtime negotiation, implicit substitution, cross-role signature reuse, silent fallback or security-profile downgrade.",
      );
      expect(invariant("I-PQ-CONSTRUCTION-PER-ROLE")).to.include(
        "Exactly one signing construction is bound for each signature scheme and authorization role",
      );
      expect(DETECT.unscopedOneConstruction("The bound profile names exactly one construction.")).to.equal(true);
      expect(
        DETECT.unscopedOneConstruction(
          "For each signature scheme and authorization role, the profile binds exactly one signing construction.",
        ),
      ).to.equal(false);
      expect(scan(DETECT.unscopedOneConstruction, ["G2-PQ-MESSAGE-BINDING"])).to.deep.equal([]);
      expect(DETECT.negotiationPermitted("Runtime negotiation of the construction is permitted.")).to.equal(true);
      expect(DETECT.negotiationPermitted("A verifier may fall back to HashML-DSA.")).to.equal(true);
      expect(DETECT.negotiationPermitted("A signature may be reused across roles.")).to.equal(true);
      expect(
        DETECT.negotiationPermitted(
          "There is no runtime negotiation, no implicit substitution, no cross-role signature reuse, no silent fallback and no security-profile downgrade.",
        ),
      ).to.equal(false);
      expect(scan(DETECT.negotiationPermitted)).to.deep.equal([]);
    });

    it("binds the complete deployment identity at full native width, with strength-preserving commitments, creation covered and no obsolete validity", function () {
      for (const words of [
        "binds the complete deployment identity: the applicable chain, root, factory, implementation, vault, generation, authority and security-profile identities",
        "Each identifier keeps its complete native width, and no wider commitment is truncated.",
        "The vault's 160-bit address alone is never a sufficient deployment identity.",
        "its construction is explicitly specified and preserves the admitted security strength",
        "authority identities such as a post-quantum key identity or a guardian roster's commitment to its seats' keys",
        "determines its code and its creation-time effects",
        "A migration or an authorized implementation change leaves no earlier authorization valid",
        "negative controls that refuse cross-chain, cross-deployment, cross-generation, cross-role and cross-implementation replay",
      ])
        expect(req, words).to.include(words);
      for (const words of [
        "each at its complete native width",
        "the vault's 160-bit address alone is never a sufficient deployment identity",
        "preserves the admitted security strength",
        "a post-quantum key identity or a guardian roster's commitment to its seats' keys",
        "determines its code and its creation-time effects",
        "A migration or an authorized implementation change leaves no earlier authorization valid.",
        "cross-chain, cross-deployment, cross-generation, cross-role and cross-implementation replay",
      ])
        expect(identity.statement, words).to.include(words);
      expect(invariant("I-PQ-DEPLOYMENT-IDENTITY")).to.include("the vault's 160-bit address alone is never sufficient");
      expect(DETECT.vaultAddressSuffices("The vault's 160-bit address suffices as the deployment identity.")).to.equal(
        true,
      );
      expect(DETECT.vaultAddressSuffices("address(this) is the deployment identity.")).to.equal(true);
      expect(
        DETECT.vaultAddressSuffices("The vault's 160-bit address alone is never a sufficient deployment identity."),
      ).to.equal(false);
      expect(scan(DETECT.vaultAddressSuffices)).to.deep.equal([]);
      expect(
        DETECT.obsoleteAuthorizationSurvives("Authorizations signed before a migration remain valid after it."),
      ).to.equal(true);
      expect(DETECT.obsoleteAuthorizationSurvives("An authorization survives an implementation change.")).to.equal(
        true,
      );
      expect(
        DETECT.obsoleteAuthorizationSurvives(
          "A migration or an authorized implementation change leaves no earlier authorization valid.",
        ),
      ).to.equal(false);
      expect(scan(DETECT.obsoleteAuthorizationSurvives)).to.deep.equal([]);
      expect(DETECT.truncatedCommitment("A deployment-identity commitment may be truncated to 20 bytes.")).to.equal(
        true,
      );
    });

    it("states SLH-DSA in FIPS 205's terms: pure preferred, HashSLH-DSA and pre-hashing apart, 8n bits from 2n bytes, internal not external, nothing selected", function () {
      for (const row of [
        "| **Pure SLH-DSA** (FIPS 205 §10.2.1, `slh_sign` with a context string; domain separator zero) |",
        "| **HashSLH-DSA** (FIPS 205 §10.2.2, `hash_slh_sign`;",
        "| **Application-level pre-hashing** (",
      ])
        expect(raw(REQUIREMENT), row).to.include(row);
      for (const words of [
        'FIPS 205 §10.2: "In general, the pure version is preferred."',
        "FIPS 205 §10.2 requires an approved hash function or XOF that provides at least 8n bits of classical security strength against both collision and second-preimage attacks, which takes a digest of at least 2n bytes",
        "The category 3 parameter sets have n = 24",
        "**at least 192 bits** of classical collision and second-preimage strength, from a digest of **at least 48 bytes**",
        "FIPS 205 says SHA-256 and SHAKE128 are only appropriate for category 1 parameter sets.",
        "SLH-DSA's internal hash-function requirements are not its external message-binding requirements.",
        "Stating these requirements does not select SLH-DSA as the final emergency scheme.",
        "pure SLH-DSA is the preferred experimental baseline where feasible",
        "Any alternative construction is explicitly identified, justified and independently evaluated",
      ])
        expect(req, words).to.include(words);
      for (const words of [
        "pure SLH-DSA (preferred where feasible), HashSLH-DSA and application-level pre-hashing are distinct",
        "at least 192 bits of classical collision and second-preimage strength from a digest of at least 48 bytes",
        "SLH-DSA's internal hash-function requirements are not its external message-binding requirements.",
        "Nothing here selects the final emergency verification scheme.",
      ])
        expect(perRole.statement, words).to.include(words);
      expect(DETECT.slhInMlDsaTerms("The SLH-DSA leg uses HashML-DSA with SHA-512.")).to.equal(true);
      expect(
        DETECT.slhInMlDsaTerms("For ML-DSA, FIPS 204 §5.4 applies; for SLH-DSA, FIPS 205 §10.2 applies."),
      ).to.equal(false);
      expect(scan(DETECT.slhInMlDsaTerms)).to.deep.equal([]);
      expect(
        DETECT.slhInternalAsExternal(
          "SLH-DSA's internal hash functions satisfy the external message-binding requirement.",
        ),
      ).to.equal(true);
      expect(
        DETECT.slhInternalAsExternal(
          "SLH-DSA's internal hash-function requirements are not its external message-binding requirements.",
        ),
      ).to.equal(false);
      expect(scan(DETECT.slhInternalAsExternal)).to.deep.equal([]);
      expect(DETECT.slhSelected("SLH-DSA is selected as the emergency scheme.")).to.equal(true);
      expect(DETECT.slhSelected("Nothing here selects SLH-DSA as the final emergency scheme.")).to.equal(false);
      expect(scan(DETECT.slhSelected)).to.deep.equal([]);
      expect(DETECT.weakExternalHash("SHAKE128 is acceptable for category 3 pre-hashing.")).to.equal(true);
      expect(
        DETECT.weakExternalHash("SHA-256 and SHAKE128 are only appropriate for category 1 parameter sets."),
      ).to.equal(false);
    });
  });
});
