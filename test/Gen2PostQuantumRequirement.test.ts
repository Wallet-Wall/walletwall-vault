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
  "G2-PQ-REFUSAL-BOUND",
  "G2-PQ-EMERGENCY-DESTINATION",
  "G2-PQ-EMERGENCY-FAILURE-DOMAIN",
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
  "I-PQ-EMERGENCY-FAILURE-DOMAIN",
  "I-PQ-EMERGENCY-DESTINATION",
  "I-PQ-REFUSAL-BOUND",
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
 * Detectors for the defects the owner's decisions of 14 and 15 December 2026 name. Each takes one unit and says whether it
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
  // 15 December 2026, refusal: a classical refusal that may go on indefinitely or without a bound.
  classicalRefusalUnbounded: (s: string): boolean =>
    /\b(?:contain\w*|cancel\w*|refus\w*|veto\w*)\b/i.test(s) &&
    /\b(?:indefinitely|forever|unbounded|without (?:a |any )?(?:bound|limit)|as often as|at will)\b/i.test(s) &&
    /\b(?:may|can|is permitted|are permitted|allowed|acceptable)\b/i.test(s) &&
    !NEGATION.test(s),
  // 15 December 2026, destination: an emergency destination allowed to be weaker than the vault.
  destinationDowngrade: (s: string): boolean =>
    /\b(?:emergency|escape|relocat\w*)\b/i.test(s) &&
    /\bdestination\b/i.test(s) &&
    /\b(?:weaker|lower|downgrad\w*|less (?:secure|strong))\b/i.test(s) &&
    /\b(?:may|can|is permitted|are permitted|allowed|acceptable)\b/i.test(s) &&
    !NEGATION.test(s),
  // 15 December 2026, destination: its security judged by its signature algorithm alone.
  signatureAlgorithmAlone: (s: string): boolean =>
    (/\bdestination\b[^.;]{0,120}?\bsignature (?:algorithm|scheme)\b[^.;]{0,40}?\b(?:alone|only|suffic\w*|is enough|by itself)\b/i.test(
      s,
    ) ||
      /\bsignature (?:algorithm|scheme)\b[^.;]{0,40}?\b(?:alone|only|by itself)\b[^.;]{0,80}?\bdestination\b/i.test(
        s,
      )) &&
    !NEGATION.test(s),
  // 15 December 2026, failure domain: implementation redundancy taken for cryptographic-family independence.
  implementationRedundancyCounts: (s: string): boolean =>
    /\bML-DSA\b/.test(s) &&
    /\b(?:second|another|two|multiple|independent(?:ly implemented)?)\b[^.]{0,40}\b(?:implementations?|verifiers?)\b/i.test(
      s,
    ) &&
    /\b(?:cryptographic[- ](?:family|assumption)|assumption[- ]family|family independence|failure domain)\b/i.test(s) &&
    /\b(?:establish\w*|provid\w*|gives?|suffic\w*|counts? as|achiev\w*|meets?|satisf\w*|is|are)\b/i.test(s) &&
    !NEGATION.test(s),
  // 15 December 2026, key identity: a bare key identifier taken as the binding.
  keyIdentifierAlone: (s: string): boolean =>
    /\bkey (?:identifier|id)s?\b[^.;]{0,60}?\b(?:alone|by itself|on its own)\b/i.test(s) &&
    /\b(?:suffic\w*|is enough|binds|satisf\w*|establish\w*)\b/i.test(s) &&
    !NEGATION.test(s),
  // 15 December 2026, key identity: a construction's internal binding of the public key taken for the message's.
  internalKeyBindingSuffices: (s: string): boolean =>
    /(?:\btr\b[^.;]{0,30}μ|PK\.seed|PK\.root|internal binding of the public key|construction's own binding)/i.test(s) &&
    /\b(?:satisf\w*|suffic\w*|is enough|puts the key identity|meets?|counts? as)\b/i.test(s) &&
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

    it("end with the seventeen post-quantum rows, appended and marked, none measured as passing", function () {
      const ids = criteria.criteria.map((c) => c.id);
      expect(ids.slice(-PQ_ROWS.length)).to.deep.equal(PQ_ROWS);
      for (const c of criteria.criteria.slice(-PQ_ROWS.length)) {
        expect(c.addedAfterRegistration, c.id).to.match(/^Owner (?:direction|decision) of 1[45] December 2026/);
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
            `\\| ${id} \\(appended 1[45] Dec 2026\\) \\|[^\\n]*\\| \\*\\*FAIL\\*\\*, an implementation failure \\|`,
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
      const ids = criteria.map((c) => c.id);
      const at = ids.indexOf("G2-PQ-DEPLOYMENT-IDENTITY");
      expect(ids.slice(at, at + 2)).to.deep.equal(["G2-PQ-DEPLOYMENT-IDENTITY", "G2-PQ-CONSTRUCTION-PER-ROLE"]);
      expect(at, "appended after the row they narrow").to.be.greaterThan(ids.indexOf("G2-PQ-MESSAGE-BINDING"));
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

  describe("the final convergence decisions: classical refusal, the emergency failure domain and destination, the freeze (15 December 2026)", function () {
    const req = flat(REQUIREMENT);
    const criteria = (JSON.parse(raw(CRITERIA)) as { criteria: { id: string; statement: string }[] }).criteria;
    const row = (id: string): string => criteria.find((c) => c.id === id)!.statement;
    const invariant = (name: string): string => gateCells(raw(ARCHITECTURE), `| **${name}** |`)[2]!;
    /** One decision's text in the requirement: from its lead words to the first marker after them. */
    const block = (start: string, end: string): string => {
      const i = req.indexOf(start);
      expect(i, start).to.be.greaterThan(-1);
      const j = req.indexOf(end, i + start.length);
      expect(j, end).to.be.greaterThan(i);
      return req.slice(i, j);
    };

    it("three appended rows narrow G2-PQ-SCOPE and G2-PQ-EMERGENCY, whose statements are left as they were", function () {
      expect(criteria.slice(-3).map((c) => c.id)).to.deep.equal([
        "G2-PQ-REFUSAL-BOUND",
        "G2-PQ-EMERGENCY-DESTINATION",
        "G2-PQ-EMERGENCY-FAILURE-DOMAIN",
      ]);
      expect(row("G2-PQ-REFUSAL-BOUND")).to.match(/^Narrows G2-PQ-SCOPE, whose statement is unchanged: /);
      for (const id of ["G2-PQ-EMERGENCY-DESTINATION", "G2-PQ-EMERGENCY-FAILURE-DOMAIN"])
        expect(row(id), id).to.match(/^Narrows G2-PQ-EMERGENCY, whose statement is unchanged: /);
      expect(row("G2-PQ-SCOPE")).to.include(
        "may stay classical only when it is bounded in count or time and named in this matrix",
      );
      expect(row("G2-PQ-EMERGENCY")).to.include("Narrows K-14, whose registered statement is unchanged");
      // The architecture's containment and veto rules keep their words; for Generation 2 they are narrowed, not rewritten.
      expect(raw(ARCHITECTURE)).to.include(
        "> **I-CONTAINMENT-BUDGET (T0).** Over any rolling wall-clock window of length `W`, the total time",
      );
      expect(raw(ARCHITECTURE)).to.include(
        "> **I-VETO-BOUND (T0), the general rule the above are instances of.** **Every** veto capability in the",
      );
      expect(req).to.include("**Decided 15 December 2026:**");
    });

    it("bounds classical-only refusal authority by its cumulative effect, renews containment only under post-quantum authorization, and selects no duration", function () {
      const refusal = block(
        "**Classical refusal authority** (owner decision, 15 December 2026).",
        "## 3. The requirements",
      );
      for (const words of [
        "Classical-only refusal authority is strictly bounded:",
        "The bound is on cumulative effect, not only on each episode or window: containment is judged by its cumulative duration, not only by its individual episodes.",
        "No sequence of classical-only acts (repeated renewals, rolling windows, guardian-quorum cancellation or any other classical-only mechanism) can delay a valid post-quantum-authorized recovery, or keep the vault contained, beyond the admitted cumulative bound, and none can prevent such a recovery indefinitely.",
        "A rolling per-window allowance is not by itself a cumulative bound.",
        "Any renewal mechanism capable of extending containment beyond the admitted bound requires post-quantum authorization.",
        "Spending containment stays a refusal, distinct from asset-moving authority: it never moves assets or changes effective authority, and nothing that moves assets counts as containment.",
        "This document selects no duration or count.",
        "narrows the architecture's `I-CONTAINMENT-BUDGET` and `I-VETO-BOUND`, whose statements are unchanged",
      ])
        expect(refusal, words).to.include(words);
      for (const words of [
        "strictly bounded in its cumulative effect, not only per episode or window",
        "beyond the admitted cumulative bound",
        "A rolling per-window allowance is not by itself a cumulative bound.",
        "any renewal mechanism capable of extending containment beyond the admitted bound requires post-quantum authorization",
        "Spending containment stays a refusal, distinct from asset-moving authority",
        "this row selects none",
      ])
        expect(row("G2-PQ-REFUSAL-BOUND"), words).to.include(words);
      for (const words of [
        "beyond the admitted cumulative bound",
        "A rolling per-window allowance is not by itself a cumulative bound.",
        "No duration or count is selected here.",
        "narrows `I-CONTAINMENT-BUDGET` and `I-VETO-BOUND`, whose statements are unchanged",
      ])
        expect(invariant("I-PQ-REFUSAL-BOUND"), words).to.include(words);
      // No duration or count is chosen: the admitted bound is candidate research's to propose.
      const DURATION =
        /\b\d+(?:\.\d+)?\s*(?:s|d|h|days?|hours?|weeks?|months?|years?|%)\b|\b(?:one|two|three|four|five|six|seven|thirty)\s+(?:days?|weeks?|months?|years?|episodes?|cancellations?)\b/i;
      expect(DURATION.test("Containment holds at most 6 days in any 30.")).to.equal(true);
      expect(DURATION.test("at most two cancellations per recovery")).to.equal(true);
      for (const text of [refusal, row("G2-PQ-REFUSAL-BOUND"), invariant("I-PQ-REFUSAL-BOUND")])
        expect(DURATION.test(text), text.slice(0, 80)).to.equal(false);
      expect(
        DETECT.classicalRefusalUnbounded("Containment may be renewed indefinitely on classical approvals."),
      ).to.equal(true);
      expect(
        DETECT.classicalRefusalUnbounded("A guardian quorum can cancel a recovery as often as it likes."),
      ).to.equal(true);
      expect(
        DETECT.classicalRefusalUnbounded(
          "No rolling window or renewal on classical approvals alone may extend containment indefinitely.",
        ),
      ).to.equal(false);
      expect(scan(DETECT.classicalRefusalUnbounded)).to.deep.equal([]);
    });

    it("keeps the emergency destination at least as strong as the vault, over its whole boundary, when the relocation executes, with no cycle", function () {
      const destination = block(
        "**The emergency destination (condition 7)** (owner decision, 15 December 2026).",
        "The following also apply:",
      );
      expect(req).to.include(
        "7. lead only to a destination that preserves or exceeds the originating vault's admitted effective security profile.",
      );
      for (const words of [
        "The emergency destination preserves or exceeds the originating vault's admitted effective security profile.",
        "It is evaluated over its complete downstream custody and authorization boundary, not merely its signature algorithm: its authorization, key binding, replay resistance, operational independence and recovery guarantees are each equivalent or stronger.",
        "The comparison holds when the relocation executes, not only when the destination is committed: the relocation checks the committed destination identity, its code included, when it executes.",
        "A destination whose custody or authorization boundary can be weakened after commitment, by any authority including its own, does not qualify",
        "the chain of emergency destinations has no cycle.",
        "Emergency relocation never downgrades security implicitly.",
        "Any exception requires a separate explicit owner decision and supporting evidence.",
      ])
        expect(destination, words).to.include(words);
      for (const words of [
        "preserves or exceeds the originating vault's admitted effective security profile",
        "not merely its signature algorithm",
        "authorization, key binding, replay resistance, operational independence and recovery guarantees are each equivalent or stronger",
        "The comparison holds when the relocation executes, not only when the destination is committed",
        "a destination whose custody or authorization boundary can be weakened after commitment, by any authority including its own, does not qualify",
        "The chain of emergency destinations has no cycle",
        "Emergency relocation never downgrades security implicitly",
        "any exception requires a separate explicit owner decision and supporting evidence",
      ])
        expect(row("G2-PQ-EMERGENCY-DESTINATION"), words).to.include(words);
      for (const words of [
        "not merely its signature algorithm",
        "The comparison holds when the relocation executes",
        "can be weakened after commitment, by any authority including its own, does not qualify",
        "the chain of emergency destinations has no cycle",
      ])
        expect(invariant("I-PQ-EMERGENCY-DESTINATION"), words).to.include(words);
      expect(
        DETECT.destinationDowngrade("An emergency destination may be weaker than the originating vault."),
      ).to.equal(true);
      expect(
        DETECT.destinationDowngrade("No emergency destination may be weaker than the originating vault."),
      ).to.equal(false);
      expect(scan(DETECT.destinationDowngrade)).to.deep.equal([]);
      expect(DETECT.signatureAlgorithmAlone("A destination is judged by its signature algorithm alone.")).to.equal(
        true,
      );
      expect(
        DETECT.signatureAlgorithmAlone("Its signature algorithm alone qualifies an emergency destination."),
      ).to.equal(true);
      expect(
        DETECT.signatureAlgorithmAlone(
          "The destination is evaluated over its complete boundary, not merely its signature algorithm.",
        ),
      ).to.equal(false);
      expect(scan(DETECT.signatureAlgorithmAlone)).to.deep.equal([]);
    });

    it("counts the cryptographic assumption family in the failure domain, keeps five kinds of independence apart, and selects no scheme", function () {
      const domain = block(
        "**The failure domain (condition 3)** (owner decision, 15 December 2026).",
        "**The emergency destination (condition 7)**",
      );
      for (const kind of [
        "| Implementation independence | code that performs the check |",
        "| Cryptographic assumption independence | hardness assumptions and primitives on which the scheme's security rests |",
        "| Operational independence | people, processes and infrastructure that operate or serve the check |",
        "| Execution-environment independence | runtime: contract, precompile, virtual machine or off-chain service |",
        "| Key-management independence | generation, storage, custody and recovery of the authorizing keys |",
      ])
        expect(raw(REQUIREMENT), kind).to.include(kind);
      for (const words of [
        "The failure-domain analysis includes the cryptographic assumption family",
        "Independent implementations of ML-DSA may give useful implementation redundancy, but they do not by themselves establish cryptographic-family independence.",
        "The analysis names every primitive the emergency path shares with the primary, down to the underlying permutation or compression function.",
        "It counts every hash the emergency path relies on, not only the signature scheme's internals: its message, identity and destination commitments, and the digest of any classical leg.",
        "all rest on the Keccak-f[1600] permutation",
        "The candidate states its admitted primary-verifier failure model explicitly, and that model includes failure of the primary cryptographic assumption family.",
        "The emergency architecture demonstrates survivability under every failure the model admits",
        "SLH-DSA and other appropriate standards-backed alternatives are evaluated, without selecting an implementation prematurely.",
        "If no compliant mechanism is feasible, the production admission block stays",
      ])
        expect(domain, words).to.include(words);
      expect(req).to.include(
        "**If no compliant recovery architecture is available, the generation stays blocked from production admission.**",
      );
      for (const words of [
        "the primary verifier's failure domain includes its cryptographic assumption family",
        "implementation, cryptographic-assumption, operational, execution-environment and key-management independence",
        "down to the underlying permutation or compression function",
        "independent implementations of ML-DSA give implementation redundancy, not cryptographic-family independence",
        "that model includes failure of the primary cryptographic assumption family",
        "survivability under every failure the model admits",
        "SLH-DSA and other appropriate standards-backed alternatives are evaluated and none is selected",
      ])
        expect(row("G2-PQ-EMERGENCY-FAILURE-DOMAIN"), words).to.include(words);
      expect(invariant("I-PQ-EMERGENCY-FAILURE-DOMAIN")).to.include(
        "independent ML-DSA implementations give implementation redundancy, not cryptographic-family independence",
      );
      expect(invariant("I-PQ-EMERGENCY-INDEPENDENT")).to.include(
        "_Interpreted 15 December 2026: its failure domain is the one `I-PQ-EMERGENCY-FAILURE-DOMAIN` defines, and its destination is bound by `I-PQ-EMERGENCY-DESTINATION`._",
      );
      expect(
        DETECT.implementationRedundancyCounts(
          "A second ML-DSA implementation provides cryptographic-family independence.",
        ),
      ).to.equal(true);
      expect(
        DETECT.implementationRedundancyCounts(
          "Independent implementations of ML-DSA may give useful implementation redundancy, but they do not by themselves establish cryptographic-family independence.",
        ),
      ).to.equal(false);
      expect(scan(DETECT.implementationRedundancyCounts)).to.deep.equal([]);
      expect(scan(DETECT.slhSelected)).to.deep.equal([]);
    });

    it("counts a replay control only when the signature refuses it, and says what a 256-bit code hash gives", function () {
      for (const words of [
        "_Interpreted 15 December 2026:_ a control counts only when its refusal comes from the signature over the bound field.",
        "It presents the replayed authorization with every unsigned input set to pass the candidate's non-cryptographic checks, a refusal by an unsigned echo of a signed field does not count, and a cross-role control between roles with different schemes signs for the other role with a key valid in the target slot.",
        "_Noted 15 December 2026:_ a 256-bit code hash, such as the EVM's keccak256 code hash, keeps its native width but gives only 128 bits of collision strength, so at category 3 a code identity rests on a commitment of at least 384 bits over the code itself.",
        "**Interpreted 15 December 2026:** a control counts only when its refusal comes from the signature over the bound field",
      ])
        expect(req, words).to.include(words);
      expect(invariant("I-PQ-DEPLOYMENT-IDENTITY")).to.include(
        "_Interpreted 15 December 2026: a control counts only when its refusal comes from the signature over the bound field, never from an unsigned echo of a signed field._",
      );
      expect(row("G2-PQ-DEPLOYMENT-IDENTITY")).to.include(
        "The evidence includes negative controls that refuse cross-chain, cross-deployment, cross-generation, cross-role and cross-implementation replay.",
      );
    });

    it("binds the key identity in the message itself, and enforces one construction on every reachable path (interpreted 15 December 2026)", function () {
      for (const words of [
        "**The key identity** (interpreted 15 December 2026). The complete authorization message MUST bind the intended signing key identity, directly or through an unambiguous, authenticated commitment that meets the applicable security-strength requirement.",
        "The binding of the public key inside a signing construction (ML-DSA's tr inside μ, SLH-DSA's PK.seed and PK.root inside H_msg) does not by itself put the key identity in the authorization message.",
        "A key identifier alone is insufficient unless its binding to the actual verification key is independently established.",
        "The evidence MUST evaluate key substitution, rotation, generation binding and cross-role replay.",
        "_Interpreted 15 December 2026:_ this sentence and the one-construction requirement apply to every reachable authorization path, not necessarily to every entry point a general-purpose verifier contract exposes.",
        "A verifier that exposes more than one construction is admissible only if the vault's authorization architecture demonstrably prevents an unintended construction from being selected, substituted or accepted.",
        "The evidence MUST include attributable negative controls demonstrating it: a signature made under each unintended construction is refused on every reachable path, each refusal attributable to that prevention, and no input selects another entry point, verifier or construction.",
        "the one-construction rule applies to every reachable authorization path, and a verifier exposing more than one construction is admissible only where the vault demonstrably prevents an unintended one from being selected, substituted or accepted, and the evidence must include attributable negative controls demonstrating it",
        "the complete authorization message must bind the intended signing key identity, directly or through an unambiguous, authenticated commitment of the required strength",
      ])
        expect(req, words).to.include(words);
      expect(invariant("I-PQ-MESSAGE-BINDING")).to.include(
        "_Interpreted 15 December 2026: the complete authorization message must bind the intended signing key identity, directly or through an unambiguous, authenticated commitment of the required strength;",
      );
      expect(invariant("I-PQ-CONSTRUCTION-PER-ROLE")).to.include(
        "_Interpreted 15 December 2026: it applies to every reachable authorization path, not necessarily to every entry point of a general-purpose verifier;",
      );
      expect(row("G2-PQ-MESSAGE-BINDING")).to.include("and the bound profile names exactly one.");
      expect(DETECT.keyIdentifierAlone("A key identifier alone suffices.")).to.equal(true);
      expect(
        DETECT.keyIdentifierAlone(
          "A key identifier alone is insufficient unless its binding to the actual verification key is independently established.",
        ),
      ).to.equal(false);
      expect(scan(DETECT.keyIdentifierAlone)).to.deep.equal([]);
      expect(DETECT.internalKeyBindingSuffices("ML-DSA's tr inside μ satisfies the key identity binding.")).to.equal(
        true,
      );
      expect(
        DETECT.internalKeyBindingSuffices(
          "The binding of the public key inside a signing construction (ML-DSA's tr inside μ, SLH-DSA's PK.seed and PK.root inside H_msg) does not by itself put the key identity in the authorization message.",
        ),
      ).to.equal(false);
      expect(scan(DETECT.internalKeyBindingSuffices)).to.deep.equal([]);
      expect(scan(DETECT.negotiationPermitted)).to.deep.equal([]);
    });

    it("freezes the specification: only a material defect, a contradiction or a demonstrated deficiency reopens it", function () {
      expect(raw(REQUIREMENT)).to.include("\n## 12. Specification freeze\n");
      for (const words of [
        "After the convergence review of 15 December 2026 (owner decision), this specification is frozen.",
        "Only a material security defect, an architectural contradiction or an independently demonstrated requirement deficiency reopens it.",
        "Editorial preferences and unresolved implementation choices do not.",
        "The specification defines the required security properties. Candidate research determines how those properties can be achieved",
      ])
        expect(req, words).to.include(words);
    });
  });
});
