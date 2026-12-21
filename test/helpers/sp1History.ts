/**
 * Where the first designation's proving-chain evidence is judged (SECURITY-11; scripts/lib/sp1-history.ts).
 *
 * While the first designation is the latest, that is this checkout, and the suites that read its evidence read it in
 * place, as they always did. Once a successor designation holds HEAD, that evidence is history: the suites read it
 * from a detached checkout of the commit that held its subject, with this tree's library, so every assertion they make
 * is still made about the subject it was written for. The live checkout has its own suites
 * (test/Sp1History.test.ts, test/Sp1Successor.test.ts): what it must carry unchanged, and what the successor has of
 * its own. The historical checkout is never substituted in a live gate.
 */
import { legacyEvidenceRoot, supersessionOf } from "../../scripts/lib/sp1-history";

/** "." while the first designation is the latest; else the checkout of its newest historical subject. */
export const LEGACY_ROOT: string = legacyEvidenceRoot(".");
/** Whether a successor designation holds this checkout. */
export const SUPERSEDED: boolean = supersessionOf(".") !== null;
