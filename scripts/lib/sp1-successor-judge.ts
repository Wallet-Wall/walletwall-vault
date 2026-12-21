/**
 * The judge the operational scripts pass to scripts/lib/sp1-operational.ts (SECURITY-12): every reason a successor's
 * committed status and tooling contract are not what its committed evidence derives, the tooling contract re-derived in
 * full, self-test included. It imports the evidence modules, so no library the binding gate imports may import it.
 * Research prototype. Not audited. Testnet/local only. Do not use real funds.
 */
import { successorStatusErrors } from "./sp1-successor";
import { successorToolingErrors } from "./sp1-successor-circuit";

export async function judgeSuccessor(repoRoot: string, designationId: string): Promise<string[]> {
  return [
    ...successorStatusErrors(repoRoot, designationId),
    ...(await successorToolingErrors(repoRoot, designationId)),
  ];
}
