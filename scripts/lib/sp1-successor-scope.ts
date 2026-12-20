/**
 * Where a successor designation's own evidence lives (SECURITY-11).
 *
 * The first designation's proving-chain evidence sits at the repository's singleton paths and is history once a
 * successor holds HEAD (scripts/lib/sp1-history.ts). A successor never reads it. Everything measured or derived for a
 * successor is under `evidence/zk/sp1-impl/successors/<designation>/`, beside the two directories earlier lanes already
 * scoped by designation: its canonical rebuild (scripts/lib/sp1-canonical-successor.ts) and its archive acceptance
 * (scripts/lib/sp1-archive-acceptance.ts).
 *
 * Paths only: no reading, no judgment. Research prototype. Not audited. Testnet/local only.
 */
import { acceptanceDirRel } from "./sp1-archive-acceptance";
import type { AvailabilityScope } from "./sp1-proving-availability";

export const SUCCESSORS_DIR = "evidence/zk/sp1-impl/successors";
/** A successor's own proving-artifacts measurement: the first designation's script is pinned by its observation. */
export const SUCCESSOR_ARTIFACTS_SCRIPT_REL = "scripts/measure-sp1-successor-proving-artifacts.ts";

export const successorDirRel = (designationId: string) => `${SUCCESSORS_DIR}/${designationId}`;
export const successorStatusRel = (designationId: string) => `${successorDirRel(designationId)}/status.json`;
export const successorAdvisoryRecordRel = (designationId: string) =>
  `${successorDirRel(designationId)}/host-lockfile-advisories.json`;
export const successorAdvisoryObservationRel = (designationId: string) =>
  `${successorDirRel(designationId)}/host-advisories-developer-workstation.raw.json`;
export const successorArtifactsObservationRel = (designationId: string, host = "developer-workstation") =>
  `${successorDirRel(designationId)}/proving-artifacts-${host}.raw.json`;
export const successorAvailabilityRel = (designationId: string) =>
  `${successorDirRel(designationId)}/proving-availability.json`;
/** No lane has defined a successor's proof exercise; the directory is named so a record there is never read as absent. */
export const successorExercisesDirRel = (designationId: string) => `${successorDirRel(designationId)}/proof-exercises`;

/** The availability evidence of `designationId`: its own record and observation, its acceptance, its exercises. */
export function successorAvailabilityScope(designationId: string): AvailabilityScope {
  return {
    recordRel: successorAvailabilityRel(designationId),
    observationRel: successorArtifactsObservationRel(designationId),
    measureScriptRel: SUCCESSOR_ARTIFACTS_SCRIPT_REL,
    archivesDir: acceptanceDirRel(designationId),
    exercisesDir: successorExercisesDirRel(designationId),
  };
}
