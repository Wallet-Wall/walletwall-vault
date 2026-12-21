/**
 * Operational authorization of designations (SECURITY-12; docs/SP1_Implementation_Pin_Designation_Registry.md,
 * "Recognition and operational authorization").
 *
 * Two questions about a committed designation, kept apart:
 *
 *   recognition: is it a designation at all? It is committed, it regenerates from its evidence, the set it belongs to
 *     is valid, its history replays (scripts/lib/sp1-designation.ts, scripts/lib/sp1-history.ts). Validators,
 *     research tools, the registry's own rules and historical replay read every recognized designation.
 *   operational authorization: may operational tooling act on it? Deploying a wrapper for its PROGRAM_VKEY
 *     (scripts/deploy-zk-verifier.ts), registering such a wrapper (scripts/register-sp1-wrapper.ts), and admitting its
 *     identity as a deployment or rotation target through the verifier-binding gate (scripts/lib/verifier-binding.ts:
 *     scripts/deploy.ts, scripts/propose-verifier-update.ts) read only authorized designations.
 *
 * The first designation is authorized, as it always was: its operational standing rests on SP1-TD1's decision and its
 * own lane's evidence (replayed as history once a successor holds HEAD). A successor designation is authorized only
 * when its own committed status (scripts/lib/sp1-successor.ts) shows every gate with evidence of its own and no
 * blocker, real proving no longer blocked and an established proving path, AND a judge confirms that status is exactly
 * what the successor's committed evidence derives (judgeSuccessor, scripts/lib/sp1-successor-judge.ts, which re-derives
 * the status and the tooling contract; the deployment and registration scripts pass it and the binding gate loads it at
 * call time: this module imports nothing that reads evidence, so that the binding gate can import it). Without a judge such a status
 * is refused, never trusted. Nothing else authorizes it: not being committed, not being the latest, not
 * being named explicitly (SP1_DESIGNATION_ID), not a test override. The status module derives no such status today,
 * so no successor can be authorized until a later, owner-reviewed lane gives it the evidence; a status file that
 * claims more than its evidence derives is refused.
 *
 * Every failure to read or judge is a refusal, never an authorization. Research prototype. Not audited.
 * Testnet/local only. Do not use real funds.
 */
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import { designationSetErrors, readDesignations, type ProgramDesignation } from "./sp1-designation";
import { SUCCESSOR_GATES, successorStatusRel } from "./sp1-successor-scope";

/**
 * Every reason a successor's committed status is not what its committed evidence derives. The operational scripts pass
 * judgeSuccessor (scripts/lib/sp1-successor-judge.ts): the status, and the full re-derivation of its tooling contract,
 * self-test included.
 */
export type StatusJudge = (repoRoot: string, designationId: string) => Promise<string[]>;

export interface OperationalStanding {
  designation: string;
  authorized: boolean;
  /** Why it is authorized (empty when it is not). */
  basis: string[];
  /** Why it is not (empty when it is). */
  refusals: string[];
}

/** What operational tooling may act on: every recognized designation, each with its standing. */
export interface OperationalAuthorization {
  /** Every committed designation, in sequence order (recognition). */
  recognized: string[];
  standings: OperationalStanding[];
}

const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e));

export const FIRST_DESIGNATION_BASIS =
  "the first designation: SP1-TD1's decision designated it, and its own lane's evidence (the implementation receipt, the archive record and the exercised proving path) stands for it, replayed as history once a successor holds HEAD";

/** The standing of `id` in `a`; a designation without one has none (and is therefore not authorized). */
export function standingOf(a: OperationalAuthorization, id: string): OperationalStanding {
  return (
    a.standings.find((s) => s.designation === id) ?? {
      designation: id,
      authorized: false,
      basis: [],
      refusals: [`no operational standing was derived for ${id}`],
    }
  );
}

export const isAuthorized = (a: OperationalAuthorization, id: string): boolean => standingOf(a, id).authorized;

/**
 * Why the committed status of successor `d` does not authorize it, or nothing when it does. The status is read as
 * committed; when it claims less than authorization its own words are the refusal (a status can only refuse by being
 * read), and when it claims authorization it must be exactly what the successor's evidence derives.
 */
/** What a successor's committed status claims, read synchronously: its own words when it refuses; [] when it claims all. */
function statusClaimRefusals(repoRoot: string, d: ProgramDesignation): string[] {
  const rel = successorStatusRel(d.id);
  const path = resolve(repoRoot, rel);
  if (!existsSync(path)) return [`${rel} is missing: ${d.id} has no evidence-derived status`];
  let s: Record<string, any>;
  try {
    s = JSON.parse(readFileSync(path, "utf8")) as Record<string, any>;
  } catch (error) {
    return [`${rel} cannot be read: ${messageOf(error)}`];
  }
  const refusals: string[] = [];
  if (s?.designation?.id !== d.id || s?.designation?.programVKey !== d.programVKey) {
    refusals.push(`${rel} is not ${d.id}'s status`);
  }
  const gates: Record<string, any>[] = Array.isArray(s?.gates) ? s.gates : [];
  for (const g of SUCCESSOR_GATES) {
    const got = gates.find((x) => x?.gate === g);
    if (got === undefined) refusals.push(`${g}: no state`);
    else if (got.state !== "EVIDENCE") {
      refusals.push(
        `${g}: ${String(got.state)}${Array.isArray(got.blockers) && got.blockers.length > 0 ? ` (${String(got.blockers[0])})` : ""}`,
      );
    } else if (Array.isArray(got.blockers) && got.blockers.length > 0) {
      refusals.push(`${g}: evidence with ${got.blockers.length} blocker(s) (${String(got.blockers[0])})`);
    } else if (!Array.isArray(got.blockers)) refusals.push(`${g}: blockers are not stated`);
  }
  if (s?.realProving !== "AUTHORIZED") refusals.push(`real proving is ${String(s?.realProving)}`);
  if (s?.provingPath !== "ESTABLISHED") refusals.push(`the proving path is ${String(s?.provingPath)}`);
  return refusals;
}

const unjudged = (d: ProgramDesignation) =>
  `${successorStatusRel(d.id)} claims authorization and was not judged against its evidence here: refusing rather than trusting it`;

/** Why successor `d` is not authorized without a judge: what its status says, or that a claim was not judged. */
export function successorRefusals(repoRoot: string, d: ProgramDesignation): string[] {
  const claimed = statusClaimRefusals(repoRoot, d);
  return claimed.length > 0 ? claimed : [unjudged(d)];
}

/** Why successor `d` is not authorized, its claim judged against its evidence by `judge`. */
export async function judgedSuccessorRefusals(
  repoRoot: string,
  d: ProgramDesignation,
  judge: StatusJudge,
): Promise<string[]> {
  const claimed = statusClaimRefusals(repoRoot, d);
  if (claimed.length > 0) return claimed;
  const derived = await judge(repoRoot, d.id);
  return derived.map((e) => `the status does not stand: ${e}`);
}

/** The operational standing of every committed designation of `repoRoot`. Never throws: a failure refuses. */
export function operationalAuthorization(repoRoot = "."): OperationalAuthorization {
  return authorizationWith(repoRoot, (d) => successorRefusals(repoRoot, d));
}

/**
 * The operational standing of every committed designation, each successor's claim judged against its evidence: what
 * the operational scripts use. A successor whose status claims nothing is refused by its own words, without a judgment.
 */
export async function judgedOperationalAuthorization(
  repoRoot: string,
  judge: StatusJudge,
): Promise<OperationalAuthorization> {
  const judged = new Map<string, string[]>();
  let set: ProgramDesignation[] = [];
  try {
    set = readDesignations(repoRoot);
  } catch {
    set = [];
  }
  for (const d of set.filter((x) => x.predecessor !== null)) {
    try {
      judged.set(d.id, await judgedSuccessorRefusals(repoRoot, d, judge));
    } catch (error) {
      judged.set(d.id, [`its standing cannot be judged: ${messageOf(error)}`]);
    }
  }
  return authorizationWith(repoRoot, (d) => judged.get(d.id) ?? [unjudged(d)]);
}

function authorizationWith(
  repoRoot: string,
  refusalsOf: (d: ProgramDesignation) => string[],
): OperationalAuthorization {
  let set: ProgramDesignation[];
  try {
    set = readDesignations(repoRoot);
  } catch (error) {
    // Nothing is recognized, so nothing is authorized; the reason is kept for the tool that asks.
    return {
      recognized: [],
      standings: [
        {
          designation: "(unreadable)",
          authorized: false,
          basis: [],
          refusals: [`the designations cannot be read: ${messageOf(error)}`],
        },
      ],
    };
  }
  const malformed = designationSetErrors(set);
  return {
    recognized: set.map((d) => d.id),
    standings: set.map((d): OperationalStanding => {
      if (malformed.length > 0) {
        return {
          designation: d.id,
          authorized: false,
          basis: [],
          refusals: [`the designations are not a valid set: ${malformed.join("; ")}`],
        };
      }
      if (d.predecessor === null) {
        return { designation: d.id, authorized: true, basis: [FIRST_DESIGNATION_BASIS], refusals: [] };
      }
      let refusals: string[];
      try {
        refusals = refusalsOf(d);
      } catch (error) {
        refusals = [`its standing cannot be judged: ${messageOf(error)}`];
      }
      return refusals.length === 0
        ? {
            designation: d.id,
            authorized: true,
            basis: [
              `${successorStatusRel(d.id)} shows every gate with evidence of its own and no blocker, and is what its evidence derives`,
            ],
            refusals: [],
          }
        : { designation: d.id, authorized: false, basis: [], refusals };
    }),
  };
}

/** The committed designations `a` authorizes, in sequence order. */
export function authorizedDesignations(repoRoot: string, a: OperationalAuthorization): ProgramDesignation[] {
  let set: ProgramDesignation[];
  try {
    set = readDesignations(repoRoot);
  } catch {
    return [];
  }
  return set.filter((d) => isAuthorized(a, d.id));
}

/** One line per designation, for a tool's output. */
export function authorizationSummary(a: OperationalAuthorization): string[] {
  return a.standings.map((s) =>
    s.authorized
      ? `${s.designation}: AUTHORIZED for operational use (${s.basis.join("; ")})`
      : `${s.designation}: recognized, NOT authorized for operational use (${s.refusals.join("; ")})`,
  );
}

/**
 * The authorization a caller that judges no successor evidence may assume: the first designation (no predecessor)
 * authorized, every successor refused. Pure, for probes and fixtures that pass their own designation set; it can
 * only withhold authorization that operationalAuthorization would give, never give what it would withhold.
 */
export function firstDesignationAuthorization(set: readonly ProgramDesignation[]): OperationalAuthorization {
  const malformed = designationSetErrors(set);
  return {
    recognized: set.map((d) => d.id),
    standings: set.map((d) =>
      malformed.length > 0
        ? {
            designation: d.id,
            authorized: false,
            basis: [],
            refusals: [`the designations are not a valid set: ${malformed.join("; ")}`],
          }
        : d.predecessor === null
          ? { designation: d.id, authorized: true, basis: [FIRST_DESIGNATION_BASIS], refusals: [] }
          : {
              designation: d.id,
              authorized: false,
              basis: [],
              refusals: [`a successor is authorized only by its own evidence, which this caller did not judge`],
            },
    ),
  };
}
