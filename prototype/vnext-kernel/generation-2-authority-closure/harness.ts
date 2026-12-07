/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE TOOLING — NOT PRODUCTION.
 *
 * What the authority-closure suites share: the closure world, and the calldata of the acts whose signature or
 * signers this kernel changes (`bindMigration`, `initiateRecovery`, `setGuardians`) or adds (`standDown`). The acts
 * it keeps unchanged, `commitExit`, `commitRecovery`, `retire` and a rotation, are the committed-authority harness's.
 *
 * Every digest is MIRRORED here from the action tags and the parameter shapes; nothing asks the kernel what to sign.
 *
 * THE SECOND FACTOR IN THESE SUITES IS A SECOND ECDSA KEY behind a stand-in verifier. They establish WHICH PATHS ask
 * for it and which authority each act takes. They cannot establish that a second factor resists anything.
 */
import { ethers } from "../test/connection.js";
import type { CompiledUnit } from "../erc20-spend-plane/compile.js";
import { GENERATION_2 } from "../generation-2/compile.js";
import {
  ACTION,
  DOMAIN,
  FAR_DEADLINE,
  addrOf,
  bindingParams,
  currentNonce,
  deployGen2World,
  digestOf,
  guardianDigest,
  pqHash,
  pqKeyBytes,
  pqLegOf,
  quorum,
  sign,
  type Gen2World,
  type QuorumProof,
} from "../generation-2/world.js";
import { recoveryCommitmentOf, type Backup, type Destination } from "../generation-2-committed-authority/harness.js";
import { closureUnit } from "./compile.js";

/** The backup's own nonce domain: `DOMAIN_BACKUP` in the kernel. */
export const DOMAIN_BACKUP = 4;
const STAND_DOWN = ethers.id("STAND_DOWN");
const abi = ethers.AbiCoder.defaultAbiCoder();

export type Options = Partial<Parameters<typeof deployGen2World>[0]>;

/** A vault of the committed-authority profile: born with the second factor mandatory, and with nothing committed. */
export const closureWorld = (
  label: string,
  more: Options = {},
  unit: CompiledUnit = closureUnit(),
): Promise<Gen2World> => deployGen2World({ label, implOverride: unit, ...more });

export interface Profile {
  /** The ECDSA key that signs. Default: the world's credential. */
  readonly credential?: ethers.SigningKey;
  /**
   * The second factor. Default: the world's. `null`: none at all. `"public-key-only"`: the genuine public key, which
   * every earlier act published, beside a signature its holder never made.
   */
  readonly pq?: ethers.SigningKey | null | "public-key-only";
  readonly nonce?: bigint;
  readonly deadline?: bigint;
  readonly credentialGeneration?: bigint;
  /** Sign for this vault instead of the world's. */
  readonly forVault?: string;
}

async function secondFactor(w: Gen2World, digest: string, pq: Profile["pq"]): Promise<{ sig: string; key: string }> {
  if (pq === null) return { sig: "0x", key: "0x" };
  if (pq === "public-key-only") return { sig: sign(w.credKey, digest), key: pqKeyBytes(w.pqKey) };
  return pqLegOf(w, digest, (await w.vault.pqVerifier()) as string, pq ?? w.pqKey);
}

/**
 * What a stand-down names: the binding and the request standing when it is signed, by the second each was written.
 * Read from the vault's public getters, as a wallet would read them, at the moment of signing.
 */
export async function standingTriggers(w: Gen2World): Promise<string> {
  const boundAt = (await w.vault.migration())[3] as bigint;
  const executableAt = (await w.vault.recovery())[3] as bigint;
  return ethers.keccak256(abi.encode(["uint64", "uint64"], [boundAt, executableAt]));
}

/** W withdraws every pending trigger. `names` overrides what the statement says it withdraws. */
export async function standDownCalldata(w: Gen2World, o: Profile & { names?: string } = {}): Promise<string> {
  const nonce = o.nonce ?? (await currentNonce(w, DOMAIN.CREDENTIAL));
  const deadline = o.deadline ?? FAR_DEADLINE;
  const digest = digestOf({
    chainId: w.chainId,
    vault: o.forVault ?? w.vaultAddress,
    kernelGeneration: GENERATION_2,
    actionType: STAND_DOWN,
    authorityGeneration: o.credentialGeneration ?? ((await w.vault.credentialGeneration()) as bigint),
    params: o.names ?? (await standingTriggers(w)),
    domain: DOMAIN.CREDENTIAL,
    nonce,
    deadline,
  });
  const leg = await secondFactor(w, digest, o.pq);
  return w.vault.interface.encodeFunctionData("standDown", [
    nonce,
    deadline,
    sign(o.credential ?? w.credKey, digest),
    leg.sig,
    leg.key,
  ]);
}

/** The quorum's trigger for a committed exit: the guardians at `indices`, or a roster of the caller's own. */
export async function bindCalldataQ(
  w: Gen2World,
  d: Destination,
  indices: number[] = [0, 1],
  prove?: (digest: string) => QuorumProof,
): Promise<string> {
  const nonce = await currentNonce(w, DOMAIN.MIGRATION);
  const digest = await guardianDigest(
    w,
    ACTION.BIND_MIGRATION,
    await bindingParams(w, d.vault, d.codeHash, d.generation),
    DOMAIN.MIGRATION,
    nonce,
  );
  return w.vault.interface.encodeFunctionData("bindMigration", [
    [d.vault, d.codeHash, d.generation],
    prove ? prove(digest) : quorum(w, digest, indices),
    nonce,
    FAR_DEADLINE,
  ]);
}

export interface BackupStart {
  /** Who signs the ECDSA half of the statement. Default: the backup. */
  readonly signedBy?: ethers.SigningKey;
  /** Who signs the second half. Default: the backup. */
  readonly secondBy?: ethers.SigningKey;
  readonly nonce?: bigint;
  readonly deadline?: bigint;
  readonly credentialGeneration?: bigint;
  /** Sign for this vault instead of the world's. */
  readonly forVault?: string;
  /** Present these possession bytes instead of a fresh statement: what a `commitRecovery` published. */
  readonly replayPossessionOf?: ethers.Contract;
}

/** The backup starts its own recovery: a fresh statement by both its factors, in its own nonce domain. */
export async function backupStartCalldata(w: Gen2World, b: Backup, o: BackupStart = {}): Promise<string> {
  const signer = addrOf(b.cred);
  const pqKeyHash = pqHash(b.pq);
  const nonce = o.nonce ?? (await currentNonce(w, DOMAIN_BACKUP));
  const deadline = o.deadline ?? FAR_DEADLINE;
  let statement = digestOf({
    chainId: w.chainId,
    vault: o.forVault ?? w.vaultAddress,
    kernelGeneration: GENERATION_2,
    actionType: ACTION.RECOVER,
    authorityGeneration: o.credentialGeneration ?? ((await w.vault.credentialGeneration()) as bigint),
    params: recoveryCommitmentOf(signer, pqKeyHash, b.verifier),
    domain: DOMAIN_BACKUP,
    nonce,
    deadline,
  });
  if (o.replayPossessionOf) {
    statement = (await o.replayPossessionOf.credentialPossessionDigest(signer, pqKeyHash)) as string;
  }
  return w.vault.interface.encodeFunctionData("initiateRecovery", [
    {
      newSigner: signer,
      newPqKeyHash: pqKeyHash,
      newPqKey: pqKeyBytes(b.pq),
      newEcdsaPop: sign(o.signedBy ?? b.cred, statement),
      newPqPop: pqLegOf(w, statement, b.verifier, o.secondBy ?? b.pq).sig,
    },
    b.verifier,
    nonce,
    deadline,
  ]);
}

export interface RosterChange extends Profile {
  /** A quorum proof by a roster other than the world's. */
  readonly prove?: (digest: string) => QuorumProof;
  readonly indices?: number[];
}

/**
 * A roster change: the quorum's attestations AND the whole profile, over the same digest, in the CREDENTIAL's nonce
 * domain. It is W's act as much as the guardians', so it is W's sequence it belongs to.
 */
export async function setGuardiansCalldataW(
  w: Gen2World,
  threshold: bigint,
  members: string[],
  isContract: boolean[],
  o: RosterChange = {},
): Promise<string> {
  const nonce = await currentNonce(w, DOMAIN.CREDENTIAL);
  const params = ethers.keccak256(abi.encode(["uint64", "address[]", "bool[]"], [threshold, members, isContract]));
  const digest = await guardianDigest(w, ACTION.SET_GUARDIANS, params, DOMAIN.CREDENTIAL, nonce);
  const leg = await secondFactor(w, digest, o.pq);
  return w.vault.interface.encodeFunctionData("setGuardians", [
    threshold,
    members,
    isContract,
    o.prove ? o.prove(digest) : quorum(w, digest, o.indices ?? [0, 1]),
    nonce,
    FAR_DEADLINE,
    { ecdsaSig: sign(o.credential ?? w.credKey, digest), pqSig: leg.sig, pqKey: leg.key },
  ]);
}
