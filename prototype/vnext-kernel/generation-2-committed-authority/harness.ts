/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE TOOLING — NOT PRODUCTION.
 *
 * What the committed-authority suites share: worlds, the calldata of the three acts the successor adds or changes
 * (`commitExit`, `commitRecovery`, `retire`), and the inherited acts the world's own helpers cannot sign for a chosen
 * profile or a chosen roster (a rotation, a binding, a recovery proposal).
 *
 * Every digest is MIRRORED here from the action tags and the parameter shapes. Nothing asks the kernel what to sign,
 * for the reason the Generation-2 fixture gives: a harness that asks the contract what to sign cannot detect a
 * contract that signs the wrong thing. The two possession digests are the exception the fixture already makes; they
 * are public views a wallet would call.
 *
 * "ARMED" MEANS THE FLOOR MANDATES A SECOND FACTOR. IT DOES NOT MEAN A POST-QUANTUM SIGNATURE IS CHECKED. Under the
 * ungated fixture the second factor is a second ECDSA key behind a stand-in verifier, and under the root it is an
 * attestor's ECDSA statement. These suites establish WHICH PATHS ask for the second factor. They cannot establish
 * that the second factor resists anything.
 */
import { ethers } from "../test/connection.js";
import type { CompiledUnit } from "../erc20-spend-plane/compile.js";
import { GENERATION_2 } from "../generation-2/compile.js";
import {
  ACTION,
  DESTINATION_GENERATION,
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
import { committedUnit } from "./compile.js";

export const PROBE_GAS = 1_500_000n;
export const NORMAL = 0n;
export const CONTAINED = 1n;
export const MIGRATION_ONLY = 3n;
export const RETIRED = 4n;

const COMMIT_EXIT = ethers.id("COMMIT_EXIT");
const COMMIT_RECOVERY = ethers.id("COMMIT_RECOVERY");
const RETIRE_MIGRATION = ethers.id("RETIRE_MIGRATION");
const abi = ethers.AbiCoder.defaultAbiCoder();

export type Options = Partial<Parameters<typeof deployGen2World>[0]>;

/** Born with the second factor mandatory: the profile a commitment is meant to be made under. */
export const armedWorld = (
  label: string,
  more: Options = {},
  unit: CompiledUnit = committedUnit(),
): Promise<Gen2World> => deployGen2World({ label, implOverride: unit, ...more });

/** Born on the ECDSA-only floor: the whole active profile is one classical key. */
export const classicalWorld = (
  label: string,
  more: Options = {},
  unit: CompiledUnit = committedUnit(),
): Promise<Gen2World> => deployGen2World({ label, ecdsaOnlyFloor: true, implOverride: unit, ...more });

export interface Destination {
  readonly vault: string;
  readonly codeHash: string;
  readonly generation: bigint;
}

/** The world's own destination, as the world's binding helper names it. */
export const destinationOf = (w: Gen2World): Destination => ({
  vault: w.destination,
  codeHash: w.destinationCodeHash,
  generation: DESTINATION_GENERATION,
});

export const NO_DESTINATION: Destination = { vault: ethers.ZeroAddress, codeHash: ethers.ZeroHash, generation: 0n };

/** The word `commitExit` stores for a destination, computed here and never read back. */
export const exitCommitmentOf = (d: Destination): string =>
  ethers.keccak256(abi.encode(["address", "bytes32", "uint64"], [d.vault, d.codeHash, d.generation]));

/** The word `commitRecovery` stores for a backup. */
export const recoveryCommitmentOf = (signer: string, pqKeyHash: string, verifier: string): string =>
  ethers.keccak256(abi.encode(["address", "bytes32", "address"], [signer, pqKeyHash, verifier]));

export interface CredentialLeg {
  /** The ECDSA key that signs. Default: the world's credential. */
  readonly credential?: ethers.SigningKey;
  /**
   * The second factor. Default: the world's, when the floor mandates one. `null`: none at all. `"public-key-only"`:
   * the genuine public key, which every earlier act published, beside a signature its holder never made.
   */
  readonly pq?: ethers.SigningKey | null | "public-key-only";
  readonly nonce?: bigint;
  readonly deadline?: bigint;
  /** Sign for this credential generation instead of the live one. */
  readonly credentialGeneration?: bigint;
  /** Sign for this vault instead of the world's. */
  readonly forVault?: string;
}

async function secondFactor(
  w: Gen2World,
  digest: string,
  pq: CredentialLeg["pq"],
): Promise<{ sig: string; key: string }> {
  if (pq === null) return { sig: "0x", key: "0x" };
  if (pq === "public-key-only") return { sig: sign(w.credKey, digest), key: pqKeyBytes(w.pqKey) };
  const mandatory = ((await w.vault.securityFloor()) as { requirePq: boolean }).requirePq;
  if (pq === undefined && !mandatory) return { sig: "0x", key: "0x" };
  return pqLegOf(w, digest, (await w.vault.pqVerifier()) as string, pq ?? w.pqKey);
}

/** One act of the credential, in the credential's nonce domain, under whatever profile `o` can muster. */
async function credentialAct(
  w: Gen2World,
  actionType: string,
  params: string,
  o: CredentialLeg,
): Promise<{ nonce: bigint; deadline: bigint; ecdsaSig: string; pqSig: string; pqKey: string }> {
  const nonce = o.nonce ?? (await currentNonce(w, DOMAIN.CREDENTIAL));
  const deadline = o.deadline ?? FAR_DEADLINE;
  const digest = digestOf({
    chainId: w.chainId,
    vault: o.forVault ?? w.vaultAddress,
    kernelGeneration: GENERATION_2,
    actionType,
    authorityGeneration: o.credentialGeneration ?? ((await w.vault.credentialGeneration()) as bigint),
    params,
    domain: DOMAIN.CREDENTIAL,
    nonce,
    deadline,
  });
  const leg = await secondFactor(w, digest, o.pq);
  return { nonce, deadline, ecdsaSig: sign(o.credential ?? w.credKey, digest), pqSig: leg.sig, pqKey: leg.key };
}

export interface CommitExitOptions extends CredentialLeg {
  /** Sign for this slot, and submit for the other one. */
  readonly signedSlot?: number;
  /** Sign for this destination, and submit the one given. */
  readonly signedDestination?: Destination;
}

export async function commitExitCalldata(
  w: Gen2World,
  slot: number,
  d: Destination,
  o: CommitExitOptions = {},
): Promise<string> {
  const signed = o.signedDestination ?? d;
  const params = ethers.keccak256(
    abi.encode(
      ["uint256", "address", "bytes32", "uint64"],
      [o.signedSlot ?? slot, signed.vault, signed.codeHash, signed.generation],
    ),
  );
  const act = await credentialAct(w, COMMIT_EXIT, params, o);
  return w.vault.interface.encodeFunctionData("commitExit", [
    slot,
    [d.vault, d.codeHash, d.generation],
    act.nonce,
    act.deadline,
    act.ecdsaSig,
    act.pqSig,
    act.pqKey,
  ]);
}

export interface Backup {
  readonly cred: ethers.SigningKey;
  readonly pq: ethers.SigningKey;
  /** The verifier the backup would be installed with. */
  readonly verifier: string;
}

export interface CommitRecoveryOptions extends CredentialLeg {
  /** Who signs the backup's ECDSA possession statement. Default: the backup. */
  readonly popCred?: ethers.SigningKey;
  /** Who signs the backup's second-factor possession statement. Default: the backup. */
  readonly popPq?: ethers.SigningKey;
  /** The vault whose possession statement is signed. Default: the world's. */
  readonly popVault?: ethers.Contract;
}

/** `backup === null` is the revocation: a zero signer beside a zero key hash and a zero verifier, which are signed too. */
export async function commitRecoveryCalldata(
  w: Gen2World,
  backup: Backup | null,
  o: CommitRecoveryOptions = {},
): Promise<string> {
  const signer = backup ? addrOf(backup.cred) : ethers.ZeroAddress;
  const pqKeyHash = backup ? pqHash(backup.pq) : ethers.ZeroHash;
  const verifier = backup ? backup.verifier : ethers.ZeroAddress;
  let change = { newSigner: signer, newPqKeyHash: pqKeyHash, newPqKey: "0x", newEcdsaPop: "0x", newPqPop: "0x" };
  if (backup) {
    const pop = (await (o.popVault ?? w.vault).credentialPossessionDigest(signer, pqKeyHash)) as string;
    change = {
      ...change,
      newPqKey: pqKeyBytes(backup.pq),
      newEcdsaPop: sign(o.popCred ?? backup.cred, pop),
      newPqPop: pqLegOf(w, pop, backup.verifier, o.popPq ?? backup.pq).sig,
    };
  }
  const act = await credentialAct(w, COMMIT_RECOVERY, recoveryCommitmentOf(signer, pqKeyHash, verifier), o);
  return w.vault.interface.encodeFunctionData("commitRecovery", [
    change,
    verifier,
    act.nonce,
    act.deadline,
    act.ecdsaSig,
    act.pqSig,
    act.pqKey,
  ]);
}

export interface RetireOptions {
  readonly indices?: number[];
  readonly credential?: ethers.SigningKey;
  readonly pq?: CredentialLeg["pq"];
  /** A quorum proof by a roster other than the world's. */
  readonly prove?: (digest: string) => QuorumProof;
}

/** A retirement of the STANDING binding: the quorum, and the credential's whole active profile. */
export async function retireCalldata(w: Gen2World, o: RetireOptions = {}): Promise<string> {
  const binding = await w.vault.migration();
  const params = ethers.keccak256(
    abi.encode(
      ["address", "bytes32", "uint64", "uint64"],
      [binding[0], binding[1], binding[3], await w.vault.credentialGeneration()],
    ),
  );
  const nonce = await currentNonce(w, DOMAIN.MIGRATION);
  const digest = digestOf({
    chainId: w.chainId,
    vault: w.vaultAddress,
    kernelGeneration: GENERATION_2,
    actionType: RETIRE_MIGRATION,
    authorityGeneration: (await w.vault.guardianGeneration()) as bigint,
    params,
    domain: DOMAIN.MIGRATION,
    nonce,
    deadline: FAR_DEADLINE,
  });
  const leg = await secondFactor(w, digest, o.pq);
  return w.vault.interface.encodeFunctionData("retire", [
    o.prove ? o.prove(digest) : quorum(w, digest, o.indices ?? [0, 1]),
    nonce,
    FAR_DEADLINE,
    sign(o.credential ?? w.credKey, digest),
    leg.sig,
    leg.key,
  ]);
}

/**
 * The classical conjunction's binding of `d`, by the guardians at `indices`. The world's own helper always signs with
 * the first two; a history in which the quorum is NOT available signs with fewer.
 */
export async function bindCalldataBy(
  w: Gen2World,
  d: Destination,
  indices: number[],
  credential?: ethers.SigningKey,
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
    sign(credential ?? w.credKey, digest),
  ]);
}

/** A recovery proposal by the guardians at `indices`. */
export async function recoveryCalldataBy(
  w: Gen2World,
  signer: string,
  pqKeyHash: string,
  verifier: string,
  indices: number[],
  prove?: (digest: string) => QuorumProof,
): Promise<string> {
  const nonce = await currentNonce(w, DOMAIN.GUARDIAN);
  const digest = await guardianDigest(
    w,
    ACTION.RECOVER,
    recoveryCommitmentOf(signer, pqKeyHash, verifier),
    DOMAIN.GUARDIAN,
    nonce,
  );
  return w.vault.interface.encodeFunctionData("initiateRecovery", [
    signer,
    pqKeyHash,
    verifier,
    prove ? prove(digest) : quorum(w, digest, indices),
    nonce,
    FAR_DEADLINE,
  ]);
}

/** A quorum proof by a roster other than the world's: the keys in ascending address order, as the kernel demands. */
export function proofBy(keys: ethers.SigningKey[], indices: number[] = [0, 1]): (digest: string) => QuorumProof {
  return (digest) => ({
    members: keys.map(addrOf),
    isContract: keys.map(() => false),
    attestingIndices: indices,
    attestations: indices.map((i) => sign(keys[i]!, digest)),
  });
}

export const ascending = (keys: ethers.SigningKey[]): ethers.SigningKey[] =>
  [...keys].sort((a, b) => (BigInt(addrOf(a)) < BigInt(addrOf(b)) ? -1 : 1));

/** A rotation under whatever profile `o` can muster, with possession proven by the incoming keys. */
export async function rotateCalldataUnder(
  w: Gen2World,
  newCred: ethers.SigningKey,
  newPq: ethers.SigningKey,
  o: CredentialLeg = {},
): Promise<string> {
  const signer = addrOf(newCred);
  const pqKeyHash = pqHash(newPq);
  const pop = (await w.vault.credentialPossessionDigest(signer, pqKeyHash)) as string;
  const act = await credentialAct(
    w,
    ACTION.ROTATE,
    ethers.keccak256(abi.encode(["address", "bytes32"], [signer, pqKeyHash])),
    o,
  );
  return w.vault.interface.encodeFunctionData("rotateCredential", [
    {
      newSigner: signer,
      newPqKeyHash: pqKeyHash,
      newPqKey: pqKeyBytes(newPq),
      newEcdsaPop: sign(newCred, pop),
      newPqPop: pqLegOf(w, pop, (await w.vault.pqVerifier()) as string, newPq).sig,
    },
    act.nonce,
    act.deadline,
    act.ecdsaSig,
    act.pqSig,
    act.pqKey,
  ]);
}

/**
 * The verifier at `address` stops answering: every call to it reverts from now on. A TEST-ONLY MODEL of a plane that
 * has died, by the node's own code-replacement call. It stands for an attestor that is gone, a precompile withdrawn,
 * a verifier found broken and abandoned: whatever leaves `_authorise` unable to pass for anyone.
 */
export async function killVerifier(address: string): Promise<void> {
  await ethers.provider.send("hardhat_setCode", [address, "0x60006000fd"]);
}

export const exits = async (w: Gen2World): Promise<string[]> =>
  (await Promise.all([w.vault.exitCommitments(0), w.vault.exitCommitments(1)])) as string[];
