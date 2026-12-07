/**
 * EXPERIMENTAL PROTOTYPE EVIDENCE — NOT PRODUCTION.
 *
 * A SEEDED, MODEL-BASED CAMPAIGN OVER THE BINDING LIFECYCLE. A small reference model of the lifecycle (unbound,
 * pending, executable, then retired by its makers or lapsed, then a fresh binding) predicts, for every step, the exact
 * outcome the kernel must give: the name of the refusal or none. The engine never filters a step out because the model
 * expects a refusal, and it aims a large share of its steps at the five seconds around the two boundaries, each mined
 * at that second.
 *
 * WHAT THE MODEL DOES NOT READ. It never reads the kernel's effective state, its `migration()` flag or any kernel
 * predicate to decide what should happen. It keeps its own clock (the second it asked each transaction to be mined at),
 * its own binding record and its own ledgers, signs every binding and retirement for the state IT believes the vault
 * is in, and compares itself with the chain after every step.
 *
 * WHAT IT SHARES WITH THE KERNEL, AND SO CANNOT CATCH. The model was written from the same rule as the kernel: live
 * until `boundAt + delay + window` unless retired. A mistake in that RULE is in both. What the campaign can find is a
 * place where the kernel does not implement it: a gate reading the wrong field, a boundary off by a second, a path that
 * moves a clock or a nonce, a movement that retires.
 *
 * WHAT IT IS NOT. A bounded vocabulary over one credential, one quorum and one admitted asset; no recovery, rotation or
 * containment, and every binding is made from NORMAL. The deterministic suite covers those at the boundary. "No
 * disagreement found" is not "no disagreement exists", and this is not the Generation-2 admission campaign re-run on
 * these bytes.
 *
 *   npx hardhat --config prototype/vnext-kernel/hardhat.config.ts test \
 *     prototype/vnext-kernel/generation-2-binding-lapse/test/Gen2BindingLapseCampaign.test.ts
 */
import { expect } from "chai";
import { ethers } from "../../test/connection.js";
import { gen2Unit } from "../../generation-2/compile.js";
import {
  ACTION,
  DEFAULT_MINT,
  DESTINATION_GENERATION,
  DOMAIN,
  FAR_DEADLINE,
  UNIT,
  ZERO,
  assetBalance,
  currentNonce,
  deployGen2World,
  deployUnit,
  guardianDigest,
  quorum,
  refusal,
  send,
  sendSpend,
  sign,
  zoo,
  type Gen2World,
} from "../../generation-2/world.js";
import { BIND_DELAY_SECONDS, BIND_LIFETIME_SECONDS, lapseUnit } from "../compile.js";

const SEEDS = 24;
const STEPS = 44;
const STEPS_AFTER_RETIREMENT = 5;
const PROBE_GAS = 1_500_000n;
const DAY = 86_400;
const NATIVE = 1_000n;
const RETIRE_MIGRATION = ethers.id("RETIRE_MIGRATION");
const abi = ethers.AbiCoder.defaultAbiCoder();

/** mulberry32: small, seedable, and good enough to choose steps. */
function prng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface Model {
  clock: number;
  bound: boolean;
  boundAt: number;
  retired: boolean;
  destination: number;
  blocked: boolean[];
  vault: bigint;
  destinations: bigint[];
  recipient: bigint;
  vaultNative: bigint;
  destinationsNative: bigint[];
  spendNonce: bigint;
  migrationNonce: bigint;
  /** What the slot holds, which is not what the kernel enforces: 0 NORMAL, 3 MIGRATION_ONLY, 4 RETIRED. */
  stored: bigint;
}

const live = (m: Model, t: number): boolean => m.bound && (m.retired || t < m.boundAt + BIND_LIFETIME_SECONDS);

type Kind = "bind" | "egressAsset" | "egressNative" | "spend" | "retire" | "toggleBlock" | "fund" | "fundNative";
const KINDS: readonly [Kind, number][] = [
  ["bind", 5],
  ["egressAsset", 4],
  ["egressNative", 2],
  ["spend", 5],
  ["retire", 2],
  ["toggleBlock", 1],
  ["fund", 2],
  ["fundNative", 1],
];

const tally = {
  transitions: 0,
  refusals: 0,
  retirements: 0,
  assetEgresses: 0,
  nativeEgresses: 0,
  spendsAfterALapse: 0,
  staleEgressRefused: 0,
  staleRetireRefused: 0,
  rebindsAfterALapse: 0,
  lapsesAfterAnExecutedEgress: 0,
  blockedEgressRefused: 0,
  alreadyBound: 0,
  tooEarly: 0,
  refusedAfterRetirement: 0,
  egressAfterRetirement: 0,
  atDelayMinusOne: 0,
  atDelay: 0,
  atLapseMinusOne: 0,
  atLapse: 0,
  atLapsePlusOne: 0,
};

async function runSeed(seed: number): Promise<void> {
  const rand = prng(0x5eed0000 + seed);
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rand() * xs.length)]!;
  const w: Gen2World = await deployGen2World({
    label: "lapse-campaign-" + seed,
    ecdsaOnlyFloor: true,
    implOverride: lapseUnit(),
    fundEth: NATIVE,
  });
  const second = await deployUnit(gen2Unit("Gen2SwitchableDestination"), w.deployer);
  const destinations = [w.destination, second.address];
  const codeHashes = [w.destinationCodeHash, ethers.keccak256(await ethers.provider.getCode(second.address))];
  const credentialGeneration = (await w.vault.credentialGeneration()) as bigint;
  const policy = (await w.vault.policyEngine()) as string;
  const stranger = w.vault.connect(w.outsider) as ethers.Contract;

  const m: Model = {
    clock: (await ethers.provider.getBlock("latest"))!.timestamp,
    bound: false,
    boundAt: 0,
    retired: false,
    destination: 0,
    blocked: [false, false],
    vault: DEFAULT_MINT,
    destinations: [0n, 0n],
    recipient: 0n,
    vaultNative: NATIVE,
    destinationsNative: [0n, 0n],
    spendNonce: 0n,
    migrationNonce: 0n,
    stored: 0n,
  };
  let lapsedSinceTheBinding = false;
  let egressedUnderTheBinding = false;
  let afterRetirement = 0;

  for (let step = 0; step < STEPS && afterRetirement < STEPS_AFTER_RETIREMENT; step++) {
    // WHEN. Either a boundary second of the standing binding that is still ahead, or a random stride.
    const edges: [keyof typeof tally, number][] =
      m.bound && !m.retired
        ? [
            ["atDelayMinusOne", m.boundAt + BIND_DELAY_SECONDS - 1],
            ["atDelay", m.boundAt + BIND_DELAY_SECONDS],
            ["atLapseMinusOne", m.boundAt + BIND_LIFETIME_SECONDS - 1],
            ["atLapse", m.boundAt + BIND_LIFETIME_SECONDS],
            ["atLapsePlusOne", m.boundAt + BIND_LIFETIME_SECONDS + 1],
          ]
        : [];
    const ahead = edges.filter(([, t]) => t > m.clock);
    let t: number;
    if (ahead.length > 0 && rand() < 0.55) {
      const [name, at] = pick(ahead);
      t = at;
      tally[name] += 1;
    } else {
      t = m.clock + pick([1, 3_600, DAY, 2 * DAY, 5 * DAY]);
    }

    // WHAT.
    let roll = rand() * KINDS.reduce((s, [, weight]) => s + weight, 0);
    let kind: Kind = "spend";
    for (const [k, weight] of KINDS) {
      if (roll < weight) {
        kind = k;
        break;
      }
      roll -= weight;
    }

    const wasLive = live(m, t);
    if (m.bound && !wasLive && !lapsedSinceTheBinding) {
      lapsedSinceTheBinding = true;
      if (egressedUnderTheBinding) tally.lapsesAfterAnExecutedEgress += 1;
    }
    const context = `seed ${seed} step ${step} ${kind} at +${t - m.boundAt}s of the binding`;
    await ethers.provider.send("evm_setNextBlockTimestamp", [t]);

    if (kind === "toggleBlock") {
      const which = pick([0, 1]);
      await (await zoo(w).setBlocklisted(destinations[which]!, !m.blocked[which])).wait();
      m.blocked[which] = !m.blocked[which];
    } else if (kind === "fund") {
      const amount = pick([1n, UNIT, 25n * UNIT]);
      await (await zoo(w).mint(w.vaultAddress, amount)).wait();
      m.vault += amount;
    } else if (kind === "fundNative") {
      await (await w.deployer.sendTransaction({ to: w.vaultAddress, value: NATIVE })).wait();
      m.vaultNative += NATIVE;
    } else if (kind === "spend") {
      const expected = wasLive ? "BadState" : m.vault < UNIT ? "TransferFailed" : null;
      const seen = await refusal(w, () => sendSpend(w, { to: w.recipient, amount: UNIT, gasLimit: PROBE_GAS }));
      expect(seen, context).to.equal(expected);
      if (expected !== null) tally.refusals += 1;
      if (expected === "BadState" && m.retired) tally.refusedAfterRetirement += 1;
      if (expected === null) {
        m.vault -= UNIT;
        m.recipient += UNIT;
        m.spendNonce += 1n;
        if (lapsedSinceTheBinding) tally.spendsAfterALapse += 1;
      }
    } else if (kind === "bind") {
      const which = pick([0, 1]);
      const expected = m.retired ? "BadState" : wasLive ? "AlreadyBound" : null;
      // Signed for the state the MODEL says the vault is in at this second: NORMAL. No kernel view is consulted.
      const params = ethers.keccak256(
        abi.encode(
          ["address", "bytes32", "uint64", "uint64", "address", "uint8"],
          [destinations[which], codeHashes[which], DESTINATION_GENERATION, credentialGeneration, policy, 0],
        ),
      );
      const digest = await guardianDigest(w, ACTION.BIND_MIGRATION, params, DOMAIN.MIGRATION, m.migrationNonce);
      const data = w.vault.interface.encodeFunctionData("bindMigration", [
        [destinations[which], codeHashes[which], DESTINATION_GENERATION],
        quorum(w, digest),
        m.migrationNonce,
        FAR_DEADLINE,
        sign(w.credKey, digest),
      ]);
      const seen = await refusal(w, () => send(w, data, undefined, PROBE_GAS));
      expect(seen, context).to.equal(expected);
      if (expected !== null) tally.refusals += 1;
      if (expected === "AlreadyBound") tally.alreadyBound += 1;
      if (expected === "BadState") tally.refusedAfterRetirement += 1;
      if (expected === null) {
        if (m.bound) tally.rebindsAfterALapse += 1;
        m.bound = true;
        m.boundAt = t;
        m.destination = which;
        m.migrationNonce += 1n;
        m.stored = 3n;
        lapsedSinceTheBinding = false;
        egressedUnderTheBinding = false;
      }
    } else if (kind === "retire") {
      const expected = !wasLive
        ? "NotBound"
        : m.retired
          ? "BadState"
          : t < m.boundAt + BIND_DELAY_SECONDS
            ? "TooEarly"
            : null;
      // Signed over the MODEL's record of the standing binding, lapsed or not.
      const params = ethers.keccak256(
        abi.encode(
          ["address", "bytes32", "uint64", "uint64"],
          [destinations[m.destination], codeHashes[m.destination], m.boundAt, credentialGeneration],
        ),
      );
      const digest = await guardianDigest(w, RETIRE_MIGRATION, params, DOMAIN.MIGRATION, m.migrationNonce);
      const data = w.vault.interface.encodeFunctionData("retire", [
        quorum(w, digest),
        m.migrationNonce,
        FAR_DEADLINE,
        sign(w.credKey, digest),
      ]);
      const seen = await refusal(w, () => send(w, data, undefined, PROBE_GAS));
      expect(seen, context).to.equal(expected);
      if (expected !== null) tally.refusals += 1;
      if (expected === "TooEarly") tally.tooEarly += 1;
      if (expected === "NotBound" && m.bound) tally.staleRetireRefused += 1;
      if (expected === null) {
        m.retired = true;
        m.migrationNonce += 1n;
        m.stored = 4n;
        tally.retirements += 1;
      }
    } else {
      const native = kind === "egressNative";
      const expected = !wasLive
        ? "NotBound"
        : t < m.boundAt + BIND_DELAY_SECONDS
          ? "TooEarly"
          : !native && m.vault > 0n && m.blocked[m.destination]
            ? "TransferFailed"
            : null;
      const seen = await refusal(w, () =>
        stranger.getFunction("egress").send(native ? ZERO : w.token, { gasLimit: PROBE_GAS }),
      );
      expect(seen, context).to.equal(expected);
      if (expected !== null) tally.refusals += 1;
      if (expected === "TooEarly") tally.tooEarly += 1;
      if (expected === "NotBound" && m.bound) tally.staleEgressRefused += 1;
      if (expected === "TransferFailed") tally.blockedEgressRefused += 1;
      if (expected === null) {
        if (m.retired) tally.egressAfterRetirement += 1;
        if (native && m.vaultNative > 0n) {
          m.destinationsNative[m.destination]! += m.vaultNative;
          m.vaultNative = 0n;
          tally.nativeEgresses += 1;
        }
        if (!native && m.vault > 0n) {
          m.destinations[m.destination]! += m.vault;
          m.vault = 0n;
          tally.assetEgresses += 1;
          egressedUnderTheBinding = true;
        }
      }
    }

    m.clock = t;
    tally.transitions += 1;
    if (m.retired) afterRetirement += 1;

    // THE CHAIN AGAINST THE MODEL, after every step. None of these reads is a function of the clock.
    const binding = await w.vault.migration();
    expect(binding[4], context + ": bound").to.equal(m.bound);
    expect(binding[3], context + ": boundAt moves only on a successful binding").to.equal(BigInt(m.boundAt));
    if (m.bound) expect(binding[0], context + ": the destination").to.equal(destinations[m.destination]);
    expect(await w.vault.safeState(), context + ": the stored state moves only by a binding or a retirement").to.equal(
      m.stored,
    );
    expect(await currentNonce(w, DOMAIN.SPEND), context + ": the spend nonce").to.equal(m.spendNonce);
    expect(await currentNonce(w, DOMAIN.MIGRATION), context + ": the migration nonce never rewinds").to.equal(
      m.migrationNonce,
    );
    expect(await assetBalance(w, w.vaultAddress), context + ": the vault's ledger").to.equal(m.vault);
    expect(await assetBalance(w, destinations[0]!), context + ": destination 0").to.equal(m.destinations[0]);
    expect(await assetBalance(w, destinations[1]!), context + ": destination 1").to.equal(m.destinations[1]);
    expect(await assetBalance(w, w.recipient), context + ": the recipient").to.equal(m.recipient);
    expect(await ethers.provider.getBalance(w.vaultAddress), context + ": the vault's native value").to.equal(
      m.vaultNative,
    );
    expect(await ethers.provider.getBalance(destinations[0]!), context + ": destination 0, native").to.equal(
      m.destinationsNative[0],
    );
    expect(await ethers.provider.getBalance(destinations[1]!), context + ": destination 1, native").to.equal(
      m.destinationsNative[1],
    );
  }
}

describe("Generation-2 binding lapse — seeded model-based campaign", function () {
  this.timeout(1_800_000);

  it(`${SEEDS} seeds of up to ${STEPS} steps: every outcome is the one the lifecycle model predicts`, async function () {
    for (let seed = 0; seed < SEEDS; seed++) await runSeed(seed);
  });

  it("ANTI-VACUITY: the campaign reached every state and crossed every boundary it is about", function () {
    console.log("      campaign tally: " + JSON.stringify(tally));
    expect(tally.transitions).to.be.greaterThan(400);
    for (const key of [
      "retirements",
      "assetEgresses",
      "nativeEgresses",
      "spendsAfterALapse",
      "staleEgressRefused",
      "staleRetireRefused",
      "rebindsAfterALapse",
      "lapsesAfterAnExecutedEgress",
      "blockedEgressRefused",
      "alreadyBound",
      "tooEarly",
      "refusedAfterRetirement",
      "egressAfterRetirement",
      "atDelayMinusOne",
      "atDelay",
      "atLapseMinusOne",
      "atLapse",
      "atLapsePlusOne",
    ] as const) {
      expect(tally[key], key).to.be.greaterThanOrEqual(3);
    }
  });
});
