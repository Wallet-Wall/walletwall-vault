/**
 * EXPERIMENTAL PROTOTYPE BUILD, ISOLATED. NOT PRODUCTION.
 *
 * Compiles only this folder's contracts and runs only this folder's tests, with its own cache and artifacts. The
 * closure contract is built under the kernel build constraints (solc 0.8.24, optimizer 200 runs, the legacy
 * pipeline). The vendored ML-DSA-65 verifier is NOT compiled here: the suite compiles it with the verifier spike's
 * own pinned compiler path (pq-verifier-spike/lib/compile.ts), unchanged. The simulated network mirrors the spike's.
 */
import { defineConfig } from "hardhat/config";
import hardhatToolboxMochaEthers from "@nomicfoundation/hardhat-toolbox-mocha-ethers";

const HERE = "prototype/vnext-kernel/generation-2-pq-verifier-recovery-closure";

export default defineConfig({
  plugins: [hardhatToolboxMochaEthers],
  paths: {
    sources: `${HERE}/contracts`,
    tests: { mocha: `${HERE}/test` },
    cache: `${HERE}/cache`,
    artifacts: `${HERE}/artifacts`,
  },
  typechain: {
    outDir: `${HERE}/typechain-types`,
  },
  solidity: {
    version: "0.8.24",
    settings: {
      evmVersion: "cancun",
      optimizer: {
        enabled: true,
        runs: 200,
      },
    },
  },
  networks: {
    hardhatMainnet: {
      type: "edr-simulated",
      chainType: "l1",
      hardfork: "osaka",
      blockGasLimit: 40_000_000,
      allowUnlimitedContractSize: false,
      initialBaseFeePerGas: 0,
    },
  },
});
