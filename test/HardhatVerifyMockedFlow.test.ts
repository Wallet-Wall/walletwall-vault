/**
 * The manual explorer-verification flow (docs/Deployments.md, "Source verification (explorer)"), exercised end to end
 * against mocked responses.
 *
 * Nothing in this repository submits sources to an explorer: verification is a manual step that needs an API key, and
 * no other test runs it. @nomicfoundation/hardhat-verify brings its own copies of Hardhat's utility packages
 * (hardhat-utils, hardhat-errors, undici), beside the ones Hardhat core loads, so this is the one place where the two
 * sets meet. These tests run the plugin's public entry point and its `verify etherscan` task inside a second Hardhat
 * runtime whose only network and only explorer are one HTTP server on 127.0.0.1, started by the test:
 *
 *   - /rpc           a JSON-RPC stub that answers eth_chainId and eth_getCode, and refuses every other method
 *   - /explorer/api  an Etherscan-shaped API whose answers each test scripts
 *
 * No live submission and no credential: the API key is a fixed placeholder, and for the duration of the suite the
 * proxy environment variables point at the same server, so a request to any other host would arrive there as a proxy
 * request and fail the test instead of leaving the machine. Loopback requests are never proxied.
 */
import { expect } from "chai";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import { verifyContract } from "@nomicfoundation/hardhat-verify/verify";
import { createHardhatRuntimeEnvironment } from "hardhat/hre";
import type { HardhatRuntimeEnvironment } from "hardhat/types/hre";

import baseConfig from "../hardhat.config";
import { ethers } from "./helpers/connection";

/** Base Sepolia's id: any id that is not a local development chain's (31337, 1337) would do. */
const CHAIN_ID = 84532;
/** A placeholder, not a credential: it authenticates to nothing but the stub below. */
const PLACEHOLDER_KEY = "MOCK-EXPLORER-KEY-NOT-A-CREDENTIAL";
const PROXY_VARS = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"] as const;
const SIMULATOR = "contracts/StablecoinVaultSimulator.sol:StablecoinVaultSimulator";

interface ExplorerCall {
  method: string;
  action: string | null;
  query: Record<string, string>;
  form: Record<string, string>;
}
type ExplorerAnswer = { status?: number; body: unknown } | { status: number; raw: string };

interface Stub {
  base: string;
  /** Deployed runtime code by lower-case address; anything else has no code. */
  code: Map<string, string>;
  chainId: number;
  rpcMethods: string[];
  explorerCalls: ExplorerCall[];
  /** Requests that are neither the RPC stub's nor the explorer stub's: there must never be one. */
  stray: string[];
  /** Scripted answers, by action, consumed in order; the last one repeats. */
  script: Record<string, ExplorerAnswer[]>;
  close(): Promise<void>;
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString("utf8");
}

async function startStub(): Promise<Stub> {
  const stub: Stub = {
    base: "",
    code: new Map(),
    chainId: CHAIN_ID,
    rpcMethods: [],
    explorerCalls: [],
    stray: [],
    script: {},
    close: async () => undefined,
  };
  const rpcAnswer = (call: { id?: unknown; method?: string; params?: unknown[] }) => {
    stub.rpcMethods.push(String(call.method));
    const reply = (result: unknown) => ({ jsonrpc: "2.0", id: call.id ?? null, result });
    if (call.method === "eth_chainId") return reply(`0x${stub.chainId.toString(16)}`);
    if (call.method === "eth_getCode") {
      return reply(stub.code.get(String(call.params?.[0]).toLowerCase()) ?? "0x");
    }
    return { jsonrpc: "2.0", id: call.id ?? null, error: { code: -32601, message: `not stubbed: ${call.method}` } };
  };
  const server: Server = createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? "/", "http://stub.invalid");
      const send = (status: number, text: string, type = "application/json") => {
        res.writeHead(status, { "content-type": type });
        res.end(text);
      };
      const body = await readBody(req);
      // A proxied request carries an absolute URL; a request for another path is not one of ours either.
      const absolute = /^[a-z]+:\/\//i.test(req.url ?? "");
      if (!absolute && url.pathname === "/rpc" && req.method === "POST") {
        const parsed = JSON.parse(body) as unknown;
        const answer = Array.isArray(parsed) ? parsed.map(rpcAnswer) : rpcAnswer(parsed as { method?: string });
        return send(200, JSON.stringify(answer));
      }
      if (!absolute && url.pathname === "/explorer/api") {
        const query = Object.fromEntries(url.searchParams);
        const action = query.action ?? null;
        stub.explorerCalls.push({
          method: String(req.method),
          action,
          query,
          form: Object.fromEntries(new URLSearchParams(body)),
        });
        const answers = stub.script[String(action)] ?? [];
        const answer = answers.length > 1 ? answers.shift() : answers[0];
        if (answer === undefined) return send(500, JSON.stringify({ status: "0", result: `unscripted ${action}` }));
        if ("raw" in answer) return send(answer.status, answer.raw, "text/html");
        return send(answer.status ?? 200, JSON.stringify(answer.body));
      }
      stub.stray.push(`${req.method} ${req.url}`);
      return send(502, JSON.stringify({ error: "not a stubbed endpoint" }));
    })().catch((error: unknown) => {
      stub.stray.push(`handler error: ${String(error)}`);
      res.destroy();
    });
  });
  // An HTTPS request sent through a proxy starts with CONNECT: refuse it and record it.
  server.on("connect", (req, socket) => {
    stub.stray.push(`CONNECT ${req.url}`);
    socket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  stub.base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  stub.close = () =>
    new Promise<void>((resolve, reject) => {
      server.closeAllConnections();
      server.close((error) => (error ? reject(error) : resolve()));
    });
  return stub;
}

const notVerified = { body: { status: "0", message: "NOTOK", result: "Contract source code not verified" } };
const submitted = (guid: string) => ({ body: { status: "1", message: "OK", result: guid } });
const statusOf = (result: string, status = "1") => ({
  body: { status, message: status === "1" ? "OK" : "NOTOK", result },
});

describe("hardhat-verify — the manual explorer verification flow, against mocked responses", function () {
  this.timeout(180_000);

  let stub: Stub;
  let hre: HardhatRuntimeEnvironment;
  let token: string;
  let pqVerifier: string;
  let simulator: string;
  const savedEnv = new Map<string, string | undefined>();
  let logged: string[];
  const realLog = console.log;

  /** A runtime like the repository's, whose default network and only explorer are the stub. */
  const runtime = (apiKey: string, apiUrl = `${stub.base}/explorer/api`) =>
    createHardhatRuntimeEnvironment(
      {
        ...baseConfig,
        networks: { ...baseConfig.networks, "mock-explorer-chain": { type: "http", url: `${stub.base}/rpc` } },
        chainDescriptors: {
          [CHAIN_ID]: {
            name: "Mock explorer chain",
            blockExplorers: {
              etherscan: { name: "MockScan", url: `${stub.base}/explorer`, apiUrl },
            },
          },
        },
        verify: { etherscan: { apiKey }, blockscout: { enabled: false }, sourcify: { enabled: false } },
      },
      { network: "mock-explorer-chain" },
    );
  const args = () => ({ address: simulator, constructorArgs: [token, pqVerifier], contract: SIMULATOR });
  const actions = () => stub.explorerCalls.map((c) => `${c.method} ${c.action}`);
  const submissions = () => stub.explorerCalls.filter((c) => c.action === "verifysourcecode");

  before(async function () {
    stub = await startStub();
    for (const name of PROXY_VARS) savedEnv.set(name, process.env[name]);
    for (const name of ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"]) process.env[name] = stub.base;
    delete process.env.NO_PROXY;
    delete process.env.no_proxy;

    // The three contracts docs/Deployments.md names, deployed to the in-process simulated chain; the stubbed RPC then
    // serves the simulator's real runtime code (immutables and constructor arguments included) at its address.
    const Token = await ethers.getContractFactory("MockUSDC");
    const tokenContract = await Token.deploy();
    await tokenContract.waitForDeployment();
    const Verifier = await ethers.getContractFactory("MockMLDSAVerifier");
    const verifierContract = await Verifier.deploy();
    await verifierContract.waitForDeployment();
    const Simulator = await ethers.getContractFactory("StablecoinVaultSimulator");
    const simulatorContract = await Simulator.deploy(
      await tokenContract.getAddress(),
      await verifierContract.getAddress(),
    );
    await simulatorContract.waitForDeployment();
    token = await tokenContract.getAddress();
    pqVerifier = await verifierContract.getAddress();
    simulator = await simulatorContract.getAddress();
    const code = await ethers.provider.getCode(simulator);
    expect(code.length).to.be.greaterThan(2);
    stub.code.set(simulator.toLowerCase(), code);

    hre = await runtime(PLACEHOLDER_KEY);
  });

  beforeEach(function () {
    stub.chainId = CHAIN_ID;
    stub.rpcMethods = [];
    stub.explorerCalls = [];
    stub.script = {};
    logged = [];
    console.log = (...parts: unknown[]) => {
      logged.push(parts.map(String).join(" "));
    };
  });

  afterEach(function () {
    console.log = realLog;
    // Nothing reached for another host, and the chain was only read: no transaction, no account, no signing.
    expect(stub.stray, "requests outside the stub").to.deep.equal([]);
    expect(stub.rpcMethods.filter((m) => m !== "eth_chainId" && m !== "eth_getCode")).to.deep.equal([]);
    for (const call of stub.explorerCalls) {
      expect(call.query.chainid).to.equal(String(CHAIN_ID));
      expect(call.query.apikey).to.equal(PLACEHOLDER_KEY);
    }
    // The key goes to the explorer and nowhere else: it is never printed.
    expect(logged.join("\n")).to.not.include(PLACEHOLDER_KEY);
  });

  after(async function () {
    console.log = realLog;
    for (const [name, value] of savedEnv) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    await stub.close();
  });

  it("submits the standard JSON input once, polls until the explorer passes it, and reports success", async function () {
    stub.script = {
      getsourcecode: [notVerified],
      verifysourcecode: [submitted("guid-minimal")],
      checkverifystatus: [statusOf("Pending in queue"), statusOf("Pass - Verified")],
    };
    expect(await verifyContract(args(), hre)).to.equal(true);
    expect(actions()).to.deep.equal([
      "GET getsourcecode",
      "POST verifysourcecode",
      "GET checkverifystatus",
      "GET checkverifystatus",
    ]);
    const [submission] = submissions();
    expect(submission.form.contractaddress).to.equal(simulator);
    expect(submission.form.codeformat).to.equal("solidity-standard-json-input");
    expect(submission.form.contractname).to.match(/contracts\/StablecoinVaultSimulator\.sol:StablecoinVaultSimulator$/);
    expect(submission.form.compilerversion).to.match(/^v0\.8\.24\+commit\.[0-9a-f]{8}$/);
    // The constructor arguments, ABI-encoded without a selector: the token and the verifier, one word each.
    expect(submission.form.constructorArguments).to.equal(
      ethers.AbiCoder.defaultAbiCoder().encode(["address", "address"], [token, pqVerifier]).slice(2),
    );
    // What is published is the contract's own source and the optimizer this repository configures.
    const input = JSON.parse(submission.form.sourceCode);
    expect(input.language).to.equal("Solidity");
    expect(input.settings.optimizer).to.include({ enabled: true, runs: 200 });
    // KNOWN GAP, pinned so that a change is noticed. The first submission is built from Hardhat's "production" build
    // profile, and Hardhat 3.14.0 resolves that profile from hardhat.config.ts without the configured
    // `evmVersion: "cancun"` (the "default" profile, which compiles and deploys the contracts, has it). The first
    // submission therefore names solc 0.8.24's own default, and a real explorer would have to fall back to the
    // full-input retry below, which does carry cancun. Closing the gap is a compiler-configuration change.
    expect(hre.config.solidity.profiles.default.compilers[0].settings.evmVersion).to.equal("cancun");
    expect(hre.config.solidity.profiles.production.compilers[0].settings.evmVersion).to.equal(undefined);
    expect(input.settings.evmVersion).to.equal("shanghai");
    const sources = Object.keys(input.sources);
    expect(sources.some((s) => s.endsWith("contracts/StablecoinVaultSimulator.sol"))).to.equal(true);
    expect(JSON.stringify(input)).to.not.include(PLACEHOLDER_KEY);
    expect(stub.explorerCalls.filter((c) => c.action === "checkverifystatus").map((c) => c.query.guid)).to.deep.equal([
      "guid-minimal",
      "guid-minimal",
    ]);
    expect(logged.join("\n")).to.include("Contract verified successfully on MockScan");
    expect(logged.join("\n")).to.include(`${stub.base}/explorer/address/${simulator}#code`);
  });

  it("submits nothing for a contract the explorer already lists as verified", async function () {
    stub.script = {
      getsourcecode: [{ body: { status: "1", message: "OK", result: [{ SourceCode: "contract X {}" }] } }],
    };
    expect(await verifyContract(args(), hre)).to.equal(true);
    expect(actions()).to.deep.equal(["GET getsourcecode"]);
    expect(logged.join("\n")).to.include("has already been verified on MockScan");
  });

  it("falls back to the full compiler input, which carries this repository's cancun configuration, and passes with it", async function () {
    stub.script = {
      getsourcecode: [notVerified],
      verifysourcecode: [submitted("guid-minimal"), submitted("guid-full")],
      checkverifystatus: [
        statusOf("Fail - Unable to verify. Compiled contract deployment bytecode does NOT match", "0"),
        statusOf("Pass - Verified"),
      ],
    };
    expect(await verifyContract(args(), hre)).to.equal(true);
    expect(submissions().length).to.equal(2);
    const [minimal, full] = submissions().map((s) => JSON.parse(s.form.sourceCode));
    // The retry is the build the artifacts came from: the configuration docs/Deployments.md records.
    expect(full.settings.evmVersion).to.equal("cancun");
    expect(full.settings.optimizer).to.include({ enabled: true, runs: 200 });
    expect(Object.keys(full.sources).length).to.be.greaterThan(Object.keys(minimal.sources).length);
    for (const s of submissions()) {
      expect(s.form.contractaddress).to.equal(simulator);
      expect(s.form.compilerversion).to.match(/^v0\.8\.24\+commit\.[0-9a-f]{8}$/);
    }
    expect(logged.join("\n")).to.include("Trying again with the full solc input");
    expect(logged.join("\n")).to.include("Contract verified successfully on MockScan");
  });

  it("retries once with the full compiler input when the minimal one is rejected, then fails with the explorer's reason", async function () {
    stub.script = {
      getsourcecode: [notVerified],
      verifysourcecode: [submitted("guid-minimal"), submitted("guid-full")],
      checkverifystatus: [
        statusOf("Fail - Unable to verify. Compiled contract deployment bytecode does NOT match", "0"),
      ],
    };
    let thrown: unknown;
    try {
      await verifyContract(args(), hre);
    } catch (error) {
      thrown = error;
    }
    expect(thrown).to.be.instanceOf(Error);
    const failure = thrown as Error & { number?: number; descriptor?: unknown };
    // A HardhatError of the plugin's own (nested) hardhat-errors, with a number and a descriptor like any other.
    expect(failure.constructor.name).to.equal("HardhatError");
    expect(failure.number).to.be.a("number");
    expect(failure.message).to.include("verification failed");
    expect(failure.message).to.include("does NOT match");
    // Exactly two submissions, never a loop: the minimal input, then the full one.
    expect(submissions().length).to.equal(2);
    const [minimal, full] = submissions().map((s) => Object.keys(JSON.parse(s.form.sourceCode).sources).length);
    expect(full).to.be.greaterThan(minimal);
    expect(stub.explorerCalls.filter((c) => c.action === "checkverifystatus").map((c) => c.query.guid)).to.deep.equal([
      "guid-minimal",
      "guid-full",
    ]);
  });

  it("does not retry a rejection the full input cannot change (wrong constructor arguments)", async function () {
    stub.script = {
      getsourcecode: [notVerified],
      verifysourcecode: [submitted("guid-minimal")],
      checkverifystatus: [
        statusOf("Fail - Unable to verify. Please check if the correct constructor argument was entered.", "0"),
      ],
    };
    let message = "";
    try {
      await verifyContract(args(), hre);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).to.include("correct constructor argument");
    expect(submissions().length).to.equal(1);
  });

  it("stops on an explorer error instead of submitting: an HTTP 500, and a body that is not JSON", async function () {
    stub.script = { getsourcecode: [{ status: 500, body: { status: "0", message: "NOTOK", result: "stub outage" } }] };
    let message = "";
    try {
      await verifyContract(args(), hre);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).to.include("500");
    expect(actions()).to.deep.equal(["GET getsourcecode"]);

    stub.explorerCalls = [];
    stub.script = { getsourcecode: [{ status: 200, raw: "<html>maintenance</html>" }] };
    message = "";
    try {
      await verifyContract(args(), hre);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).to.not.equal("");
    expect(message).to.not.include(PLACEHOLDER_KEY);
    expect(actions()).to.deep.equal(["GET getsourcecode"]);
  });

  it("refuses an address with no code, and an address that is not one, before any submission", async function () {
    stub.script = { getsourcecode: [notVerified] };
    let message = "";
    try {
      await verifyContract({ ...args(), address: "0x000000000000000000000000000000000000dEaD" }, hre);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).to.not.equal("");
    expect(submissions()).to.deep.equal([]);

    stub.explorerCalls = [];
    message = "";
    try {
      await verifyContract({ ...args(), address: "not-an-address" }, hre);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).to.include("not-an-address");
    expect(stub.explorerCalls).to.deep.equal([]);
  });

  it("refuses a local development chain before it contacts the explorer at all", async function () {
    stub.chainId = 31337;
    const local = await runtime(PLACEHOLDER_KEY);
    let message = "";
    try {
      await verifyContract(args(), local);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).to.include("31337");
    expect(stub.explorerCalls).to.deep.equal([]);
  });

  it("refuses to run without an API key rather than sending an empty one", async function () {
    const keyless = await runtime("");
    let message = "";
    try {
      await verifyContract(args(), keyless);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message.toLowerCase()).to.include("api key");
    expect(stub.explorerCalls).to.deep.equal([]);
  });

  it("control: a request to any other host is caught by the stub and fails, so a stray one cannot pass unnoticed", async function () {
    // The same flow with the explorer on a host that is not the stub. The plugin's request goes to the proxy the
    // environment names, which is the stub: it is recorded as a stray request and answered with an error.
    const elsewhere = await runtime(PLACEHOLDER_KEY, "http://explorer.invalid/api");
    let message = "";
    try {
      await verifyContract(args(), elsewhere);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).to.not.equal("");
    expect(stub.stray.length).to.be.greaterThan(0);
    expect(stub.stray.every((s) => s.includes("explorer.invalid"))).to.equal(true);
    expect(stub.explorerCalls).to.deep.equal([]);
    stub.stray = [];
  });

  it("the `verify etherscan` task, as typed on the command line, runs the same flow", async function () {
    stub.script = {
      getsourcecode: [notVerified],
      verifysourcecode: [submitted("guid-task")],
      checkverifystatus: [statusOf("Pass - Verified")],
    };
    await hre.tasks.getTask(["verify", "etherscan"]).run({
      address: simulator,
      constructorArgs: [token, pqVerifier],
      contract: SIMULATOR,
    });
    expect(actions()).to.deep.equal(["GET getsourcecode", "POST verifysourcecode", "GET checkverifystatus"]);
    expect(submissions()[0].form.contractaddress).to.equal(simulator);
    expect(logged.join("\n")).to.include("Contract verified successfully on MockScan");
  });
});
