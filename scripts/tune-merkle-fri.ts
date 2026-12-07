// Compares the FRI settings of a Merkle lookup benchmark: proves it with every useful combination
// of fold rate and number of rounds, then measures the size and the gas cost of verifying every
// proof.
//
// Usage, from the root of the repository, where `<benchmark>` is a benchmark of
// `tools/plonk-vectors/src/bin/merkle.rs`, e.g. `ternary-162-t5x7`, and `<verifier>` is the prefix
// of the names of the libraries of its generated verifier in `contracts/test/generated`, e.g.
// `Ternary162T5X7`:
//
//   (cd tools/plonk-vectors && cargo run --release --bin merkle -- sweep <benchmark> /tmp/sweep)
//   SWEEP_DIRECTORY=/tmp/sweep VERIFIER=<verifier> \
//     npx hardhat run --build-profile production scripts/tune-merkle-fri.ts
//
// The gas is that of a transaction calling `verify` of the generated verifier, which checks the
// proof fully. The FRI settings don't change the circuit, so the verifier of a benchmark verifies
// all its proofs. The DEEP-FRI gas is that of `PlonkHarness.verificationGas`: reading the proof,
// verifying its DEEP-FRI proof, and deriving the challenges, without the algebraic checks.
//
// Every proof is measured under the current calldata pricing (Osaka, EIP-7623) and under Amsterdam,
// where EIP-7976 raises the calldata floor to 64 gas per byte. The table is sorted by the size of
// the proof, or by the total gas with `TARGET=osaka` or `TARGET=amsterdam`. Amsterdam is
// experimental in Hardhat: its base transaction cost is 15,000 gas rather than 21,000.
//
// The proofs are blinded with random values, so the figures vary by a few hundred bytes and a
// little gas between runs.

import { network } from "hardhat";
import { dataLength } from "ethers";
import { pathToFileURL } from "node:url";
import { type TransactionMeasurement, measureTransaction } from "../test/benchmark.js";
import { deployVerifier } from "../test/generated.js";
import { loadPlonkCases } from "../test/vectors.js";

const directory = process.env.SWEEP_DIRECTORY;
if (directory === undefined) {
  throw new Error("set SWEEP_DIRECTORY to the output directory of `merkle sweep`");
}
const verifierName = process.env.VERIFIER;
if (verifierName === undefined) {
  throw new Error("set VERIFIER to the prefix of the names of the generated verifier's libraries");
}
const target = process.env.TARGET ?? "size";
if (target !== "size" && target !== "osaka" && target !== "amsterdam") {
  throw new Error("TARGET must be `size`, `osaka` or `amsterdam`");
}

const osaka = (await network.create()).ethers;
const amsterdam = (await network.create({ override: { hardfork: "amsterdam" } })).ethers;
const harness = await osaka.deployContract("PlonkHarness");
const osakaVerifier = (await deployVerifier(osaka, verifierName)).verifier;
const amsterdamVerifier = (await deployVerifier(amsterdam, verifierName)).verifier;
const osakaAddress = await osakaVerifier.getAddress();
const amsterdamAddress = await amsterdamVerifier.getAddress();
const commitment = (await osakaVerifier.circuit()).commitment;

const rows: {
  name: string;
  proofSize: number;
  osaka?: TransactionMeasurement;
  amsterdamGas?: bigint;
  deepFriGas?: bigint;
}[] = [];
for (const testCase of loadPlonkCases(pathToFileURL(directory + "/"))) {
  if (testCase.circuit.commitment !== commitment) {
    throw new Error(`${testCase.name} isn't a proof of the circuit of ${verifierName}`);
  }
  const data = osakaVerifier.interface.encodeFunctionData("verify", [testCase.scpf]);
  // The estimates throw if the transaction doesn't fit in the gas limit of a transaction
  // (EIP-7825).
  const row: (typeof rows)[number] = { name: testCase.name, proofSize: dataLength(testCase.scpf) };
  try {
    row.osaka = await measureTransaction(osaka, osakaAddress, data);
  } catch {}
  try {
    row.amsterdamGas = await amsterdam.provider.estimateGas({ to: amsterdamAddress, data });
  } catch {}
  try {
    row.deepFriGas = await harness.verificationGas(testCase.circuit, testCase.scpf);
  } catch {}
  rows.push(row);
}

// The smallest or the cheapest first, and the proofs that don't fit in a transaction last.
const key = (row: (typeof rows)[number]) =>
  target === "size"
    ? BigInt(row.proofSize)
    : ((target === "osaka" ? row.osaka?.totalGas : row.amsterdamGas) ?? 2n ** 256n);
rows.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0));
const overTheLimit = "over the limit";
console.table(
  rows.map(({ name, proofSize, osaka, amsterdamGas, deepFriGas }) => ({
    "FRI settings": name,
    "proof bytes": proofSize,
    "Osaka total gas": osaka === undefined ? overTheLimit : Number(osaka.totalGas),
    "Osaka floor binds": osaka?.floorBinds ?? "",
    "Amsterdam total gas": amsterdamGas === undefined ? overTheLimit : Number(amsterdamGas),
    "DEEP-FRI gas": deepFriGas === undefined ? "" : Number(deepFriGas),
  })),
);
