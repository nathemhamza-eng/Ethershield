# EtherShield – Ethereum Smart Contract Security & Exploitation Lab

Educational lab (cahier des charges *EtherShield*): develop, exploit **in a controlled way**, audit and fix
Solidity smart contracts on a **local Ethereum network only** (Anvil) with fictitious accounts and ETH.

Stack imposed by the specification: **Anvil** (local chain) · **Solidity** · **Forge** (tests, fuzzing, invariants) ·
**Slither** (audit) · **OpenZeppelin** (protection) · **Git/GitHub**.

> ⚠️ Never use a real private key or a public network. The keys in `scripts/` and `script/` are Anvil's public
> development keys. Never test third-party contracts without explicit authorisation (spec §8).

## Vulnerabilities covered

| # | Vulnerability | Vulnerable contract (`src/vulnerable`) | Fixed contract (`src/fixed`) | Exploit test (`test/exploits`) | Protection test (`test/fixes`) |
|---|---------------|---------------------------------------|------------------------------|--------------------------------|--------------------------------|
| 1 | Reentrancy | `VulnerableVault` | `SecureVault` (CEI + `ReentrancyGuard`) | `VaultExploit` | `VaultFix` + invariants |
| 2 | Access control | `VulnerableToken` | `SecureToken` (`AccessControl`) | `TokenExploit` | `TokenFix` + invariant |
| 3 | `tx.origin` | `VulnerableWallet` | `SecureWallet` (`Ownable`) | `TxOriginExploit` | `WalletFix` |
| 4 | Signature replay | `VulnerableSignatureVault` | `SecureSignatureVault` (EIP-712, nonce, deadline) | `SignatureReplayExploit` | `SignatureReplayFix` |
| 5 | Governance / flash loan | `VulnerableGovernance` | `SecureGovernance` + `GovToken` (`ERC20Votes` snapshots) | `GovernanceExploit` | `GovernanceFix` |
| 6 | Front-running / MEV | `VulnerableBounty` | `SecureBounty` (commit-reveal) | `FrontRunningExploit` | `FrontRunningFix` |
| 7 | Denial of Service | `VulnerableAuction` | `SecureAuction` (pull payments) | `DoSExploit` | `DoSFix` + invariant |

Also in the repo: `src/Transaction.sol` (hardened ETH transfer contract with its own tests), `src/attackers/`
(exploit helper for the Anvil demo), `test/mocks/FlashLender.sol`.

## Repository layout

```
src/vulnerable/   deliberately vulnerable contracts (LAB ONLY)
src/fixed/        remediated contracts (OpenZeppelin based)
src/attackers/    exploit helper used by the live demo
test/exploits/    tests that REPRODUCE each flaw (pass = exploit works)
test/fixes/       tests proving the fix BLOCKS the exploit + fuzz
test/invariants/  stateful invariant tests (solvency, no unauthorised mint)
script/           Forge scripts: DeployLab (all contracts), DemoReentrancy (live)
scripts/          PowerShell demos: demo.ps1, demo-frontrun.ps1
audit/            AUDIT_REPORT.md + raw Slither output
docs/             REPRODUCTION.md (how to run and test everything)
```

## Quick start

```shell
git submodule update --init --recursive   # forge-std + OpenZeppelin
forge build
forge test                                # 69 tests
forge test --match-path "test/exploits/*" # before the fix: attacks succeed
forge test --match-path "test/fixes/*"    # after the fix: attacks fail
forge test --match-path "test/invariants/*"
slither . --config-file slither.config.json
```

Live demo on Anvil (PowerShell): `scripts\demo.ps1 [-Slither]` and `scripts\demo-frontrun.ps1`.

Full instructions, expected output and the testing strategy: [`docs/REPRODUCTION.md`](docs/REPRODUCTION.md).
Audit report: [`audit/AUDIT_REPORT.md`](audit/AUDIT_REPORT.md).
