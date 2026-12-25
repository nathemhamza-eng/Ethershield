# EtherShield - final demonstration (PDF section 9) on a LOCAL Anvil node.
#   1. start Anvil           2. deploy vulnerable + fixed contracts
#   3. reproduce the flaws   4. show the fixes block them
#   5. live reentrancy demo  6. (optional) Slither report
#
# Usage:  powershell -ExecutionPolicy Bypass -File scripts\demo.ps1 [-Slither]
param([switch]$Slither)

$ErrorActionPreference = "Continue"
$env:PATH = "$HOME\.foundry\bin;$env:PATH"
$RPC = "http://127.0.0.1:8545"
Set-Location (Split-Path $PSScriptRoot -Parent)

$anvil = Start-Process anvil -PassThru -WindowStyle Hidden
try {
    Start-Sleep 3

    Write-Host "`n### 1. Deploy every vulnerable + fixed contract on Anvil" -ForegroundColor Cyan
    forge script script/DeployLab.s.sol --rpc-url $RPC --broadcast 2>&1 | Select-String "Vulnerable|Secure|GovToken|ONCHAIN" | Select-Object -Unique

    Write-Host "`n### 2. EXPLOIT tests: each one PASSES = the flaw is reproduced (before the fix)" -ForegroundColor Red
    forge test --match-path "test/exploits/*" 2>&1 | Select-String "^\[|Suite result|Ran "

    Write-Host "`n### 3. FIX tests: the same attacks are now blocked (after the fix)" -ForegroundColor Green
    forge test --match-path "test/fixes/*" 2>&1 | Select-String "^\[|Suite result|Ran "

    Write-Host "`n### 4. Live reentrancy on the Anvil chain (vulnerable then fixed vault)" -ForegroundColor Yellow
    forge script script/DemoReentrancy.s.sol --rpc-url $RPC --broadcast 2>&1 | Select-String "===", " wei\)", "Attack", "Victim", "ONCHAIN"

    if ($Slither) {
        Write-Host "`n### 5. Slither static analysis" -ForegroundColor Cyan
        slither . --config-file slither.config.json 2>&1 | Select-Object -Last 60
    }
}
finally {
    Stop-Process $anvil.Id -Force -ErrorAction SilentlyContinue
}
Write-Host "`nFront-running with real transaction ordering: scripts\demo-frontrun.ps1"
