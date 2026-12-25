# EtherShield - live front-running / MEV demo on a LOCAL Anvil node (PDF section 3 + 9)
#
# Anvil is switched to manual mining so that two transactions sit in the mempool at the
# same time. Block production orders them by gas price (like a real validator would),
# so the attacker who copies the victim's calldata with a higher tip is executed first.
#   PART 1: VulnerableBounty -> the searcher steals the reward.
#   PART 2: SecureBounty (commit-reveal) -> the copied reveal reverts, the victim wins.
#
# Usage:  powershell -ExecutionPolicy Bypass -File scripts\demo-frontrun.ps1
# Only Anvil's public dev keys (fictitious ETH) are used. NEVER put a real key here.

$ErrorActionPreference = "Continue"
$env:PATH = "$HOME\.foundry\bin;$env:PATH"
$RPC      = "http://127.0.0.1:8545"
$VICTIM   = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"   # anvil #1
$SEARCHER = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"   # anvil #2
$victimAddr   = (cast wallet address --private-key $VICTIM)
$searcherAddr = (cast wallet address --private-key $SEARCHER)
$answer = "ethershield-secret"
$answerHash = (cast keccak $answer)

function Show-Balances($label) {
    $v = cast from-wei (cast balance $victimAddr   --rpc-url $RPC)
    $s = cast from-wei (cast balance $searcherAddr --rpc-url $RPC)
    Write-Host ("[{0}] victim = {1} ETH | searcher = {2} ETH" -f $label, $v, $s)
}
function Receipt-Status($hash) { return (cast receipt $hash status --rpc-url $RPC) }
function Deployed($out) { return ($out | Select-String "Deployed to: (0x[0-9a-fA-F]{40})").Matches[0].Groups[1].Value }

$anvil = Start-Process anvil -PassThru -WindowStyle Hidden
try {
    Start-Sleep 3
    Set-Location (Split-Path $PSScriptRoot -Parent)

    Write-Host "`n=== PART 1: VulnerableBounty (front-runnable) ===" -ForegroundColor Yellow
    $out = forge create src/vulnerable/VulnerableBounty.sol:VulnerableBounty --rpc-url $RPC --private-key $VICTIM `
            --value 5ether --broadcast --constructor-args $answerHash 2>&1
    $bounty = Deployed $out
    Write-Host "VulnerableBounty deployed at $bounty holding 5 ETH"
    Show-Balances "before"

    cast rpc evm_setAutomine false --rpc-url $RPC | Out-Null          # manual mining: txs wait in the mempool
    $vh = cast send $bounty "solve(string)" $answer --private-key $VICTIM   --legacy --gas-price 2gwei   --gas-limit 200000 --async --rpc-url $RPC
    Write-Host "victim   tx (gas price 2 gwei)  : $vh"
    # The searcher reads the victim's pending tx, copies the calldata and outbids him.
    $sh = cast send $bounty "solve(string)" $answer --private-key $SEARCHER --legacy --gas-price 50gwei --gas-limit 200000 --async --rpc-url $RPC
    Write-Host "searcher tx (gas price 50 gwei): $sh"
    cast rpc evm_mine --rpc-url $RPC | Out-Null
    Write-Host ("victim   receipt status: {0}  (true = mined OK, false = reverted)" -f (Receipt-Status $vh))
    Write-Host ("searcher receipt status: {0}" -f (Receipt-Status $sh))
    Show-Balances "after "
    cast rpc evm_setAutomine true --rpc-url $RPC | Out-Null

    Write-Host "`n=== PART 2: SecureBounty (commit-reveal) ===" -ForegroundColor Green
    $out = forge create src/fixed/SecureBounty.sol:SecureBounty --rpc-url $RPC --private-key $VICTIM `
            --value 5ether --broadcast --constructor-args $answerHash 2>&1
    $sbounty = Deployed $out
    Write-Host "SecureBounty deployed at $sbounty holding 5 ETH"
    Show-Balances "before"

    $salt = cast keccak "victim-salt"
    $commitment = cast keccak (cast abi-encode "f(string,address,bytes32)" $answer $victimAddr $salt)
    cast send $sbounty "commit(bytes32)" $commitment --private-key $VICTIM --rpc-url $RPC | Out-Null
    Write-Host "victim committed (only a hash is public): $commitment"

    cast rpc evm_setAutomine false --rpc-url $RPC | Out-Null
    $vh = cast send $sbounty "reveal(string,bytes32)" $answer $salt --private-key $VICTIM   --legacy --gas-price 2gwei   --gas-limit 300000 --async --rpc-url $RPC
    $sh = cast send $sbounty "reveal(string,bytes32)" $answer $salt --private-key $SEARCHER --legacy --gas-price 50gwei --gas-limit 300000 --async --rpc-url $RPC
    cast rpc evm_mine --rpc-url $RPC | Out-Null
    Write-Host ("searcher (copied reveal, ordered first) status: {0}  -> reverted: no commitment under his address" -f (Receipt-Status $sh))
    Write-Host ("victim   (real reveal)                  status: {0}  -> success" -f (Receipt-Status $vh))
    Show-Balances "after "
    cast rpc evm_setAutomine true --rpc-url $RPC | Out-Null
}
finally {
    Stop-Process $anvil.Id -Force -ErrorAction SilentlyContinue
}
