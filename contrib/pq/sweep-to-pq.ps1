#requires -Version 5.1
<#
.SYNOPSIS
  Sweep safe transparent RCPU UTXOs to a PQ P2WSH address.
.DESCRIPTION
  Pre-activation migration helper. It does not handle confidential (CT)
  outputs, coinbase-maturity policy, or wallet locking.

  PQ outputs are NOT yet wallet-custodied. The encrypted PQ key file is the
  only way to spend the destination; back it up and test recovery first.
  This script is dry-run by default; pass -Broadcast to send.
#>
param(
    [Parameter(Mandatory = $true)][string]$RcpuCli,
    [Parameter(Mandatory = $true)][string]$PqTool,
    [Parameter(Mandatory = $true)][string]$PqAddress,
    [Parameter(Mandatory = $true)][string]$PqKeyFile,
    [int]$MinConf = 1,
    [decimal]$FeeRate = 1.0,
    [switch]$Testnet,
    [switch]$DryRun,
    [switch]$Broadcast
)

$ErrorActionPreference = "Stop"

$cliNetwork = @()
$toolNetwork = @()
if ($Testnet) {
    $cliNetwork = @('-testnet')
    $toolNetwork = @('--testnet')
}

if (-not (Test-Path -LiteralPath $RcpuCli)) {
    throw "rcpu-cli not found: $RcpuCli"
}
if (-not (Test-Path -LiteralPath $PqTool)) {
    throw "rcpu-pq-tool not found: $PqTool"
}
if (-not (Test-Path -LiteralPath $PqKeyFile)) {
    throw "PQ key file not found: $PqKeyFile"
}
if ($DryRun -and $Broadcast) {
    throw "use either -DryRun or -Broadcast, not both"
}
Write-Warning "PQ outputs are not wallet-custodied; the encrypted PQ key file is required to spend them. This helper only sends transparent UTXOs to the PQ address."

# Prove the address belongs to the key file before constructing or broadcasting
# anything. check prompts for the key-file password.
& $PqTool @toolNetwork check --keyfile $PqKeyFile --address $PqAddress
if ($LASTEXITCODE -ne 0) {
    throw "PqAddress does not match PqKeyFile; refusing to sweep"
}

$utxos = & $RcpuCli @cliNetwork listunspent $MinConf | ConvertFrom-Json

# RCPU CT guard: listunspent exposes CT amounts via ct_status. A confidential
# input cannot be spent by this legacy v2 sweep (bad-txns-v2-spend-ct), so fail
# with an actionable message instead of letting the broadcast fail at the end.
$confidential = @($utxos | Where-Object {
    $_.spendable -eq $true -and
    ($_.PSObject.Properties['ct_status'] -and $_.ct_status -ne 'explicit')
})
if ($confidential.Count -gt 0) {
    throw ("found {0} confidential UTXO(s); migrate them to a transparent rcpu1 address first with contrib/ct/sweep-to-transparent.ps1, then retry this PQ sweep" -f $confidential.Count)
}

# Only script types whose signed size is predictable are swept automatically.
# P2SH and P2WSH are skipped: a P2SH multisig input can be several hundred vB,
# so a fixed estimate could leave the sweep below the minimum relay fee.
$sweptTypes = @("witness_v0_keyhash", "pubkeyhash", "pubkey")
$spendable = @($utxos | Where-Object {
    $_.spendable -eq $true -and
    $_.safe -eq $true -and
    $sweptTypes -contains $_.scriptPubKey.type
})

$scriptSkipped = @($utxos | Where-Object {
    $_.spendable -eq $true -and $_.safe -eq $true -and
    (@("scripthash", "witness_v0_scripthash") -contains $_.scriptPubKey.type)
})
if ($scriptSkipped.Count -gt 0) {
    Write-Warning ("skipping {0} P2SH/P2WSH UTXO(s); their signed size depends on the script, spend them separately" -f $scriptSkipped.Count)
}

$taprootSkipped = @($utxos | Where-Object {
    $_.spendable -eq $true -and $_.safe -eq $true -and $_.scriptPubKey.type -eq "witness_v1_taproot"
})
if ($taprootSkipped.Count -gt 0) {
    Write-Warning ("skipping {0} taproot UTXO(s); spend them from the wallet separately" -f $taprootSkipped.Count)
}

if ($spendable.Count -eq 0) {
    throw "no safe transparent UTXOs found at minconf=$MinConf"
}

$total = ($spendable | Measure-Object -Property amount -Sum).Sum
# Estimate the signed size per input type instead of assuming P2WPKH, then add
# a 10% buffer so a legacy or P2SH input cannot leave the sweep underpaid.
$inputVsize = 0
foreach ($utxo in $spendable) {
    switch ([string]$utxo.scriptPubKey.type) {
        'witness_v0_keyhash' { $inputVsize += 68; break }
        'pubkeyhash' { $inputVsize += 148; break }
        'pubkey' { $inputVsize += 114; break }
        default { $inputVsize += 148 }
    }
}
# 10 vB overhead + inputs + ~43 vB for the P2WSH PQ output.
$vsize = [math]::Ceiling((10 + $inputVsize + 43) * 1.1)
$fee = [math]::Ceiling([decimal]$vsize * $FeeRate) / 100000000
$send = [decimal]$total - [decimal]$fee

if ($send -le 0) {
    throw "fee $fee exceeds total $total"
}

$inputs = @($spendable | ForEach-Object {
    [ordered]@{ txid = $_.txid; vout = [int]$_.vout }
})
$outputs = [ordered]@{ $PqAddress = [decimal]$send }

$inputsJson = ConvertTo-Json -InputObject $inputs -Compress
$outputsJson = ConvertTo-Json -InputObject $outputs -Compress
$raw = & $RcpuCli @cliNetwork createrawtransaction $inputsJson $outputsJson

$signed = & $RcpuCli @cliNetwork signrawtransactionwithwallet $raw | ConvertFrom-Json
if (-not $signed.complete) {
    throw "wallet could not fully sign the sweep transaction"
}

Write-Host ("inputs={0} total={1} fee={2} send={3}" -f $spendable.Count, $total, $fee, $send)
Write-Host ("raw={0}" -f $signed.hex)

if (-not $Broadcast -or $DryRun) {
    Write-Host "dry run: not broadcasting; pass -Broadcast to send"
    return
}

$txid = & $RcpuCli @cliNetwork sendrawtransaction $signed.hex
Write-Host ("broadcast={0}" -f $txid)
