#requires -Version 5.1
<#
.SYNOPSIS
  Sweep safe transparent RCPU UTXOs to a PQ P2WSH address.
.DESCRIPTION
  Pre-activation migration helper. It does not handle confidential (CT)
  outputs, coinbase-maturity policy, or wallet locking. Always run with
  -DryRun first and verify the raw transaction.
#>
param(
    [Parameter(Mandatory = $true)][string]$RcpuCli,
    [Parameter(Mandatory = $true)][string]$PqAddress,
    [int]$MinConf = 1,
    [decimal]$FeeRate = 1.0,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $RcpuCli)) {
    throw "rcpu-cli not found: $RcpuCli"
}

$utxos = & $RcpuCli listunspent $MinConf | ConvertFrom-Json
$spendable = @($utxos | Where-Object {
    $_.spendable -eq $true -and
    $_.safe -eq $true -and
    $_.scriptPubKey.type -notmatch "confidential" -and
    $_.scriptPubKey.type -notmatch "witness_v1_taproot"
})

if ($spendable.Count -eq 0) {
    throw "no safe transparent UTXOs found at minconf=$MinConf"
}

$total = ($spendable | Measure-Object -Property amount -Sum).Sum
# 10 vB overhead + 148 vB/input + 34 vB/PQ output. Conservative for P2WPKH.
$vsize = 10 + (148 * $spendable.Count) + 34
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
$raw = & $RcpuCli createrawtransaction $inputsJson $outputsJson

$signed = & $RcpuCli signrawtransactionwithwallet $raw | ConvertFrom-Json
if (-not $signed.complete) {
    throw "wallet could not fully sign the sweep transaction"
}

Write-Host ("inputs={0} total={1} fee={2} send={3}" -f $spendable.Count, $total, $fee, $send)
Write-Host ("raw={0}" -f $signed.hex)

if ($DryRun) {
    Write-Host "dry run: not broadcasting"
    return
}

$txid = & $RcpuCli sendrawtransaction $signed.hex
Write-Host ("broadcast={0}" -f $txid)
