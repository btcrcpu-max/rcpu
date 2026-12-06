#requires -Version 5.1
<#
.SYNOPSIS
  Sweep confidential (rcpux1...) RCPU UTXOs to a transparent rcpu1... address
  before the CT sunset.

.DESCRIPTION
  This is the CT-sunset migration helper, not the PQ sweep. It selects only
  wallet-owned confidential outputs, displays the amount and fee, and is
  dry-run by default. Pass -Broadcast to send.

  Run this before block 39988 on mainnet (35000-12 on testnet). CT outputs
  that are not migrated before block 40000 are permanently unspendable.

  The wallet must be unlocked. The destination must be a transparent address;
  confidential destinations are rejected.
#>
param(
    [Parameter(Mandatory = $true)][string]$RcpuCli,
    [Parameter(Mandatory = $true)][string]$TransparentAddress,
    [int]$MinConf = 1,
    [decimal]$FeeRate = 1.0,
    [int]$SunsetHeight = 0,
    [switch]$Testnet,
    [switch]$DryRun,
    [switch]$Broadcast
)

$ErrorActionPreference = "Stop"

$cliNetwork = @()
if ($Testnet) { $cliNetwork = @('-testnet') }

if (-not (Test-Path -LiteralPath $RcpuCli)) {
    throw "rcpu-cli not found: $RcpuCli"
}
if ($DryRun -and $Broadcast) {
    throw "use either -DryRun or -Broadcast, not both"
}
if ($SunsetHeight -le 0) {
    $SunsetHeight = if ($Testnet) { 35000 } else { 40000 }
}

$addr = & $RcpuCli @cliNetwork validateaddress $TransparentAddress | ConvertFrom-Json
if (-not $addr.isvalid) {
    throw "invalid transparent destination: $TransparentAddress"
}
if ($addr.PSObject.Properties['confidential'] -and $addr.confidential -eq $true) {
    throw "destination is confidential; pass a transparent rcpu1... address"
}

$height = [int](& $RcpuCli @cliNetwork getblockcount)
if ($LASTEXITCODE -ne 0) { throw "getblockcount failed" }
if ($height -ge ($SunsetHeight - 12)) {
    throw "CT sunset window is closed: height $height >= $($SunsetHeight - 12); do not create another CT transaction"
}
if ($height -ge ($SunsetHeight - 24)) {
    Write-Warning "only $($SunsetHeight - $height) blocks remain before CT sunset; broadcast immediately and use a competitive fee rate"
}

$utxos = & $RcpuCli @cliNetwork listunspent $MinConf | ConvertFrom-Json
$ct = @($utxos | Where-Object {
    $_.spendable -eq $true -and
    $_.safe -eq $true -and
    ($_.PSObject.Properties['ct_status'] -and $_.ct_status -ne 'explicit')
})
$unreadable = @($ct | Where-Object { $_.PSObject.Properties['amount_known'] -and $_.amount_known -eq $false })
if ($unreadable.Count -gt 0) {
    throw ("found {0} confidential UTXO(s) whose amount cannot be unblinded; unlock the wallet and retry" -f $unreadable.Count)
}
if ($ct.Count -eq 0) {
    throw "no spendable confidential UTXOs found at minconf=$MinConf"
}

$total = ($ct | Measure-Object -Property amount -Sum).Sum
$inputs = @($ct | ForEach-Object { [ordered]@{ txid = $_.txid; vout = [int]$_.vout } })
$recipients = ConvertTo-Json -InputObject @($TransparentAddress) -Compress
$options = [ordered]@{
    inputs        = $inputs
    # Always build without broadcasting first. This makes the default a true
    # dry run and keeps -Broadcast as the only way to send.
    add_to_wallet = $false
}
if ($FeeRate -gt 0) { $options.fee_rate = $FeeRate }
$optionsJson = ConvertTo-Json -InputObject $options -Depth 6 -Compress

Write-Host ("confidential inputs={0} total={1} height={2} sunset={3} fee_rate={4}" -f $ct.Count, $total, $height, $SunsetHeight, $FeeRate)
Write-Host ("destination={0}" -f $TransparentAddress)

$sendallArgs = @($cliNetwork) + @('-named', 'sendall', "recipients=$recipients", "options=$optionsJson")
$resultJson = & $RcpuCli @sendallArgs
if ($LASTEXITCODE -ne 0) { throw "sendall failed" }
$result = $resultJson | ConvertFrom-Json

if (-not $result.complete) {
    throw "wallet did not produce a complete signed transaction"
}
if ($result.hex) {
    Write-Host ("raw={0}" -f $result.hex)
}

if ($DryRun -or -not $Broadcast) {
    Write-Host "dry run: not broadcasting; pass -Broadcast to send"
    return
}
if (-not $result.hex) {
    throw "sendall did not return a signed transaction hex"
}
$txid = & $RcpuCli @cliNetwork sendrawtransaction $result.hex
if ($LASTEXITCODE -ne 0) { throw "sendrawtransaction failed" }
Write-Host ("broadcast={0}" -f $txid)
Write-Warning "verify the transaction confirms before block $SunsetHeight; a low fee can miss the sunset window"
