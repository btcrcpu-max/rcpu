#requires -Version 5.1
<#
.SYNOPSIS
  Sweep confidential (rcpux1...) RCPU UTXOs to a transparent rcpu1... address
  before the CT sunset.

.DESCRIPTION
  This is the CT-sunset migration helper, not the PQ sweep. It selects only
  wallet-owned confidential outputs, displays the amount and fee, and is
  dry-run by default. Pass -Broadcast to send.

  RCPU has no RBF, and a transaction with confidential outputs cannot be
  bumped with bumpfee. A low-fee sweep cannot be replaced; it must either
  confirm or expire from the mempool. Do not broadcast near the cutoff.

  The wallet must be unlocked. The destination must be a transparent address;
  confidential destinations are rejected.
#>
param(
    [Parameter(Mandatory = $true)][string]$RcpuCli,
    [Parameter(Mandatory = $true)][string]$TransparentAddress,
    [int]$MinConf = 1,
    # Explicit high default: there is no RBF, so a 1 sat/vB estimate is unsafe.
    [decimal]$FeeRate = 20.0,
    # Require this many blocks of headroom before the sunset-12 cutoff.
    [int]$ConfirmMargin = 12,
    [int]$ConfirmTimeout = 600,
    [int]$SunsetHeight = 0,
    [switch]$Testnet,
    [switch]$DryRun,
    [switch]$Broadcast,
    [switch]$AllowLowFee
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
if ($ConfirmMargin -lt 6) {
    throw "ConfirmMargin must be at least 6 blocks; the default is 12"
}
if ($FeeRate -lt 10 -and -not $AllowLowFee) {
    throw "FeeRate $FeeRate sat/vB is too low: RCPU has no RBF and bumpfee is unavailable for CT outputs. Pass -AllowLowFee only if you understand the freeze risk."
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
$cutoff = $SunsetHeight - 12
$latestBuild = $cutoff - $ConfirmMargin
if ($height -gt $latestBuild) {
    throw "too late to build safely: height $height > latest build height $latestBuild (cutoff $cutoff, margin $ConfirmMargin). Do not create another CT transaction."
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
    add_to_wallet = $false
}
if ($FeeRate -gt 0) { $options.fee_rate = $FeeRate }
$optionsJson = ConvertTo-Json -InputObject $options -Depth 6 -Compress

Write-Host ("confidential inputs={0} total={1} height={2} cutoff={3} latest_build={4} fee_rate={5}" -f $ct.Count, $total, $height, $cutoff, $latestBuild, $FeeRate)
Write-Host ("destination={0}" -f $TransparentAddress)
Write-Warning "RCPU has no RBF; bumpfee is unavailable for confidential-output transactions. This sweep must confirm before the cutoff."

$sendallArgs = @($cliNetwork) + @('-named', 'sendall', "recipients=$recipients", "options=$optionsJson")
$resultJson = & $RcpuCli @sendallArgs
if ($LASTEXITCODE -ne 0) { throw "sendall failed" }
$result = $resultJson | ConvertFrom-Json
if (-not $result.complete) { throw "wallet did not produce a complete signed transaction" }
if (-not $result.hex) { throw "sendall did not return a signed transaction hex" }

# Compute the real fee/vsize and run the mempool policy check before broadcast.
$acceptArg = '["' + $result.hex + '"]'
$acceptJson = & $RcpuCli @cliNetwork testmempoolaccept $acceptArg
if ($LASTEXITCODE -ne 0) { throw "testmempoolaccept failed" }
$accept = @($acceptJson | ConvertFrom-Json)[0]
if (-not $accept.allowed) {
    throw ("testmempoolaccept rejected the sweep: {0}" -f $accept.'reject-reason')
}
$actualFee = [decimal]$accept.fees.base
$vsize = [int]$accept.vsize
$actualRate = if ($vsize -gt 0) { [math]::Round(($actualFee * 100000000) / $vsize, 2) } else { 0 }
Write-Host ("actual_fee={0} RCPU vsize={1} vB actual_rate={2} sat/vB" -f $actualFee, $vsize, $actualRate)

$decoded = & $RcpuCli @cliNetwork decoderawtransaction $result.hex | ConvertFrom-Json
Write-Host "inputs:"
foreach ($input in $inputs) { Write-Host ("  {0}:{1}" -f $input.txid, $input.vout) }
Write-Host "outputs:"
foreach ($vout in $decoded.vout) { Write-Host ("  {0}: {1} {2}" -f $vout.n, $vout.value, $vout.scriptPubKey.type) }
Write-Host ("raw={0}" -f $result.hex)

if ($DryRun -or -not $Broadcast) {
    Write-Host "dry run: not broadcasting; pass -Broadcast to send"
    return
}

# Recheck the height gate immediately before broadcasting.
$heightNow = [int](& $RcpuCli @cliNetwork getblockcount)
if ($heightNow -gt $latestBuild) {
    throw "height advanced to $heightNow > latest build height $latestBuild; refusing to broadcast"
}

# Broadcast through sendall with add_to_wallet=true so gettransaction can
# track confirmations. This is the only path that sends.
$options.add_to_wallet = $true
$optionsJson = ConvertTo-Json -InputObject $options -Depth 6 -Compress
$sendallArgs = @($cliNetwork) + @('-named', 'sendall', "recipients=$recipients", "options=$optionsJson")
$broadcastJson = & $RcpuCli @sendallArgs
if ($LASTEXITCODE -ne 0) { throw "broadcast sendall failed" }
$broadcast = $broadcastJson | ConvertFrom-Json
if (-not $broadcast.txid) { throw "sendall did not return a txid" }
$txid = $broadcast.txid
Write-Host ("broadcast={0}" -f $txid)

$deadline = (Get-Date).AddSeconds($ConfirmTimeout)
$confirmed = 0
do {
    Start-Sleep -Seconds 10
    try {
        $tx = & $RcpuCli @cliNetwork gettransaction $txid | ConvertFrom-Json
        $confirmed = [int]$tx.confirmations
        Write-Host ("confirmations={0}" -f $confirmed)
    } catch {
        Write-Warning "gettransaction failed while polling $txid; will retry"
    }
} while ($confirmed -lt 1 -and (Get-Date) -lt $deadline)

if ($confirmed -lt 1) {
    Write-Warning "UNCONFIRMED after $ConfirmTimeout seconds: $txid. RBF and bumpfee are unavailable; the transaction must confirm or expire from the mempool. Do not rebuild after the cutoff."
    exit 2
}
Write-Host ("confirmed={0} txid={1}" -f $confirmed, $txid)
