<#
  Best-effort teardown of any state smoke.ps1/smoke-exec.ps1/
  smoke-aces.ps1 may have left behind. Intended for `if: always()`
  in CI; safe to run locally too.

  Targets the same fixed test sublayers as the smoke scripts (NOT
  the production default).

  Usage:
    pwsh vendor/srt-win-src/ci/cleanup.ps1 <path-to-srt-win.exe>
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$Exe,
  # Must match smoke.ps1's default.
  [string]$InstallSublayer = 'c83372bf-e12f-4c6c-965c-e021d97a2e9d',
  # Must match smoke-exec.ps1's default.
  [string]$ExecSublayer = 'e33e8071-d570-4dec-b97d-cb615dd8ea71',
  # Must match smoke-aces.ps1's default.
  [string]$AcesSublayer = 'e3ad2ae0-4ddf-406b-be09-8e1e3e0e74cc',
  # Must match smoke-kill.ps1's default.
  [string]$KillSublayer = '823ab9ee-c5a6-4666-9ec3-98ccad31a08f',
  # Must match test/sandbox/winsrt.test.ts.
  [string]$TsSublayer = '6c75dae0-717d-48e9-a3c7-175fb348ebb0',

  [string]$AmbientSublayer = '1746846e-00e4-4521-b7ee-c44c83767844',
  # Must match smoke-machine-store.ps1.
  [string]$MachineStoreSublayer = '16fb9ab7-82e6-43db-b438-7e5d9abd221d',
  # Must match smoke-write-restricted.ps1.
  [string]$WriteRestrictedSublayer = 'db91c9db-0a83-4a58-8cfc-92f106c905fb',
  # Must match smoke-profile-read.ps1.
  [string]$ProfileReadSublayer = '9061553b-de99-4395-acff-8d013e35e847'
)

$ErrorActionPreference = 'SilentlyContinue'

if (-not (Test-Path $Exe)) {
  Write-Host "cleanup: $Exe not found; nothing to do"
  exit 0
}

& $Exe wfp uninstall --sublayer-guid $InstallSublayer
& $Exe wfp uninstall --sublayer-guid $ExecSublayer
& $Exe wfp uninstall --sublayer-guid $AcesSublayer
& $Exe wfp uninstall --sublayer-guid $KillSublayer
& $Exe wfp uninstall --sublayer-guid $TsSublayer
& $Exe wfp uninstall --sublayer-guid $AmbientSublayer
& $Exe wfp uninstall --sublayer-guid $MachineStoreSublayer
& $Exe wfp uninstall --sublayer-guid $WriteRestrictedSublayer
& $Exe wfp uninstall --sublayer-guid $ProfileReadSublayer
# winsrt.test.ts installWindowsSandbox round-trip rows use these
# sublayers; the test tears down via uninstallWindowsSandbox(). This
# is belt-and-braces in case it crashed mid-row.
& $Exe wfp uninstall --sublayer-guid 81c63d6e-2398-4c1e-9655-98037c20bd58
& $Exe wfp uninstall --sublayer-guid 5cfde6ec-bf86-4440-9dc1-98f57489970d
# winsrt.test.ts verifyWindowsWfpEgress row.
& $Exe wfp uninstall --sublayer-guid c649868c-ff48-4c4a-b312-b9a015540c63
# Orphaned sandbox-user ACEs (working_aces rows whose holder PID
# died mid-test). Best-effort — this only matters if a G-row
# (smoke-exec) / A-row (smoke-aces) / H-row (winsrt.test.ts) threw
# mid-section before its `finally` ran.
& $Exe acl recover --force
# Kept write grants go before the uninstall below, which removes the group they name.
& $Exe acl forget --all
# A profile read grant (smoke-profile-read.ps1, on its made-up profile
# tree): the same refusal while one is recorded, and the same order.
& $Exe profile forget
# Sandbox user + credential/marker rows in state.db — `srt-win
# install` provisions these; `uninstall` (no --keep-user) removes
# them, so this only matters if a smoke script threw mid-section.
& $Exe uninstall --sublayer-guid $InstallSublayer
# smoke-write-restricted.ps1's scratch tree at the system-drive root.
Get-ChildItem "$env:SystemDrive\" -Directory -Filter 'srt-wr-smoke-*-theora' |
  Remove-Item -Recurse -Force
# smoke-profile-read.ps1's scratch tree; junctions go first, as links.
Get-ChildItem "$env:SystemDrive\" -Directory -Filter 'srt-pr-smoke-*-theora' | ForEach-Object {
  Get-ChildItem $_.FullName -Recurse -Force -Attributes ReparsePoint |
    ForEach-Object { $_.Delete() }
  Remove-Item $_.FullName -Recurse -Force
}
# The record of kept write grants, if `acl forget --all` above could not clear it.
Remove-Item 'HKCU:\Software\theora-sandbox\PersistentGrants' -Recurse -Force
Remove-LocalUser -Name theora-sandbox -ea SilentlyContinue
Remove-LocalGroup -Name theora-sandbox-users -ea SilentlyContinue
Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList' `
  -Name theora-sandbox -ea SilentlyContinue
exit 0
