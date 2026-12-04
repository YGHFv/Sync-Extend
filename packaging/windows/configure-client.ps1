#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Worktree,
    [string]$ProfileDirectory = (Join-Path $env:LOCALAPPDATA 'SyncExtend\client'),
    [string]$Binary = (Join-Path $PSScriptRoot 'syncd.exe'),
    [ValidateRange(1024, 65535)][int]$ManagementPort = 17423,
    [ValidateRange(1, 86400)][int]$ScanIntervalSeconds = 30,
    [switch]$EnableReadOnlyWebdav,
    [ValidateNotNullOrEmpty()][string]$WebdavSubtree,
    [ValidateRange(1024, 65535)][int]$WebdavPort = 17842
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-common.ps1')

$scopeOptions = @{}
if ($PSBoundParameters.ContainsKey('WebdavSubtree')) {
    if (!$EnableReadOnlyWebdav) { throw '-WebdavSubtree requires -EnableReadOnlyWebdav.' }
    Assert-SyncExtendWebdavSubtree $WebdavSubtree
    $scopeOptions.WebdavSubtree = $WebdavSubtree
}

$root = Resolve-SyncExtendPath $Worktree -Directory
if ($scopeOptions.Count) { $null = Resolve-SyncExtendPath (Join-Path $root $WebdavSubtree) -Directory }
$profilePath = Resolve-SyncExtendPath $ProfileDirectory
$binaryPath = Resolve-SyncExtendPath $Binary -File
if (Test-Path -LiteralPath $profilePath) { throw 'Choose a new client profile directory.' }
$rootPrefix = $root.TrimEnd('\') + '\'
if ($profilePath.Equals($root, [StringComparison]::OrdinalIgnoreCase) -or
    $profilePath.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Choose a profile outside the worktree so private state cannot enter sync.'
}
if ($EnableReadOnlyWebdav -and $WebdavPort -eq $ManagementPort) {
    throw 'Use different management and WebDAV ports.'
}
# The native helper retains every actual directory HANDLE until all secret and
# config operations finish. No pathname-only ACL fix or existing-profile retry.
$info=[Diagnostics.ProcessStartInfo]::new()
$info.FileName=$binaryPath;$info.UseShellExecute=$false;$info.CreateNoWindow=$true
$info.RedirectStandardInput=$true;$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
$info.StandardOutputEncoding=[Text.Encoding]::UTF8;$info.StandardErrorEncoding=[Text.Encoding]::UTF8
$info.ArgumentList.Add('windows-private-profile');$info.ArgumentList.Add('--profile');$info.ArgumentList.Add($profilePath)
$profileHelper=[Diagnostics.Process]::Start($info)
$helperError=$profileHelper.StandardError.ReadToEndAsync()
$helperDeadline=[Diagnostics.Stopwatch]::StartNew()
$configurationComplete=$false
function Read-PrivateProfileLine {
    $remaining=305000-[int]$helperDeadline.ElapsedMilliseconds
    if($remaining -le 0){throw 'Private profile initialization deadline expired.'}
    $lineTask=$profileHelper.StandardOutput.ReadLineAsync()
    if(!$lineTask.Wait($remaining)){throw 'Private profile initialization did not complete.'}
    $line=$lineTask.GetAwaiter().GetResult()
    if(!$line -or $line.Length -gt 8192){throw 'Private profile helper receipt is missing or excessive.'}
    return ConvertFrom-SyncExtendJson $line
}
try {
    $ready=Read-PrivateProfileLine
    if($ready.format_version -ne 1 -or $ready.state -cne 'private_profile_ready' -or
        $ready.profile -cne $profilePath -or !$ready.directory_handles_retained -or
        $ready.created_directories -lt 1 -or $ready.finish_deadline_secs -ne 300 -or
        $ready.profile_identity.Count -ne 2 -or $profileHelper.HasExited) {
        throw 'The private profile creator did not retain its original directory guards.'
    }
    function Assert-PrivateProfileGuard([int]$OperationBudgetMs) {
        if($profileHelper.HasExited -or $helperDeadline.ElapsedMilliseconds + $OperationBudgetMs -ge 295000) {
            throw 'Private profile guard cannot cover the next configuration operation.'
        }
    }
    Assert-PrivateProfileGuard 12000
    $statePath = Join-Path $profilePath 'data'
    $managementPath = Join-Path $profilePath 'management.json'
    $deploymentPath = Join-Path $profilePath 'deployment.json'
    Write-SyncExtendJson $managementPath @{
        format_version = 1
        address = "127.0.0.1:$ManagementPort"
        token_file = (Join-Path $profilePath 'management.token')
        token_protection = 'windows_user'
        request_timeout_secs = 3
        max_connections = 1000000
        control = @{ status = $true; stop = $true; dashboard = $true; max_control_requests = 32 }
    }
    Assert-PrivateProfileGuard 12000
    $null = Invoke-SyncExtendJson $binaryPath @('management-credentials-generate', '--config', $managementPath)
    Assert-PrivateProfileGuard 60000
    $initialized = Invoke-SyncExtendJson $binaryPath @('init', '--data-dir', $statePath, '--root', $root) -TimeoutMs 60000
    $role = @{ kind = 'local_polling'; data_dir = $statePath; scan_interval_secs = $ScanIntervalSeconds }
    $gatewayPath = $null
    if ($EnableReadOnlyWebdav) {
        Assert-PrivateProfileGuard 36000
        $gatewayPath = New-SyncExtendReadOnlyGateway $profilePath $statePath $initialized.space_id $WebdavPort $binaryPath @scopeOptions
        $role = @{ kind = 'webdav_client'; gateway_config = $gatewayPath; scan_interval_secs = $ScanIntervalSeconds }
    }
    Assert-PrivateProfileGuard 12000
    Write-SyncExtendJson $deploymentPath @{
        format_version = 1
        management = $managementPath
        role = $role
    }
    $null = Invoke-SyncExtendJson $binaryPath @('deployment-check', '--config', $deploymentPath)
    if($profileHelper.HasExited -or $helperDeadline.ElapsedMilliseconds -ge 295000) {
        throw 'Private profile guard ended before configuration completed.'
    }
    $profileHelper.StandardInput.Write("finish`n")
    $profileHelper.StandardInput.Close()
    $completed=Read-PrivateProfileLine
    $remaining=305000-[int]$helperDeadline.ElapsedMilliseconds
    if($remaining -le 0 -or !$profileHelper.WaitForExit($remaining) -or $profileHelper.ExitCode -ne 0 -or
        $completed.format_version -ne 1 -or $completed.state -cne 'private_profile_complete' -or
        $completed.profile -cne $profilePath -or !$completed.original_resources_closed -or
        !$completed.initialization_completed -or $completed.actual_closed_handles -lt 3 -or
        $profileHelper.StandardOutput.ReadToEnd().Length -ne 0 -or
        !$helperError.Wait([Math]::Max(1,305000-[int]$helperDeadline.ElapsedMilliseconds)) -or
        $helperError.GetAwaiter().GetResult().Length -ne 0) {
        throw 'Private profile original resources did not complete their verified close.'
    }
    $configurationComplete=$true
} catch {
    throw 'New private profile configuration was not confirmed. Existing or incomplete directories are never adopted; inspect them explicitly or choose another new profile.'
} finally {
    try { $profileHelper.StandardInput.Close() } catch {}
    # EOF asks the original helper to close its actual guards. Its fixed native
    # deadline also bounds a failed parent. Never kill, delete or adopt paths.
    $remaining=[Math]::Max(1,310000-[int]$helperDeadline.ElapsedMilliseconds)
    if($profileHelper.WaitForExit($remaining)){
        $originalHelperHandle=$profileHelper.SafeHandle
        $profileHelper.Dispose()
        if(!$originalHelperHandle.IsClosed){throw 'Original profile helper process handle close remains unresolved.'}
    }
    else {
        if(!$script:syncExtendUnclosedProfileHelpers){$script:syncExtendUnclosedProfileHelpers=[Collections.Generic.List[object]]::new()}
        $script:syncExtendUnclosedProfileHelpers.Add($profileHelper)
        throw 'Original profile helper remains unresolved. Configuration completion is not confirmed.'
    }
}
if($configurationComplete){
    [pscustomobject]@{ Deployment = $deploymentPath; Management = $managementPath; Data = $statePath; Worktree = $root; Webdav = $gatewayPath }
}
