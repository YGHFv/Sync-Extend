#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateSet('install', 'start', 'resume', 'status', 'stop', 'upgrade', 'rollback', 'uninstall', 'webdav-enable', 'webdav-disable',
        'restore', 'restore-resume', 'webdav-export-context', 'webdav-export-apply', 'webdav-account-context', 'webdav-account-apply',
        'management-token-context', 'management-token-apply', 'management-token-resume-context',
    'configuration-relocation-context', 'configuration-relocation-apply', 'configuration-relocation-status', 'configuration-relocation-recover')][string]$Action,
    [string]$InstallRoot = (Join-Path $env:LOCALAPPDATA 'SyncExtend\install'),
    [string]$Package = (Join-Path $PSScriptRoot 'package.json'),
    [string]$Deployment = (Join-Path $env:LOCALAPPDATA 'SyncExtend\client\deployment.json'),
    [ValidateRange(1024, 65535)][int]$WebdavPort = 17842,
    [ValidateNotNullOrEmpty()][string]$WebdavSubtree,
    [ValidatePattern('\A[0-9a-f]{32}\z')][string]$OwnerGeneration,
    [string]$RestoreRequestHex,
    [string]$ExportName,
    [string]$ExportRequest,
    [string]$RelocationDestination,
    [string]$RelocationRequest,
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$RestorePreviewDigest,
    [long]$RestorePreviewAtMs,
    [string]$RestoreBudgets,
    [ValidatePattern('\A[0-9a-f]{32}\z')][string]$RestoreTransaction,
    [switch]$AllowIrreversibleAdmission,
    [switch]$AllowNonAtomicTree
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'windows-common.ps1')
. (Join-Path $PSScriptRoot 'client-view.ps1')

$scopeOptions = @{}
if ($PSBoundParameters.ContainsKey('WebdavSubtree')) {
    if ($Action -ne 'webdav-enable') { throw '-WebdavSubtree applies to webdav-enable only.' }
    Assert-SyncExtendWebdavSubtree $WebdavSubtree
    $scopeOptions.WebdavSubtree = $WebdavSubtree
}

$root = Resolve-SyncExtendPath $InstallRoot
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$markerPath = Join-Path $root 'owner.json'
$statePath = Join-Path $root 'state.json'
$versions = Join-Path $root 'versions'
$pendingRestorePath = Join-Path $root 'pending-restore.json'
$pendingConfigurationRelocationPath = Join-Path $root 'pending-configuration-relocation.json'
$script:configurationRelocation = $null
$script:relocationBootstrap = $null
$script:restoreLaunchPending = $null
# In-memory ownership of the exact child created by this restore invocation.
# This Process object is never serialized or used as a persistent grant.
$script:restoreRestartProcess = $null

if (!(Test-Path -LiteralPath $root)) {
    if ($Action -notin @('install', 'start')) { throw 'Install this client package first.' }
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetOwner($sid)
    $security.SetAccessRuleProtection($true, $false)
    $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($root))
    [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($root), $security)
    Write-SyncExtendJson $markerPath @{ format_version = 1; application = 'SyncExtend'; owner_sid = $sid.Value }
}
$marker = Read-SyncExtendJson $markerPath 4096
$security = Get-Acl -LiteralPath $root
$identity = $security.GetOwner([Security.Principal.SecurityIdentifier])
$rules = @($security.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
if ($marker.format_version -ne 1 -or $marker.application -cne 'SyncExtend' -or $marker.owner_sid -cne $sid.Value -or
    $identity -ne $sid -or !$security.AreAccessRulesProtected -or $rules.Count -ne 1 -or
    $rules[0].IdentityReference -ne $sid -or $rules[0].AccessControlType -ne 'Allow') {
    throw 'The install directory must be owned and accessible only by the current user.'
}

function Get-WindowsPackageVersionId($Manifest) {
    $identity = @('SyncExtend-Windows-Package-v2', $Manifest.source_commit, $Manifest.source_tree,
        $Manifest.target, $Manifest.binary_build_provenance)
    $entries = @($Manifest.package_files)
    $paths = [string[]]@($entries | ForEach-Object path)
    [Array]::Sort($paths, [StringComparer]::Ordinal)
    foreach ($path in $paths) {
        $entry = @($entries | Where-Object path -CEQ $path)[0]
        $identity += $entry.path + "`t" + $entry.sha256 + "`t" + ([long]$entry.bytes).ToString([Globalization.CultureInfo]::InvariantCulture)
    }
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $digest = $hash.ComputeHash([Text.UTF8Encoding]::new($false).GetBytes(($identity -join "`n") + "`n")) }
    finally { $hash.Dispose() }
    return 'windows-v2-' + ([BitConverter]::ToString($digest).Replace('-', '').ToLowerInvariant().Substring(0, 48))
}

function Get-PackageImage {
    param($Manifest, [switch]$Installed)
    if ($Manifest.application -cne 'SyncExtend' -or
        $Manifest.target -cne 'x86_64-pc-windows-msvc' -or $Manifest.binary -cne 'syncd.exe' -or
        $Manifest.version_id -cnotmatch '\A[a-z0-9][a-z0-9._-]{0,63}\z' -or $Manifest.version_id.EndsWith('.') -or
        $Manifest.version_id -match '\A(?:con|aux|nul|prn|com[0-9]|lpt[0-9])(?:\.|$)' -or
        $Manifest.sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        $Manifest.bytes -isnot [long] -or $Manifest.bytes -lt 1 -or $Manifest.bytes -gt 536870912) {
        throw 'Use a valid locally built SyncExtend Windows package.'
    }
    $imagePath = Join-Path (Join-Path $versions $Manifest.version_id) 'syncd.exe'
    if ($Manifest.format_version -eq 1) {
        # Existing versions remain stoppable and recoverable. This route is used
        # only by installed-version lifecycle calls, never incoming installation.
        if (!$Installed -or $Manifest.Count -ne 7) { throw 'Incoming packages require the source-bound version 2 manifest.' }
        $storedPath = Resolve-SyncExtendPath (Join-Path ([IO.Path]::GetDirectoryName($imagePath)) 'package.json') -File
        $stored = Read-SyncExtendJson $storedPath 4096
        if ($stored.Count -ne 7 -or $stored.bytes -isnot [long]) { throw 'The installed legacy package record changed.' }
        foreach ($key in @('format_version', 'application', 'target', 'binary', 'version_id', 'sha256', 'bytes')) {
            if ($stored[$key] -cne $Manifest[$key]) { throw 'The installed legacy package record differs from the selected version.' }
        }
        return $imagePath
    }
    if ($Manifest.Count -ne 12 -or $Manifest.format_version -ne 2 -or
        $Manifest.source_commit -cnotmatch '\A[0-9a-f]{40}\z' -or $Manifest.source_tree -cnotmatch '\A[0-9a-f]{40}\z' -or
        $Manifest.binary_validation -cne 'PE32+ x86-64 structure; producer identity is not certified' -or
        $Manifest.binary_build_provenance -cnotin @('unverified_external_input', 'local_cargo_build_in_this_invocation') -or
        $Manifest.package_files.Count -lt 1 -or $Manifest.package_files.Count -gt 64) {
        throw 'Use a valid source-bound SyncExtend Windows package.'
    }
    $seenPackagePaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($entry in $Manifest.package_files) {
        if ($entry.Count -ne 3 -or $entry.path -isnot [string] -or
            $entry.path -notmatch '\A[A-Za-z0-9._/-]{1,180}\z' -or $entry.path.StartsWith('/') -or
            $entry.path.Contains('..') -or $entry.path.Contains('\') -or
            $entry.sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or $entry.bytes -isnot [long] -or $entry.bytes -lt 1 -or
            !$seenPackagePaths.Add($entry.path)) {
            throw 'The package input inventory is invalid or contains duplicate paths.'
        }
    }
    $binaryEntry = @($Manifest.package_files | Where-Object path -CEQ $Manifest.binary)
    if ($binaryEntry.Count -ne 1 -or $binaryEntry[0].sha256 -cne $Manifest.sha256 -or
        $binaryEntry[0].bytes -ne $Manifest.bytes) {
        throw 'The package inventory does not bind the declared executable.'
    }
    if ($Manifest.version_id -cne (Get-WindowsPackageVersionId $Manifest)) {
        throw 'The version identifier does not bind its source and complete package inventory.'
    }
    return $imagePath
}

function Confirm-PackageInventory([string]$Directory, $Manifest) {
    $expected = @($Manifest.package_files)
    # Input serialization order is not filesystem enumeration/culture order.
    # Match exact names; reject both duplicate names and case aliases before
    # comparing the same complete size/hash inventory. Version/source/package
    # validation above remains mandatory and is not replaced by this map.
    $expectedByPath = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $seenPaths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $expected) {
        if ($entry.path -isnot [string] -or !$seenPaths.Add($entry.path)) {
            throw 'The package input inventory contains an invalid, duplicate or case-alias path.'
        }
        $expectedByPath.Add($entry.path, $entry)
    }
    $manifestPath = [IO.Path]::GetFullPath((Join-Path $Directory 'package.json'))
    $items = @(Get-ChildItem -LiteralPath $Directory -Force -Recurse)
    if (@($items | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -ne 0) {
        throw 'Package directories and files must not contain reparse points.'
    }
    $actual = @($items | Where-Object { !$_.PSIsContainer } | ForEach-Object {
        if (![string]::Equals($_.FullName, $manifestPath, [StringComparison]::OrdinalIgnoreCase)) {
            [pscustomobject]@{
                path = [IO.Path]::GetRelativePath($Directory, $_.FullName).Replace('\', '/')
                sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                bytes = [long]$_.Length
            }
        }
    } | Where-Object { $null -ne $_ })
    if ($actual.Count -ne $expected.Count) { throw 'Package files differ from the declared input inventory.' }
    foreach ($entry in $actual) {
        $declared = $null
        if (!$expectedByPath.TryGetValue($entry.path, [ref]$declared) -or
            $entry.sha256 -cne $declared.sha256 -or
            $entry.bytes -ne $declared.bytes) {
            throw 'A package file differs from its source-bound inventory.'
        }
        [void]$expectedByPath.Remove($entry.path)
    }
    if ($expectedByPath.Count -ne 0) { throw 'A declared package file is missing.' }
}

function Test-SamePackageManifest($Left, $Right) {
    if ($Left.source_commit -cne $Right.source_commit -or $Left.source_tree -cne $Right.source_tree -or
        $Left.target -cne $Right.target -or $Left.sha256 -cne $Right.sha256 -or
        $Left.binary_build_provenance -cne $Right.binary_build_provenance -or
        $Left.bytes -ne $Right.bytes -or $Left.package_files.Count -ne $Right.package_files.Count) { return $false }
    for ($index = 0; $index -lt $Left.package_files.Count; $index++) {
        if ($Left.package_files[$index].path -cne $Right.package_files[$index].path -or
            $Left.package_files[$index].sha256 -cne $Right.package_files[$index].sha256 -or
            $Left.package_files[$index].bytes -ne $Right.package_files[$index].bytes) { return $false }
    }
    return $true
}

function Confirm-PackageImage {
    param([string]$Path, $Manifest)
    $imagePath = Resolve-SyncExtendPath $Path -File
    if ((Get-Item -LiteralPath $imagePath).Length -ne $Manifest.bytes -or
        (Get-FileHash -LiteralPath $imagePath -Algorithm SHA256).Hash -ne $Manifest.sha256) {
        throw 'The package executable differs from its declared size or hash.'
    }
    if ($script:configurationRelocation) {
        Assert-ConfigurationRelocationPackage $imagePath $Manifest
    }
    return $imagePath
}

function Assert-ConfigurationRelocationPackage([string]$Image, $Manifest) {
    # A manifest flag alone cannot make an older PE or management script
    # understand the selector. Probe the exact hash-bound PE and require its
    # compiled lifecycle script to match both the inventory and actual script.
    $capability = Invoke-SyncExtendJson $Image @('windows-configuration-relocation-capabilities')
    $scriptEntry = @($Manifest.package_files | Where-Object path -CEQ 'manage-user.ps1')
    $scriptPath = Join-Path ([IO.Path]::GetDirectoryName($Image)) 'manage-user.ps1'
    if ($capability.format_version -ne 1 -or $capability.configuration_relocation_protocol -ne 1 -or
        $capability.scope -cne 'configuration_and_credentials_only' -or
        $capability.original_data_location_retained -ne $true -or
        $capability.source_public_copies_retained -ne $true -or
        $capability.stage86b_data_relocation_complete -ne $false -or
        $capability.managed_script_lf_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        $scriptEntry.Count -ne 1 -or (Get-Item -LiteralPath $scriptPath).Length -ne $scriptEntry[0].bytes -or
        (Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256).Hash -ine $scriptEntry[0].sha256) {
        throw 'This selected package does not support the explicit configuration relocation protocol.'
    }
    $scriptText = [IO.File]::ReadAllText($scriptPath, [Text.UTF8Encoding]::new($false, $true)).Replace("`r`n", "`n")
    $callerText = [IO.File]::ReadAllText($PSCommandPath, [Text.UTF8Encoding]::new($false, $true)).Replace("`r`n", "`n")
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $scriptHash = [Convert]::ToHexString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($scriptText))).ToLowerInvariant()
        $callerHash = [Convert]::ToHexString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($callerText))).ToLowerInvariant()
    } finally { $hash.Dispose() }
    $prior = $script:relocationBootstrap
    $knownPrior = $prior -and (Test-SamePackageManifest $Manifest $prior.Selected) -and
        $Manifest.version_id -ceq $prior.Selected.version_id -and
        $Manifest.sha256 -ceq $prior.Selected.sha256 -and
        $Manifest.source_tree -ceq $prior.Predecessor.source_tree -and
        $scriptHash -ceq $prior.Predecessor.managed_script_lf_sha256 -and
        $callerHash -ceq $prior.CandidateScriptHash
    if ($scriptHash -cne $capability.managed_script_lf_sha256 -or
        ($callerHash -cne $scriptHash -and !$knownPrior)) {
        throw 'Use the selected package management script that understands this configuration relocation.'
    }
}

function Install-Package {
    param([string]$ManifestPath)
    $manifestPath = Resolve-SyncExtendPath $ManifestPath -File
    $manifest = Read-SyncExtendJson $manifestPath 65536
    $imagePath = Get-PackageImage $manifest
    # Installation publishes the complete bounded package, including the exact
    # management script required by relocation-aware lifecycle checks. Legacy
    # installed images remain stoppable; incomplete old versions are never
    # silently repaired or adopted as complete packages.
    $allowed = @('client-view.ps1', 'client.ps1', 'configure-client.ps1', 'launch-client.ps1',
        'manage-user.ps1', 'map-webdav.ps1', 'protected-deployment-client.ps1',
        'protected-deployment-owner.ps1', 'register-service.ps1', 'run.ps1',
        'Start-SyncExtend.cmd', 'syncd.exe', 'windows-common.ps1',
        'windows-native-launch.cs', 'windows-owner-channel.cs')
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $total = [long]0
    if ($manifest.package_files.Count -ne $allowed.Count) { throw 'A complete supported Windows package inventory is required.' }
    foreach ($entry in $manifest.package_files) {
        if ($entry.path -cnotin $allowed -or !$seen.Add($entry.path) -or
            $entry.bytes -gt $(if ($entry.path -ceq 'syncd.exe') { 536870912 } else { 1048576 })) {
            throw 'The Windows package contains an unsupported member or exceeds its bound.'
        }
        $total += $entry.bytes
        if ($total -gt 551550976) { throw 'The complete Windows package exceeds its byte bound.' }
    }
    $packageDirectory = [IO.Path]::GetDirectoryName($manifestPath)
    Confirm-PackageInventory $packageDirectory $manifest
    $source = Confirm-PackageImage (Join-Path $packageDirectory 'syncd.exe') $manifest
    $directory = [IO.Path]::GetDirectoryName($imagePath)
    if (Test-Path -LiteralPath $directory) {
        $stored = Read-SyncExtendJson (Join-Path $directory 'package.json') 65536
        $null = Get-PackageImage $stored
        if ($stored.version_id -cne $manifest.version_id -or !(Test-SamePackageManifest $stored $manifest)) {
            throw 'This version is already installed with different source or package content.'
        }
        $null = Resolve-SyncExtendPath $directory -Directory
        Confirm-PackageInventory $directory $manifest
    } else {
        $staging = Resolve-SyncExtendPath (Join-Path $versions ('.new-' + [Guid]::NewGuid().ToString('N')))
        $stageSecurity = [Security.AccessControl.DirectorySecurity]::new()
        $stageSecurity.SetOwner($sid)
        $stageSecurity.SetAccessRuleProtection($true, $false)
        $stageSecurity.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($staging), $stageSecurity)
        $null = Resolve-SyncExtendPath $staging -Directory
        $actualSecurity = Get-Acl -LiteralPath $staging
        $actualRules = @($actualSecurity.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
        if (!$actualSecurity.AreAccessRulesProtected -or
            $actualSecurity.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid -or
            $actualRules.Count -ne 1 -or $actualRules[0].IdentityReference -ne $sid -or
            $actualRules[0].AccessControlType -ne 'Allow') {
            throw 'The new package staging directory is not private to the current user.'
        }
        # Each complete source member was checked above. Copy into the private
        # unpublished stage with CREATE_NEW semantics, then verify all bytes
        # again before checking the PE/capability or publishing this version.
        foreach ($entry in $manifest.package_files) {
            $sourceMember = Resolve-SyncExtendPath (Join-Path $packageDirectory $entry.path) -File
            [IO.File]::Copy($sourceMember, (Join-Path $staging $entry.path), $false)
        }
        $stageImage = Join-Path $staging 'syncd.exe'
        Write-SyncExtendJson (Join-Path $staging 'package.json') $manifest
        Confirm-PackageInventory $staging $manifest
        $null = Confirm-PackageImage $stageImage $manifest
        # A failed copy/verification/move retains the original selector and
        # stage for inspection. No rollback, deletion, or automatic start.
        [IO.Directory]::Move($staging, $directory)
    }
    $null = Resolve-SyncExtendPath $directory -Directory
    $finalSecurity = Get-Acl -LiteralPath $directory
    $finalRules = @($finalSecurity.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if (!$finalSecurity.AreAccessRulesProtected -or
        $finalSecurity.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid -or
        $finalRules.Count -ne 1 -or $finalRules[0].IdentityReference -ne $sid -or
        $finalRules[0].AccessControlType -ne 'Allow') {
        throw 'The installed package directory is not private to the current user.'
    }
    Confirm-PackageInventory $directory $manifest
    $null = Confirm-PackageImage $imagePath $manifest
    return $manifest
}

function Get-OwnedProcess {
    param($Record)
    try { $process = [Diagnostics.Process]::GetProcessById([int]$Record.pid) }
    catch [ArgumentException] { return }
    $keep = $false
    try {
        if ($process.HasExited -or $process.StartTime.ToFileTimeUtc().ToString() -cne $Record.birth -or
            ![string]::Equals($process.MainModule.FileName, $Record.image, [StringComparison]::OrdinalIgnoreCase)) { return }
        $null = $process.Handle
        $keep = $true
        return $process
    } finally { if (!$keep) { $process.Dispose() } }
}

function Get-UninstallOwnedProcess($Record) {
    if ($Record.state -ceq 'starting') {
        throw 'Resolve the pending deployment start before uninstalling.'
    }
    if ($Record.state -ceq 'running') {
        $process = Get-OwnedProcess $Record.process
        if (!$process) {
            throw 'The recorded deployment process is unavailable; refusing to retire its owner record.'
        }
        return $process
    }
    if ($Record.state -cnotin @('stopped', 'startup_failed', 'failed', 'uninstalled')) {
        throw 'The managed deployment state is unknown; refusing to retire its owner record.'
    }
}

function Save-State($Record) {
    Write-SyncExtendJson $statePath $Record -Replace
}

function Get-GatewayBinding([string]$Image, [string]$Config, $Profile) {
    if ($Profile.role.kind -cne 'webdav_client') { return }
    # The CLI checks that the gateway config remains inside this deployment's
    # private directory. Remember its exact content alongside the deployment.
    $summary = Invoke-SyncExtendJson $Image @('deployment-check', '--config', $Config, '--describe-webdav')
    $path = Resolve-SyncExtendPath $Profile.role.gateway_config -File
    return [pscustomobject]@{ path = $path; sha256 = (Get-FileHash -LiteralPath $path).Hash;
        enabled = $summary.webdav.enabled }
}

function Start-Installed {
    param($Selected, [string]$Config, $Previous)
    $image = Confirm-PackageImage (Get-PackageImage $Selected -Installed) $Selected
    $deploymentPath = Resolve-SyncExtendPath $Config -File
    if ($script:configurationRelocation -and
        ![string]::Equals($deploymentPath, $script:configurationRelocation.destination_deployment,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'This installation selects the relocated configuration. Use its selected deployment path.'
    }
    if ($script:configurationRelocation) {
        $proof = Invoke-SyncExtendJson $image @('windows-configuration-relocation-stopped', '--install-root', $root, '--deployment', $deploymentPath) -TimeoutMs 90000
        if (!$proof.owner_stopped -or !$proof.original_resources_closed) { throw 'Relocated configuration did not produce actual stopped resource proof.' }
    }
    $profile = Read-SyncExtendJson $deploymentPath
    $managementPath = Resolve-SyncExtendPath $profile.management -File
    $binding = @{
        deployment = $deploymentPath; management = $managementPath
        deployment_sha256 = (Get-FileHash -LiteralPath $deploymentPath -Algorithm SHA256).Hash
        management_sha256 = (Get-FileHash -LiteralPath $managementPath -Algorithm SHA256).Hash
    }
    $binding = Confirm-Configuration $binding
    $null = Invoke-SyncExtendJson $image @('deployment-check', '--config', $binding.deployment)
    $gateway = Get-GatewayBinding $image $deploymentPath $profile
    if ($gateway) { $binding.gateway = $gateway.path; $binding.gateway_sha256 = $gateway.sha256 }
    $binding = Confirm-Configuration $binding
    $check = Invoke-SyncExtendJson $image @('management-check', '--config', $binding.management)
    if (!$check.status_allowed -or !$check.stop_allowed -or $check.token_protection -ne 'windows_user') {
        throw 'Enable status and stop with a current-user protected management credential in the profile.'
    }
    $authority = [Net.IPEndPoint]::Parse((Read-SyncExtendJson $binding.management).address)
    $probe = [Net.Sockets.TcpListener]::new($authority)
    try { $probe.ExclusiveAddressUse = $true; $probe.Start() }
    finally { $probe.Stop() }
    $logName = [Guid]::NewGuid().ToString('N')
    $logRoot = Resolve-SyncExtendPath (Join-Path $root 'logs')
    [void][IO.Directory]::CreateDirectory($logRoot)
    # Re-open the exact bound configuration paths immediately before process
    # creation; deployment-check and management-check may have taken time.
    $binding = Confirm-Configuration $binding
    $record = @{
        format_version = 1; state = 'starting'; owner_sid = $sid.Value; selected = $Selected; previous = $Previous
        deployment = $binding.deployment; management = $binding.management
        deployment_sha256 = $binding.deployment_sha256; management_sha256 = $binding.management_sha256
    }
    if ($gateway) {
        $record.gateway = $gateway.path
        $record.gateway_sha256 = $gateway.sha256
    }
    if ($script:configurationRelocation) {
        $record.configuration_relocation = $script:configurationRelocation
    }
    $keepForRestore = $false
    $child = New-SyncExtendLoggedProcess $image @('deployment-run', '--config', $binding.deployment) `
        -StandardOutputPath (Join-Path $logRoot "$logName.out") `
        -StandardErrorPath (Join-Path $logRoot "$logName.err")
    try {
        if ($script:restoreLaunchPending) { $null = $child.Handle }
        $record.process = @{ pid = $child.Id; birth = $child.StartTime.ToFileTimeUtc().ToString(); image = $image }
        if ($script:restoreLaunchPending) {
            $observedImage = $child.MainModule.FileName
            if (![string]::Equals($observedImage, $image, [StringComparison]::OrdinalIgnoreCase)) {
                throw 'The original restoration restart image differs.'
            }
            $script:restoreRestartProcess = [pscustomobject]@{
                original = $child
                identity = @{ pid = $child.Id; birth = $record.process.birth; image = $observedImage }
            }
            $keepForRestore = $true
            $script:restoreLaunchPending.restart_process = $record.process
        }
        Save-State $record
        if ($script:restoreLaunchPending) { Save-PendingRestore $script:restoreLaunchPending }
        $deadline = [Diagnostics.Stopwatch]::StartNew()
        while (!$child.HasExited -and $deadline.Elapsed.TotalSeconds -lt 25) {
            $status = $null
            $currentConfiguration = Confirm-Configuration $record
            try { $status = Invoke-SyncExtendJson $image @('management-status', '--config', $currentConfiguration.management) -TimeoutMs 6000 }
            catch { }
            if (!$child.HasExited -and $status.resources_ready) {
                $record.state = 'running'
                $record.owner_generation = $status.owner_generation
                Save-State $record
                return $record
            }
            Start-Sleep -Milliseconds 150
        }
        $startupFailure = [InvalidOperationException]::new('The deployment did not reach authenticated readiness.')
        if ($child.HasExited -and $child.ExitCode -eq 1) {
            $errPath = Resolve-SyncExtendPath (Join-Path $logRoot "$logName.err") -File
            $reader = [IO.File]::OpenText($errPath)
            try {
                if ($reader.BaseStream.Length -le 256 -and
                    $reader.ReadLine() -ceq 'syncd: journal error: journal invariant failed: unsupported schema version' -and
                    $reader.EndOfStream) { $startupFailure.Data['UnsupportedJournalSchema'] = $true }
            } finally { $reader.Dispose() }
        }
        throw $startupFailure
    } catch {
        try { if (!$child.HasExited) { $child.Kill() } }
        finally {
            $child.WaitForExit()
            $record.state = 'startup_failed'
            $record.exit_code = $child.ExitCode
            $record.process_exit_verified = $true
            if ($record.process) {
                $record.exit_receipt = @{
                    pid = $child.Id; birth = $record.process.birth; image = $record.process.image
                    actual_wait = $true; exit_code = $child.ExitCode
                    failed_restore_restart = [bool]$script:restoreLaunchPending
                }
            }
            Save-State $record
        }
        throw
    } finally { if (!$keepForRestore) { $child.Dispose() } }
}

function Confirm-Configuration($Record) {
    $deploymentPath = Resolve-SyncExtendPath $Record.deployment -File
    $managementPath = Resolve-SyncExtendPath $Record.management -File
    $gatewayPath = if ($Record.gateway) { Resolve-SyncExtendPath $Record.gateway -File }
    if ((Get-FileHash -LiteralPath $deploymentPath -Algorithm SHA256).Hash -cne $Record.deployment_sha256 -or
        (Get-FileHash -LiteralPath $managementPath -Algorithm SHA256).Hash -cne $Record.management_sha256 -or
        ($gatewayPath -and (Get-FileHash -LiteralPath $gatewayPath -Algorithm SHA256).Hash -cne $Record.gateway_sha256)) {
        throw 'The active configuration changed. Restore its file contents before stopping or switching versions.'
    }
    return @{
        deployment = $deploymentPath; management = $managementPath; gateway = $gatewayPath
        deployment_sha256 = $Record.deployment_sha256; management_sha256 = $Record.management_sha256
        gateway_sha256 = $Record.gateway_sha256
    }
}

function Stop-Installed($Record, [string]$RequestId = [Guid]::NewGuid().ToString('N')) {
    if ($Record.state -cne 'running') { throw 'No healthy current-user deployment is recorded.' }
    if ($OwnerGeneration -and $OwnerGeneration -cne $Record.owner_generation) {
        throw 'The running client no longer matches this session. Refresh and retry.'
    }
    $configuration = Confirm-Configuration $Record
    $process = Get-OwnedProcess $Record.process
    if (!$process) { throw 'The recorded deployment process is unavailable.' }
    try {
        $image = Confirm-PackageImage (Get-PackageImage $Record.selected -Installed) $Record.selected
        $status = Invoke-SyncExtendJson $image @('management-status', '--config', $configuration.management)
        if ($status.owner_generation -cne $Record.owner_generation) { throw 'The authenticated deployment owner changed.' }
        $null = Invoke-SyncExtendJson $image @('management-stop', '--config', $configuration.management, '--owner-generation',
            $Record.owner_generation, '--request-id', $RequestId)
        if (!$process.WaitForExit(30000)) { throw 'The deployment did not exit within 30 seconds.' }
        $Record.exit_code = $process.ExitCode
        $Record.process_exit_verified = $true
        $Record.exit_receipt = @{
            pid = $process.Id; birth = $Record.process.birth; image = $Record.process.image
            actual_wait = $true; exit_code = $process.ExitCode
        }
        $Record.state = if ($process.ExitCode -eq 0) { 'stopped' } else { 'failed' }
        Save-State $Record
        if ($process.ExitCode -ne 0) { throw 'The recorded deployment exited with an error.' }
        return $Record
    } finally { $process.Dispose() }
}

function Set-InstalledGateway($Record, [bool]$Enable, [int]$Port) {
    if (!$Record -or $Record.state -cne 'running') { throw 'Start the installed local client before changing WebDAV.' }
    if (![string]::Equals((Resolve-SyncExtendPath $Deployment -File), $Record.deployment, [StringComparison]::OrdinalIgnoreCase) -or
        ($OwnerGeneration -and $OwnerGeneration -cne $Record.owner_generation)) {
        throw 'The running client no longer matches this profile. Refresh and retry.'
    }
    $configuration = Confirm-Configuration $Record
    $image = Confirm-PackageImage (Get-PackageImage $Record.selected -Installed) $Record.selected
    $deploymentPath = $configuration.deployment
    $profile = Read-SyncExtendJson $deploymentPath
    $role = $profile.role
    if ($role.kind -cnotin @('local_polling', 'webdav_client')) {
        throw 'WebDAV can be changed here only for a local client profile.'
    }
    $gateway = Get-GatewayBinding $image $deploymentPath $profile
    if ($Enable -and $gateway -and $gateway.enabled) { throw 'WebDAV is already enabled in this profile.' }
    if ($gateway -and $scopeOptions.Count) { throw 'This gateway already has a configured export scope.' }
    if (!$Enable -and (!$gateway -or !$gateway.enabled)) { throw 'WebDAV is already disabled in this profile.' }
    if ($script:configurationRelocation -and !$gateway) { throw 'Adding a new gateway after configuration relocation requires a separate explicit transaction.' }
    if ($Enable -and !$gateway -and $Port -eq [Net.IPEndPoint]::Parse((Read-SyncExtendJson $configuration.management).address).Port) {
        throw 'Use a different WebDAV port from local management.'
    }
    if ($gateway -and !$role.scan_interval_secs) {
        throw 'Set a polling interval in the stopped gateway-only deployment before using this switch.'
    }
    # Verify the live process through its authenticated generation and wait
    # for it to release the worktree before editing the existing deployment.
    $null = Stop-Installed $Record
    $restorePath = $null
    $original = $null
    try {
        if ($gateway) {
            $config = Read-SyncExtendJson $gateway.path
            $config.listener.enabled = $Enable
            $restorePath = $gateway.path
            $original = [IO.File]::ReadAllBytes($restorePath)
            Write-SyncExtendJson $restorePath $config -Replace
            $null = Invoke-SyncExtendJson $image @('webdav-check', '--config', $restorePath)
        } else {
            $directory = [IO.Path]::GetDirectoryName($deploymentPath)
            $data = Resolve-SyncExtendPath $role.data_dir -Directory
            $space = Invoke-SyncExtendJson $image @('status', '--data-dir', $data)
            $gatewayPath = New-SyncExtendReadOnlyGateway $directory $data $space.space_id $Port $image @scopeOptions
            $restorePath = $deploymentPath
            $original = [IO.File]::ReadAllBytes($restorePath)
            $profile.role = @{ kind = 'webdav_client'; gateway_config = $gatewayPath;
                scan_interval_secs = $role.scan_interval_secs }
            Write-SyncExtendJson $restorePath $profile -Replace
        }
        $running = Start-Installed $Record.selected $deploymentPath $Record.previous
        return [pscustomobject]@{ enabled = $Enable; deployment = $deploymentPath; gateway = $running.gateway;
            owner_generation = $running.owner_generation }
    } catch {
        $failure = $_.Exception.Message
        try {
            if ($original) { Write-SyncExtendBytes $restorePath $original -Replace }
            $null = Start-Installed $Record.selected $deploymentPath $Record.previous
        } catch {
            throw "The WebDAV change failed and the previous deployment could not restart. Check this profile and its logs. $failure"
        }
        throw "The WebDAV setting was not applied. The previous local deployment was restarted. $failure"
    }
}

function Invoke-InstalledExport($Record, [bool]$Apply, [bool]$AccountChange = $false, [bool]$ManagementToken = $false, [bool]$ResumeToken = $false) {
    if (!$Record -or $Record.state -cne 'stopped' -or !$Record.process_exit_verified -or $Record.exit_code -ne 0 -or
        !$Record.owner_generation -or ($OwnerGeneration -and $OwnerGeneration -cne $Record.owner_generation) -or
        ![string]::Equals((Resolve-SyncExtendPath $Deployment -File), $Record.deployment, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Stop this managed profile successfully before editing its existing exports.'
    }
    $image = Confirm-PackageImage (Get-PackageImage $Record.selected -Installed) $Record.selected
    $nativeAction = if ($ManagementToken) { 'windows-management-token' } elseif ($AccountChange) { 'windows-webdav-account' } else { 'windows-webdav-export' }
    $arguments = @($nativeAction, '--install-root', $root, '--deployment', $Record.deployment,
        '--owner-generation', $Record.owner_generation)
    if ($Apply) {
        # Keep the outer launcher command line bounded too. The native command
        # independently opens this existing sole-user file under the held root.
        if (!$ExportRequest) { throw 'A bounded private export request file is required.' }
        $requestPath = Resolve-SyncExtendPath $ExportRequest -File
        if ((Get-Item -LiteralPath $requestPath).Length -lt 1 -or (Get-Item -LiteralPath $requestPath).Length -gt 32768) {
            throw 'The private export request exceeds its bound.'
        }
        $arguments += @('--request', $requestPath)
    } else {
        $arguments += $(if ($ResumeToken) { '--resume-context' } else { '--context' })
        if (!$ManagementToken -and !$AccountChange -and $ExportName) { $arguments += @('--export-name', $ExportName) }
    }
    # Native operation.lock plus original handles are authoritative. The caller
    # owns its request file and removes it only after this actual helper ends.
    Invoke-SyncExtendJson $image $arguments -TimeoutMs 90000
}


function Invoke-ConfigurationRelocation($Record) {
    if (!$Record) { throw 'A selected installed profile is required.' }
    $image = Confirm-PackageImage (Get-PackageImage $Record.selected -Installed) $Record.selected
    $arguments = @('--install-root', $root, '--deployment', $Record.deployment)
    if ($Action -cin @('configuration-relocation-status', 'configuration-relocation-recover')) {
        $arguments = @('windows-configuration-relocation-inspect') + $arguments
        if ($Action -ceq 'configuration-relocation-recover') { $arguments += '--complete' }
    } else {
        if ($Record.state -cne 'stopped' -or !$Record.process_exit_verified -or $Record.exit_code -ne 0 -or
            ($OwnerGeneration -and $OwnerGeneration -cne $Record.owner_generation) -or
            ![string]::Equals((Resolve-SyncExtendPath $Deployment -File), $Record.deployment, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Stop the selected installed profile successfully before relocating configuration.'
        }
        $arguments += @('--owner-generation', $Record.owner_generation)
        if ($Action -ceq 'configuration-relocation-apply') {
            if (!$RelocationRequest) { throw 'A bounded private relocation request file is required.' }
            $requestPath = Resolve-SyncExtendPath $RelocationRequest -File
            if ((Get-Item -LiteralPath $requestPath).Length -lt 1 -or (Get-Item -LiteralPath $requestPath).Length -gt 32768) {
                throw 'The private relocation request exceeds its bound.'
            }
            $arguments = @('windows-configuration-relocation-apply') + $arguments + @('--request', $requestPath)
        } else {
            if (!$RelocationDestination) { throw 'Choose an explicit new private configuration destination.' }
            $destination = Resolve-SyncExtendPath $RelocationDestination
            $arguments = @('windows-configuration-relocation-context') + $arguments + @('--destination', $destination)
        }
    }
    Invoke-SyncExtendJson $image $arguments -TimeoutMs 120000
}
function Read-ConfigurationRelocationGuardLine($Guard) {
    $remaining = 305000 - [int]$Guard.Clock.ElapsedMilliseconds
    if ($remaining -le 0) { throw 'Configuration relocation guard deadline expired.' }
    $read = $Guard.Process.StandardOutput.ReadLineAsync()
    if (!$read.Wait($remaining)) { throw 'Configuration relocation guard did not finish.' }
    $line = $read.GetAwaiter().GetResult()
    if (!$line -or $line.Length -gt 8192) { throw 'Configuration relocation guard receipt is missing or excessive.' }
    ConvertFrom-SyncExtendJson $line
}
function Start-ConfigurationRelocationGuard($Record) {
    # Publish/verify only a complete candidate version under the existing
    # private installation and operation.lock. This changes no state selector,
    # original installed PE, configuration, or owner. Refusal retains the stage.
    $candidate = Install-Package $Package
    $image = Confirm-PackageImage (Get-PackageImage $candidate -Installed) $candidate
    $capability = Invoke-SyncExtendJson $image @('windows-configuration-relocation-capabilities')
    $prior = $capability.lifecycle_predecessor_package
    if (!$prior -or $prior.source_tree -cne '75933fc1a7359790902d6c037bcd0acf8fbe4265' -or
        $prior.managed_script_lf_sha256 -cne '04f790f5eb368eab73a0540d45d341b63bd0feab51f0d603f35ed8e9b6bfc792') {
        throw 'The candidate lacks the exact reviewed relocation lifecycle compatibility binding.'
    }
    $script:relocationBootstrap = @{ Selected = $Record.selected; Predecessor = $prior;
        CandidateScriptHash = $capability.managed_script_lf_sha256 }
    $originalImage = Get-PackageImage $Record.selected -Installed
    $originalDirectory = [IO.Path]::GetDirectoryName($originalImage)
    $originalManifest = Read-SyncExtendJson (Join-Path $originalDirectory 'package.json') 65536
    $null = Get-PackageImage $originalManifest -Installed
    if (!(Test-SamePackageManifest $originalManifest $Record.selected)) {
        throw 'The original selected package differs from its installed manifest.'
    }
    Confirm-PackageInventory $originalDirectory $Record.selected
    $null = Confirm-PackageImage $originalImage $Record.selected
    # The candidate runs the same native guard, which reopens and retains the
    # actual original selected package/program/script and completed relation.
    # Its predecessor path binds the full canonical manifest, not this hint.
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $image; $info.UseShellExecute = $false; $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true; $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8; $info.StandardErrorEncoding = [Text.Encoding]::UTF8
    foreach ($argument in @('windows-configuration-relocation-guard', '--install-root', $root, '--deployment', $Record.deployment)) {
        $info.ArgumentList.Add($argument)
    }
    $process = [Diagnostics.Process]::Start($info)
    $guard = @{ Process = $process; Error = $process.StandardError.ReadToEndAsync(); Clock = [Diagnostics.Stopwatch]::StartNew(); Ready = $null }
    try {
        $ready = Read-ConfigurationRelocationGuardLine $guard
        if ($ready.format_version -ne 1 -or $ready.state -cne 'configuration_relocation_guard_ready' -or
            !$ready.input_handles_retained -or $ready.finish_deadline_secs -ne 300 -or $process.HasExited -or
            $ready.stable_selection_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
            (Get-FileHash -LiteralPath $statePath -Algorithm SHA256).Hash -ine $ready.original_state_sha256) { throw 'Exact completed relocation guard required.' }
        $guard.Ready = $ready
        return $guard
    } catch {
        $process.StandardInput.Close()
        if ($process.WaitForExit(310000)) { $process.Dispose() }
        else {
            if (!$script:unclosedRelocationGuards) { $script:unclosedRelocationGuards = [Collections.Generic.List[object]]::new() }
            $script:unclosedRelocationGuards.Add($process)
        }
        throw 'Configuration relocation guard was not established. Keep this installation unchanged.'
    }
}
function Complete-ConfigurationRelocationGuard($Guard, [bool]$Success) {
    $process = $Guard.Process
    $verified = $false
    try {
        if ($Success -and !$process.HasExited -and $Guard.Clock.ElapsedMilliseconds -lt 295000) {
            $process.StandardInput.Write("finish`n"); $process.StandardInput.Close()
            $end = Read-ConfigurationRelocationGuardLine $Guard
            $remaining = [Math]::Max(1, 305000 - [int]$Guard.Clock.ElapsedMilliseconds)
            $verified = $process.WaitForExit($remaining) -and $process.ExitCode -eq 0 -and
                $end.format_version -eq 1 -and $end.state -ceq 'configuration_relocation_guard_complete' -and
                $end.stable_selection_sha256 -ceq $Guard.Ready.stable_selection_sha256 -and
                $end.original_resources_closed -and $end.selection_relation_verified -and
                $process.StandardOutput.ReadToEnd().Length -eq 0 -and $Guard.Error.Wait($remaining) -and
                $Guard.Error.GetAwaiter().GetResult().Length -eq 0
        }
    } finally {
        try { $process.StandardInput.Close() } catch {}
        if ($process.WaitForExit([Math]::Max(1, 310000 - [int]$Guard.Clock.ElapsedMilliseconds))) {
            $handle = $process.SafeHandle; $process.Dispose()
            if (!$handle.IsClosed) { $verified = $false }
        } else {
            if (!$script:unclosedRelocationGuards) { $script:unclosedRelocationGuards = [Collections.Generic.List[object]]::new() }
            $script:unclosedRelocationGuards.Add($process)
            $verified = $false
        }
    }
    if ($Success -and !$verified) { throw 'Lifecycle completion is unconfirmed because the original configuration relocation guard did not finish. Inspect current state before retrying.' }
}

function Save-PendingRestore($Pending) {
    if ($Pending.format_version -ne 1 -or $Pending.owner_sid -cne $sid.Value) {
        throw 'Pending restoration ownership differs.'
    }
    $Pending.updated_at_ms = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    Write-SyncExtendJson $pendingRestorePath $Pending -Replace
}

function Get-PendingRestore {
    if (!(Test-Path -LiteralPath $pendingRestorePath)) { return }
    $pending = Read-SyncExtendJson $pendingRestorePath 262144
    if ($pending.format_version -ne 1 -or $pending.owner_sid -cne $sid.Value) {
        throw 'Pending restoration ownership or version differs.'
    }
    Assert-SyncExtendViewId $pending.transaction_id 32
    $request = ConvertFrom-SyncExtendRestoreRequestHex $pending.request_hex
    foreach ($flag in @('stop_requested', 'original_process_exit_verified', 'owner_creation_requested',
            'owner_ready_verified', 'execution_requested', 'native_final_verified', 'restart_requested')) {
        Assert-SyncExtendViewFlag $pending[$flag]
    }
    if ($pending.space_id -cne $request.request.space_id -or $pending.baseline_snapshot -cne $request.request.expected_baseline -or
        $pending.target_snapshot -cne $request.request.snapshot -or $pending.original_owner_generation -cne $request.owner_generation) {
        throw 'Pending restoration fields differ from its exact original request.'
    }
    if ((Get-SyncExtendRestoreByteDigest ([Convert]::FromHexString($pending.request_hex))) -cne $pending.request_sha256 -or
        (Get-SyncExtendRestoreObjectDigest (Get-SyncExtendRestoreTreeScope $request)) -cne $pending.scope_sha256) {
        throw 'Pending restoration exact request or native scope changed.'
    }
    if ($pending.budget_hex.Length -gt 131072 -or $pending.budget_hex.Length % 2 -ne 0 -or
        $pending.budget_hex -cnotmatch '\A[0-9a-f]+\z') { throw 'Pending budget bytes are invalid.' }
    $budgetBytes = [Convert]::FromHexString($pending.budget_hex)
    if ($budgetBytes.Length -ne $pending.budget_bytes -or
        (Get-SyncExtendRestoreByteDigest $budgetBytes) -cne $pending.budget_sha256) {
        throw 'Pending restoration raw budget digest changed.'
    }
    Assert-SyncExtendRestoreBudgets (ConvertFrom-SyncExtendJson (
        [Text.UTF8Encoding]::new($false, $true).GetString($budgetBytes)))
    return $pending
}

function Confirm-RestoreBinding($Pending, $Record) {
    if (!$Pending -or !$Record) { throw 'The pending restoration requires its exact managed owner and configuration.' }
    $recordConfiguration = Confirm-Configuration $Record
    $pendingConfiguration = Confirm-Configuration $Pending
    if (!$Record -or $Record.owner_sid -cne $sid.Value -or
        ![string]::Equals((Resolve-SyncExtendPath $Deployment -File), $pendingConfiguration.deployment, [StringComparison]::OrdinalIgnoreCase) -or
        ![string]::Equals($recordConfiguration.deployment, $pendingConfiguration.deployment, [StringComparison]::OrdinalIgnoreCase) -or
        ![string]::Equals($recordConfiguration.management, $pendingConfiguration.management, [StringComparison]::OrdinalIgnoreCase) -or
        ![string]::Equals($recordConfiguration.gateway, $pendingConfiguration.gateway, [StringComparison]::OrdinalIgnoreCase) -or
        $Record.selected.version_id -cne $Pending.selected.version_id -or
        $Record.selected.sha256 -cne $Pending.selected.sha256 -or $Record.selected.bytes -ne $Pending.selected.bytes -or
        $Record.deployment_sha256 -cne $Pending.deployment_sha256 -or
        $Record.management_sha256 -cne $Pending.management_sha256 -or
        $Record.gateway_sha256 -cne $Pending.gateway_sha256) {
        throw 'The pending restoration requires its exact original installed version and configuration.'
    }
    Confirm-Configuration $Record
    $image = Confirm-PackageImage (Get-PackageImage $Pending.selected -Installed) $Pending.selected
    if (![string]::Equals($image, $Pending.image, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The pending restoration executable path changed.'
    }
    $inputs = Resolve-SyncExtendPath (Join-Path (Join-Path $root 'restore') $Pending.transaction_id) -Directory
    $budgetPath = Resolve-SyncExtendPath $Pending.budget_path -File
    if (![string]::Equals($budgetPath, (Join-Path $inputs 'budgets.json'), [StringComparison]::OrdinalIgnoreCase) -or
        (Get-Item -LiteralPath $budgetPath).Length -ne $Pending.budget_bytes -or
        (Get-FileHash -LiteralPath $budgetPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $Pending.budget_sha256) {
        throw 'The pending restoration private budget input changed.'
    }
    $dataDirectory = Resolve-SyncExtendPath $Pending.data_dir -Directory
    $profileDirectory = Get-RestoreDataDirectory (Read-SyncExtendJson $Pending.deployment) $Pending.space_id
    if (![string]::Equals($dataDirectory, $profileDirectory, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The original deployment-to-workspace mapping changed.'
    }
}

function Get-RestoreDataDirectory($Profile, [string]$Space) {
    if ($Profile.role.kind -cin @('local_polling', 'metadata_client', 'metadata_server')) {
        return Resolve-SyncExtendPath $Profile.role.data_dir -Directory
    }
    if ($Profile.role.kind -ceq 'webdav_client') {
        $gateway = Read-SyncExtendJson (Resolve-SyncExtendPath $Profile.role.gateway_config -File)
        if (!(@($gateway.spaces.Keys) -ccontains $Space)) { throw 'This WebDAV profile does not own the selected space.' }
        return Resolve-SyncExtendPath $gateway.spaces[$Space] -Directory
    }
    throw 'Native history restoration requires a managed local workspace role.'
}

function Test-OwnedProcessActive($ProcessRecord) {
    if (!$ProcessRecord) { return $false }
    $process = Get-OwnedProcess $ProcessRecord
    try { return [bool]$process }
    finally { if ($process) { $process.Dispose() } }
}

function Invoke-InstalledRestoreJson($Pending, [string[]]$Arguments) {
    # Native effects are never cancelled by a UI timer. Retain and wait the
    # actual original process, then consume both original stream tasks.
    $child = New-SyncExtendProcess $Pending.image $Arguments -Capture
    $stdout = $null
    $stderr = $null
    $birth = $null
    $receiptSaved = $false
    try {
        $null = $child.Handle
        $birth = $child.StartTime.ToFileTimeUtc().ToString()
        $stdout = $child.StandardOutput.ReadToEndAsync()
        $stderr = $child.StandardError.ReadToEndAsync()
        $Pending.active_command = @{
            name = $Arguments[0]; pid = $child.Id
            birth = $birth; image = $Pending.image
        }
        Save-PendingRestore $Pending
        $child.WaitForExit()
        $Pending.last_command = @{
            name = $Arguments[0]; pid = $child.Id; birth = $birth
            actual_wait = $true; exit_code = $child.ExitCode; image = $Pending.image
        }
        $Pending.command_count = [long]$Pending.command_count + 1
        $Pending.active_command = $null
        Save-PendingRestore $Pending
        $receiptSaved = $true
        $result = $stdout.GetAwaiter().GetResult()
        $null = $stderr.GetAwaiter().GetResult()
        if ($child.ExitCode -ne 0) { throw "The $($Arguments[0]) command was refused (exit $($child.ExitCode))." }
        if ([Text.Encoding]::UTF8.GetByteCount($result) -gt 1100000) { throw 'The native restoration response exceeds its bound.' }
        return ConvertFrom-Json -InputObject $result -AsHashtable -ErrorAction Stop
    } finally {
        try {
            $child.WaitForExit()
            if (!$receiptSaved -and $birth) {
                $Pending.last_command = @{
                    name = $Arguments[0]; pid = $child.Id; birth = $birth
                    actual_wait = $true; exit_code = $child.ExitCode; image = $Pending.image
                }
                $Pending.active_command = $null
                Save-PendingRestore $Pending
            }
            if ($stdout) { $null = $stdout.GetAwaiter().GetResult() }
            if ($stderr) { $null = $stderr.GetAwaiter().GetResult() }
        } finally { $child.Dispose() }
    }
}

function Confirm-PreviousRestoreCommandClosed($Pending) {
    if (!$Pending.active_command) { return }
    $process = Get-OwnedProcess $Pending.active_command
    if (!$process) {
        # This is an explicit continuation. Native reopen audits the durable
        # lineage; missing process alone never supplies an exit-code receipt.
        $Pending.interrupted_command = $Pending.active_command.name
        $Pending.active_command = $null
        Save-PendingRestore $Pending
        return
    }
    try {
        if (!$process.WaitForExit(30000)) { throw 'The original native restoration helper is still active.' }
        $Pending.last_command = @{
            name = $Pending.active_command.name; pid = $process.Id; birth = $Pending.active_command.birth
            image = $Pending.active_command.image; actual_wait = $true; exit_code = $process.ExitCode
        }
        $Pending.active_command = $null
        Save-PendingRestore $Pending
    } finally { $process.Dispose() }
}

function Stop-RestoreOriginal($Pending, $Record) {
    $original = $Pending.original_process
    if ($Record.process.pid -ne $original.pid -or $Record.process.birth -cne $original.birth -or
        ![string]::Equals($Record.process.image, $original.image, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The original deployment process identity changed before restoration.'
    }
    $process = Get-OwnedProcess $original
    try {
        if ($Record.state -ceq 'stopped' -and $Record.owner_generation -ceq $Pending.original_owner_generation -and
            $Record.exit_code -eq 0 -and $Record.process_exit_verified -ceq $true -and
            $Record.exit_receipt.actual_wait -ceq $true -and $Record.exit_receipt.exit_code -eq 0 -and
            $Record.exit_receipt.pid -eq $original.pid -and $Record.exit_receipt.birth -ceq $original.birth -and
            [string]::Equals($Record.exit_receipt.image, $original.image, [StringComparison]::OrdinalIgnoreCase) -and !$process) {
            $Pending.original_process_exit_verified = $true
            $Pending.phase = 'stopped'
            Save-PendingRestore $Pending
            return $Record
        }
        if (!$process -or $Record.state -cne 'running' -or $Record.owner_generation -cne $Pending.original_owner_generation) {
            throw 'The original process exit was not verified; native restoration remains refused.'
        }
        $configuration = Confirm-Configuration $Pending
        $status = $null
        try { $status = Invoke-SyncExtendJson $Pending.image @('management-status', '--config', $configuration.management) }
        catch { if (!$Pending.stop_requested) { throw } }
        if ($status) {
            if ($status.owner_generation -cne $Pending.original_owner_generation) { throw 'The authenticated original owner changed.' }
            $Pending.stop_requested = $true
            $Pending.phase = 'stop_requested'
            Save-PendingRestore $Pending
            $Record = Stop-Installed $Record $Pending.stop_request_id
        } else {
            if (!$process.WaitForExit(30000)) { throw 'The previously stopped original owner has not exited.' }
            $Record.exit_code = $process.ExitCode
            $Record.process_exit_verified = $true
            $Record.exit_receipt = @{
                pid = $process.Id; birth = $original.birth; image = $original.image
                actual_wait = $true; exit_code = $process.ExitCode
            }
            $Record.state = if ($process.ExitCode -eq 0) { 'stopped' } else { 'failed' }
            Save-State $Record
            if ($process.ExitCode -ne 0) { throw 'The original owner exited with an error; restoration remains stopped.' }
        }
        $Pending.original_process_exit_verified = $true
        $Pending.phase = 'stopped'
        Save-PendingRestore $Pending
        return $Record
    } finally { if ($process) { $process.Dispose() } }
}

function Confirm-RestorePreparation($Pending, $Preparation) {
    if ($Preparation.intent.transaction_id -cne $Pending.transaction_id -or
        (Get-SyncExtendRestoreObjectDigest $Preparation.intent.scope) -cne $Pending.scope_sha256) {
        throw 'Native preparation transaction or exact selection scope changed.'
    }
    $budgets = ConvertFrom-SyncExtendJson ([Text.UTF8Encoding]::new($false, $true).GetString(
        [Convert]::FromHexString($Pending.budget_hex)))
    if ((Get-SyncExtendRestoreObjectDigest $Preparation.intent.limits) -cne
            (Get-SyncExtendRestoreObjectDigest $budgets.plan)) { throw 'Native plan budgets changed.' }
    $checks = @(
        @{ value = $Preparation.history_reservation.intent.history.limits; budget = 'history' }
        @{ value = $Preparation.native_reservation.intent.request.limits; budget = 'identity' }
        @{ value = $Preparation.execution_description.intent.input.limits; budget = 'execution' }
        @{ value = $Preparation.original_pins.request.limits; budget = 'originals' }
        @{ value = $Preparation.coordinator_admission.request.limits; budget = 'coordinator' }
        @{ value = $Preparation.native_storage.request.layout_limits; budget = 'actions' }
        @{ value = $Preparation.native_storage.request.inventory_limits; budget = 'inventory' }
        @{ value = $Preparation.native_future_admission.request.layout_limits; budget = 'future' }
        @{ value = $Preparation.native_future_admission.request.inventory_limits; budget = 'inventory' }
    )
    foreach ($check in $checks) {
        if ($null -ne $check.value -and (Get-SyncExtendRestoreObjectDigest $check.value) -cne
            (Get-SyncExtendRestoreObjectDigest $budgets[$check.budget])) {
            throw "Native persisted $($check.budget) budgets changed."
        }
    }
}

function Get-RestoreLineageDigest($Preparation) {
    return Get-SyncExtendRestoreObjectDigest ([ordered]@{
        intent = $Preparation.intent
        history_intent = $Preparation.history_reservation.intent
        history_projection_hash = $Preparation.history_reservation.projection_hash
        final_snapshot_id = $Preparation.history_reservation.final_snapshot_id
        native_intent = $Preparation.native_reservation.intent
        execution_intent = $Preparation.execution_description.intent
        original_request = $Preparation.original_pins.request
        owner_intent = $Preparation.owner_description.intent
        native_storage_capacity_hash = $Preparation.native_storage.capacity_hash
        native_future_capacity_hash = $Preparation.native_future_admission.capacity_hash
    })
}

function Get-ExactRestorePreparation($Pending) {
    $all = @(Invoke-InstalledRestoreJson $Pending @('tree-transactions', '--data-dir', $Pending.data_dir))
    $exact = @($all | Where-Object { $_.intent.transaction_id -ceq $Pending.transaction_id })
    if ($exact.Count -ne 1) { throw 'The exact original TREE transaction cannot be reopened.' }
    Confirm-RestorePreparation $Pending $exact[0]
    return $exact[0]
}

function Confirm-RestoreFinal($Pending, $Result) {
    if ($Result.transaction_id -cne $Pending.transaction_id -or $Result.owner_cleanup_complete -cne $true -or
        $Result.tree_atomic -cne $false -or $Result.snapshot_id -cne $Pending.final_snapshot_id -or
        $Result.snapshot_id -ceq $Pending.baseline_snapshot -or $Result.snapshot_id -ceq $Pending.target_snapshot) {
        throw 'Native restoration requires a new Final and complete exact original owner cleanup.'
    }
    Assert-SyncExtendViewId $Result.snapshot_id
}

function Invoke-RestoreNative($Pending) {
    if ($Pending.original_process_exit_verified -cne $true) { throw 'Verify the original stopped owner first.' }
    Confirm-PreviousRestoreCommandClosed $Pending
    $request = ConvertFrom-SyncExtendRestoreRequestHex $Pending.request_hex
    if (!$Pending.owner_creation_requested) {
        $status = Invoke-InstalledRestoreJson $Pending @('status', '--data-dir', $Pending.data_dir)
        if ($status.space_id -cne $Pending.space_id -or $status.snapshot_id -cne $Pending.baseline_snapshot) {
            throw 'The stopped workspace space or baseline changed before fresh native admission.'
        }
        $arguments = @('tree-prepare', '--data-dir', $Pending.data_dir, '--baseline', $Pending.baseline_snapshot,
            '--target', $Pending.target_snapshot, '--transaction', $Pending.transaction_id, '--budgets', $Pending.budget_path)
        $arguments += Get-SyncExtendRestoreTreeArguments $request
        $Pending.phase = 'preparation_requested'
        Save-PendingRestore $Pending
        $prepared = Invoke-InstalledRestoreJson $Pending $arguments
        Confirm-RestorePreparation $Pending $prepared
        $Pending.phase = 'admission_requested'
        Save-PendingRestore $Pending
        $admitted = Invoke-InstalledRestoreJson $Pending @('tree-admit', '--data-dir', $Pending.data_dir,
            '--transaction', $Pending.transaction_id, '--budgets', $Pending.budget_path, '--allow-irreversible-admission')
        Confirm-RestorePreparation $Pending $admitted
        if (!$admitted.native_future_admission -or !$admitted.native_reservation -or !$admitted.original_pins -or
            !$admitted.owner_description -or $admitted.executor_available -cne $true) {
            throw 'The original native TREE admission is incomplete.'
        }
        $Pending.lineage_sha256 = Get-RestoreLineageDigest $admitted
        $Pending.final_snapshot_id = $admitted.history_reservation.final_snapshot_id
        Assert-SyncExtendViewId $Pending.final_snapshot_id
        $Pending.owner_creation_requested = $true
        $Pending.phase = 'owner_creation_requested'
        Save-PendingRestore $Pending
        # Persist first. An interrupted original CREATE is never issued again.
        $owner = Invoke-InstalledRestoreJson $Pending @('tree-create-owner', '--data-dir', $Pending.data_dir,
            '--transaction', $Pending.transaction_id)
        if ($owner.transaction_id -cne $Pending.transaction_id -or $owner.owner_ready -cne $true -or
            $owner.whole_tree_completed -cne $false -or $owner.tree_atomic -cne $false) {
            throw 'The original admitted native owner was not sealed.'
        }
        $Pending.owner_ready_verified = $true
        $Pending.phase = 'owner_ready'
        Save-PendingRestore $Pending
    }
    $reopened = Get-ExactRestorePreparation $Pending
    if ((Get-RestoreLineageDigest $reopened) -cne $Pending.lineage_sha256) {
        throw 'The exact admitted native lineage changed.'
    }
    $command = if ($Pending.execution_requested) { 'tree-resume' } else { 'tree-execute' }
    $Pending.execution_requested = $true
    $Pending.phase = if ($command -ceq 'tree-resume') { 'execution_resume_requested' } else { 'execution_requested' }
    Save-PendingRestore $Pending
    $result = Invoke-InstalledRestoreJson $Pending @($command, '--data-dir', $Pending.data_dir,
        '--transaction', $Pending.transaction_id, '--allow-non-atomic-tree')
    Confirm-RestoreFinal $Pending $result
    $Pending.phase = 'final_reopen_requested'
    Save-PendingRestore $Pending
    # A separate original process reopens this same Journal and checks the
    # immutable Final plus exact physical cleanup, rather than trusting stdout.
    $reopenResult = Invoke-InstalledRestoreJson $Pending @('tree-resume', '--data-dir', $Pending.data_dir,
        '--transaction', $Pending.transaction_id, '--allow-non-atomic-tree')
    Confirm-RestoreFinal $Pending $reopenResult
    $final = Get-ExactRestorePreparation $Pending
    $status = Invoke-InstalledRestoreJson $Pending @('status', '--data-dir', $Pending.data_dir)
    if ($final.state -cne 'native_cleaned' -or (Get-RestoreLineageDigest $final) -cne $Pending.lineage_sha256 -or
        $status.space_id -cne $Pending.space_id -or $status.snapshot_id -cne $Pending.final_snapshot_id -or
        $status.tree_restore_writer_gate_held -cne $false) {
        throw 'The fresh same-Journal Final and released native owner cannot be verified.'
    }
    $Pending.native_final_verified = $true
    $Pending.phase = 'final_verified'
    Save-PendingRestore $Pending
}

function Complete-RestoreRestart($Pending, $Record) {
    Confirm-RestoreBinding $Pending $Record
    $process = if ($Record.process) { Get-OwnedProcess $Record.process }
    try {
        if ($process) {
            if (!$Pending.restart_requested -or !$Pending.restart_process -or
                $Record.process.pid -ne $Pending.restart_process.pid -or $Record.process.birth -cne $Pending.restart_process.birth -or
                $Record.process.birth -ceq $Pending.original_process.birth) {
                throw 'A process outside the recorded restore restart is still active.'
            }
            $configuration = Confirm-Configuration $Pending
            $status = Invoke-SyncExtendJson $Pending.image @('management-status', '--config', $configuration.management)
            if ($status.resources_ready -cne $true -or $status.owner_generation -ceq $Pending.original_owner_generation) {
                throw 'The restored deployment has not reached a new authenticated owner.'
            }
            $Record.state = 'running'
            $Record.owner_generation = $status.owner_generation
            Save-State $Record
        } else {
            if ($Record.state -cnotin @('stopped', 'startup_failed') -or $Pending.native_final_verified -cne $true) {
                throw 'Restoration restart requires verified Final/cleanup/reopen and no active recorded process.'
            }
            $Pending.restart_requested = $true
            $Pending.phase = 'restart_requested'
            Save-PendingRestore $Pending
            $script:restoreLaunchPending = $Pending
            try { $Record = Start-Installed $Pending.selected $Pending.deployment $Pending.previous }
            finally { $script:restoreLaunchPending = $null }
        }
    } finally { if ($process) { $process.Dispose() } }
    $configuration = Confirm-Configuration $Pending
    $status = Invoke-SyncExtendJson $Pending.image @('management-status', '--config', $configuration.management)
    $owner = Get-OwnedProcess $Record.process
    try {
        if (!$owner -or $Record.state -cne 'running' -or $status.resources_ready -cne $true -or
            $status.owner_generation -cne $Record.owner_generation -or
            $status.owner_generation -ceq $Pending.original_owner_generation) {
            throw 'The original configuration restart has no verified new authenticated owner.'
        }
    } finally { if ($owner) { $owner.Dispose() } }
    $Pending.new_owner_generation = $status.owner_generation
    $Pending.phase = 'completed'
    $Pending.completed_at_ms = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    Save-PendingRestore $Pending
    $receipt = Resolve-SyncExtendPath (Join-Path ([IO.Path]::GetDirectoryName($Pending.budget_path)) 'completed.json')
    [IO.File]::Move((Resolve-SyncExtendPath $pendingRestorePath -File), $receipt, $false)
    return [pscustomobject]@{
        restored = $true; transaction_id = $Pending.transaction_id; snapshot_id = $Pending.final_snapshot_id
        owner_cleanup_complete = $true; same_journal_reopened = $true; new_owner_generation = $Pending.new_owner_generation
        tree_atomic = $false; remote_backup_complete = $false
    }
}

function Close-FailedRestoreRestart($Pending) {
    if (!$Pending.restart_requested) { return }
    $record = Read-SyncExtendJson $statePath
    if (!$record.process -or !$Pending.restart_process -or $record.process.pid -ne $Pending.restart_process.pid -or
        $record.process.birth -cne $Pending.restart_process.birth -or $record.process.birth -ceq $Pending.original_process.birth -or
        ![string]::Equals($record.process.image, $Pending.image, [StringComparison]::OrdinalIgnoreCase)) { return }
    $process = $null
    $disposeProcess = $false
    if ($script:restoreRestartProcess) {
        $retained = $script:restoreRestartProcess
        $identity = $retained.identity
        if (!$retained.original -or !$identity -or $identity.pid -ne $record.process.pid -or
            $identity.birth -cne $record.process.birth -or
            ![string]::Equals($identity.image, $record.process.image, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'The retained original restoration restart identity differs.'
        }
        $process = $retained.original
        if ($process.Id -ne $identity.pid -or $process.StartTime.ToFileTimeUtc().ToString() -cne $identity.birth) {
            throw 'The retained original restoration restart process differs.'
        }
    } else {
        # A new invocation can close only an active exact owner. An absent or
        # reused PID never supplies the missing original exit/wait receipt.
        $process = Get-OwnedProcess $record.process
        $disposeProcess = $true
    }
    try {
        if ($process) {
            # Wait the retained original even when Kill races natural exit.
            try { if (!$process.HasExited) { $process.Kill() } }
            finally {
                $process.WaitForExit()
                $record.exit_code = $process.ExitCode
                $record.process_exit_verified = $true
                $record.exit_receipt = @{
                    pid = $process.Id; birth = $record.process.birth; image = $record.process.image
                    actual_wait = $true; exit_code = $process.ExitCode; failed_restore_restart = $true
                }
                $record.state = 'startup_failed'
                Save-State $record
            }
        }
    } finally { if ($disposeProcess -and $process) { $process.Dispose() } }
}

function Invoke-ManagedRestore($Record, $Pending, [bool]$Resume) {
    if (!$AllowIrreversibleAdmission -or !$AllowNonAtomicTree) {
        throw 'Explicit irreversible admission and non-atomic TREE execution are required.'
    }
    if ($Resume) {
        if (!$Pending -or !$RestoreTransaction -or $Pending.transaction_id -cne $RestoreTransaction) {
            throw 'Continue only the exact recorded pending restoration transaction.'
        }
        Confirm-RestoreBinding $Pending $Record
    } else {
        if ($Pending -or !$Record -or $Record.state -cne 'running' -or !$OwnerGeneration -or
            $Record.owner_generation -cne $OwnerGeneration) { throw 'Use a current authenticated managed owner and fresh preview.' }
        $configuration = Confirm-Configuration $Record
        $request = ConvertFrom-SyncExtendRestoreRequestHex $RestoreRequestHex
        if ($request.owner_generation -cne $OwnerGeneration) { throw 'The selected preview owner changed.' }
        $age = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - $RestorePreviewAtMs
        if ($age -lt 0 -or $age -gt 10000 -or !$RestorePreviewDigest) { throw 'The preview expired; generate a fresh preview.' }
        $image = Confirm-PackageImage (Get-PackageImage $Record.selected -Installed) $Record.selected
        if (![string]::Equals((Resolve-SyncExtendPath $Deployment -File), $configuration.deployment, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'The current managed deployment differs from the selected profile.'
        }
        $configuration = Confirm-Configuration $Record
        $context = Invoke-SyncExtendJson $image @('management-restore-preview', '--config', $configuration.management,
            '--context', '--space-id', $request.request.space_id)
        Assert-SyncExtendRestoreContext $context
        if ($context.owner_generation -cne $OwnerGeneration -or $context.space_id -cne $request.request.space_id -or
            $context.current_snapshot_id -cne $request.request.expected_baseline -or !$context.available) {
            throw 'The current owner, selected space or baseline changed.'
        }
        $configuration = Confirm-Configuration $Record
        $fresh = Invoke-SyncExtendJson $image @('management-restore-preview', '--config', $configuration.management,
            '--request-hex', $RestoreRequestHex)
        if ((Get-SyncExtendRestorePreviewBinding $fresh $request) -cne $RestorePreviewDigest) {
            throw 'The fresh historical source, baseline, selection or preview changed.'
        }
        $freshAt = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $budgetSource = Resolve-SyncExtendPath $RestoreBudgets -File
        $budgetStream = [IO.File]::Open($budgetSource, 'Open', 'Read', 'Read')
        try {
            if ($budgetStream.Length -lt 1 -or $budgetStream.Length -gt 65536) { throw 'Choose an explicit TREE budget JSON within 64 KiB.' }
            $budgetBytes = [byte[]]::new([int]$budgetStream.Length)
            $read = 0
            while ($read -lt $budgetBytes.Length) {
                $received = $budgetStream.Read($budgetBytes, $read, $budgetBytes.Length - $read)
                if ($received -eq 0) { throw 'The explicit budget file was truncated while reading.' }
                $read += $received
            }
        } finally { $budgetStream.Dispose() }
        $budgets = ConvertFrom-SyncExtendJson ([Text.UTF8Encoding]::new($false, $true).GetString($budgetBytes))
        Assert-SyncExtendRestoreBudgets $budgets
        $profile = Read-SyncExtendJson $Record.deployment
        $dataDir = Get-RestoreDataDirectory $profile $request.request.space_id
        $transaction = [Guid]::NewGuid().ToString('N')
        $inputs = Resolve-SyncExtendPath (Join-Path (Join-Path $root 'restore') $transaction)
        [void][IO.Directory]::CreateDirectory($inputs)
        $budgetPath = Join-Path $inputs 'budgets.json'
        Write-SyncExtendBytes $budgetPath $budgetBytes
        $Pending = @{
            format_version = 1; owner_sid = $sid.Value; transaction_id = $transaction; phase = 'requested'
            request_hex = $RestoreRequestHex; request_sha256 = Get-SyncExtendRestoreByteDigest ([Convert]::FromHexString($RestoreRequestHex))
            scope_sha256 = Get-SyncExtendRestoreObjectDigest (Get-SyncExtendRestoreTreeScope $request)
            preview_sha256 = $RestorePreviewDigest; preview_at_ms = $RestorePreviewAtMs; fresh_preview_at_ms = $freshAt
            budget_hex = [Convert]::ToHexString($budgetBytes).ToLowerInvariant(); budget_sha256 = Get-SyncExtendRestoreByteDigest $budgetBytes
            budget_bytes = $budgetBytes.Length; budget_path = $budgetPath; image = $image
            selected = $Record.selected; previous = $Record.previous
            deployment = $Record.deployment; deployment_sha256 = $Record.deployment_sha256
            management = $Record.management; management_sha256 = $Record.management_sha256
            gateway = $Record.gateway; gateway_sha256 = $Record.gateway_sha256
            space_id = $request.request.space_id; data_dir = $dataDir
            baseline_snapshot = $request.request.expected_baseline; target_snapshot = $request.request.snapshot
            original_owner_generation = $OwnerGeneration; original_process = $Record.process
            stop_request_id = [Guid]::NewGuid().ToString('N'); stop_requested = $false
            original_process_exit_verified = $false; owner_creation_requested = $false; owner_ready_verified = $false
            execution_requested = $false; native_final_verified = $false; restart_requested = $false
            active_command = $null; command_count = 0; created_at_ms = $freshAt
        }
        Save-PendingRestore $Pending
        if ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() - $freshAt -gt 10000) {
            throw 'The authenticated preview expired before the stopped restore workflow.'
        }
    }
    try {
        Confirm-RestoreBinding $Pending $Record
        if (!$Pending.native_final_verified) {
            $Record = Stop-RestoreOriginal $Pending $Record
            Invoke-RestoreNative $Pending
        } elseif (!$Pending.restart_requested -or !(Test-OwnedProcessActive $Record.process)) {
            # A retry after a failed restart obtains new native cleanup and
            # same-Journal receipts before any new service start.
            Invoke-RestoreNative $Pending
        }
        Complete-RestoreRestart $Pending $Record
    } catch {
        $failureReason = [string]$_.Exception.Message
        Close-FailedRestoreRestart $Pending
        $Pending.last_failure_phase = $Pending.phase
        $Pending.last_failure_at_ms = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        $Pending.last_failure_reason = $failureReason.Substring(0, [Math]::Min(512, $failureReason.Length))
        Save-PendingRestore $Pending
        throw "Restoration transaction $($Pending.transaction_id) remains pending at $($Pending.phase). Keep the service stopped and explicitly continue this transaction after resolving the refusal."
    } finally {
        $retained = $script:restoreRestartProcess
        $script:restoreRestartProcess = $null
        if ($retained) { $retained.original.Dispose() }
    }
}

$lockPath = Resolve-SyncExtendPath (Join-Path $root 'operation.lock')
$exportAction = $Action -cin @('webdav-export-context', 'webdav-export-apply', 'webdav-account-context', 'webdav-account-apply',
    'management-token-context', 'management-token-apply', 'management-token-resume-context',
    'configuration-relocation-context', 'configuration-relocation-apply', 'configuration-relocation-status', 'configuration-relocation-recover')
# An edited gateway has a new current digest; the stopped state intentionally
# keeps the last running digest. Obtain one native stopped context before taking
# the lifecycle lock, then bind every byte again under that lock before start.
$resumeExportBinding = $null
$resumeManagementProof = $null
if ($Action -ceq 'resume' -and (Test-Path -LiteralPath $statePath)) {
    $stopped = Read-SyncExtendJson $statePath
    if ($stopped.state -ceq 'stopped' -and
        (Get-FileHash -LiteralPath $stopped.management -Algorithm SHA256).Hash -cne $stopped.management_sha256) {
        $resumeManagementProof = Invoke-InstalledExport $stopped $false $false $true $true
        if (!$resumeManagementProof.owner_stopped -or !$resumeManagementProof.original_resources_closed -or
            !$resumeManagementProof.resume_binding_verified -or $resumeManagementProof.owner_generation -cne $stopped.owner_generation -or
            ![string]::Equals($resumeManagementProof.historical_management_sha256,$stopped.management_sha256,[StringComparison]::OrdinalIgnoreCase)) {
            throw 'The management selector has no fresh verified stopped rotation binding.'
        }
        $resumeExportBinding = @{}
        foreach ($inputBinding in $resumeManagementProof.inputs) {
            $resumeExportBinding[$inputBinding.path] = ([string]$inputBinding.sha256).ToUpperInvariant()
        }
    } elseif ($stopped.state -ceq 'stopped' -and $stopped.gateway -and
        (Get-FileHash -LiteralPath $stopped.gateway -Algorithm SHA256).Hash -cne $stopped.gateway_sha256) {
        $resumeExportBinding = @{}
        foreach ($path in @($markerPath, $statePath, $stopped.deployment, $stopped.management, $stopped.gateway)) {
            $resumeExportBinding[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        }
        $proof = Invoke-InstalledExport $stopped $false
        if (!$proof.owner_stopped -or !$proof.original_resources_closed -or
            ![string]::Equals($proof.current_gateway_sha256, $resumeExportBinding[$stopped.gateway], [StringComparison]::OrdinalIgnoreCase)) {
            throw 'The edited gateway did not produce a verified stopped context.'
        }
    }
}
# Export commands take the exact same lock in native code. Keeping a second
# conflicting parent-process HANDLE would prevent the command from running.
$relocationGuard = $null
$relocationActionCompleted = $false
$lock = if (!$exportAction) { [IO.File]::Open($lockPath, 'OpenOrCreate', 'ReadWrite', 'None') }
try {
    $record = if (Test-Path -LiteralPath $statePath) { Read-SyncExtendJson $statePath }
    if ($record -and ($record.format_version -ne 1 -or $record.owner_sid -cne $sid.Value)) { throw 'Install state ownership differs.' }
    # A pending record excludes lifecycle operations; it is never another active
    # selector or permission to fall back to the old public configuration.
    $relocationPending = try {
        $null = Get-Item -LiteralPath $pendingConfigurationRelocationPath -Force -ErrorAction Stop
        $true
    } catch [Management.Automation.ItemNotFoundException] { $false }
    $relocationNativeAction = $Action -cin @('configuration-relocation-status', 'configuration-relocation-recover')
    $relocationTerminalShape = if ($relocationPending) { try { Read-SyncExtendJson $pendingConfigurationRelocationPath 65536 } catch { $null } }
    if ($relocationPending -and $Action -cne 'status' -and !$relocationNativeAction -and
        (!$record.configuration_relocation -or $relocationTerminalShape.phase -cne 'complete')) {
        throw 'Configuration relocation is unresolved. Inspect and explicitly recover it before starting or changing this installation.'
    }
    if ($record.configuration_relocation) {
        $selection = $record.configuration_relocation
        if ($selection.format_version -ne 1 -or
            $selection.transaction_id -cnotmatch '\A[0-9a-f]{32}\z' -or
            $selection.original_owner_generation -cnotmatch '\A[0-9a-f]{32}\z' -or
            $selection.source_state_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
            $selection.selected_inputs_digest -cnotmatch '\A[0-9a-f]{64}\z' -or
            $selection.source_public_copies_retained -ne $true -or
            $selection.original_data_location_retained -ne $true -or
            $selection.stage86b_data_relocation_complete -ne $false -or
            ![string]::Equals($record.deployment, $selection.destination_deployment,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw 'The explicit configuration relocation selection differs. Keep the installation stopped and inspect it.'
        }
        $script:configurationRelocation = $selection
        if ($Action -ceq 'start' -and
            ![string]::Equals((Resolve-SyncExtendPath $Deployment -File), $selection.destination_deployment,
                [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Start requires the explicitly selected relocated deployment path.'
        }
    }
    if ($record.configuration_relocation -and !$exportAction -and $Action -cne 'status') {
        $relocationGuard = Start-ConfigurationRelocationGuard $record
    }
    $pending = Get-PendingRestore
    if ($pending -and $Action -cnotin @('status', 'restore-resume')) {
        throw "Restoration transaction $($pending.transaction_id) is pending. Continue it before starting, switching, uninstalling or changing the gateway."
    }
    switch ($Action) {
        { $_ -cin @('configuration-relocation-context', 'configuration-relocation-apply', 'configuration-relocation-status', 'configuration-relocation-recover') } { Invoke-ConfigurationRelocation $record }
        'webdav-export-context' { Invoke-InstalledExport $record $false }
        'webdav-export-apply' { Invoke-InstalledExport $record $true }
        'webdav-account-context' { Invoke-InstalledExport $record $false $true }
        'webdav-account-apply' { Invoke-InstalledExport $record $true $true }
        'management-token-context' { Invoke-InstalledExport $record $false $false $true }
        'management-token-apply' { Invoke-InstalledExport $record $true $false $true }
        'management-token-resume-context' { Invoke-InstalledExport $record $false $false $true $true }
        'restore' { Invoke-ManagedRestore $record $pending $false }
        'restore-resume' { Invoke-ManagedRestore $record $pending $true }
        'install' { Install-Package $Package }
        'start' {
            if ($record.process -and $record.state -in @('running', 'starting')) {
                $process = Get-OwnedProcess $record.process
                if ($process) { $process.Dispose(); throw 'The current-user deployment is still running.' }
            }
            $selected = Install-Package $Package
            $previous = if ($record.selected.version_id -ceq $selected.version_id) { $record.previous } else { $record.selected }
            Start-Installed $selected $Deployment $previous
        }
        'resume' {
            if (!$record -or $record.state -cne 'stopped' -or
                ![string]::Equals((Resolve-SyncExtendPath $Deployment -File), $record.deployment,
                    [StringComparison]::OrdinalIgnoreCase)) {
                throw 'Resume requires this profile and its successfully stopped installed version.'
            }
            $process = if ($record.process) { Get-OwnedProcess $record.process }
            if ($process) { $process.Dispose(); throw 'The recorded deployment process is still active.' }
            $null = Resolve-SyncExtendPath $record.management -File
            if ($resumeExportBinding) {
                foreach ($path in $resumeExportBinding.Keys) {
                    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $resumeExportBinding[$path]) {
                        throw 'The stopped install or edited gateway changed before explicit start. Refresh its context.'
                    }
                }
                $null = Confirm-Configuration @{
                    deployment = $record.deployment; deployment_sha256 = $record.deployment_sha256
                    management = $record.management
                    management_sha256 = if ($resumeManagementProof) { ([string]$resumeManagementProof.current_management_sha256).ToUpperInvariant() } else { $record.management_sha256 }
                    gateway = $record.gateway
                    gateway_sha256 = if ($resumeManagementProof) { ([string]$resumeManagementProof.current_gateway_sha256).ToUpperInvariant() } else { $resumeExportBinding[$record.gateway] }
                }
            } else { $null = Confirm-Configuration $record }
            # Retain the selected installed image and previous version. Resuming
            # from an older launcher must not silently install or roll back it.
            Start-Installed $record.selected $record.deployment $record.previous
        }
        'status' {
            if (!$record) { throw 'Start an installed version first.' }
            $process = if ($record.process) { Get-OwnedProcess $record.process }
            try {
                $health = if ($record.state -eq 'running' -and $process) {
                    $image = Confirm-PackageImage (Get-PackageImage $record.selected -Installed) $record.selected
                    $configuration = Confirm-Configuration $record
                    $status = Invoke-SyncExtendJson $image @('management-status', '--config', $configuration.management)
                    if ($status.owner_generation -ceq $record.owner_generation) { $status }
                }
                $pendingView = if ($pending) {
                    $helper = if ($pending.active_command) { Get-OwnedProcess $pending.active_command }
                    try {
                        @{
                            transaction_id = $pending.transaction_id; phase = $pending.phase
                            request_sha256 = $pending.request_sha256; scope_sha256 = $pending.scope_sha256
                            original_process_exit_verified = [bool]$pending.original_process_exit_verified
                            native_final_verified = [bool]$pending.native_final_verified; helper_active = [bool]$helper
                            refusal_reason = $pending.last_failure_reason
                        }
                    } finally { if ($helper) { $helper.Dispose() } }
                }
                [pscustomobject]@{ state = $record.state; version = $record.selected.version_id;
                    process_active = [bool]$process
                    process_exit_verified = $(if ($record.Contains('process_exit_verified')) { [bool]$record.process_exit_verified } else {
                        $record.state -ceq 'stopped' -and $record.exit_code -eq 0
                    })
                    management = $health; pending_restore = $pendingView
                    configuration_relocation_pending = $relocationPending
                    configuration_relocation = $script:configurationRelocation }
            } finally { if ($process) { $process.Dispose() } }
        }
        'stop' {
            if ($OwnerGeneration -and ![string]::Equals((Resolve-SyncExtendPath $Deployment -File),
                    $record.deployment, [StringComparison]::OrdinalIgnoreCase)) {
                throw 'The running client no longer matches this profile. Refresh and retry.'
            }
            Stop-Installed $record
        }
        'webdav-enable' { Set-InstalledGateway $record $true $WebdavPort }
        'webdav-disable' { Set-InstalledGateway $record $false $WebdavPort }
        { $_ -in @('upgrade', 'rollback') } {
            if ($record.state -cne 'running') { throw 'Start the installed version before switching versions.' }
            $selected = if ($Action -eq 'upgrade') { Install-Package $Package } else { $record.previous }
            if (!$selected -or $selected.version_id -ceq $record.selected.version_id) { throw 'Choose a different installed version.' }
            $null = Confirm-PackageImage (Get-PackageImage $selected -Installed) $selected
            $stopped = Stop-Installed $record
            try {
                try { Start-Installed $selected $record.deployment $record.selected }
                catch {
                    if ($Action -cne 'rollback' -or !$_.Exception.Data['UnsupportedJournalSchema']) { throw }
                    $binding = Confirm-Configuration $stopped
                    $profile = Read-SyncExtendJson $binding.deployment
                    if ($profile.role.kind -cne 'local_polling') { throw }
                    # Resume remains bound to the last healthy version across the atomic conversion.
                    Save-State $stopped
                    $helper = Install-Package (Join-Path $PSScriptRoot 'package.json')
                    $image = Confirm-PackageImage (Get-PackageImage $helper -Installed) $helper
                    $data = Resolve-SyncExtendPath $profile.role.data_dir
                    try {
                        $result = Invoke-SyncExtendJson $image @('windows-prepare-schema76', '--data-dir', $data) -TimeoutMs 90000
                        if ($result.schema_version -ne 76) { throw 'Unexpected schema preparation receipt.' }
                    } catch {
                        throw 'Schema 76 preparation was refused. The journal must fit the audit limits and contain no schema 77-only history.'
                    }
                    $null = Confirm-Configuration $stopped
                    Start-Installed $selected $stopped.deployment $record.selected
                }
            }
            catch {
                $reason = $_.Exception.Message
                $null = Start-Installed $record.selected $record.deployment $record.previous
                throw "The version switch failed. The last running version was restored. $reason"
            }
        }
        'uninstall' {
            if (!$record) { throw 'There is no managed deployment to retire.' }
            $process = Get-UninstallOwnedProcess $record
            if ($process) {
                try { $record = Stop-Installed $record }
                finally { $process.Dispose() }
            }
            $record.state = 'uninstalled'
            Save-State $record
            [pscustomobject]@{ uninstalled = $true; profile = $record.deployment; retained_versions = $versions }
        }
    }
    $relocationActionCompleted = $true
} finally {
    try { if ($relocationGuard) { Complete-ConfigurationRelocationGuard $relocationGuard $relocationActionCompleted } }
    finally { $script:relocationBootstrap = $null; if ($lock) { $lock.Dispose() } }
}
