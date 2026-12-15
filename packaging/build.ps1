param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('windows', 'ksu', 'linux')][string]$Platform,
    [string]$AndroidNdk,
    [ValidateSet('x86_64', 'aarch64')][string]$LinuxTarget,
    [switch]$SkipBuild,
    [string]$BinaryPath,
    [string]$OutputDirectory,
    [string]$CargoExe,
    [string]$CargoHome,
    [string]$TargetDir,
    [string]$OutputRoot
)
$ErrorActionPreference = 'Stop'
$workspace = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path

# Explicit output routing only. This preflight does not grant execution authority or prove
# arbitrary toolchain/build-script behaviour; callers still own the resource window.
function Resolve-OutputPath([string]$Value, [string]$Label) {
    if ([string]::IsNullOrWhiteSpace($Value)) { throw "$Label requires an explicit path (or documented process environment)." }
    if ($Value -match '[*?\x00-\x1f]') { throw "$Label contains unsupported path characters." }
    $full = [IO.Path]::GetFullPath($Value)
    if ($env:OS -eq 'Windows_NT') {
        if ($full -cnotmatch '\A[A-Za-z]:\\' -or $full.Substring(2).Contains(':') -or
            $full.StartsWith('\\') -or $full -match '[. ](\\|$)') {
            throw "$Label must be a local drive path without ADS or ambiguous segments."
        }
    }
    $volumeRoot = [IO.Path]::GetPathRoot($full)
    if ($full.TrimEnd([IO.Path]::DirectorySeparatorChar) -eq $volumeRoot.TrimEnd([IO.Path]::DirectorySeparatorChar)) {
        throw "$Label must not be a volume root."
    }
    $cursor = $full
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($null -ne $item) {
            if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "$Label has a non-directory or reparse ancestor."
            }
        }
        $parent = [IO.Path]::GetDirectoryName($cursor)
        if ($parent -eq $cursor) { break }
        $cursor = $parent
    }
    return $full.TrimEnd([IO.Path]::DirectorySeparatorChar)
}
function Test-WithinPath([string]$Child, [string]$Parent) {
    $comparison = if ($env:OS -eq 'Windows_NT') { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    return $Child.StartsWith(($Parent.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar), $comparison)
}
function Assert-DisjointPath([string]$Left, [string]$Right, [string]$Label) {
    if ($Left -eq $Right -or (Test-WithinPath $Left $Right) -or (Test-WithinPath $Right $Left)) {
        throw "$Label paths must not overlap."
    }
}
function Get-SourceProvenance([string]$Root, [string]$Target) {
    $top = @(& git -C $Root rev-parse --show-toplevel 2>$null)
    if ($LASTEXITCODE -ne 0 -or $top.Count -ne 1 -or
        [IO.Path]::GetFullPath($top[0]) -ne [IO.Path]::GetFullPath($Root)) {
        throw 'Packaging requires its own exact Git checkout root; ancestor repositories and sparse overlays are not accepted.'
    }
    $commit = (& git -C $Root rev-parse --verify HEAD 2>$null).Trim()
    if ($LASTEXITCODE -ne 0 -or $commit -cnotmatch '\A[0-9a-f]{40}\z') {
        throw 'A full Git source commit is required for package provenance.'
    }
    $tree = (& git -C $Root rev-parse --verify "$commit^{tree}" 2>$null).Trim()
    if ($LASTEXITCODE -ne 0 -or $tree -cnotmatch '\A[0-9a-f]{40}\z') {
        throw 'A full Git source tree is required for package provenance.'
    }
    $status = @(& git -C $Root status --porcelain --untracked-files=no 2>$null)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot verify the Git source checkout.' }
    if ($status.Count -ne 0) {
        throw 'Package creation requires a clean tracked source checkout so the declared Git tree identifies its inputs.'
    }
    return @{ source_commit = $commit; source_tree = $tree; target = $Target }
}

function Get-TrackedBlob([string]$Root, [string]$Commit, [string]$RelativePath) {
    $objectSpec = '{0}:{1}' -f $Commit, $RelativePath
    $committed = (& git -C $Root rev-parse --verify $objectSpec 2>$null).Trim()
    if ($LASTEXITCODE -ne 0 -or $committed -cnotmatch '\A[0-9a-f]{40}\z') {
        throw "Package input is missing from the declared Git tree: $RelativePath"
    }
    $fullPath = Join-Path $Root ($RelativePath.Replace('/', [IO.Path]::DirectorySeparatorChar))
    $working = (& git -C $Root hash-object "--path=$RelativePath" -- $fullPath 2>$null).Trim()
    if ($LASTEXITCODE -ne 0 -or $working -cne $committed) {
        throw "Package input bytes differ from the declared Git tree: $RelativePath"
    }
    return $committed
}

function Copy-VerifiedPackageFile([string]$Root, [string]$Commit, [string]$RelativePath, [string]$Destination) {
    $sourcePath = Join-Path $Root ($RelativePath.Replace('/', [IO.Path]::DirectorySeparatorChar))
    $sourceItem = Get-Item -LiteralPath $sourcePath -Force -ErrorAction Stop
    if ($sourceItem.PSIsContainer -or ($sourceItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Package source must be a regular file: $RelativePath"
    }
    $null = Get-TrackedBlob $Root $Commit $RelativePath
    $before = (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash
    Copy-Item -LiteralPath $sourcePath -Destination $Destination
    $after = (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash
    $staged = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash
    $null = Get-TrackedBlob $Root $Commit $RelativePath
    if ($before -cne $after -or $before -cne $staged) {
        throw "Package source changed while it was copied: $RelativePath"
    }
}

function Assert-PeX64Image([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $reader = [IO.BinaryReader]::new($stream)
    try {
        if ($stream.Length -lt 0x40) { throw 'Windows package input is not a complete PE image.' }
        $dos = $reader.ReadBytes(2)
        if ($dos[0] -ne 0x4d -or $dos[1] -ne 0x5a) { throw 'Windows package input must be an x64 PE image.' }
        $stream.Position = 0x3c
        $peOffset = [long]$reader.ReadUInt32()
        if ($peOffset -lt 0x40 -or $peOffset -gt ($stream.Length - 26)) { throw 'Windows package input has an invalid PE header offset.' }
        $stream.Position = $peOffset
        $signature = $reader.ReadBytes(4)
        if ($signature[0] -ne 0x50 -or $signature[1] -ne 0x45 -or $signature[2] -ne 0 -or $signature[3] -ne 0) {
            throw 'Windows package input has no PE signature.'
        }
        $machine = $reader.ReadUInt16()
        $sections = $reader.ReadUInt16()
        $null = $reader.ReadBytes(12)
        $optionalSize = $reader.ReadUInt16()
        $characteristics = $reader.ReadUInt16()
        if ($machine -ne 0x8664 -or $sections -lt 1 -or $sections -gt 96 -or $optionalSize -lt 0xf0 -or
            !($characteristics -band 0x0002) -or ($characteristics -band 0x2000) -or
            ($peOffset + 24 + $optionalSize + (40L * $sections)) -gt $stream.Length) {
            throw 'Windows package input must be a structurally bounded x64 executable PE image, not a DLL.'
        }
        $optional = $reader.ReadBytes($optionalSize)
        if ([BitConverter]::ToUInt16($optional, 0) -ne 0x20b) { throw 'Windows package input must use the PE32+ optional header.' }
        $entryPoint = [uint64][BitConverter]::ToUInt32($optional, 16)
        $imageSize = [uint64][BitConverter]::ToUInt32($optional, 56)
        $headerSize = [uint64][BitConverter]::ToUInt32($optional, 60)
        $subsystem = [BitConverter]::ToUInt16($optional, 68)
        if ($entryPoint -eq 0 -or $entryPoint -ge $imageSize -or $headerSize -gt $stream.Length -or
            $headerSize -lt ($peOffset + 24 + $optionalSize + (40L * $sections)) -or
            $subsystem -notin @(2, 3) -or [BitConverter]::ToUInt32($optional, 108) -gt 16) {
            throw 'Windows package input has an invalid executable entry point, image size, or subsystem.'
        }
        $entryMapped = $false
        for ($index = 0; $index -lt $sections; $index++) {
            $section = $reader.ReadBytes(40)
            $virtualSize = [uint64][BitConverter]::ToUInt32($section, 8)
            $virtualAddress = [uint64][BitConverter]::ToUInt32($section, 12)
            $rawSize = [uint64][BitConverter]::ToUInt32($section, 16)
            $rawOffset = [uint64][BitConverter]::ToUInt32($section, 20)
            $flags = [BitConverter]::ToUInt32($section, 36)
            if ($rawOffset -gt $stream.Length -or $rawSize -gt ($stream.Length - $rawOffset) -or
                $virtualAddress -gt $imageSize -or $virtualSize -gt ($imageSize - $virtualAddress)) {
                throw 'Windows package input has an out-of-range PE section.'
            }
            if (($flags -band 0x20000000) -and $entryPoint -ge $virtualAddress -and
                ($entryPoint - $virtualAddress) -lt $rawSize -and ($entryPoint - $virtualAddress) -lt $virtualSize) {
                $entryMapped = $true
            }
        }
        if (!$entryMapped) { throw 'Windows package entry point is not backed by executable section bytes.' }
    } finally {
        $reader.Dispose()
        $stream.Dispose()
    }
}

function Assert-Arm64ElfStructure([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $reader = [IO.BinaryReader]::new($stream)
    try {
        if ($stream.Length -lt 64) { throw 'KSU package input is not a complete ELF64 image.' }
        $header = $reader.ReadBytes(64)
        if ($header[0] -ne 0x7f -or $header[1] -ne 0x45 -or $header[2] -ne 0x4c -or $header[3] -ne 0x46 -or
            $header[4] -ne 2 -or $header[5] -ne 1 -or $header[6] -ne 1) {
            throw 'KSU package input must have an ELF64 little-endian header.'
        }
        $type = [BitConverter]::ToUInt16($header, 16)
        $machine = [BitConverter]::ToUInt16($header, 18)
        $version = [BitConverter]::ToUInt32($header, 20)
        $entryPoint = [BitConverter]::ToUInt64($header, 24)
        $headerSize = [BitConverter]::ToUInt16($header, 52)
        $programOffset = [BitConverter]::ToUInt64($header, 32)
        $sectionOffset = [BitConverter]::ToUInt64($header, 40)
        $programEntrySize = [BitConverter]::ToUInt16($header, 54)
        $programCount = [BitConverter]::ToUInt16($header, 56)
        $sectionEntrySize = [BitConverter]::ToUInt16($header, 58)
        $sectionCount = [BitConverter]::ToUInt16($header, 60)
        if ($machine -ne 183 -or $type -notin @(2, 3) -or $version -ne 1 -or $headerSize -ne 64 -or
            $header[7] -notin @(0, 3) -or $entryPoint -eq 0 -or $programCount -lt 1 -or $programCount -gt 4096) {
            throw 'KSU package input must be a structurally valid ARM64 ELF64 image.'
        }
        $fileLength = [uint64]$stream.Length
        $programBytes = [uint64]$programEntrySize * [uint64]$programCount
        $sectionBytes = [uint64]$sectionEntrySize * [uint64]$sectionCount
        if (($programCount -gt 0 -and ($programEntrySize -ne 56 -or $programOffset -lt 64 -or $programOffset -gt $fileLength -or
                $programBytes -gt ($fileLength - $programOffset))) -or
            ($sectionCount -gt 0 -and ($sectionEntrySize -ne 64 -or $sectionOffset -gt $fileLength -or
                $sectionBytes -gt ($fileLength - $sectionOffset)))) {
            throw 'KSU package input has out-of-range ELF tables.'
        }
        $entryMapped = $false
        for ($index = 0; $index -lt $programCount; $index++) {
            $stream.Position = [long]($programOffset + [uint64]($index * 56))
            $program = $reader.ReadBytes(56)
            $programType = [BitConverter]::ToUInt32($program, 0)
            $flags = [BitConverter]::ToUInt32($program, 4)
            $offset = [BitConverter]::ToUInt64($program, 8)
            $address = [BitConverter]::ToUInt64($program, 16)
            $fileSize = [BitConverter]::ToUInt64($program, 32)
            $memorySize = [BitConverter]::ToUInt64($program, 40)
            if ($offset -gt $fileLength -or $fileSize -gt ($fileLength - $offset) -or $fileSize -gt $memorySize) {
                throw 'KSU package input has out-of-range ELF segment bytes.'
            }
            if ($programType -eq 1 -and ($flags -band 1) -and $entryPoint -ge $address -and
                ($entryPoint - $address) -lt $fileSize) { $entryMapped = $true }
            if ($programType -eq 3) {
                if ($fileSize -lt 2 -or $fileSize -gt 4096) { throw 'KSU ELF interpreter path is invalid.' }
                $stream.Position = [long]$offset
                $interpreter = [Text.Encoding]::ASCII.GetString($reader.ReadBytes([int]$fileSize))
                if ($interpreter -cne "/system/bin/linker64`0") {
                    throw 'KSU ELF interpreter must be the Android ARM64 dynamic linker.'
                }
            }
        }
        if (!$entryMapped) { throw 'KSU package entry point is not backed by an executable ELF load segment.' }
    } finally {
        $reader.Dispose()
        $stream.Dispose()
    }
}

function Copy-VerifiedBinary([string]$SourcePath, [string]$Destination, [string]$Platform) {
    $before = (Get-FileHash -LiteralPath $SourcePath -Algorithm SHA256).Hash
    Copy-Item -LiteralPath $SourcePath -Destination $Destination
    $after = (Get-FileHash -LiteralPath $SourcePath -Algorithm SHA256).Hash
    $staged = (Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash
    if ($before -cne $after -or $before -cne $staged) {
        throw 'Package binary changed while it was staged.'
    }
    if ($Platform -eq 'windows') { Assert-PeX64Image $Destination } else { Assert-Arm64ElfStructure $Destination }
    return $before
}

function Get-WindowsPackageVersionId($Manifest) {
    # Fixed field order and ordinal path order make identity independent of JSON
    # whitespace, culture, hashtable enumeration and filesystem enumeration.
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

# Explicit toolchain and output options select a pre-provisioned offline build.
# The regular release entry point continues to use Cargo's process environment.
$explicitBuild = $CargoExe -or $CargoHome -or $TargetDir -or $OutputRoot
$outputBase = Join-Path $workspace '.local/packages'
if ($explicitBuild) {
    if (!$OutputRoot) {
        if (!$OutputDirectory) { throw 'Specify -OutputRoot or the existing -OutputDirectory parameter.' }
        $OutputRoot = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($OutputDirectory))
    }
    $outputBase = Resolve-OutputPath $OutputRoot 'OutputRoot'
    if ($OutputDirectory) {
        $OutputDirectory = Resolve-OutputPath $OutputDirectory 'OutputDirectory'
        if (!(Test-WithinPath $OutputDirectory $outputBase)) { throw 'OutputDirectory must be strictly below OutputRoot.' }
    }
    $tempRoot = Resolve-OutputPath (Join-Path $outputBase 'tmp') 'Temporary directory'
    if (!$CargoHome) { $CargoHome = $env:CARGO_HOME }
    if (!$TargetDir) { $TargetDir = $env:CARGO_TARGET_DIR }
    if (!$SkipBuild -or (!$BinaryPath -and $Platform -ne 'linux')) {
        $TargetDir = Resolve-OutputPath $TargetDir 'TargetDir'
        Assert-DisjointPath $TargetDir $outputBase 'TargetDir/OutputRoot'
    }
    if (!$SkipBuild) {
        $CargoHome = Resolve-OutputPath $CargoHome 'CargoHome'
        if (!(Test-Path -LiteralPath $CargoHome -PathType Container)) { throw 'Pre-provisioned offline CargoHome is required; this script does not populate it.' }
        Assert-DisjointPath $CargoHome $outputBase 'CargoHome/OutputRoot'
        Assert-DisjointPath $CargoHome $TargetDir 'CargoHome/TargetDir'
        if (!$CargoExe -or ![IO.Path]::IsPathFullyQualified($CargoExe)) { throw 'Specify an absolute -CargoExe for the actual Cargo toolchain binary.' }
        $cargoItem = Get-Item -LiteralPath $CargoExe -Force
        if ($cargoItem.PSIsContainer -or ($cargoItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $cargoItem.FullName -match '[/\\]\.cargo[/\\]bin[/\\]') { throw 'CargoExe must be a regular toolchain binary, not a user-profile rustup proxy.' }
        $CargoExe = $cargoItem.FullName
        # Invoke the compiler adjacent to the selected Cargo instead of discovering a
        # rustup proxy through PATH. No rustup installation/update is performed.
        $toolBin = [IO.Path]::GetDirectoryName($CargoExe)
        $exeSuffix = if ($env:OS -eq 'Windows_NT') { '.exe' } else { '' }
        foreach ($tool in @('rustc', 'rustdoc')) {
            $toolPath = Join-Path $toolBin "$tool$exeSuffix"
            $toolItem = Get-Item -LiteralPath $toolPath -Force
            if ($toolItem.PSIsContainer -or ($toolItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "A regular adjacent $tool toolchain binary is required." }
            [Environment]::SetEnvironmentVariable($tool.ToUpperInvariant(), $toolPath, 'Process')
        }
        $env:CARGO_HOME = $CargoHome
        $env:CARGO_TARGET_DIR = $TargetDir
        $env:CARGO_NET_OFFLINE = 'true'
    }
    # No child process is started before temporary-output routing is explicit.
    $env:TEMP = $tempRoot
    $env:TMP = $tempRoot
    $env:TMPDIR = $tempRoot
    $env:GIT_OPTIONAL_LOCKS = '0'
    $null = New-Item -ItemType Directory -Path $tempRoot -Force
} else {
    $CargoExe = 'cargo'
    $TargetDir = if ($env:CARGO_TARGET_DIR) { [IO.Path]::GetFullPath($env:CARGO_TARGET_DIR) } else { Join-Path $workspace 'target' }
}
# Offline Linux example: pwsh ./packaging/build.ps1 -Platform linux -LinuxTarget x86_64 `
#   -SkipBuild -BinaryPath ./syncd -OutputDirectory ./linux-package
# Linux uses packaging/linux/package.sh and its declared POSIX/GNU tools; it never builds or downloads.
if ($Platform -eq 'linux') {
    if (!$IsLinux) { throw 'The Linux platform requires PowerShell on Linux; use packaging/linux/package.sh from a POSIX shell otherwise.' }
    if (!$SkipBuild) { throw 'The Linux platform is offline-only and requires -SkipBuild.' }
    if ([string]::IsNullOrWhiteSpace($BinaryPath)) { throw 'The Linux platform requires an existing -BinaryPath.' }
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { throw 'The Linux platform requires an explicit -OutputDirectory.' }
    if ([string]::IsNullOrWhiteSpace($LinuxTarget)) { throw 'The Linux platform requires -LinuxTarget x86_64 or aarch64.' }
    if ($AndroidNdk) { throw '-AndroidNdk is not used by Linux packaging.' }
    $sourceProvenance = Get-SourceProvenance $workspace $(if ($LinuxTarget -eq 'x86_64') {
        'x86_64-unknown-linux-gnu'
    } else { 'aarch64-unknown-linux-gnu' })

    $shell = Get-Command -Name sh -CommandType Application -ErrorAction SilentlyContinue
    if (!$shell) { throw 'POSIX sh is required; see packaging/linux/package.sh --help for package tool prerequisites.' }
    $binary = [IO.Path]::GetFullPath($BinaryPath)
    if (!(Test-Path -LiteralPath $binary -PathType Leaf)) { throw 'The caller-supplied Linux syncd binary is missing.' }
    $output = [IO.Path]::GetFullPath($OutputDirectory)
    if (Test-Path -LiteralPath $output) { throw 'Linux package output must be a new directory.' }
    $packager = Join-Path $PSScriptRoot 'linux/package.sh'
    if (!(Test-Path -LiteralPath $packager -PathType Leaf)) { throw 'Linux package wrapper is missing.' }

    & $shell.Source $packager --target $LinuxTarget --syncd $binary --output-dir $output `
        --source-commit $sourceProvenance.source_commit --source-tree $sourceProvenance.source_tree
    if ($LASTEXITCODE -ne 0) { throw "Offline Linux package wrapper failed with exit code $LASTEXITCODE." }
    $archiveName = "sync-extend-linux-$LinuxTarget.tar"
    $archivePath = Join-Path $output $archiveName
    if (!(Test-Path -LiteralPath $archivePath -PathType Leaf)) { throw 'Offline Linux archive output is missing.' }
    $checksumPath = "$archivePath.sha256"
    if (!(Test-Path -LiteralPath $checksumPath -PathType Leaf)) { throw 'Offline Linux archive checksum is missing.' }
    $packageOutputNames = @(Get-ChildItem -LiteralPath $output -Force | ForEach-Object Name | Sort-Object)
    $expectedPackageOutputNames = @($archiveName, [IO.Path]::GetFileName($checksumPath)) | Sort-Object
    if (($packageOutputNames -join "`n") -cne ($expectedPackageOutputNames -join "`n")) {
        throw 'Offline Linux packager left unexpected output files.'
    }
    $embeddedText = & tar -xOf $archivePath SOURCE.json
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read the embedded Linux package source manifest.' }
    $embeddedSource = ConvertFrom-Json -InputObject ($embeddedText -join "`n") -AsHashtable -ErrorAction Stop
    $embeddedBinary = @($embeddedSource.package_files | Where-Object { $_.path -ceq 'syncd' })
    $binaryHash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($embeddedSource.source_commit -cne $sourceProvenance.source_commit -or
        $embeddedSource.source_tree -cne $sourceProvenance.source_tree -or $embeddedSource.target -cne $LinuxTarget -or
        $embeddedBinary.Count -ne 1 -or $embeddedBinary[0].sha256 -cne $binaryHash -or
        $embeddedSource.package_files.Count -ne 3) {
        throw 'Embedded Linux source manifest does not bind the selected source tree and actual syncd input.'
    }
    $linuxInventory = @(Get-ChildItem -LiteralPath $output -File | ForEach-Object {
            [pscustomobject]@{
                path = $_.Name
                sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                bytes = [long]$_.Length
            }
        } | Sort-Object -Property path)
    $linuxProvenance = @{
        format_version = 1; application = 'SyncExtend'; source_commit = $sourceProvenance.source_commit
        source_tree = $sourceProvenance.source_tree; target = $sourceProvenance.target
        binary_build_provenance = 'unverified_external_input'
        binary_sha256 = $binaryHash
        archive = $archiveName; archive_sha256 = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        package_files = $linuxInventory
    } | ConvertTo-Json -Depth 5
    $provenancePath = Join-Path $output 'SOURCE.json'
    if (Test-Path -LiteralPath $provenancePath) { throw 'Linux source provenance output already exists.' }
    [IO.File]::WriteAllText($provenancePath, $linuxProvenance, [Text.UTF8Encoding]::new($false))
    Write-Output "Local input binary: $binary"
    return
}
if ($LinuxTarget) { throw '-LinuxTarget is only valid with -Platform linux.' }

Set-Location -LiteralPath $workspace
$target = if ($Platform -eq 'windows') { 'x86_64-pc-windows-msvc' } else { 'aarch64-linux-android' }
$sourceProvenance = Get-SourceProvenance $workspace $target
$binaryName = if ($Platform -eq 'windows') { 'syncd.exe' } else { 'syncd' }
if ($BinaryPath -and !$SkipBuild) {
    throw '-BinaryPath requires -SkipBuild.'
}
if ($Platform -eq 'ksu' -and !$SkipBuild) {
    if (!$AndroidNdk) { throw '-AndroidNdk is required; no SDK download is performed' }
    $ndk = (Resolve-Path -LiteralPath $AndroidNdk).Path
    $tools = Join-Path $ndk 'toolchains/llvm/prebuilt/windows-x86_64/bin'
    $compiler = Join-Path $tools 'aarch64-linux-android26-clang.cmd'
    if (!(Test-Path -LiteralPath $compiler -PathType Leaf)) { throw 'Android API 26 clang missing' }
    $env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = $compiler
    $env:CC_aarch64_linux_android = $compiler
    $env:AR_aarch64_linux_android = Join-Path $tools 'llvm-ar.exe'
}
if (!$SkipBuild) {
    $daemonManifest = Join-Path $workspace 'crates/daemon/Cargo.toml'
    $buildArgs = @('build', '-p', 'sync-extend-daemon', '--bin', 'syncd', '--release', '--locked',
        '--target', $target, '--message-format=json-render-diagnostics')
    if ($explicitBuild) { $buildArgs += @('--offline', '--target-dir', $TargetDir) }
    $executables = @(& $CargoExe @buildArgs | ForEach-Object {
        $message = $_ | ConvertFrom-Json
        if ($message.reason -ceq 'compiler-artifact' -and $message.target.name -ceq 'syncd' -and
            $message.target.kind -ccontains 'bin' -and $message.executable -and
            [IO.Path]::GetFullPath($message.manifest_path) -eq [IO.Path]::GetFullPath($daemonManifest)) {
            $message.executable
        }
    })
    if ($LASTEXITCODE -ne 0) { throw 'Release cross-build failed' }
    if ($executables.Count -ne 1 -or ![IO.Path]::IsPathFullyQualified($executables[0])) {
        throw 'Cargo did not identify exactly one built syncd executable.'
    }
    $binary = [IO.Path]::GetFullPath($executables[0])
    if ($explicitBuild -and !(Test-WithinPath $binary $TargetDir)) { throw 'Cargo executable artifact escaped the explicit TargetDir.' }
} elseif ($BinaryPath) {
    $binary = (Resolve-Path -LiteralPath $BinaryPath).Path
} else {
    $binary = Join-Path $TargetDir "$target/release/$binaryName"
}
if (!(Test-Path -LiteralPath $binary -PathType Leaf)) { throw 'Local release binary missing' }
$binaryItem = Get-Item -LiteralPath $binary -Force
if ($binaryItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Package binary must not be a reparse point.' }
if ($Platform -eq 'windows') { Assert-PeX64Image $binary } else { Assert-Arm64ElfStructure $binary }
$binaryInitialHash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
$confirmedSource = Get-SourceProvenance $workspace $target
if ($confirmedSource.source_commit -cne $sourceProvenance.source_commit -or $confirmedSource.source_tree -cne $sourceProvenance.source_tree) {
    throw 'The source tree changed while the package input was being prepared.'
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$output = if ($OutputDirectory) { [IO.Path]::GetFullPath($OutputDirectory) } else {
    Join-Path $outputBase "$Platform-$stamp-$([Guid]::NewGuid().ToString('N').Substring(0,8))"
}
# Fresh destinations only; no recursive deletion, reused package directory or overwrite.
if ((Test-Path -LiteralPath $output) -or (Test-Path -LiteralPath "$output.zip") -or
    (Test-Path -LiteralPath "$output.sha256")) { throw 'Package destination already exists' }
New-Item -ItemType Directory -Path $output | Out-Null
$source = Join-Path $PSScriptRoot $Platform
if ($Platform -eq 'windows') {
    foreach ($name in @('run.ps1', 'register-service.ps1', 'windows-common.ps1', 'configure-client.ps1',
            'client.ps1', 'client-view.ps1', 'manage-user.ps1', 'launch-client.ps1', 'Start-SyncExtend.cmd',
            'map-webdav.ps1', 'windows-native-launch.cs', 'windows-owner-channel.cs',
            'protected-deployment-owner.ps1', 'protected-deployment-client.ps1')) {
        Copy-VerifiedPackageFile $workspace $sourceProvenance.source_commit "packaging/windows/$name" (Join-Path $output $name)
    }
    $image = Join-Path $output $binaryName
    $stagedBinaryHash = Copy-VerifiedBinary $binary $image 'windows'
    if ($stagedBinaryHash -cne $binaryInitialHash) { throw 'Windows package binary changed after validation.' }
    $digest = (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash.ToLowerInvariant()
    $packageFiles = @(Get-ChildItem -LiteralPath $output -File -Recurse | ForEach-Object {
        $relative = [IO.Path]::GetRelativePath($output, $_.FullName).Replace('\', '/')
        [pscustomobject]@{
            path = $relative
            sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            bytes = [long]$_.Length
        }
    } | Sort-Object -Property path)
    $windowsManifest = @{
        format_version = 2; application = 'SyncExtend'; version_id = ''
        target = $target; source_commit = $sourceProvenance.source_commit; source_tree = $sourceProvenance.source_tree
        binary_validation = 'PE32+ x86-64 structure; producer identity is not certified'
        binary_build_provenance = $(if ($SkipBuild) { 'unverified_external_input' } else { 'local_cargo_build_in_this_invocation' })
        binary = $binaryName; sha256 = $digest; bytes = [long](Get-Item -LiteralPath $image).Length
        package_files = $packageFiles
    }
    $windowsManifest.version_id = Get-WindowsPackageVersionId $windowsManifest
    $windowsManifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $output 'package.json') -Encoding utf8
    Write-Output "Local input binary: $binary"
} else {
    New-Item -ItemType Directory -Path (Join-Path $output 'webroot') | Out-Null
    foreach ($name in @('module.prop', 'config.example', 'common.sh', 'customize.sh', 'service.sh', 'action.sh',
            'uninstall.sh', 'webroot/index.html', 'webroot/style.css', 'webroot/app.js', 'webroot/gateway.sh')) {
        $relative = "packaging/ksu/$name"
        $sourcePath = Join-Path $source $name
        $null = Get-TrackedBlob $workspace $sourceProvenance.source_commit $relative
        $sourceBefore = (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash
        $text = [IO.File]::ReadAllText($sourcePath).Replace("`r`n", "`n")
        $sourceAfter = (Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash
        if ($sourceBefore -cne $sourceAfter) { throw "KSU package source changed while read: $relative" }
        [IO.File]::WriteAllText((Join-Path $output $name), $text, [Text.UTF8Encoding]::new($false))
        $null = Get-TrackedBlob $workspace $sourceProvenance.source_commit $relative
    }
    New-Item -ItemType Directory -Path (Join-Path $output 'bin') | Out-Null
    $stagedBinaryHash = Copy-VerifiedBinary $binary (Join-Path $output 'bin/syncd') 'ksu'
    if ($stagedBinaryHash -cne $binaryInitialHash) { throw 'KSU package binary changed after validation.' }
    $packageFiles = @(Get-ChildItem -LiteralPath $output -File -Recurse | ForEach-Object {
        $relative = [IO.Path]::GetRelativePath($output, $_.FullName).Replace('\', '/')
        [pscustomobject]@{
            path = $relative
            sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            bytes = [long]$_.Length
        }
    } | Sort-Object -Property path)
    $sourceManifest = @{
        format_version = 1; application = 'SyncExtend'; source_commit = $sourceProvenance.source_commit
        source_tree = $sourceProvenance.source_tree; target = $target
        binary_validation = 'ELF64 little-endian AArch64 structure only; Android ABI/runtime compatibility is not certified'
        binary_build_provenance = $(if ($SkipBuild) { 'unverified_external_input' } else { 'local_cargo_build_in_this_invocation' })
        binary_sha256 = (Get-FileHash -LiteralPath (Join-Path $output 'bin/syncd') -Algorithm SHA256).Hash.ToLowerInvariant()
        package_files = $packageFiles
    } | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText((Join-Path $output 'SOURCE.json'), $sourceManifest, [Text.UTF8Encoding]::new($false))
    $manifestLines = @(Get-ChildItem -LiteralPath $output -File -Recurse | ForEach-Object {
        $relative = [IO.Path]::GetRelativePath($output, $_.FullName).Replace('\', '/')
        [pscustomobject]@{
            path = $relative
            line = "$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant())  $relative"
        }
    } | Sort-Object -Property path | ForEach-Object line)
    [IO.File]::WriteAllText(
        (Join-Path $output 'MANIFEST.sha256'),
        ([string]::Join("`n", $manifestLines) + "`n"),
        [Text.Encoding]::ASCII
    )
}
$finalSource = Get-SourceProvenance $workspace $target
if ($finalSource.source_commit -cne $sourceProvenance.source_commit -or
    $finalSource.source_tree -cne $sourceProvenance.source_tree) {
    throw 'The source tree changed while package files were being staged.'
}
$binaryItemAfter = Get-Item -LiteralPath $binary -Force
if ($binaryItemAfter.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Package binary was redirected while being staged.' }
if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -cne $binaryInitialHash) {
    throw 'Package binary changed while package metadata was being generated.'
}
if ($Platform -eq 'windows') {
    Assert-PeX64Image $image
    if ((Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -cne $binaryInitialHash) {
        throw 'Staged Windows executable no longer matches its selected binary.'
    }
} else {
    $ksuImage = Join-Path $output 'bin/syncd'
    Assert-Arm64ElfStructure $ksuImage
    if ((Get-FileHash -LiteralPath $ksuImage -Algorithm SHA256).Hash -cne $binaryInitialHash) {
        throw 'Staged KSU executable no longer matches its selected binary.'
    }
}
$inputs = Get-ChildItem -LiteralPath $output -File -Recurse | ForEach-Object {
    "$((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash) $([IO.Path]::GetRelativePath($output, $_.FullName))"
}
$inputs | Set-Content -LiteralPath "$output.sha256" -Encoding ascii
Compress-Archive -Path (Join-Path $output '*') -DestinationPath "$output.zip"
Write-Output "Local package: $output.zip"
Write-Output 'Build/package evidence only. Device runtime certification remains separate.'
