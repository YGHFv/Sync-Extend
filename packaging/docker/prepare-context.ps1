param(
    [Parameter(Mandatory=$true)][string]$Binary,
    [Parameter(Mandatory=$true)][string]$RuntimeImage,
    [Parameter(Mandatory=$true)][ValidateSet('amd64','arm64')][string]$Architecture,
    [Parameter(Mandatory=$true)][string]$Output
)
$ErrorActionPreference='Stop'
if ($RuntimeImage -notmatch '^[a-zA-Z0-9][a-zA-Z0-9./:_-]*@sha256:[0-9a-f]{64}$') {
    throw 'Supply an explicitly selected runtime image pinned by full sha256 digest'
}
$sourceRoot=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
function Get-SourceProvenance([string]$Root,[string]$Target) {
    $commit=(& git -C $Root rev-parse --verify HEAD 2>$null).Trim()
    if ($LASTEXITCODE -ne 0 -or $commit -cnotmatch '\A[0-9a-f]{40}\z') {
        throw 'A full Git source commit is required for Docker context provenance.'
    }
    $tree=(& git -C $Root rev-parse --verify "$commit^{tree}" 2>$null).Trim()
    if ($LASTEXITCODE -ne 0 -or $tree -cnotmatch '\A[0-9a-f]{40}\z') {
        throw 'A full Git source tree is required for Docker context provenance.'
    }
    $prefix=@(& git -C $Root rev-parse --show-prefix 2>$null)
    if ($LASTEXITCODE -ne 0 -or ($prefix -join '') -cne '') { throw 'Docker packaging must run from its exact Git source root.' }
    $status=@(& git -C $Root status --porcelain --untracked-files=no 2>$null)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot verify the Git source checkout.' }
    if ($status.Count -ne 0) {
        throw 'Docker context preparation requires a clean tracked source checkout.'
    }
    foreach ($name in @('Dockerfile','entrypoint.sh','healthcheck.sh','prepare-context.ps1')) {
        $path=Join-Path $Root "packaging/docker/$name"
        $item=Get-Item -LiteralPath $path -Force
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Docker package source must consist of regular files.'
        }
        $blob=(& git -C $Root rev-parse --verify "${commit}:packaging/docker/$name" 2>$null).Trim()
        if ($LASTEXITCODE -ne 0) { throw 'Docker package source is missing from the declared Git tree.' }
        $working=(& git -C $Root hash-object "--path=packaging/docker/$name" -- $path 2>$null).Trim()
        if ($LASTEXITCODE -ne 0 -or $working -cne $blob) {
            throw 'Docker package source bytes differ from the declared Git tree.'
        }
    }
    return @{source_commit=$commit;source_tree=$tree;target=$Target}
}
$imagePlatform="linux/$Architecture"
$sourceProvenance=Get-SourceProvenance $sourceRoot $imagePlatform
$taskBinary=(Resolve-Path -LiteralPath $Binary).Path
$taskItem=Get-Item -LiteralPath $taskBinary
if ($taskItem.PSIsContainer -or ($taskItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Linux binary must be an exact regular file'
}
$binaryInputHash=(Get-FileHash -LiteralPath $taskBinary -Algorithm SHA256).Hash.ToLowerInvariant()
$taskStream=[IO.File]::OpenRead($taskBinary)
$taskReader=[IO.BinaryReader]::new($taskStream)
try {
    # This packager accepts dynamically linked Linux GNU/musl executables only.
    # ELF e_machine alone also accepts Android/Bionic and is not an ABI check.
    if ($taskStream.Length -lt 64) { throw 'Complete Linux ELF64 header required' }
    $taskHeader=$taskReader.ReadBytes(64)
    if (
        $taskHeader[0] -ne 0x7f -or $taskHeader[1] -ne 0x45 -or
        $taskHeader[2] -ne 0x4c -or $taskHeader[3] -ne 0x46 -or
        $taskHeader[4] -ne 2 -or $taskHeader[5] -ne 1 -or $taskHeader[6] -ne 1 -or
        $taskHeader[7] -notin @(0,3) -or $taskHeader[8] -ne 0) {
        throw '64-bit little-endian Linux ELF binary required'
    }
    $taskMachine=[BitConverter]::ToUInt16($taskHeader,18)
    if (($Architecture -eq 'amd64' -and $taskMachine -ne 62) -or
        ($Architecture -eq 'arm64' -and $taskMachine -ne 183)) {
        throw 'ELF machine differs from explicit architecture'
    }
    $fileLength=[uint64]$taskStream.Length
    $entry=[BitConverter]::ToUInt64($taskHeader,24)
    $programOffset=[BitConverter]::ToUInt64($taskHeader,32)
    $programCount=[BitConverter]::ToUInt16($taskHeader,56)
    $programBytes=[uint64]$programCount * 56
    if ([BitConverter]::ToUInt16($taskHeader,16) -notin @(2,3) -or
        [BitConverter]::ToUInt32($taskHeader,20) -ne 1 -or
        [BitConverter]::ToUInt32($taskHeader,48) -ne 0 -or
        [BitConverter]::ToUInt16($taskHeader,52) -ne 64 -or
        [BitConverter]::ToUInt16($taskHeader,54) -ne 56 -or $entry -eq 0 -or
        $programCount -lt 1 -or $programCount -gt 4096 -or $programOffset -lt 64 -or
        $programOffset -gt $fileLength -or $programBytes -gt ($fileLength - $programOffset)) {
        throw 'Valid executable ELF64 program table required'
    }
    $interpreters=@()
    $entryMapped=$false
    $dynamicCount=0
    $noteBytes=[uint64]0
    for ($index=0; $index -lt $programCount; $index++) {
        $taskStream.Position=[long]($programOffset + [uint64]($index * 56))
        $program=$taskReader.ReadBytes(56)
        $kind=[BitConverter]::ToUInt32($program,0)
        $flags=[BitConverter]::ToUInt32($program,4)
        $offset=[BitConverter]::ToUInt64($program,8)
        $address=[BitConverter]::ToUInt64($program,16)
        $size=[BitConverter]::ToUInt64($program,32)
        $memorySize=[BitConverter]::ToUInt64($program,40)
        if ($offset -gt $fileLength -or $size -gt ($fileLength - $offset)) {
            throw 'ELF segment extends outside the input file'
        }
        if ($kind -eq 1) {
            if ($size -gt $memorySize -or $memorySize -gt ([uint64]::MaxValue - $address)) {
                throw 'Invalid ELF load segment size'
            }
            if (($flags -band 1) -and $entry -ge $address -and ($entry - $address) -lt $size) {
                $entryMapped=$true
            }
        }
        if ($kind -eq 2) { $dynamicCount++; if ($size -lt 16 -or ($size % 16) -ne 0) { throw 'Invalid ELF dynamic segment' } }
        if ($kind -eq 3) {
            if ($size -lt 2 -or $size -gt 256) { throw 'Bounded ELF interpreter required' }
            $taskStream.Position=[long]$offset
            $bytes=$taskReader.ReadBytes([int]$size)
            if ($bytes[-1] -ne 0 -or @($bytes[0..($bytes.Length-2)] | Where-Object {$_ -lt 0x21 -or $_ -gt 0x7e}).Count) {
                throw 'ELF interpreter must be one terminated ASCII path'
            }
            $interpreters+= [Text.Encoding]::ASCII.GetString($bytes,0,$bytes.Length-1)
        }
        if ($kind -eq 4) {
            # Reject Android notes even if an input's interpreter has been relabelled.
            if ($size -gt 1048576 -or $noteBytes -gt (1048576 - $size)) { throw 'ELF note budget exceeded' }
            $noteBytes+=$size
            $cursor=[uint64]0
            while ($cursor -lt $size) {
                if (($size - $cursor) -lt 12) { throw 'Truncated ELF note header' }
                $taskStream.Position=[long]($offset + $cursor)
                $nameBytes=[uint64]$taskReader.ReadUInt32()
                $descriptionBytes=[uint64]$taskReader.ReadUInt32()
                $noteType=$taskReader.ReadUInt32()
                $cursor+=12
                $alignedName=($nameBytes + 3) -band ([uint64]::MaxValue - 3)
                $alignedDescription=($descriptionBytes + 3) -band ([uint64]::MaxValue - 3)
                if ($alignedName -gt ($size - $cursor)) { throw 'Truncated ELF note name' }
                $name=$taskReader.ReadBytes([int]$nameBytes)
                $cursor+=$alignedName
                if ($alignedDescription -gt ($size - $cursor)) { throw 'Truncated ELF note description' }
                $nameText=[Text.Encoding]::ASCII.GetString($name).TrimEnd([char]0)
                if ($nameText -ceq 'Android') { throw 'Android ELF is not a Linux GNU/musl package input' }
                if ($nameText -ceq 'GNU' -and $noteType -eq 1) {
                    if ($descriptionBytes -ne 16) { throw 'Invalid GNU ABI tag' }
                    $taskStream.Position=[long]($offset + $cursor)
                    if ($taskReader.ReadUInt32() -ne 0) { throw 'GNU ABI tag must identify Linux' }
                }
                $cursor+=$alignedDescription
            }
        }
    }
    $allowedInterpreters=if ($Architecture -eq 'amd64') {
        @('/lib64/ld-linux-x86-64.so.2','/lib/ld-musl-x86_64.so.1')
    } else { @('/lib/ld-linux-aarch64.so.1','/lib/ld-musl-aarch64.so.1') }
    if (!$entryMapped -or $dynamicCount -ne 1 -or $interpreters.Count -ne 1 -or
        $interpreters[0] -cnotin $allowedInterpreters) {
        throw 'Executable Linux GNU/musl ELF with one architecture-matched dynamic interpreter required; static and Android inputs are unsupported'
    }
    $binaryInterpreter=$interpreters[0]
} finally {$taskReader.Dispose();$taskStream.Dispose()}
$taskOutput=[IO.Path]::GetFullPath($Output)
if (Test-Path -LiteralPath $taskOutput) {throw 'New bounded build-context directory required'}
New-Item -ItemType Directory -Path $taskOutput|Out-Null
Copy-Item -LiteralPath $taskBinary -Destination (Join-Path $taskOutput 'syncd')
if ((Get-FileHash -LiteralPath $taskBinary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $binaryInputHash -or
    (Get-FileHash -LiteralPath (Join-Path $taskOutput 'syncd') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $binaryInputHash) {
    throw 'Docker binary changed while the bounded build context was staged.'
}
foreach ($taskName in @('Dockerfile','entrypoint.sh','healthcheck.sh')) {
    $taskText=[IO.File]::ReadAllText((Join-Path $PSScriptRoot $taskName)).Replace("`r`n","`n")
    if ($taskName -eq 'Dockerfile') {
        $placeholder='FROM __SYNCEXTEND_PINNED_RUNTIME_IMAGE__'
        if ([regex]::Matches($taskText,[regex]::Escape($placeholder)).Count -ne 1) {
            throw 'Dockerfile must contain exactly one pinned-runtime placeholder.'
        }
        $taskText=$taskText.Replace($placeholder,"FROM $RuntimeImage")
    }
    [IO.File]::WriteAllText((Join-Path $taskOutput $taskName),$taskText,[Text.UTF8Encoding]::new($false))
}
$buildEntrypoint=@'
[CmdletBinding(DefaultParameterSetName='Image')]
param(
    [Parameter(Mandatory=$true,ParameterSetName='Image')][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$')][string]$Tag,
    [Parameter(Mandatory=$true,ParameterSetName='Oci')][string]$OciOutput,
    [Parameter(ParameterSetName='Oci')][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$')][string]$Builder
)
$ErrorActionPreference='Stop'
$context=[IO.Path]::GetFullPath($PSScriptRoot)
$sourcePath=Join-Path $context 'SOURCE.json'
$inputsPath=Join-Path $context 'build-inputs.json'
$source=Get-Content -LiteralPath $sourcePath -Raw | ConvertFrom-Json -AsHashtable
$inputs=Get-Content -LiteralPath $inputsPath -Raw | ConvertFrom-Json -AsHashtable
$manifestHash=(Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($inputs.source_manifest_sha256 -cne $manifestHash -or $inputs.source_commit -cne $source.source_commit -or
    $inputs.source_tree -cne $source.source_tree -or $inputs.target -cne $source.target -or
    $inputs.runtime_image -cne $source.runtime_image -or $inputs.architecture -cne $source.architecture -or
    $inputs.binary_sha256 -cne $source.binary_sha256 -or $inputs.image_built -ne $false -or
    $inputs.runtime_tested -ne $false) {
    throw 'Docker build receipt differs from the context source manifest.'
}
if ($source.format_version -ne 1 -or $source.application -cne 'SyncExtend' -or
    $source.source_commit -cnotmatch '^[0-9a-f]{40}$' -or $source.source_tree -cnotmatch '^[0-9a-f]{40}$' -or
    $source.runtime_image -notmatch '^[A-Za-z0-9][A-Za-z0-9./:_-]*@sha256:[0-9a-f]{64}$' -or
    $source.target -cnotin @('linux/amd64','linux/arm64') -or
    $source.architecture -cnotin @('amd64','arm64') -or $source.binary_build_provenance -cne 'unverified_external_input' -or
    $source.binary_abi_validation -cne 'ELF64 structure and Linux GNU/musl interpreter; runtime compatibility unverified') {
    throw 'Docker source or pinned runtime identity is invalid.'
}
$expectedTarget="linux/$($source.architecture)"
if ($source.target -cne $expectedTarget) { throw 'Docker target differs from its declared image architecture.' }
$allowedInterpreters=if ($source.architecture -eq 'amd64') {
    @('/lib64/ld-linux-x86-64.so.2','/lib/ld-musl-x86_64.so.1')
} else { @('/lib/ld-linux-aarch64.so.1','/lib/ld-musl-aarch64.so.1') }
if ($source.binary_interpreter -cnotin $allowedInterpreters) { throw 'Docker source has an unsupported Linux interpreter.' }
$dockerfile=Get-Content -LiteralPath (Join-Path $context 'Dockerfile') -Raw
if ($dockerfile -notmatch ('(?m)^FROM ' + [regex]::Escape($source.runtime_image) + '\r?$') -or
    $dockerfile -match '(?m)^ARG\s+RUNTIME_IMAGE') {
    throw 'Dockerfile does not use the exact runtime image pinned in SOURCE.json.'
}
$expected=@($source.package_files)
if ($expected.Count -ne 4) { throw 'Docker source inventory must contain the fixed four payload and build-entrypoint inputs.' }
$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($entry in $expected) {
    if ($entry.path -isnot [string] -or $entry.path -notin @('entrypoint.sh','healthcheck.sh','syncd','build-context.ps1') -or
        !$seen.Add($entry.path) -or $entry.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $entry.bytes -isnot [long] -or $entry.bytes -lt 1) {
        throw 'Docker context inventory has an unexpected or duplicate input.'
    }
}
$seenPaths=(@($seen | Sort-Object) -join "`n")
$expectedPaths=(@('entrypoint.sh','healthcheck.sh','syncd','build-context.ps1') | Sort-Object) -join "`n"
if ($seenPaths -cne $expectedPaths) {
    throw 'Docker context inventory is incomplete.'
}
if ($inputs.dockerfile_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
    (Get-FileHash -LiteralPath (Join-Path $context 'Dockerfile') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $inputs.dockerfile_sha256 -or
    $dockerfile -notmatch [regex]::Escape("$manifestHash  /usr/share/sync-extend/SOURCE.json")) {
    throw 'Dockerfile differs from its recorded build input or source-manifest checksum.'
}
$actual=@(Get-ChildItem -LiteralPath $context -Force)
$actualFiles=@($actual | Where-Object { !$_.PSIsContainer } | ForEach-Object Name | Sort-Object) -join "`n"
$expectedContextFiles=(@('Dockerfile','entrypoint.sh','healthcheck.sh','syncd','build-context.ps1','SOURCE.json','build-inputs.json') | Sort-Object) -join "`n"
if (@($actual | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count -ne 0 -or
    @($actual | Where-Object PSIsContainer).Count -ne 0 -or $actualFiles -cne $expectedContextFiles) {
    throw 'Docker context contains redirected, missing, or additional files.'
}
foreach ($entry in $expected) {
    $path=Join-Path $context $entry.path
    $item=Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $item.Length -ne $entry.bytes -or (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.sha256) {
        throw "Docker context input does not match SOURCE.json: $($entry.path)"
    }
}
if ((Get-FileHash -LiteralPath (Join-Path $context 'syncd') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $source.binary_sha256) {
    throw 'Docker staged binary differs from SOURCE.json.'
}
$PSNativeCommandUseErrorActionPreference=$false
$exportOci=$PSCmdlet.ParameterSetName -ceq 'Oci'
if ($exportOci) {
    if ([string]::IsNullOrWhiteSpace($OciOutput)) { throw 'Supply a new local OCI archive path.' }
    $ociDestination=[IO.Path]::GetFullPath($OciOutput)
    $ociParent=[IO.Path]::GetDirectoryName($ociDestination)
    if (!(Test-Path -LiteralPath $ociParent -PathType Container) -or (Test-Path -LiteralPath $ociDestination)) {
        throw 'OCI export requires an existing parent and a new archive path.'
    }
} else {
    & docker image inspect $Tag *> $null
    $inspectExit=$LASTEXITCODE
    if ($inspectExit -eq 0) {
        throw 'Docker image tag already exists; refusing to overwrite it.'
    }
}
$tempRoot=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([IO.Path]::DirectorySeparatorChar)
$stage=Join-Path $tempRoot ('sync-extend-docker-build-' + [Guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $stage) { throw 'Docker staging path unexpectedly exists.' }
if (![string]::Equals([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($stage)), $tempRoot, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Docker staging path escaped the system temporary directory.'
}
try {
    [void][IO.Directory]::CreateDirectory($stage)
    foreach ($entry in $expected) { Copy-Item -LiteralPath (Join-Path $context $entry.path) -Destination (Join-Path $stage $entry.path) }
    Copy-Item -LiteralPath (Join-Path $context 'Dockerfile') -Destination (Join-Path $stage 'Dockerfile')
    Copy-Item -LiteralPath $sourcePath -Destination (Join-Path $stage 'SOURCE.json')
    foreach ($entry in $expected) {
        $path=Join-Path $stage $entry.path
        if ((Get-Item -LiteralPath $path).Length -ne $entry.bytes -or
            (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.sha256) {
            throw "Staged Docker input differs from SOURCE.json: $($entry.path)"
        }
    }
    if ((Get-FileHash -LiteralPath (Join-Path $stage 'SOURCE.json') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $manifestHash) {
        throw 'Staged SOURCE.json changed before Docker invocation.'
    }
    if ((Get-FileHash -LiteralPath (Join-Path $stage 'Dockerfile') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $inputs.dockerfile_sha256) {
        throw 'Staged Dockerfile changed before Docker invocation.'
    }
    if ($exportOci) {
        # Build exactly the context's single platform. The generated entrypoint
        # deliberately exposes no arbitrary build flags, registry output or push.
        $ociStaged=Join-Path $stage 'image.oci.tar'
        if ($ociStaged.Contains(',')) { throw 'OCI staging path must not contain a comma.' }
        $buildArguments=@('buildx','build')
        if ($Builder) { $buildArguments+=@('--builder',$Builder) }
        $buildArguments+=@('--pull=false','--platform',$source.target,'--network=none','--provenance=false',
            '--output',"type=oci,dest=$ociStaged",'--file',(Join-Path $stage 'Dockerfile'),$stage)
        & docker @buildArguments
        if ($LASTEXITCODE -ne 0) { throw "Local OCI export failed with exit code $LASTEXITCODE." }
        $ociItem=Get-Item -LiteralPath $ociStaged -Force
        if ($ociItem.PSIsContainer -or ($ociItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $ociItem.Length -lt 1) {
            throw 'Buildx did not produce a regular nonempty OCI archive.'
        }
        $ociDigest=(Get-FileHash -LiteralPath $ociStaged -Algorithm SHA256).Hash.ToLowerInvariant()
        # File.Move without overwrite also rejects an output created during the build.
        [IO.File]::Move($ociStaged,$ociDestination)
        [pscustomobject]@{
            format_version=1;application='SyncExtend';output=$ociDestination
            archive_sha256=$ociDigest;target=$source.target
            source_commit=$source.source_commit;source_tree=$source.source_tree
            source_manifest_sha256=$manifestHash;binary_sha256=$source.binary_sha256
            runtime_image=$source.runtime_image;image_built=$true;runtime_tested=$false
            registry_published=$false;binary_build_provenance=$source.binary_build_provenance
        } | ConvertTo-Json
    } else {
        $result=& docker build --pull=false --platform $source.target --tag $Tag --file (Join-Path $stage 'Dockerfile') $stage
        if ($LASTEXITCODE -ne 0) { throw "Docker image build failed with exit code $LASTEXITCODE." }
        Write-Output "Built image $Tag from verified local inputs; runtime behavior remains untested."
    }
} finally {
    if (Test-Path -LiteralPath $stage) {
        $resolvedStage=[IO.Path]::GetFullPath($stage)
        $tempPrefix=$tempRoot + [IO.Path]::DirectorySeparatorChar
        if (!$resolvedStage.StartsWith($tempPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Refusing to remove a Docker staging directory outside the system temporary directory.'
        }
        Remove-Item -LiteralPath $resolvedStage -Recurse -Force
    }
}
'@
[IO.File]::WriteAllText((Join-Path $taskOutput 'build-context.ps1'),$buildEntrypoint,[Text.UTF8Encoding]::new($false))
$binaryDigest=(Get-FileHash -LiteralPath (Join-Path $taskOutput 'syncd') -Algorithm SHA256).Hash.ToLowerInvariant()
$contextInventory=@(Get-ChildItem -LiteralPath $taskOutput -File | Where-Object Name -CNE 'Dockerfile' | ForEach-Object {
    [pscustomobject]@{
        path=$_.Name
        sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        bytes=[long]$_.Length
    }
} | Sort-Object -Property path)
$imageProvenance=@{
    format_version=1;application='SyncExtend';source_commit=$sourceProvenance.source_commit
    source_tree=$sourceProvenance.source_tree;target=$sourceProvenance.target
    architecture=$Architecture;runtime_image=$RuntimeImage;binary_sha256=$binaryDigest
    binary_build_provenance='unverified_external_input'
    binary_abi_validation='ELF64 structure and Linux GNU/musl interpreter; runtime compatibility unverified'
    binary_interpreter=$binaryInterpreter
    package_files=$contextInventory
} | ConvertTo-Json -Depth 5
[IO.File]::WriteAllText((Join-Path $taskOutput 'SOURCE.json'),$imageProvenance,[Text.UTF8Encoding]::new($false))
$dockerfilePath=Join-Path $taskOutput 'Dockerfile'
$dockerfileText=[IO.File]::ReadAllText($dockerfilePath)
$checksums=@{
    SYNCD=(Get-FileHash -LiteralPath (Join-Path $taskOutput 'syncd') -Algorithm SHA256).Hash.ToLowerInvariant()
    ENTRYPOINT=(Get-FileHash -LiteralPath (Join-Path $taskOutput 'entrypoint.sh') -Algorithm SHA256).Hash.ToLowerInvariant()
    HEALTHCHECK=(Get-FileHash -LiteralPath (Join-Path $taskOutput 'healthcheck.sh') -Algorithm SHA256).Hash.ToLowerInvariant()
    SOURCE=(Get-FileHash -LiteralPath (Join-Path $taskOutput 'SOURCE.json') -Algorithm SHA256).Hash.ToLowerInvariant()
}
foreach ($name in $checksums.Keys) {
    $placeholder="__SYNCEXTEND_${name}_SHA256__"
    if ([regex]::Matches($dockerfileText,[regex]::Escape($placeholder)).Count -ne 1) {
        throw 'Dockerfile must contain each fixed payload checksum placeholder exactly once.'
    }
    $dockerfileText=$dockerfileText.Replace($placeholder,$checksums[$name])
}
[IO.File]::WriteAllText($dockerfilePath,$dockerfileText,[Text.UTF8Encoding]::new($false))
$confirmedSource=Get-SourceProvenance $sourceRoot $imagePlatform
if ($confirmedSource.source_commit -cne $sourceProvenance.source_commit -or
    $confirmedSource.source_tree -cne $sourceProvenance.source_tree) {
    throw 'The source tree changed while the Docker context was being prepared.'
}
if ((Get-FileHash -LiteralPath $taskBinary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $binaryInputHash -or
    (Get-FileHash -LiteralPath (Join-Path $taskOutput 'syncd') -Algorithm SHA256).Hash.ToLowerInvariant() -cne $binaryInputHash) {
    throw 'Docker binary changed before provenance publication.'
}
@{runtime_image=$RuntimeImage;architecture=$Architecture;target=$imagePlatform;
    source_commit=$sourceProvenance.source_commit;source_tree=$sourceProvenance.source_tree;
    binary_sha256=$binaryDigest;source_manifest_sha256=(Get-FileHash -LiteralPath (Join-Path $taskOutput 'SOURCE.json') -Algorithm SHA256).Hash.ToLowerInvariant();
    dockerfile_sha256=(Get-FileHash -LiteralPath $dockerfilePath -Algorithm SHA256).Hash.ToLowerInvariant();
    context=$taskOutput;image_built=$false;runtime_tested=$false} |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $taskOutput 'build-inputs.json') -Encoding utf8
Write-Output 'Prepared local context only. Run build-context.ps1 -Tag NAME to verify and build the pinned inputs, or -OciOutput NEW_ARCHIVE [-Builder NAME] for a single-platform local Buildx OCI export. OCI export requires a compatible Buildx builder; it never pushes a registry image. Runtime image must supply a POSIX shell and sha256sum; no build or runtime test has run.'
