#Requires -Version 7.0

function Get-SyncExtendUtf8ByteCount {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    # UTF8Encoding without a replacement fallback refuses lone surrogates
    # instead of silently counting the three-byte U+FFFD replacement.
    try { return [Text.UTF8Encoding]::new($false, $true).GetByteCount($Value) }
    catch [Text.EncoderFallbackException] { throw 'Text contains an invalid UTF-16 sequence.' }
}

function Get-SyncExtendUtf8Bytes {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)

    try { Write-Output -NoEnumerate ([Text.UTF8Encoding]::new($false, $true).GetBytes($Value)) }
    catch [Text.EncoderFallbackException] { throw 'Text contains an invalid UTF-16 sequence.' }
}

function Assert-SyncExtendUtf8Value($Value, [int]$Depth = 0) {
    if ($Depth -gt 128) { throw 'The local observation exceeds the UTF-8 validation depth.' }
    if ($Value -is [string]) { $null = Get-SyncExtendUtf8ByteCount $Value; return }
    if ($Value -is [Collections.IDictionary]) {
        foreach ($key in $Value.Keys) {
            if ($key -isnot [string]) { throw 'The local observation has a non-text field name.' }
            $null = Get-SyncExtendUtf8ByteCount $key
            Assert-SyncExtendUtf8Value $Value[$key] ($Depth + 1)
        }
        return
    }
    if ($Value -is [Collections.IEnumerable] -and $Value -isnot [string]) {
        foreach ($item in $Value) { Assert-SyncExtendUtf8Value $item ($Depth + 1) }
    }
}

function Get-SyncExtendCanonicalJsonByteCount {
    param($Value, [int]$Depth = 12)

    Assert-SyncExtendUtf8Value $Value
    return Get-SyncExtendUtf8ByteCount (ConvertTo-Json -InputObject $Value -Depth $Depth -Compress)
}

function Resolve-SyncExtendPath {
    param([string]$Path, [switch]$File, [switch]$Directory)

    if ($Path -notmatch '^[A-Za-z]:[\\/]') { throw 'Use an absolute local drive path.' }
    $absolute = [IO.Path]::GetFullPath($Path)
    $cursor = $absolute
    while ($cursor) {
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction SilentlyContinue
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Choose a path without directories or files redirected by a reparse point.'
        }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
    if ($File -and !(Test-Path -LiteralPath $absolute -PathType Leaf)) { throw 'The selected file is missing.' }
    if ($Directory -and !(Test-Path -LiteralPath $absolute -PathType Container)) { throw 'The selected directory is missing.' }
    return $absolute
}

function Read-SyncExtendJson {
    param([string]$Path, [int]$MaxBytes = 65536)

    $file = Resolve-SyncExtendPath $Path -File
    $stream = [IO.File]::Open($file, 'Open', 'Read', 'Read')
    try {
        if ($stream.Length -gt $MaxBytes) { throw 'The selected JSON file exceeds its size limit.' }
        $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false, $true), $false)
        try { return ConvertFrom-SyncExtendJson ($reader.ReadToEnd()) }
        finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
}

function Confirm-SyncExtendManagementBinding {
    param($Binding)

    if (!$Binding -or !$Binding.deployment -or !$Binding.management) {
        throw 'The selected client has no bound management configuration.'
    }
    $deployment = Resolve-SyncExtendPath $Binding.deployment -File
    $management = Resolve-SyncExtendPath $Binding.management -File
    $profile = Read-SyncExtendJson $deployment
    $declaredManagement = Resolve-SyncExtendPath $profile.management -File
    if (![string]::Equals($deployment, $Binding.deployment, [StringComparison]::OrdinalIgnoreCase) -or
        ![string]::Equals($management, $Binding.management, [StringComparison]::OrdinalIgnoreCase) -or
        ![string]::Equals($declaredManagement, $Binding.management, [StringComparison]::OrdinalIgnoreCase) -or
        (Get-FileHash -LiteralPath $deployment -Algorithm SHA256).Hash -cne $Binding.deployment_sha256 -or
        (Get-FileHash -LiteralPath $management -Algorithm SHA256).Hash -cne $Binding.management_sha256) {
        throw 'The deployment or management configuration changed; restart the client with the selected configuration.'
    }
    return $management
}

function Invoke-SyncExtendManagementJson {
    param([string]$Image, [string[]]$Arguments, $Binding, [int]$TimeoutMs = 12000)

    $management = Confirm-SyncExtendManagementBinding $Binding
    $arguments = [string[]]$Arguments.Clone()
    $configIndex = [Array]::IndexOf($arguments, '--config')
    if ($configIndex -lt 0 -or $configIndex + 1 -ge $arguments.Count -or
        ![string]::Equals($arguments[$configIndex + 1], $Binding.management, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The management request does not use this client configuration binding.'
    }
    $arguments[$configIndex + 1] = $management
    return Invoke-SyncExtendJson $Image $arguments -TimeoutMs $TimeoutMs
}

function ConvertFrom-SyncExtendJson {
    param([Parameter(Mandatory)][string]$Text)

    # Validate the original text before PowerShell can collapse duplicate keys.
    # JsonProperty.Name is decoded, so "plan" and "\u0070lan" are the same key.
    $document = $null
    try {
        $options = [Text.Json.JsonDocumentOptions]::new()
        $options.MaxDepth = 128
        $document = [Text.Json.JsonDocument]::Parse($Text, $options)
        $pending = [Collections.Generic.Stack[Text.Json.JsonElement]]::new()
        $pending.Push($document.RootElement)
        while ($pending.Count) {
            $element = $pending.Pop()
            if ($element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
                $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
                foreach ($property in $element.EnumerateObject()) {
                    if (!$names.Add($property.Name)) { throw 'Duplicate decoded JSON object key.' }
                    $pending.Push($property.Value)
                }
            } elseif ($element.ValueKind -eq [Text.Json.JsonValueKind]::Array) {
                foreach ($item in $element.EnumerateArray()) { $pending.Push($item) }
            }
        }
    } catch {
        throw 'The JSON contains invalid syntax or duplicate object fields.'
    } finally {
        if ($document) { $document.Dispose() }
    }
    try { return ConvertFrom-Json -InputObject $Text -AsHashtable -ErrorAction Stop }
    catch { throw 'The JSON cannot be represented by the supported client format.' }
}

function New-SyncExtendProcess {
    param([string]$Image, [string[]]$Arguments, [switch]$Capture)

    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = Resolve-SyncExtendPath $Image -File
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WorkingDirectory = [IO.Path]::GetDirectoryName($info.FileName)
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    if ($Capture) {
        $info.RedirectStandardOutput = $true
        $info.RedirectStandardError = $true
        $info.StandardOutputEncoding = [Text.Encoding]::UTF8
        $info.StandardErrorEncoding = [Text.Encoding]::UTF8
    }
    return [Diagnostics.Process]::Start($info)
}

function New-SyncExtendLoggedProcess {
    param(
        [Parameter(Mandatory)][string]$Image,
        [Parameter(Mandatory)][string[]]$Arguments,
        [Parameter(Mandatory)][string]$StandardOutputPath,
        [Parameter(Mandatory)][string]$StandardErrorPath
    )

    $imagePath = Resolve-SyncExtendPath $Image -File
    $outputPath = Resolve-SyncExtendPath $StandardOutputPath
    $errorPath = Resolve-SyncExtendPath $StandardErrorPath
    if (!('SyncExtend.Windows.LoggedProcess' -as [type])) {
        Add-Type -Path (Resolve-SyncExtendPath (Join-Path $PSScriptRoot 'windows-native-launch.cs') -File) `
            -ErrorAction Stop
    }
    $child = [SyncExtend.Windows.LoggedProcess]::Start(
        $imagePath, $Arguments, [IO.Path]::GetDirectoryName($imagePath), $outputPath, $errorPath)
    try {
        $null = $child.Handle
        $null = $child.StartTime
        $observedImage = $child.MainModule.FileName
        if (!$child.OriginalHandleReturnedByCreateProcess -or !$child.ImageObservedFromOriginalHandle -or
                !$observedImage) {
            throw 'The original logged process handle or image could not be observed.'
        }
        if (![string]::Equals($observedImage, $imagePath, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'The original logged process image differs from the selected executable.'
        }
        return $child
    } catch {
        $exited = $false
        try {
            try { if (!$child.HasExited) { $child.Kill() } }
            finally { $exited = $child.WaitForExit(5000) }
        } finally {
            if ($exited) { $child.Dispose() }
            else {
                if (!$script:syncExtendUnclosedHelpers) {
                    $script:syncExtendUnclosedHelpers = [Collections.Generic.List[object]]::new()
                }
                $script:syncExtendUnclosedHelpers.Add(@{
                    process = $child; process_exit_verified = $false
                    command = $Arguments[0]; original_create_process_handle = $true
                })
            }
        }
        throw
    }
}

function Add-SyncExtendClientHelperFailure($State, $Failure) {
    if (!$Failure) { return }
    if (!$State.Failures) { $State.Failures = [Collections.Generic.List[object]]::new() }
    $known = $false
    foreach ($existing in $State.Failures) {
        if ([object]::ReferenceEquals($existing, $Failure)) { $known = $true; break }
    }
    if (!$known) { $State.Failures.Add($Failure) }
    if (!$State.FirstFailure) { $State.FirstFailure = $Failure }
}

function Complete-SyncExtendClientHelper($State) {
    if ($State.process_disposed) { return $true }
    foreach ($name in @('stdout', 'stderr')) {
        $task = $State[$name]
        if (!$task -or !$task.IsCompleted -or $State.ObservedTasks[$name]) { continue }
        try { $null = $task.GetAwaiter().GetResult() }
        catch {
            $State.CaptureFaulted = $true
            Add-SyncExtendClientHelperFailure $State $_
        } finally { $State.ObservedTasks[$name] = $true }
    }
    if (!$State.process_exit_verified) {
        try { $State.process_exit_verified = $State.process.WaitForExit(0) }
        catch { Add-SyncExtendClientHelperFailure $State $_; return $false }
    }
    $State.capture_tasks_closed = [bool]($State.stdout -and $State.stderr -and
        $State.ObservedTasks.stdout -and $State.ObservedTasks.stderr -and !$State.CaptureFaulted)
    if (!$State.process_exit_verified -or !$State.capture_tasks_closed) { return $false }
    try {
        if (!$State.original_process_safehandle) { $State.original_process_safehandle = $State.process.SafeHandle }
        try { $State.process.Dispose() }
        catch { Add-SyncExtendClientHelperFailure $State $_ }
        $State.process_disposed = [bool]$State.original_process_safehandle.IsClosed
        if (!$State.process_disposed -and !$State.FirstFailure) {
            try { throw 'The original client helper Process handle remains open after disposal.' }
            catch { Add-SyncExtendClientHelperFailure $State $_ }
        }
    } catch { Add-SyncExtendClientHelperFailure $State $_ }
    return [bool]$State.process_disposed
}

function Invoke-SyncExtendJson {
    param([string]$Image, [string[]]$Arguments, [int]$TimeoutMs = 12000)

    Invoke-SyncExtendOutput $Image $Arguments -TimeoutMs $TimeoutMs
}

function Invoke-SyncExtendOutput {
    param([string]$Image, [string[]]$Arguments, [int]$TimeoutMs = 12000, [switch]$WebdavCredential)

    if ($WebdavCredential -and ($Arguments.Count -ne 5 -or $Arguments[0] -cne 'webdav-credential-show' -or
        $Arguments[1] -cne '--config' -or $Arguments[3] -cne '--username')) {
        throw 'Only the explicit local WebDAV credential command can return a password.'
    }
    $child = New-SyncExtendProcess $Image $Arguments -Capture
    $state = @{
        process = $child; stdout = $null; stderr = $null; command = $Arguments[0]
        process_exit_verified = $false; capture_tasks_closed = $false; process_disposed = $false
        original_process_safehandle = $null; CaptureFaulted = $false; FirstFailure = $null
        Failures = [Collections.Generic.List[object]]::new()
        ObservedTasks = @{ stdout = $false; stderr = $false }
        TerminalErrors = [Collections.Generic.List[object]]::new()
    }
    $result = $null
    $captureDeadline = $null
    try {
        $state.original_process_safehandle = $child.SafeHandle
        $state.stdout = $child.StandardOutput.ReadToEndAsync()
        $state.stderr = $child.StandardError.ReadToEndAsync()
        $state.process_exit_verified = $child.WaitForExit($TimeoutMs)
        if (!$state.process_exit_verified) { throw "The $($Arguments[0]) command timed out." }
        if ($child.ExitCode -ne 0) { throw "The $($Arguments[0]) command was refused (exit $($child.ExitCode))." }
        $captureDeadline = [Diagnostics.Stopwatch]::StartNew()
        if (![Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($state.stdout, $state.stderr), 5000)) {
            throw 'The original client helper capture tasks did not close within the cleanup deadline.'
        }
        $text = $state.stdout.GetAwaiter().GetResult()
        $null = $state.stderr.GetAwaiter().GetResult()
        if ((Get-SyncExtendUtf8ByteCount $text) -gt 1100000) { throw 'The local response exceeds its size limit.' }
        if ($WebdavCredential) {
            # Capture directly in memory. Never forward stdout/stderr to the host,
            # an exception message, a diagnostic object or a temporary file.
            if ($text -cnotmatch '\A[0-9a-f]{64}\r?\n\z') { throw 'The local WebDAV credential response is invalid.' }
            $result = $text.TrimEnd("`r", "`n")
        } else { $result = ConvertFrom-SyncExtendJson $text }
    } catch { Add-SyncExtendClientHelperFailure $state $_ }
    finally {
        if (!$state.process_exit_verified) {
            try {
                # Kill can race natural exit; only this original Process is waited.
                if (!$child.HasExited) { $child.Kill() }
            } catch { Add-SyncExtendClientHelperFailure $state $_ }
            try { $state.process_exit_verified = $child.WaitForExit(5000) }
            catch { Add-SyncExtendClientHelperFailure $state $_ }
        }
        if (!$state.process_exit_verified) {
            try { throw 'The original client helper exit remains unverified after the cleanup deadline.' }
            catch { Add-SyncExtendClientHelperFailure $state $_ }
        }
        if (!$captureDeadline) { $captureDeadline = [Diagnostics.Stopwatch]::StartNew() }
        $remaining = [int][Math]::Max(0, 5000 - $captureDeadline.ElapsedMilliseconds)
        $captures = [Threading.Tasks.Task[]]@(@($state.stdout, $state.stderr) | Where-Object { $null -ne $_ })
        try {
            if ($captures.Count -and ![Threading.Tasks.Task]::WaitAll($captures, $remaining)) {
                throw 'The original client helper capture tasks did not close within the cleanup deadline.'
            }
        } catch { Add-SyncExtendClientHelperFailure $state $_ }
        $closed = Complete-SyncExtendClientHelper $state
        if (!$closed) {
            # Transfer the original Process, SafeHandle and both original tasks.
            # A failed task remains a failed task and cannot count as EOF.
            if (!$script:syncExtendUnclosedHelpers) {
                $script:syncExtendUnclosedHelpers = [Collections.Generic.List[object]]::new()
            }
            $script:syncExtendUnclosedHelpers.Add($state)
            if (!$state.FirstFailure) {
                try { throw 'The original client helper resources remain unverified.' }
                catch { Add-SyncExtendClientHelperFailure $state $_ }
            }
            # Retain unfinished original resources privately for cleanup, but a
            # credential command's capture task must never enter an error report.
            if (!$WebdavCredential) { $state.FirstFailure.Exception.Data['SyncExtendOriginalHelperState'] = $state }
        }
    }
    if ($state.FirstFailure) {
        $state.FirstFailure.Exception.Data['SyncExtendHelperFailures'] = $state.Failures
        throw $state.FirstFailure
    }
    return $result
}

function Get-SyncExtendWebdavTarget {
    param([string]$Image, [string]$GatewayConfig, [string]$Export, [string]$Username)

    if ($Export -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z') { throw 'Select an exact configured WebDAV export.' }
    $config = Resolve-SyncExtendPath $GatewayConfig -File
    $digest = (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash
    $check = Invoke-SyncExtendJson $Image @('webdav-check', '--config', $config)
    if ($check.configuration_valid -cne $true -or $check.enabled -cne $true -or
        $check.credential_file_checked -cne $true -or $check.listener_id -cnotmatch '\A[0-9a-f]{32}\z' -or
        $check.scheme -cnotin @('http', 'https') -or @($check.exports | Where-Object { $_.name -ceq $Export }).Count -ne 1) {
        throw 'The enabled local WebDAV export cannot be verified.'
    }
    $accounts = @($check.accounts | Where-Object { @($_.exports) -ccontains $Export })
    if (!$Username -and $accounts.Count) { $Username = $accounts[0].username }
    if ($Username -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or
        @($accounts | Where-Object { $_.username -ceq $Username }).Count -ne 1) {
        throw 'Select an account authorized for this exact WebDAV export.'
    }
    $endpoint = $null
    $address = $null
    if (![Net.IPEndPoint]::TryParse([string]$check.address, [ref]$endpoint) -or
        ![Net.IPAddress]::TryParse($endpoint.Address.ToString(), [ref]$address) -or
        ![Net.IPAddress]::IsLoopback($address) -or $endpoint.Port -lt 1 -or
        ($address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6 -and $address.ScopeId -ne 0)) {
        throw 'Use a literal loopback WebDAV endpoint.'
    }
    $url = [uri]("{0}://{1}/{2}/" -f $check.scheme, $endpoint, $Export)
    $target = [pscustomobject]@{ config = $config; config_sha256 = $digest; image = $Image;
        listener_id = $check.listener_id; username = $Username; accounts = @($accounts.username);
        export = $Export; url = $url.AbsoluteUri }
    Confirm-SyncExtendWebdavTarget $target
    return $target
}

function Confirm-SyncExtendWebdavTarget($Target) {
    if (!$Target -or !$Target.config_sha256 -or
        (Get-FileHash -LiteralPath (Resolve-SyncExtendPath $Target.config -File) -Algorithm SHA256).Hash -cne $Target.config_sha256) {
        throw 'The selected WebDAV configuration changed. Refresh and select the export again.'
    }
}

function Get-SyncExtendWebdavCredential($Target) {
    Confirm-SyncExtendWebdavTarget $Target
    $password = Invoke-SyncExtendOutput $Target.image @('webdav-credential-show', '--config', $Target.config,
        '--username', $Target.username) -WebdavCredential
    try { Confirm-SyncExtendWebdavTarget $Target; return $password }
    finally { $password = $null }
}

function Test-SyncExtendWebdavTarget($Target) {
    Confirm-SyncExtendWebdavTarget $Target
    $handler = [Net.Http.HttpClientHandler]::new()
    # No proxy, redirects, default Windows credentials or certificate bypass.
    # HTTPS uses the system trust store and exact literal loopback hostname.
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $handler.MaxResponseHeadersLength = 4
    $client = [Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(5)
    $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Options, $Target.url)
    $request.Version = [Version]::new(1, 1)
    $request.VersionPolicy = [Net.Http.HttpVersionPolicy]::RequestVersionExact
    $response = $null
    $clear = $null
    $password = $null
    try {
        $password = Get-SyncExtendWebdavCredential $Target
        $clear = [Text.Encoding]::ASCII.GetBytes($Target.username + ':' + $password)
        $request.Headers.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Basic', [Convert]::ToBase64String($clear))
        $response = $client.SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        Confirm-SyncExtendWebdavTarget $Target
        $dav = if ($response.Headers.Contains('DAV')) { ($response.Headers.GetValues('DAV') -join ',').Split(',').Trim() } else { @() }
        if ([int]$response.StatusCode -ne 200 -or $dav -cnotcontains '1' -or $dav -cnotcontains '2') {
            throw 'The selected WebDAV export did not pass its authenticated connection test.'
        }
        return [pscustomobject]@{ authenticated = $true; export_accessible = $true; url = $Target.url;
            username = $Target.username; export = $Target.export; remote_backup_complete = $false }
    } catch { throw 'The selected WebDAV export did not pass its authenticated connection test. Check the service, account and trusted certificate.' }
    finally {
        $password = $null
        if ($clear) { [Array]::Clear($clear, 0, $clear.Length) }
        if ($response) { $response.Dispose() }
        $request.Dispose()
        $client.Dispose()
        $handler.Dispose()
    }
}

function Get-SyncExtendWebdavMappingPath($Target) {
    Confirm-SyncExtendWebdavTarget $Target
    $uri = [uri]$Target.url
    # The Windows redirector's IPv6 literal alias changes the TLS hostname.
    # Keep IPv6 available to native DAV clients without inventing an alias.
    $address = $null
    if (![Net.IPAddress]::TryParse($uri.DnsSafeHost, [ref]$address) -or
        ![Net.IPAddress]::IsLoopback($address) -or
        $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
        throw 'The Windows drive wizard requires a literal IPv4 loopback listener. Use the IPv6 URL in a native WebDAV application.'
    }
    $tls = if ($uri.Scheme -ceq 'https') { '@SSL' } else { '' }
    return ('\\{0}{1}@{2}\DavWWWRoot\{3}' -f $address, $tls, $uri.Port, $Target.export)
}

function Write-SyncExtendJson {
    param([string]$Path, $Value, [switch]$Replace)

    $text = ($Value | ConvertTo-Json -Depth 12) + "`n"
    Write-SyncExtendBytes $Path (Get-SyncExtendUtf8Bytes $text) -Replace:$Replace
}

function Write-SyncExtendBytes {
    param([string]$Path, [byte[]]$Bytes, [switch]$Replace)

    $absolute = Resolve-SyncExtendPath $Path
    $temporary = Join-Path ([IO.Path]::GetDirectoryName($absolute)) ('.sync-extend-' + [Guid]::NewGuid().ToString('N'))
    $stream = [IO.File]::Open($temporary, 'CreateNew', 'Write', 'None')
    try {
        $stream.Write($Bytes, 0, $Bytes.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    try {
        [IO.File]::Move($temporary, $absolute, $Replace.IsPresent)
    } finally {
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
}

function Assert-SyncExtendWebdavSubtree([string]$Path) {
    $parts = $Path.Split('/')
    if (!$Path.IsNormalized() -or (Get-SyncExtendUtf8ByteCount $Path) -gt 4096 -or $parts.Count -gt 128) {
        throw 'Use an NFC-normalized portable path relative to the worktree for the WebDAV export.'
    }
    foreach ($part in $parts) {
        if (!$part -or $part -match '[\p{Cc}<>:"\\|?*]' -or $part.EndsWith('.') -or $part.EndsWith(' ') -or
            (Get-SyncExtendUtf8ByteCount $part) -gt 255 -or $part -in @('.sync-tmp', '.sync-extend', '.git') -or
            $part.Split('.')[0] -match '^(CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])$') {
            throw 'The WebDAV export scope contains an invalid or reserved path component.'
        }
    }
}

function New-SyncExtendReadOnlyGateway {
    param([string]$Profile, [string]$DataDirectory, [string]$SpaceId, [int]$Port, [string]$Image,
        [ValidateNotNullOrEmpty()][string]$WebdavSubtree)

    if ($SpaceId -cnotmatch '\A[0-9a-f]{32}\z' -or $Port -lt 1024 -or $Port -gt 65535) {
        throw 'A valid local space and WebDAV port are required.'
    }
    # Unique credentials and working files avoid adopting, overwriting, or
    # rotating any previous profile's credential after an interrupted switch.
    $id = [Guid]::NewGuid().ToString('N')
    $gateway = Join-Path $Profile "webdav-$id.json"
    $spaces = @{}
    $spaces[$SpaceId] = $DataDirectory
    Write-SyncExtendJson $gateway @{
        listener = @{
            format_version = 1; enabled = $true; listener_id = $id
            address = "127.0.0.1:$Port"; request_timeout_secs = 20
            max_header_bytes = 8192; max_requests = 1000000
            exports = @(@{
                name = 'files'; space_id = $SpaceId; subtree = $(if ($WebdavSubtree) { $WebdavSubtree })
                writable = $false; max_upload_bytes = 1; allow_native_windows_writes = $false
            })
            accounts = @(@{ username = 'local'; exports = @('files'); writable_exports = @() })
        }
        credentials = (Join-Path $Profile "webdav-$id.credentials")
        uploads = (Join-Path $Profile "webdav-$id-uploads")
        spaces = $spaces
    }
    $null = Invoke-SyncExtendJson $Image @('webdav-credentials-generate', '--config', $gateway)
    $null = Invoke-SyncExtendJson $Image @('webdav-check', '--config', $gateway)
    return $gateway
}
