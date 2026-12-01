#Requires -Version 7.0
. (Join-Path $PSScriptRoot 'client-view.ps1')
. (Join-Path $PSScriptRoot 'protected-deployment-owner.ps1')

function New-SyncExtendWorkerCustody {
    [hashtable]::Synchronized(@{
        Owner = $null; FirstFailure = $null; Helpers = $null; Completed = $false
        Failures = [Collections.Generic.List[object]]::new()
        Resources = [Collections.Generic.List[object]]::new()
    })
}

function Add-SyncExtendWorkerResource($Custody, [string]$Kind, $Value) {
    if ($null -eq $Value) { return }
    foreach ($entry in $Custody.Resources) {
        if ([object]::ReferenceEquals($entry.Value, $Value)) { return }
    }
    $Custody.Resources.Add(@{ Kind = $Kind; Value = $Value })
}

function Add-SyncExtendWorkerFailure($Custody, $Failure) {
    if (!$Failure) { return }
    [Threading.Monitor]::Enter($Custody.SyncRoot)
    try {
        $found = $false
        foreach ($existing in $Custody.Failures) {
            if ([object]::ReferenceEquals($existing, $Failure)) { $found = $true; break }
        }
        if (!$found) { $Custody.Failures.Add($Failure) }
        $exception = $Failure.Exception
        while ($exception) {
            $owner = $exception.Data['SyncExtendOriginalProtectedOwner']
            if ($owner -and !$Custody.Owner) { $Custody.Owner = $owner }
            $helper = $exception.Data['SyncExtendOriginalHelperState']
            if ($helper) { Add-SyncExtendWorkerResource $Custody 'helper' $helper }
            $exception = $exception.InnerException
        }
        if (!$Custody.FirstFailure) {
            $Custody.FirstFailure = if ($Custody.Owner.FirstFailure) { $Custody.Owner.FirstFailure } else { $Failure }
        }
    } finally {
        [Threading.Monitor]::Exit($Custody.SyncRoot)
    }
}

function Save-SyncExtendWorkerCustody($Client, $Current, $Output, $Failure) {
    if (!$Current.Custody) { $Current.Custody = New-SyncExtendWorkerCustody }
    $custody = $Current.Custody
    Add-SyncExtendWorkerFailure $custody $Failure
    Add-SyncExtendWorkerResource $custody 'owner' $custody.Owner
    foreach ($item in $Output) {
        if ($null -ne $item -and $item.Owner) {
            if (!$custody.Owner) { $custody.Owner = $item.Owner }
            Add-SyncExtendWorkerResource $custody 'owner' $item.Owner
        }
    }
    foreach ($helper in $custody.Helpers) { Add-SyncExtendWorkerResource $custody 'helper' $helper }
    if ($custody.Owner) {
        Add-SyncExtendWorkerFailure $custody $custody.Owner.FirstFailure
        if (![object]::ReferenceEquals($Client.Owner, $custody.Owner)) { $Client.InputClosed = $false }
        $Client.Owner = $custody.Owner
    }
    if (!$Client.WorkerCustodies) { $Client.WorkerCustodies = [Collections.Generic.List[object]]::new() }
    foreach ($saved in $Client.WorkerCustodies) {
        if ([object]::ReferenceEquals($saved, $custody)) { return }
    }
    $Client.WorkerCustodies.Add($custody)
}

function Test-SyncExtendWorkerResourceClosed($Entry) {
    $value = $Entry.Value
    if ($Entry.Kind -ceq 'invocation') { return [bool]($value.Disposed -and $value.Handle.IsCompleted) }
    if ($Entry.Kind -ceq 'helper') {
        return [bool]($value.process_disposed -and $value.original_process_safehandle -and
            $value.original_process_safehandle.IsClosed -and $value.process_exit_verified -and
            $value.capture_tasks_closed)
    }
    if ($Entry.Kind -cne 'owner' -or !$value.Terminal) { return $false }
    if ($value.Native) {
        return [bool]($value.ProcessDisposed -and $value.StdoutDisposed -and
            $value.OriginalProcessHandle.IsClosed -and $value.ExitReceipt.actual_original_process_wait -and
            $value.ExitReceipt.original_stdout_EOF_consumed -and $value.ExitReceipt.original_stderr_task_consumed -and
            $value.ExitReceipt.original_process_safehandle_closed)
    }
    return [bool](!$value.OriginalProcessHandle -and !$value.FrameTask -and !$value.DrainTask -and !$value.WriteTask)
}

function Test-SyncExtendWorkerCustodyActive($Client) {
    foreach ($custody in $Client.WorkerCustodies) {
        foreach ($entry in $custody.Resources) {
            if (!(Test-SyncExtendWorkerResourceClosed $entry)) { return $true }
        }
    }
    return $false
}

function Update-SyncExtendWorkerCustody($Client) {
    for ($index = $Client.WorkerCustodies.Count - 1; $index -ge 0; $index--) {
        $custody = $Client.WorkerCustodies[$index]
        for ($resource = $custody.Resources.Count - 1; $resource -ge 0; $resource--) {
            $entry = $custody.Resources[$resource]
            $value = $entry.Value
            try {
                if ($entry.Kind -ceq 'owner' -and !$value.Terminal -and
                    ![object]::ReferenceEquals($value, $Client.Owner)) {
                    Close-SyncExtendProtectedOwnerInput $value
                    $null = Complete-SyncExtendProtectedOwner $value
                } elseif ($entry.Kind -ceq 'helper' -and !$value.process_disposed) {
                    $null = Complete-SyncExtendClientHelper $value
                    Add-SyncExtendWorkerFailure $custody $value.FirstFailure
                    if (!$Client.LastWorkerFailure -and $custody.FirstFailure) {
                        $Client.LastWorkerFailure = $custody.FirstFailure
                    }
                } elseif ($entry.Kind -ceq 'invocation' -and !$value.Disposed) {
                    $value.Instance.Dispose()
                    $value.Disposed = $true
                }
            } catch { Add-SyncExtendWorkerFailure $custody $_ }
            if (!$Client.LastWorkerFailure -and $custody.FirstFailure) {
                $Client.LastWorkerFailure = $custody.FirstFailure
            }
            if (Test-SyncExtendWorkerResourceClosed $entry) {
                if ($entry.Kind -ceq 'owner' -and [object]::ReferenceEquals($Client.Owner, $value)) {
                    $Client.Owner = $null
                }
                $custody.Resources.RemoveAt($resource)
            }
        }
        # Only actual closure permits releasing resources. Keep the last public
        # receipt and original failure on the client, rather than all past output.
        if (!$custody.Resources.Count -and
            (!$Client.Worker -or ![object]::ReferenceEquals($Client.Worker.Custody, $custody))) {
            $custody.Helpers = $null
            $custody.Owner = $null
            # Error records remain available, but closed owners must not stay
            # rooted by the exception transfer keys after their verified close.
            foreach ($record in $custody.Failures) {
                $exception = $record.Exception
                while ($exception) {
                    foreach ($key in @('SyncExtendOriginalProtectedOwner',
                        'SyncExtendOriginalProtectedProcess', 'SyncExtendOriginalHelperState',
                        'SyncExtendHelperFailures')) { $exception.Data.Remove($key) }
                    $exception = $exception.InnerException
                }
            }
            $custody.Failures.Clear()
            $Client.WorkerCustodies.RemoveAt($index)
        }
    }
}

function New-SyncExtendProtectedRuntimeRows($Status) {
    if ($null -eq $Status) { return }
    Assert-SyncExtendViewObject $Status
    if ($Status.Contains('role') -and $Status.role -ceq 'storage') {
        Assert-SyncExtendProtectedFields $Status @('format_version','role','generation','resources_ready',
            'services_started','stored_bytes','completed_sessions','listener','listener_closed','application_budget')
        if ($Status.format_version -ne 1) { throw 'The original storage status version differs.' }
        foreach ($name in @('generation','stored_bytes','completed_sessions')) { $null=Get-SyncExtendViewInteger $Status[$name] }
        foreach ($name in @('resources_ready','services_started','listener_closed')) { Assert-SyncExtendViewFlag $Status[$name] }
        if ($null -ne $Status.listener) { Assert-SyncExtendViewText $Status.listener 256 }
        ,@('存储节点', $(if ($Status.resources_ready) { '本次原资源已核验' } else { '本次原资源未核验' }))
        ,@('存储服务', $(if ($Status.services_started) { '已启动' } else { '待启动' }))
        ,@('存储监听', $(if ($Status.listener_closed) { '已关闭' }
            elseif ($null -eq $Status.listener -and !$Status.services_started) { '待启动' }
            else { '尚未确认关闭' }))
        ,@('已存储内容字节', [string]$Status.stored_bytes)
        ,@('已完成连接会话', [string]$Status.completed_sessions)
        if ($null -ne $Status.listener) { ,@('实际监听地址', $Status.listener) }
        if ($null -ne $Status.application_budget) { New-SyncExtendProtectedApplicationBudgetRows $Status.application_budget }
        ,@('备份完成状态', '以服务端签名存储回执为准')
        return
    }
    if ($Status.Contains('metadata') -and $null -ne $Status.metadata) {
        New-SyncExtendProtectedMetadataRows $Status
        return
    }
    if ($Status.Contains('gateway') -and $null -ne $Status.gateway) {
        New-SyncExtendProtectedGatewayRows $Status
        return
    }
    if (!$Status.Contains('easytier')) { return }
    Assert-SyncExtendProtectedFields $Status @('easytier', 'runtime', 'gateway')
    $sidecar = $Status.easytier
    Assert-SyncExtendProtectedFields $sidecar @('same_original_installation_verified',
        'node_free_runtime', 'observation')
    Assert-SyncExtendViewFlag $sidecar.same_original_installation_verified
    Assert-SyncExtendViewFlag $sidecar.node_free_runtime
    if ($sidecar.same_original_installation_verified -cne $true -or
        $sidecar.node_free_runtime -cne $true -or
        $null -ne $Status.runtime -or $null -ne $Status.gateway) {
        throw 'The original recovered sidecar binding cannot be verified.'
    }
    ,@('EasyTier 安装核验', '同一本次已核验安装；原进程资源受管')
    if ($null -eq $sidecar.observation) {
        ,@('EasyTier 状态', '尚无当前进程的有效 RPC 样本；链路可达性未知')
        return
    }
    New-SyncExtendEasyTierView $sidecar.observation
}

function Assert-SyncExtendProtectedPollingLimits($Limits, [long]$Entries) {
    Assert-SyncExtendProtectedFields $Limits @('max_scan_entries', 'max_scan_bytes', 'max_file_bytes',
        'max_scan_chunks', 'max_file_chunks', 'native_history_commits_per_generation', 'ordinary_local_space_opened')
    foreach ($name in @('max_scan_entries', 'max_scan_bytes', 'max_file_bytes', 'max_scan_chunks',
            'max_file_chunks', 'native_history_commits_per_generation')) {
        if ((Get-SyncExtendViewInteger $Limits[$name]) -lt 1) { throw 'The actual polling limit must be positive.' }
    }
    Assert-SyncExtendViewFlag $Limits.ordinary_local_space_opened
    if ($Limits.ordinary_local_space_opened -or $Limits.max_scan_entries -gt 1000000 -or
        $Limits.max_scan_bytes -gt 67108864 -or $Limits.max_file_bytes -gt 8388608 -or
        $Limits.max_scan_chunks -gt 1000000 -or $Limits.max_file_chunks -ne 128 -or
        $Limits.native_history_commits_per_generation -ne 128 -or $Entries -gt $Limits.max_scan_entries) {
        throw 'The actual original polling bounds differ.'
    }
}

function New-SyncExtendProtectedGatewayRows($Status) {
    Assert-SyncExtendProtectedFields $Status @('runtime', 'gateway')
    Assert-SyncExtendProtectedFields $Status.runtime @('actual_fresh_native_nodes_verified',
        'actual_original_installed_files_verified', 'nodes')
    foreach ($name in @('actual_fresh_native_nodes_verified', 'actual_original_installed_files_verified')) {
        Assert-SyncExtendViewFlag $Status.runtime[$name]
        if (!$Status.runtime[$name]) { throw 'The original gateway runtime is unverified.' }
    }
    Assert-SyncExtendViewList $Status.runtime.nodes 64
    if (!$Status.runtime.nodes.Count) { throw 'The original gateway node is absent.' }
    $ids = [Collections.Generic.HashSet[long]]::new()
    $sessions = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $spaces = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($node in $Status.runtime.nodes) {
        Assert-SyncExtendProtectedFields $node @('node_id', 'fresh_session_id', 'status', 'polling_limits')
        $id = Get-SyncExtendViewInteger $node.node_id
        Assert-SyncExtendViewId $node.fresh_session_id 32
        $local = $node.status
        Assert-SyncExtendProtectedFields $local @('space_id', 'device_id', 'snapshot_id', 'entries',
            'operations', 'snapshots', 'network_enabled')
        Assert-SyncExtendViewId $local.space_id 32
        Assert-SyncExtendViewId $local.device_id 64
        Assert-SyncExtendViewId $local.snapshot_id 64
        foreach ($name in @('entries', 'operations', 'snapshots')) { $null = Get-SyncExtendViewInteger $local[$name] }
        Assert-SyncExtendViewFlag $local.network_enabled
        if ($id -lt 1 -or $id -gt [uint32]::MaxValue -or !$ids.Add($id) -or
            !$sessions.Add($node.fresh_session_id) -or !$spaces.Add($local.space_id) -or
            $local.network_enabled -or $local.snapshots -lt 1) {
            throw 'The original gateway node identity or state is inconsistent.'
        }
        if ($null -ne $node.polling_limits) {
            Assert-SyncExtendProtectedPollingLimits $node.polling_limits $local.entries
        }
    }
    $gateway = $Status.gateway
    Assert-SyncExtendProtectedFields $gateway @('listener', 'listener_id', 'scheme', 'authenticated',
        'requests', 'max_requests', 'exports', 'ordinary_local_space_opened', 'remote_backup_complete')
    Assert-SyncExtendViewId $gateway.listener_id 32
    Assert-SyncExtendViewText $gateway.listener 256
    $endpoint = [Net.IPEndPoint]::Parse($gateway.listener)
    foreach ($name in @('authenticated', 'ordinary_local_space_opened', 'remote_backup_complete')) {
        Assert-SyncExtendViewFlag $gateway[$name]
    }
    $requests = Get-SyncExtendViewInteger $gateway.requests
    $maximum = Get-SyncExtendViewInteger $gateway.max_requests
    if (![Net.IPAddress]::IsLoopback($endpoint.Address) -or $endpoint.Port -eq 0 -or
        $gateway.scheme -cnotin @('http', 'https') -or !$gateway.authenticated -or
        $gateway.ordinary_local_space_opened -or $gateway.remote_backup_complete -or
        $maximum -lt 1 -or $maximum -gt 1000000 -or $requests -gt $maximum) {
        throw 'The original bounded gateway listener cannot be verified.'
    }
    Assert-SyncExtendViewList $gateway.exports 64
    if (!$gateway.exports.Count) { throw 'The original gateway export is absent.' }
    $exports = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($export in $gateway.exports) {
        Assert-SyncExtendProtectedFields $export @('name', 'space_id', 'writable')
        Assert-SyncExtendViewText $export.name 64
        Assert-SyncExtendViewId $export.space_id 32
        Assert-SyncExtendViewFlag $export.writable
        if ($export.name -cnotmatch '\A[A-Za-z0-9_-]{1,64}\z' -or
            !$exports.Add($export.name) -or !$spaces.Contains($export.space_id)) {
            throw 'The original gateway export and node binding differ.'
        }
    }
    # Emit only after the complete original response has passed validation.
    ,@('WebDAV 服务', '同一本次安装的原生节点与认证监听已核验')
    ,@('实际监听地址', "$($gateway.scheme)://$($gateway.listener)")
    ,@('本次监听编号', $gateway.listener_id)
    ,@('已接收请求 / 本次上限', "$requests / $maximum")
    foreach ($export in $gateway.exports) {
        ,@("导出 $($export.name)", "$($export.space_id)；$(if ($export.writable) { '允许已授权账号写入' } else { '只读' })")
    }
    foreach ($node in $Status.runtime.nodes) {
        $local = $node.status
        ,@("节点 $($node.node_id) / 本次会话", $node.fresh_session_id)
        ,@("节点 $($node.node_id) / 空间", $local.space_id)
        ,@("节点 $($node.node_id) / 设备", $local.device_id)
        ,@("节点 $($node.node_id) / 当前快照", $local.snapshot_id)
        ,@("节点 $($node.node_id) / 条目、操作、快照", "$($local.entries) / $($local.operations) / $($local.snapshots)")
        ,@("节点 $($node.node_id) / 本地轮询", $(if ($null -eq $node.polling_limits) { '未配置' } else { '已配置本次原生扫描上限' }))
    }
    ,@('写入与备份状态', '请求数量不代表成功写入；本地提交以操作响应为准，远端备份以签名存储回执为准')
}

function New-SyncExtendProtectedMetadataRows($Status) {
    Assert-SyncExtendProtectedFields $Status @('runtime', 'gateway', 'metadata', 'application_budget')
    if ($null -ne $Status.gateway) { throw 'The metadata role cannot claim a WebDAV gateway.' }
    Assert-SyncExtendProtectedFields $Status.runtime @('actual_fresh_native_nodes_verified',
        'actual_original_installed_files_verified', 'nodes')
    foreach ($name in @('actual_fresh_native_nodes_verified', 'actual_original_installed_files_verified')) {
        Assert-SyncExtendViewFlag $Status.runtime[$name]
        if (!$Status.runtime[$name]) { throw 'The original metadata runtime is unverified.' }
    }
    Assert-SyncExtendViewList $Status.runtime.nodes 64
    if ($Status.runtime.nodes.Count -lt 1) { throw 'The original metadata node is absent.' }
    $metadata = $Status.metadata
    Assert-SyncExtendProtectedFields $metadata @('completed_cycles', 'network_retries', 'last_cycle',
        'listener', 'stopped', 'failed', 'first_error')
    foreach ($name in @('completed_cycles', 'network_retries')) { $null = Get-SyncExtendViewInteger $metadata[$name] }
    foreach ($name in @('stopped', 'failed')) { Assert-SyncExtendViewFlag $metadata[$name] }
    if ($null -ne $metadata.first_error) { Assert-SyncExtendViewText $metadata.first_error 65536 }
    if (!$metadata.failed -and $null -ne $metadata.first_error) { throw 'The metadata failure state is inconsistent.' }
    if ($null -ne $metadata.listener) { Assert-SyncExtendViewText $metadata.listener 256 }
    ,@('元数据传输', $(if ($metadata.failed) { '失败；本次代次不能继续启动' }
        elseif ($metadata.stopped) { '网络工作已结束，等待实际资源关闭' }
        else { '本次安装的已配对节点，正在运行' }))
    ,@('已完成传输轮次', [string]$metadata.completed_cycles)
    ,@('网络重试次数', [string]$metadata.network_retries)
    if ($null -ne $metadata.listener) { ,@('实际监听地址', $metadata.listener) }
    if ($null -eq $metadata.last_cycle) {
        if ($metadata.completed_cycles -ne 0) { throw 'A completed metadata cycle requires its report.' }
        ,@('接收状态', '尚无完成轮次的实际接收记录')
    } else {
        $cycle = $metadata.last_cycle
        Assert-SyncExtendProtectedFields $cycle @('local_device', 'peer_device', 'completed_rounds',
            'received_operations', 'duplicate_operations', 'pending_on_admission',
            'last_advertised_peer_tip', 'contiguous_received_sequence', 'worktree_materialized',
            'whole_space_converged', 'remote_backup_complete')
        foreach ($name in @('local_device', 'peer_device')) { Assert-SyncExtendViewId $cycle[$name] 64 }
        foreach ($name in @('completed_rounds', 'received_operations', 'duplicate_operations',
                'pending_on_admission', 'last_advertised_peer_tip', 'contiguous_received_sequence')) {
            $null = Get-SyncExtendViewInteger $cycle[$name]
        }
        if ($metadata.completed_cycles -lt 1 -or $cycle.completed_rounds -lt 1 -or
            $cycle.completed_rounds -gt 64 -or $cycle.local_device -ceq $cycle.peer_device) {
            throw 'The actual metadata cycle identity or count is inconsistent.'
        }
        foreach ($name in @('worktree_materialized', 'whole_space_converged', 'remote_backup_complete')) {
            Assert-SyncExtendViewFlag $cycle[$name]
            if ($cycle[$name]) { throw 'A metadata-only cycle cannot claim file or backup completion.' }
        }
        ,@('已配对设备', $cycle.peer_device)
        ,@('本轮接收 / 重复 / 待依赖', "$($cycle.received_operations) / $($cycle.duplicate_operations) / $($cycle.pending_on_admission)")
        ,@('连续接收序号 / 对端已声明序号', "$($cycle.contiguous_received_sequence) / $($cycle.last_advertised_peer_tip)")
    }
    ,@('本次传输范围', '签名操作元数据；文件内容、工作树同步与远端备份尚未由此轮次证明完成')
    if ($null -eq $Status.application_budget) {
        ,@('传输尝试预算', '本次部署未选定应用帧预算')
    } else {
        New-SyncExtendProtectedApplicationBudgetRows $Status.application_budget
    }
}

function New-SyncExtendProtectedApplicationBudgetRows($Budget) {
    Assert-SyncExtendProtectedFields $Budget @('budget_id', 'policy_fingerprint', 'owner',
        'approved_peer', 'data_root', 'control_root', 'meter_unit', 'route_scope',
        'period_start_ms', 'period_end_ms', 'reserved_frame_bytes', 'remaining_frame_bytes',
        'attempt_entries', 'remaining_attempt_entries', 'clock_high_water_ms', 'producers',
        'actual_wire_bytes', 'automatic_rollover', 'failed_reservations_refunded', 'logical_dedup_affects_attempts')
    Assert-SyncExtendViewId $Budget.budget_id 32
    foreach ($name in @('owner', 'approved_peer')) { Assert-SyncExtendViewId $Budget[$name] 64 }
    Assert-SyncExtendViewId $Budget.policy_fingerprint
    foreach ($name in @('data_root', 'control_root')) { Assert-SyncExtendViewText $Budget[$name] 32768 }
    foreach ($name in @('period_start_ms', 'period_end_ms', 'reserved_frame_bytes',
            'remaining_frame_bytes', 'attempt_entries', 'remaining_attempt_entries', 'clock_high_water_ms')) {
        $null = Get-SyncExtendViewInteger $Budget[$name]
    }
    foreach ($name in @('automatic_rollover', 'failed_reservations_refunded', 'logical_dedup_affects_attempts')) {
        Assert-SyncExtendViewFlag $Budget[$name]
        if ($Budget[$name]) { throw 'The selected application budget accounting semantics changed.' }
    }
    Assert-SyncExtendViewList $Budget.producers 64
    if ($null -ne $Budget.actual_wire_bytes -or $Budget.period_start_ms -ge $Budget.period_end_ms -or
        $Budget.meter_unit -cne 'reserved_sync_quic_application_frame_bytes' -or
        $Budget.route_scope -cne 'all_sync_quic_application_paths') {
        throw 'The selected application budget scope cannot be verified.'
    }
    ,@('传输尝试预算', '使用本次安装持续持有的签名预算；停止后重启继续计费')
    ,@('预算编号', $Budget.budget_id)
    ,@('已预留 / 剩余应用帧字节', "$($Budget.reserved_frame_bytes) / $($Budget.remaining_frame_bytes)")
    ,@('已记录 / 剩余尝试条数', "$($Budget.attempt_entries) / $($Budget.remaining_attempt_entries)")
    ,@('计量范围', '预留的应用帧字节；实际网络流量未知，失败预留不退回，周期不自动续期')
}

function Test-SyncExtendProtectedClientActive($Client) {
    if(Test-SyncExtendWorkerCustodyActive $Client){return $true}
    return [bool]($Client -and ($Client.Worker -or
        ($Client.Owner -and !$Client.Owner.Terminal)))
}

function Add-SyncExtendProtectedClientRow($Client, [string]$Name, [string]$Value) {
    $item = [Windows.Forms.ListViewItem]::new($Name)
    [void]$item.SubItems.Add($Value)
    [void]$Client.Rows.Items.Add($item)
}

function Update-SyncExtendProtectedClientControls($Client) {
    $active = Test-SyncExtendProtectedClientActive $Client
    $blocked = [bool]($Client.Closing -or $Client.Worker -or (& $Client.IsBlocked))
    foreach ($control in @($Client.Descriptor, $Client.Mapping, $Client.Output,
            $Client.DescriptorPicker, $Client.MappingPicker, $Client.OutputPicker,
            $Client.Inspect, $Client.Capture, $Client.Map, $Client.Install)) {
        $control.Enabled = !$active -and !$blocked
    }
    $owner = $Client.Owner
    $ready = [bool]($owner -and !$owner.Terminal -and !$owner.ProtocolFailure -and
        $owner.Startup -and !$owner.Pending -and !$owner.EndOfStream -and !$owner.Native.Original.HasExited)
    $Client.Run.Enabled = [bool]($ready -and !$blocked -and
        $owner.LastState.state -ceq 'installed')
    $Client.Status.Enabled = $ready -and !$blocked
    $Client.Stop.Enabled = [bool]($ready -and !$blocked -and
        $owner.LastState.state -in @('running', 'uncertain'))
    $Client.Close.Enabled = [bool]($owner -and !$owner.Terminal -and !$Client.Worker -and
        !$Client.Closing -and !$owner.Pending)
    & $Client.OnActivity $active
}

function Show-SyncExtendProtectedPublicResult($Client, [string]$Kind, $Value) {
    if ($Value -isnot [Collections.IDictionary]) {
        throw 'The deployment helper did not return a JSON object.'
    }
    $Client.Rows.Items.Clear()
    Add-SyncExtendProtectedClientRow $Client '操作' $Kind
    # Only public scalar summaries from the native response enter the page.
    # Raw descriptors, credentials, private keys and arbitrary nested JSON
    # never become a preview or exception message.
    foreach ($field in @('format_version', 'bundle_sha256', 'mapping_sha256',
            'artifact_count', 'node_count', 'section_count', 'bytes', 'total_bytes',
            'source_same_user', 'same_user_verified', 'native_files_verified',
            'native_node_restores_closed', 'services_started')) {
        if (!$Value.Contains($field)) { continue }
        $public = $Value[$field]
        if ($public -is [string] -and $public.Length -le 128 -or
            $public -is [bool] -or $public -is [long] -or $public -is [int] -or $public -is [bigint]) {
            Add-SyncExtendProtectedClientRow $Client $field ([string]$public)
        }
    }
    $Client.Notes.Text = switch ($Kind) {
        'inspect' { '已完成只读检查。请核对显式输入和原生检查结果，再进行捕获或映射。' }
        'capture' { '已完成显式捕获。输出文件由原生私有文件创建流程保护；请妥善保存。' }
        'map' { '已完成目标映射检查。安装仍需单独点击，安装后服务保持关闭。' }
        default { '已取得原生公开检查结果。' }
    }
}

function Start-SyncExtendProtectedClientWorker($Client, [string]$Kind) {
    if (Test-SyncExtendProtectedClientActive $Client) {
        throw 'Wait for the original deployment operation to close.'
    }
    if ($Client.Closing -or (& $Client.IsBlocked)) { throw 'Another client operation is still active.' }
    $descriptor = Resolve-SyncExtendPath $Client.Descriptor.Text -File
    $mapping = if ($Kind -in @('map', 'install')) {
        Resolve-SyncExtendPath $Client.Mapping.Text -File
    } else { $null }
    $output = if ($Kind -ceq 'capture') {
        $target = Resolve-SyncExtendPath $Client.Output.Text
        if (Test-Path -LiteralPath $target) { throw 'Choose a new capture output file.' }
        $target
    } else { $null }
    $worker = [Management.Automation.PowerShell]::Create()
    $custody = New-SyncExtendWorkerCustody
    try {
        $null = $worker.AddScript({
            param($Common, $ProtectedClient, $Image, $Descriptor, $Mapping, $Output, $Kind, $Custody)
            $ErrorActionPreference = 'Stop'
            . $Common
            . $ProtectedClient
            $script:syncExtendWorkerCustody=$Custody
            try {
            if ($Kind -ceq 'install') {
                try {
                    $owner = New-SyncExtendProtectedOwner -Image $Image -Descriptor $Descriptor -Mapping $Mapping
                    return [pscustomobject]@{ Owner = $owner; Failed = $false }
                } catch {
                    Add-SyncExtendWorkerFailure $Custody $_
                    # Carry the exact original back to the window even when
                    # its startup observation failed. A saved receipt cannot
                    # substitute for this live object.
                    return [pscustomobject]@{
                        Owner = $_.Exception.Data['SyncExtendOriginalProtectedOwner']
                        Failed = $true
                    }
                }
            }
            $arguments = @('protected-deployment', '--descriptor', $Descriptor, $Kind)
            if ($Kind -ceq 'capture') { $arguments += @('--output', $Output) }
            if ($Kind -ceq 'map') { $arguments += @('--mapping', $Mapping) }
            # Capture may include a bounded complete archive. Its original
            # process and stream tasks use the same common lifetime contract.
            Invoke-SyncExtendJson $Image $arguments -TimeoutMs 180000
            } catch {Add-SyncExtendWorkerFailure $Custody $_;throw}
            finally {$Custody.Helpers=$script:syncExtendUnclosedHelpers;$Custody.Completed=$true}
        }.ToString()).AddArgument((Join-Path $PSScriptRoot 'windows-common.ps1')).
            AddArgument((Join-Path $PSScriptRoot 'protected-deployment-client.ps1')).
            AddArgument($Client.Image).AddArgument($descriptor).AddArgument($mapping).
            AddArgument($output).AddArgument($Kind).AddArgument($custody)
        $handle = $worker.BeginInvoke()
        $Client.Worker = @{ Instance = $worker; Handle = $handle; Kind = $Kind; Custody = $custody }
        $Client.Notes.Text = '正在等待本次原生操作。窗口会保持响应，并在原进程和输出任务关闭后显示结果。'
        Update-SyncExtendProtectedClientControls $Client
    } catch {
        Add-SyncExtendWorkerFailure $custody $_
        if(!$Client.Worker -or ![object]::ReferenceEquals($Client.Worker.Instance,$worker)){$worker.Dispose()}
        throw
    }
}

function Send-SyncExtendProtectedClientCommand($Client, [string]$Command) {
    if (!$Client.Owner -or $Client.Worker -or $Client.Closing -or (& $Client.IsBlocked)) {
        throw 'The original deployment control process is unavailable for this request.'
    }
    if ($Command -ceq 'close' -and !$Client.Owner.Startup) {
        Close-SyncExtendProtectedOwnerInput $Client.Owner
        $Client.InputClosed = $true
    } else {
        Send-SyncExtendProtectedOwnerCommand -Owner $Client.Owner -Command $Command
    }
    $Client.Notes.Text = switch ($Command) {
        'run' { '正在等待本次部署实际取得运行资源并就绪。' }
        'stop' { '正在等待本次部署关闭实际运行资源。' }
        'close' { '正在等待本次控制进程关闭及原始输出任务完成。' }
        default { '正在读取同一个控制进程的实际状态。' }
    }
    Update-SyncExtendProtectedClientControls $Client
}

function Update-SyncExtendProtectedClient($Client) {
    Update-SyncExtendWorkerCustody $Client
    $current = $Client.Worker
    if ($current -and $current.Handle.IsCompleted) {
        $output = $null
        $result = $null
        $returnedOwner = $null
        $failed = $false
        $firstFailure = $null
        $endInvokeCompleted = $false
        $errorCount = 0
        $Client.LastWorkerFailure = $null
        $Client.LastWorkerState = $null
        try {
            $output = @($current.Instance.EndInvoke($current.Handle))
            $endInvokeCompleted = $true
            $errorCount = $current.Instance.Streams.Error.Count
            Save-SyncExtendWorkerCustody $Client $current $output $null
            foreach($record in $current.Instance.Streams.Error){Add-SyncExtendWorkerFailure $current.Custody $record}
            $firstFailure=$current.Custody.FirstFailure
            $returnedOwner=$current.Custody.Owner
            if ($output.Count -eq 1) {$result = $output[0]}
            if ($firstFailure -or $current.Instance.HadErrors -or $output.Count -ne 1) {
                if ($firstFailure) { throw $firstFailure }
                throw 'The original deployment helper did not return one result.'
            }
            if ($current.Kind -ceq 'install') {
                $Client.Owner = $result.Owner
                $Client.InputClosed = $false
                if ($result.Failed -or !$Client.Owner) { throw 'The original installation owner could not be observed.' }
                $Client.Rows.Items.Clear()
                Add-SyncExtendProtectedClientRow $Client '安装' '正在核验实际文件和原生节点关闭记录'
                $Client.Notes.Text = '正在安装完整部署。服务尚未启动；安装核验通过后可单独点击“启动部署”。'
            } else {
                Show-SyncExtendProtectedPublicResult $Client $current.Kind $result
            }
        } catch {
            $failed = $true
            $caught=$_
            $errorCount = $current.Instance.Streams.Error.Count
            if(!$current.Custody){$current.Custody=New-SyncExtendWorkerCustody}
            foreach($record in $current.Instance.Streams.Error){Add-SyncExtendWorkerFailure $current.Custody $record}
            Save-SyncExtendWorkerCustody $Client $current $output $caught
            $firstFailure=$current.Custody.FirstFailure
            $returnedOwner=$current.Custody.Owner
            $Client.LastWorkerFailure = $firstFailure
            $Client.Notes.Text = '本次部署操作被拒绝。请检查显式输入、源用户、目标空槽和原生预算；已创建的实际前缀由原生记录保留。'
        } finally {
            # Custody must be attached to the window on every path before the
            # runspace can release its last references to acquired resources.
            Save-SyncExtendWorkerCustody $Client $current $output $null
            $returnedOwner=$current.Custody.Owner
            try {$current.Instance.Dispose();$current.Disposed=$true}
            catch {
                $failed=$true;Add-SyncExtendWorkerFailure $current.Custody $_
                Add-SyncExtendWorkerResource $current.Custody 'invocation' $current
                $firstFailure=$current.Custody.FirstFailure;$Client.LastWorkerFailure=$firstFailure
            }
            finally {$Client.Worker = $null}
        }
        $Client.LastWorkerReceipt = @{
            kind = $current.Kind; original_async_invocation_EndInvoke = $true
            original_async_invocation_completed = $endInvokeCompleted
            original_invocation_handle_completed = $current.Handle.IsCompleted
            output_count = $(if ($null -ne $output) { $output.Count } else { 0 })
            error_count = $errorCount; accepted = !$failed
            original_process_started = $(if ($returnedOwner) { [bool]$returnedOwner.Native } else { $null })
            original_state_closed = $(if ($returnedOwner) { [bool]$returnedOwner.Terminal } else { $null })
            first_error = $(if ($firstFailure) { @{
                exception_type=$firstFailure.Exception.GetType().FullName;message=$firstFailure.Exception.Message
                fully_qualified_error_id=$firstFailure.FullyQualifiedErrorId
                script_stack_trace=$firstFailure.ScriptStackTrace
            } } else { $null })
        }
    }
    $owner = $Client.Owner
    if ($owner -and !$owner.Terminal) {
        if ($Client.Closing -and !$Client.InputClosed) {
            try { Close-SyncExtendProtectedOwnerInput $owner; $Client.InputClosed = $true }
            catch { $Client.Notes.Text = '原控制进程的输入关闭尚未确认；窗口将继续等待。' }
        }
        try {
            for ($frameIndex = 0; $frameIndex -lt 8; $frameIndex++) {
                $event = Read-SyncExtendProtectedOwnerEvent $owner
                if (!$event) { break }
                $value = $event.Value
                $Client.LastFrameReceipt = @{
                    bytes = $event.actual_original_stdout_frame_bytes
                    sha256 = $event.actual_original_stdout_frame_sha256
                }
                $Client.Rows.Items.Clear()
                Add-SyncExtendProtectedClientRow $Client '原控制进程' ([string]$owner.Identity.pid)
                Add-SyncExtendProtectedClientRow $Client '部署状态' ([string]$value.state)
                Add-SyncExtendProtectedClientRow $Client 'Bundle SHA-256' $value.bundle_sha256
                Add-SyncExtendProtectedClientRow $Client 'Mapping SHA-256' $value.mapping_sha256
                if ($value.event -ceq 'installed') {
                    Add-SyncExtendProtectedClientRow $Client '私有文件核验' '已完成'
                    Add-SyncExtendProtectedClientRow $Client '原生节点关闭核验' '已完成'
                    $Client.Notes.Text = '完整部署安装已核验，服务保持关闭。点击“启动部署”后，将由本次原控制进程取得新的运行资源。'
                } else {
                    Add-SyncExtendProtectedClientRow $Client '运行代次' ([string]$value.generation)
                    Add-SyncExtendProtectedClientRow $Client '资源就绪' ([string]$value.resources_ready)
                    Add-SyncExtendProtectedClientRow $Client '服务启动' ([string]$value.services_started)
                    foreach ($row in @(New-SyncExtendProtectedRuntimeRows $value.status)) {
                        Add-SyncExtendProtectedClientRow $Client $row[0] $row[1]
                    }
                    if ($value.event -ceq 'response' -and !$value.accepted) {
                        Add-SyncExtendProtectedClientRow $Client '拒绝类别' $value.error
                        $Client.Notes.Text = '原控制进程拒绝了本次请求。请根据公开拒绝类别处理后，在同一控制进程中重试或关闭。'
                    } else {
                        $Client.Notes.Text = switch ($value.state) {
                            'running' { '本次部署已实际就绪。停止后可在同一个控制进程中重新启动。' }
                            'installed' { '本次运行资源已关闭；保留已核验安装，可再次显式启动。' }
                            'closed' { '实际资源已关闭，正在等待原控制进程和原始输出任务退出。' }
                            default { '原生状态仍不确定；请读取实际状态或关闭本次控制进程。' }
                        }
                    }
                }
            }
            $exit = Complete-SyncExtendProtectedOwner $owner
            if ($exit) {
                $Client.ExitReceipt = $exit
                Add-SyncExtendProtectedClientRow $Client '原进程实际退出码' ([string]$exit.actual_original_exit_code)
                Add-SyncExtendProtectedClientRow $Client '原始输出 EOF / 错误任务' '已实际消费'
                $Client.Notes.Text = if ($owner.ProtocolFailure -or $exit.actual_original_exit_code -ne 0) {
                    '原控制进程已退出并消费输出。本次部署未取得完整成功核验；请检查原生记录和输入。'
                } else { '原控制进程已退出，原始输出任务已关闭。' }
            }
        } catch {
            if (!$Client.LastWorkerFailure) { $Client.LastWorkerFailure = $_ }
            $Client.Notes.Text = '原控制响应无法核验。已向同一个原进程关闭输入，正在等待其实际资源、退出和输出任务。'
        }
    }
    Update-SyncExtendWorkerCustody $Client
    Update-SyncExtendProtectedClientControls $Client
    if ($Client.Closing -and !(Test-SyncExtendProtectedClientActive $Client) -and
        !(& $Client.IsBlocked) -and !$Client.Form.IsDisposed) {
        $Client.Form.Close()
    }
}

function Request-SyncExtendProtectedClientClose($Client) {
    if (!(Test-SyncExtendProtectedClientActive $Client)) { return $false }
    $Client.Closing = $true
    $Client.Notes.Text = '正在关闭本次部署。完成原进程实际等待和原始输出任务后，窗口会关闭。'
    Update-SyncExtendProtectedClientControls $Client
    return $true
}

function Close-SyncExtendProtectedClient($Client) {
    if (!$Client) { return }
    if (Test-SyncExtendProtectedClientActive $Client) {
        $Client.Closing = $true
        while (Test-SyncExtendProtectedClientActive $Client) {
            Update-SyncExtendProtectedClient $Client
            [Windows.Forms.Application]::DoEvents()
            [Threading.Thread]::Sleep(10)
        }
    }
    $Client.Timer.Stop()
    $Client.Timer.Dispose()
}

function New-SyncExtendProtectedClient {
    param(
        [Parameter(Mandatory)]$Form,
        [Parameter(Mandatory)]$Tabs,
        [Parameter(Mandatory)][string]$Image,
        [scriptblock]$IsBlocked = { $false },
        [scriptblock]$OnActivity = { param($Active) }
    )
    Initialize-SyncExtendProtectedOwner
    $page = [Windows.Forms.TabPage]::new('受保护部署')
    $page.Name = 'ProtectedDeploymentPage'
    $layout = [Windows.Forms.TableLayoutPanel]::new()
    $layout.Dock = 'Fill'
    $layout.Padding = [Windows.Forms.Padding]::new(12)
    $layout.ColumnCount = 3
    $layout.RowCount = 6
    [void]$layout.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Absolute', 125))
    [void]$layout.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', 100))
    [void]$layout.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Absolute', 86))
    foreach ($height in @(38, 38, 38, 76, 110)) {
        [void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', $height))
    }
    [void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
    $page.Controls.Add($layout)
    $Tabs.TabPages.Add($page)
    $client = @{
        Form = $Form; Page = $page; Image = (Resolve-SyncExtendPath $Image -File)
        Owner = $null; Worker = $null; Closing = $false; InputClosed = $false
        IsBlocked = $IsBlocked; OnActivity = $OnActivity
        ExitReceipt = $null; LastFrameReceipt = $null; LastWorkerReceipt = $null
    }
    $row = 0
    foreach ($input in @(
        @{name='Descriptor';caption='描述文件';save=$false}
        @{name='Mapping';caption='目标映射文件';save=$false}
        @{name='Output';caption='捕获输出文件';save=$true})) {
        $label = [Windows.Forms.Label]::new()
        $label.Text = $input.caption
        $label.Dock = 'Fill'
        $label.TextAlign = 'MiddleLeft'
        $text = [Windows.Forms.TextBox]::new()
        $text.Name = 'Protected' + $input.name
        $text.Dock = 'Fill'
        $text.Margin = [Windows.Forms.Padding]::new(3, 7, 3, 3)
        $pickerButton = [Windows.Forms.Button]::new()
        $pickerButton.Text = '选择…'
        $pickerButton.Dock = 'Fill'
        $pickerButton.Name = 'Protected' + $input.name + 'Picker'
        $taskText = $text
        $taskSave = $input.save
        $taskForm = $Form
        $pickerButton.Add_Click({
            $picker = if ($taskSave) { [Windows.Forms.SaveFileDialog]::new() } else {
                [Windows.Forms.OpenFileDialog]::new()
            }
            try {
                $picker.Filter = if ($taskSave) { 'Private bundle|*.bundle|All files|*.*' } else {
                    'JSON descriptor / mapping|*.json|All files|*.*'
                }
                if ($taskSave) { $picker.OverwritePrompt = $true }
                if ($picker.ShowDialog($taskForm) -eq 'OK') { $taskText.Text = $picker.FileName }
            } finally { $picker.Dispose() }
        }.GetNewClosure())
        $layout.Controls.Add($label, 0, $row)
        $layout.Controls.Add($text, 1, $row)
        $layout.Controls.Add($pickerButton, 2, $row)
        $client[$input.name] = $text
        $client[$input.name + 'Picker'] = $pickerButton
        $row++
    }
    $actions = [Windows.Forms.FlowLayoutPanel]::new()
    $actions.Dock = 'Fill'
    $layout.Controls.Add($actions, 0, 3)
    $layout.SetColumnSpan($actions, 3)
    foreach ($action in @(
        @{name='Inspect';caption='只读检查';kind='inspect';owner=$false}
        @{name='Capture';caption='显式捕获';kind='capture';owner=$false}
        @{name='Map';caption='检查目标映射';kind='map';owner=$false}
        @{name='Install';caption='安装并保持关闭';kind='install';owner=$false}
        @{name='Run';caption='启动部署';kind='run';owner=$true}
        @{name='Status';caption='读取部署状态';kind='status';owner=$true}
        @{name='Stop';caption='停止部署';kind='stop';owner=$true}
        @{name='Close';caption='关闭部署';kind='close';owner=$true})) {
        $button = [Windows.Forms.Button]::new()
        $button.Name = 'Protected' + $action.name + 'Button'
        $button.Text = $action.caption
        $button.AutoSize = $true
        $button.Height = 31
        $taskClient = $client
        $taskKind = $action.kind
        $taskOwnerCommand = $action.owner
        $button.Add_Click({
            try {
                if ($taskOwnerCommand) { Send-SyncExtendProtectedClientCommand $taskClient $taskKind }
                else { Start-SyncExtendProtectedClientWorker $taskClient $taskKind }
            } catch {
                $taskClient.Notes.Text = '操作未开始或被原控制进程拒绝。请检查选中的绝对路径及当前实际状态。'
                Update-SyncExtendProtectedClientControls $taskClient
            }
        }.GetNewClosure())
        $actions.Controls.Add($button)
        $client[$action.name] = $button
    }
    $notes = [Windows.Forms.Label]::new()
    $notes.Name = 'ProtectedDeploymentNotes'
    $notes.Dock = 'Fill'
    $notes.Text = '选择显式描述文件和目标映射。安装将核验完整引用图与私有文件，完成后服务保持关闭。启动、停止和再次启动均由同一个本次控制进程执行。'
    $layout.Controls.Add($notes, 0, 4)
    $layout.SetColumnSpan($notes, 3)
    $rows = [Windows.Forms.ListView]::new()
    $rows.Name = 'ProtectedDeploymentRows'
    $rows.Dock = 'Fill'
    $rows.View = 'Details'
    $rows.FullRowSelect = $true
    $rows.GridLines = $true
    [void]$rows.Columns.Add('项目', 240)
    [void]$rows.Columns.Add('原生公开状态', 680)
    $layout.Controls.Add($rows, 0, 5)
    $layout.SetColumnSpan($rows, 3)
    $client.Notes = $notes
    $client.Rows = $rows
    $timer = [Windows.Forms.Timer]::new()
    $timer.Interval = 100
    $taskClient = $client
    $timer.Add_Tick({ Update-SyncExtendProtectedClient $taskClient }.GetNewClosure())
    $client.Timer = $timer
    Update-SyncExtendProtectedClientControls $client
    $timer.Start()
    return $client
}

function Show-SyncExtendProtectedDeploymentClient([string]$Image) {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [Windows.Forms.Application]::EnableVisualStyles()
    $form = [Windows.Forms.Form]::new()
    $form.Text = 'SyncExtend / 受保护部署'
    $form.StartPosition = 'CenterScreen'
    $form.MinimumSize = [Drawing.Size]::new(900, 700)
    $form.Size = [Drawing.Size]::new(1120, 800)
    $form.Font = [Drawing.Font]::new('Segoe UI', 10)
    $tabs = [Windows.Forms.TabControl]::new()
    $tabs.Dock = 'Fill'
    $form.Controls.Add($tabs)
    $client = New-SyncExtendProtectedClient -Form $form -Tabs $tabs -Image $Image
    $taskClient = $client
    $form.Add_FormClosing({
        param($Sender, $Event)
        if (Request-SyncExtendProtectedClientClose $taskClient) { $Event.Cancel = $true }
    }.GetNewClosure())
    try { [void]$form.ShowDialog() }
    finally {
        Close-SyncExtendProtectedClient $client
        $form.Dispose()
    }
}
