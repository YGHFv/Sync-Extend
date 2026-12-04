"use strict";

const commands = Object.freeze({
  status: "/system/bin/sh /data/adb/modules/sync_extend/action.sh status",
  stop: "/system/bin/sh /data/adb/modules/sync_extend/action.sh stop",
  stopped: "/system/bin/sh /data/adb/modules/sync_extend/action.sh wait-stopped",
  gateway: "/system/bin/sh /data/adb/modules/sync_extend/webroot/gateway.sh",
  "preview-context": "/system/bin/sh /data/adb/modules/sync_extend/webroot/gateway.sh preview-context",
  "toggle-context": "/system/bin/sh /data/adb/modules/sync_extend/webroot/gateway.sh toggle-context",
  "start-webdav": "/system/bin/sh /data/adb/modules/sync_extend/action.sh start-webdav",
});

const fields = {};
[
  "service-state", "service-detail", "gateway-state", "gateway-detail", "exports", "refresh",
  "verify-stop", "ask-stop", "stop-confirmation", "stop", "cancel-stop", "probe-result",
  "workspace-state", "workspace-detail", "workspace-summary",
  "workspace-files-detail", "workspace-files", "workspace-rows",
  "storage-state", "storage-detail", "storage-summary", "network-state", "network-detail", "network-summary",
  "native-audit-state", "native-audit-detail", "native-audit-summary",
  "easytier-state", "easytier-detail", "easytier-summary",
  "recovery-state", "recovery-detail", "recovery-summary", "recovery-guide",
  "restore-space", "restore-snapshot", "restore-selection", "restore-paths", "restore-prefix", "restore-extra-policy",
  "restore-occupied-policy", "restore-preview", "restore-detail", "restore-summary", "restore-results", "restore-rows",
  "operation-state", "operation-detail",
  "toggle-context", "toggle-gateway", "start-webdav", "toggle-detail",
  "export-edit-select", "export-edit-context", "export-edit-current", "export-edit-path", "export-edit-writable",
  "export-edit-accounts", "export-edit-save", "export-edit-detail",
].forEach((id) => { fields[id] = document.getElementById(id); });

const canUseBridge = Boolean(window.ksu && typeof window.ksu.exec === "function");
let nextRequest = 0;
let busy = false;
let taskBusy = false;
let pendingBridge = null;
const completedCallbacks = [];
const ignoreCompletedCallback = () => {};
const operationNames = Object.freeze({
  status: "读取服务状态", stop: "请求停止服务", stopped: "确认服务已停止",
  gateway: "读取网关配置", probe: "测试本机导出",
  "preview-context": "读取历史范围", preview: "生成只读恢复预览",
  "export-context": "读取既有导出目录与权限", export: "保存已停止部署的导出配置",
  "toggle-context": "读取网关开关", toggle: "修改已停止部署的网关开关", "start-webdav": "请求启动已有部署",
});
let activeOwner = false;
let ownerReady = false;
let probeButtons = [];
let exportResults = new Map();
let gatewayConfigured = false;
let gatewayDisabled = false;
let currentOwnerPid = null;
let liveGateway = null;
let restoreContext = null;
let toggleContext = null;
let stoppedVerified = false;
let exportEditContext = null;
let exportAccountControls = [];
const validExportName = (name) => typeof name === "string" && name.length >= 1 &&
  name.length <= 64 && !/[^A-Za-z0-9_-]/.test(name);

function utf8ByteLength(value) {
  if (typeof value !== "string") throw new Error("Expected UTF-8 text");
  let bytes = 0;
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const low = value.charCodeAt(index + 1);
      if (!(low >= 0xdc00 && low <= 0xdfff)) throw new Error("Unpaired high surrogate");
      index += 1;
      bytes += 4;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      throw new Error("Unpaired low surrogate");
    } else if (unit <= 0x7f) bytes += 1;
    else if (unit <= 0x7ff) bytes += 2;
    else bytes += 3;
  }
  return bytes;
}

function assertValidUtf8Strings(value, depth = 0) {
  if (depth > 64) throw new Error("UTF-8 validation depth exceeded");
  if (typeof value === "string") { utf8ByteLength(value); return; }
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) assertValidUtf8Strings(item, depth + 1);
    return;
  }
  for (const key of Object.keys(value)) {
    utf8ByteLength(key);
    assertValidUtf8Strings(value[key], depth + 1);
  }
}

function jsonUtf8ByteLength(value) {
  // JSON.stringify escapes lone surrogates, so validate the parsed strings
  // before measuring the canonical display payload.
  assertValidUtf8Strings(value);
  return utf8ByteLength(JSON.stringify(value));
}

function readJson(operation, selectedExport) {
  return new Promise((resolve, reject) => {
    if (pendingBridge) {
      reject(new Error("The original module operation has not completed"));
      return;
    }
    let command;
    if (operation === "preview-context" && selectedExport !== undefined) {
      if (restoreId(selectedExport, 32)) command = `${commands["preview-context"]} '${selectedExport}'`;
    } else if (Object.prototype.hasOwnProperty.call(commands, operation)) {
      command = commands[operation];
    } else if (operation === "probe" && validExportName(selectedExport)) {
      // The only dynamic command segment is a validated literal export name.
      command = `/system/bin/sh /data/adb/modules/sync_extend/action.sh probe-webdav '${selectedExport}'`;
    } else if (operation === "preview" && typeof selectedExport === "string" &&
        selectedExport.length <= 131072 && selectedExport.length % 2 === 0 && /^[0-9a-f]+$/.test(selectedExport)) {
      command = `/system/bin/sh /data/adb/modules/sync_extend/webroot/gateway.sh preview '${selectedExport}'`;
    } else if (operation === "export-context" && validExportName(selectedExport)) {
      command = `/system/bin/sh /data/adb/modules/sync_extend/webroot/gateway.sh export-context '${selectedExport}'`;
    } else if (operation === "export" && typeof selectedExport === "string" &&
        selectedExport.length <= 65536 && selectedExport.length % 2 === 0 && /^[0-9a-f]+$/.test(selectedExport)) {
      command = `/system/bin/sh /data/adb/modules/sync_extend/webroot/gateway.sh export '${selectedExport}'`;
    } else if (operation === "toggle" && typeof selectedExport === "string" &&
        selectedExport.length <= 4096 && selectedExport.length % 2 === 0 && /^[0-9a-f]+$/.test(selectedExport)) {
      command = `/system/bin/sh /data/adb/modules/sync_extend/webroot/gateway.sh toggle '${selectedExport}'`;
    }
    if (!canUseBridge || !command) {
      reject(new Error("KernelSU bridge unavailable"));
      return;
    }
    const callback = `syncExtendResult_${Date.now()}_${nextRequest++}`;
    const request = { callback, operation, completed: false, timedOut: false };
    pendingBridge = request;
    setStatus("operation", "执行中", `${operationNames[operation]}。等待本次原始模块调用返回。`);
    updateBusy();
    function finish() {
      clearTimeout(timeout);
      request.completed = true;
      if (pendingBridge === request) pendingBridge = null;
      // A bounded set of empty callbacks absorbs duplicate native delivery
      // without retaining responses, requests or completed Promise closures.
      window[callback] = ignoreCompletedCallback;
      completedCallbacks.push(callback);
      if (completedCallbacks.length > 8) delete window[completedCallbacks.shift()];
      updateBusy();
    }
    function clearUncertainObservation() {
      stoppedVerified = false;
      toggleContext = null;
      clearExportEditor();
      fields["toggle-detail"].textContent = "原调用状态未知。请等待回调后重新确认停止并读取网关开关；不要直接重试修改。";
      activeOwner = false;
      ownerReady = false;
      currentOwnerPid = null;
      hideConfirmation();
      clearRuntime("模块调用尚未返回；旧运行摘要与恢复选择已清除。");
      clearExportTests("原调用尚未完成");
      showGatewayAvailability();
    }
    const timeout = setTimeout(() => {
      if (request.completed || pendingBridge !== request) return;
      request.timedOut = true;
      clearUncertainObservation();
      setStatus("operation", "等待原调用", `${operationNames[operation]}已超出界面等待时间。原调用仍未确认结束；操作保持锁定。` , "warn");
      updateBusy();
      reject(new Error("Module operation timed out"));
    }, 8000);
    window[callback] = (code, output) => {
      if (request.completed || pendingBridge !== request) return;
      finish();
      if (request.timedOut) {
        setStatus("operation", "原调用已返回", "已收到超时调用的结束回调。旧结果未用于更新服务或恢复状态，请刷新后继续。", "warn");
        return;
      }
      const responseLimit = operation === "preview" || operation === "preview-context" ? 262144 :
        (["gateway", "export-context", "export"].includes(operation) ? 65536 : 16384);
      if (code !== 0 || typeof output !== "string") {
        setStatus("operation", "调用未通过", "模块返回错误；服务与原生资源状态仍需按对应结果核对。", "warn");
        reject(new Error("Module operation refused"));
        return;
      }
      let outputBytes;
      try { outputBytes = utf8ByteLength(output); }
      catch (error) {
        setStatus("operation", "调用未通过", "模块返回的文本编码无法核验。", "warn");
        reject(new Error("Module operation refused"));
        return;
      }
      if (output.length > responseLimit || outputBytes > responseLimit) {
        setStatus("operation", "调用未通过", "模块返回超过本次显示预算；结果未采用。", "warn");
        reject(new Error("Module operation refused"));
        return;
      }
      try {
        const value = JSON.parse(output);
        assertValidUtf8Strings(value);
        // The CLI pretty-prints native control JSON. Its display whitespace
        // does not enlarge the existing 4096-byte native protocol allowance.
        if (!["gateway", "preview-context", "preview", "export-context", "export"].includes(operation) &&
            jsonUtf8ByteLength(value) > 4096) {
          throw new Error("Native control response exceeds its bound");
        }
        if ((operation === "preview" || (operation === "preview-context" && Array.isArray(value.spaces))) &&
            (!output.endsWith("\n") ||
            value.output_bytes_including_lf !== outputBytes)) {
          throw new Error("Preview wire response differs");
        }
        setStatus("operation", "回调已完成", "已收到本次模块调用回调；实际服务状态以对应鉴权与资源核验为准。");
        resolve(value);
      } catch (error) {
        setStatus("operation", "调用未通过", "模块返回格式或协议预算无法核验；结果未采用。", "warn");
        reject(error);
      }
    };
    try {
      window.ksu.exec(command, "{}", callback);
    } catch (error) {
      if (!request.completed) {
        // A bridge exception does not prove that native execution never began.
        // Keep this exact callback until the original delivery arrives.
        request.timedOut = true;
        clearUncertainObservation();
        setStatus("operation", "调用状态未知", "模块桥接抛出错误，尚无法确认原调用是否启动或结束。等待同一回调返回后刷新。", "warn");
        reject(error);
      }
    }
  });
}

function setStatus(category, label, detail, tone = "neutral") {
  const state = fields[`${category}-state`];
  state.textContent = label;
  state.dataset.tone = tone;
  fields[`${category}-detail`].textContent = detail;
}

function setBusy(value) {
  taskBusy = value;
  updateBusy();
}

function updateBusy() {
  busy = taskBusy || pendingBridge !== null;
  fields.refresh.disabled = busy || !canUseBridge;
  fields["verify-stop"].disabled = busy || !canUseBridge;
  fields["ask-stop"].disabled = busy || !activeOwner || !canUseBridge;
  fields.stop.disabled = busy || !activeOwner || !canUseBridge;
  fields["toggle-context"].disabled = busy || !canUseBridge;
  fields["toggle-gateway"].disabled = busy || !canUseBridge || !stoppedVerified || !toggleContext;
  fields["start-webdav"].disabled = busy || !canUseBridge || !stoppedVerified || !toggleContext;
  fields["export-edit-select"].disabled = busy || !canUseBridge || !stoppedVerified;
  fields["export-edit-context"].disabled = busy || !canUseBridge || !stoppedVerified || !validExportName(fields["export-edit-select"].value);
  const editDisabled = busy || !canUseBridge || !stoppedVerified || !exportEditContext;
  for (const key of ["export-edit-path", "export-edit-writable", "export-edit-save"]) fields[key].disabled = editDisabled;
  for (const {access, writable} of exportAccountControls) {
    access.disabled = editDisabled;
    writable.disabled = editDisabled || !access.checked;
  }
  for (const button of probeButtons) button.disabled = busy || !ownerReady || !canUseBridge;
  for (const name of ["snapshot", "selection", "prefix", "extra-policy", "occupied-policy", "preview"]) {
    fields[`restore-${name}`].disabled = busy || !ownerReady || !canUseBridge || !restoreContext?.available;
  }
  fields["restore-paths"].disabled = busy || !ownerReady || !canUseBridge ||
    !restoreContext?.available || fields["restore-selection"].value === "full";
  fields["restore-space"].disabled = busy || !ownerReady || !canUseBridge || !restoreContext?.spaces?.length;
}

function hideConfirmation() {
  fields["stop-confirmation"].hidden = true;
}

function clearRuntime(detail = "当前没有可验证的运行摘要。") {
  liveGateway = null;
  fields["workspace-rows"].textContent = "";
  fields["workspace-files"].hidden = true;
  fields["workspace-files-detail"].textContent = "文件修改时间、只读属性和元数据能力未知。";
  for (const category of ["workspace", "storage", "network", "easytier", "recovery", "native-audit"]) {
    fields[`${category}-summary`].textContent = "";
    fields[`${category}-summary`].hidden = true;
    setStatus(category, "暂无观察", detail);
  }
  setStatus("native-audit", "未知",
    "没有当前 owner 的显式 schema69 镜像审计；旧结果已清除，未知不等于失败或通过。");
  fields["network-detail"].textContent = "当前没有已鉴权的连接样本；实际路径、外层 wire 和中继费用保持未知。";
  fields["easytier-detail"].textContent = "当前没有本机受管子进程与 RPC 属主绑定的样本。";
  fields["recovery-guide"].textContent = "没有可验证的当前历史来源。恢复须独立核对，不能使用旧观测执行。";
  clearRestorePreview(detail, true);
}

function clearRestorePreview(detail, clearContext = false) {
  fields["restore-detail"].textContent = detail;
  fields["restore-summary"].textContent = "";
  fields["restore-summary"].hidden = true;
  fields["restore-rows"].textContent = "";
  fields["restore-results"].hidden = true;
  if (clearContext) {
    restoreContext = null;
    fields["restore-snapshot"].textContent = "";
    fields["restore-space"].textContent = "";
  }
}

const restoreId = (value, length) => typeof value === "string" &&
  value.length === length && /^[0-9a-f]+$/.test(value);
const restoreInteger = (value) => Number.isSafeInteger(value) && value >= 0;
const inertRestoreFlags = (value) => ["restoration_performed", "native_authority", "cleanup_authority",
  "pending_resume_authority", "execution_available_from_preview"].every((key) => value[key] === false);

function showRestoreContext(value) {
  if (!value || value.preview_context_format_version !== 2 || typeof value.available !== "boolean" ||
      !inertRestoreFlags(value)) throw new Error("Invalid preview context");
  clearRestorePreview(value.available ? "选择范围和目标前缀后生成只读预览。" :
    "当前部署未提供已就绪的管理历史；需使用已有 dashboard 权限和同一 owner。", true);
  if (!value.available && !Array.isArray(value.spaces)) return;
  if (!restoreId(value.owner_generation, 32) || (value.space_id !== null && !restoreId(value.space_id, 32)) ||
      (value.available && (!restoreId(value.space_id, 32) || !restoreId(value.current_snapshot_id, 64))) ||
      (value.current_snapshot_id !== null && !restoreId(value.current_snapshot_id, 64)) ||
      !Array.isArray(value.snapshots) || (value.available && value.snapshots.length < 1) || value.snapshots.length > 128 ||
      !Array.isArray(value.spaces) || value.spaces.length > 64 || value.spaces.some((space) => !restoreId(space, 32)) ||
      typeof value.spaces_truncated !== "boolean" || value.spaces_limit !== 64 || value.snapshots_limit !== 128 ||
      value.cache_max_age_ms !== 10000 || (value.available && (!restoreInteger(value.cache_age_ms) || value.cache_age_ms > 10000)) ||
      typeof value.snapshots_truncated !== "boolean" || !value.limits || !value.limits.source ||
      !Object.values(value.limits.source).every(restoreInteger) ||
      !Object.entries(value.limits).filter(([key]) => key !== "source").every(([, number]) => restoreInteger(number)) ||
      value.limits.max_output_entries > 128 || value.limits.max_output_cas_references > 128 ||
      value.limits.max_output_bytes > 262144) throw new Error("Invalid bounded preview context");
  for (const space of value.spaces) {
    const option = document.createElement("option");
    option.value = space; option.textContent = space; fields["restore-space"].appendChild(option);
  }
  fields["restore-space"].value = value.space_id;
  for (const snapshot of value.snapshots) {
    if (!restoreId(snapshot.snapshot_id, 64) || !["metadata_only", "content_closed", "materialized"].includes(snapshot.state) ||
        typeof snapshot.locked !== "boolean" || typeof snapshot.content_retained !== "boolean" ||
        typeof snapshot.current !== "boolean") throw new Error("Invalid historical preview source");
    const option = document.createElement("option");
    option.value = snapshot.snapshot_id;
    option.textContent = `${snapshot.snapshot_id.slice(0, 16)}… · ${snapshot.state}` +
      (snapshot.current ? " · 当前" : "") + (snapshot.locked ? " · 锁定" : "") +
      (snapshot.content_retained ? "" : " · 已裁剪");
    option.title = snapshot.snapshot_id;
    fields["restore-snapshot"].appendChild(option);
  }
  restoreContext = value;
  if (value.snapshots_truncated) fields["restore-detail"].textContent += " 历史列表已按显示预算截断。";
  if (value.spaces_truncated) fields["restore-detail"].textContent += " 空间列表已按注册上限截断。";
}

function validRestorePath(path) {
  if (typeof path !== "string" || !path.length) return false;
  let bytes;
  try { bytes = utf8ByteLength(path); } catch (error) { return false; }
  if (bytes > 4096 || /[\u0000-\u001f<>:"\\|?*]/.test(path)) return false;
  return path.split("/").every((part) => part && part !== "." && part !== ".." && !/[. ]$/.test(part));
}

function restoreRequest(context) {
  const mode = fields["restore-selection"].value;
  const snapshot = fields["restore-snapshot"].value;
  if (!["full", "file", "directory", "paths"].includes(mode) || !restoreId(snapshot, 64)) {
    throw new Error("Explicit historical selection required");
  }
  const selection = { type: mode };
  if (mode !== "full") {
    const paths = fields["restore-paths"].value.split(/\r?\n/).filter((path) => path.length);
    if (!paths.length || paths.length > 64 || paths.some((path) => !validRestorePath(path)) ||
        new Set(paths).size !== paths.length || paths.reduce((total, path) =>
          total + utf8ByteLength(path), 0) > 16384 ||
        (mode !== "paths" && paths.length !== 1)) throw new Error("Invalid portable source paths");
    if (mode === "paths") selection.paths = paths; else selection.path = paths[0];
  }
  const prefix = fields["restore-prefix"].value || null;
  if (prefix !== null && !validRestorePath(prefix)) throw new Error("Invalid portable destination prefix");
  const extra = fields["restore-extra-policy"].value;
  const occupied = fields["restore-occupied-policy"].value;
  if (!["preserve", "replace_selected_scope"].includes(extra) ||
      !["report_conflicts", "replace_files"].includes(occupied)) throw new Error("Invalid explicit restore policy");
  return {
    owner_generation: context.owner_generation,
    request: { format_version: 2, space_id: context.space_id, snapshot, expected_baseline: context.current_snapshot_id,
      selection, destination_prefix: prefix, current_extra_policy: extra, occupied_target_policy: occupied,
      limits: context.limits },
  };
}

function sameRestoreSelection(actual, expected) {
  if (!actual || actual.type !== expected.type || actual.path !== expected.path) return false;
  if (expected.type === "paths") return Array.isArray(actual.paths) &&
    actual.paths.length === expected.paths.length && actual.paths.every((path, index) => path === expected.paths[index]);
  return actual.paths === undefined;
}

function restoreBytes(value) {
  if (value === null) return "未知";
  if (!restoreInteger(value)) throw new Error("Invalid logical estimate");
  return `${value.toLocaleString()} B`;
}

function showRestorePreview(value, request) {
  if (!value || value.preview_format_version !== 2 || !inertRestoreFlags(value) ||
      ["preparation_performed", "content_hashes_verified", "worktree_scanned", "native_conflicts_checked"]
        .some((key) => value[key] !== false) ||
      value.owner_generation !== request.owner_generation || value.space_id !== request.request.space_id ||
      value.target?.snapshot_id !== request.request.snapshot || !sameRestoreSelection(value.selection, request.request.selection) ||
      value.destination_prefix !== request.request.destination_prefix ||
      value.current_extra_policy !== request.request.current_extra_policy ||
      value.occupied_target_policy !== request.request.occupied_target_policy ||
      value.source_interpretation !== "live_owner_deferred_transaction" || value.source_image_bytes !== null ||
      value.source_image_digest !== null || value.memory_header_projected !== null ||
      !Array.isArray(value.entries) || value.entries.length > 128 ||
      !Array.isArray(value.cas_references) || value.cas_references.length > 128 ||
      typeof value.entries_truncated !== "boolean" || typeof value.cas_references_truncated !== "boolean" ||
      !restoreInteger(value.output_bytes_including_lf) || !restoreInteger(value.output_byte_limit) ||
      value.output_bytes_including_lf > value.output_byte_limit || value.output_byte_limit > 262144 ||
      !value.counts || !Object.values(value.counts).every(restoreInteger) ||
      !value.resources || ["physical_allocation_checked", "free_space_checked", "capacity_reserved"]
        .some((key) => value.resources[key] !== false)) throw new Error("Preview owner or scope differs");
  const operations = {
    preserve_current: "保留当前项", new_create_file: "描述新建文件", new_create_directory: "描述新建目录",
    new_replace_file: "描述新的覆盖操作", new_delete_file: "描述新的删除操作", new_remove_directory: "描述新的目录移除",
    report_conflict: "报告冲突", unknown: "未知",
  };
  const differences = {
    unchanged: "元数据相同", target_only: "仅历史存在", file_contents_differ: "文件描述不同", current_only: "仅当前存在",
    type_conflict: "类型冲突", case_conflict: "大小写冲突", ancestor_file_conflict: "祖先路径是文件", baseline_unchecked: "基线未验证",
  };
  const rows = [];
  for (const entry of value.entries) {
    if (!validRestorePath(entry.destination_path) || (entry.source_path !== null && !validRestorePath(entry.source_path)) ||
        (entry.conflict_path !== null && !validRestorePath(entry.conflict_path)) || entry.native_state !== "unchecked" ||
        !Object.prototype.hasOwnProperty.call(operations, entry.proposed_operation) ||
        !Object.prototype.hasOwnProperty.call(differences, entry.difference)) throw new Error("Invalid inert preview row");
    rows.push([entry.source_path || "当前额外项", entry.destination_path, differences[entry.difference],
      operations[entry.proposed_operation], `${restoreBytes(entry.historical_bytes)} / ${restoreBytes(entry.current_bytes)}`,
      entry.conflict_path || "—"]);
  }
  clearRestorePreview("只读描述，尚未恢复。CAS 内容、原生路径、可用空间和实际物理分配均未验证。");
  const summary = [
    ["选中历史 / 比较路径", `${value.counts.selected_target_entries} / ${value.counts.compared_paths}`],
    ["保留当前 / 报告冲突", `${value.counts.preserved_current_paths} / ${value.counts.reported_conflicts}`],
    ["目标逻辑内容", restoreBytes(value.resources.target_logical_bytes)],
    ["逻辑暂存估计", restoreBytes(value.resources.staging_bytes_estimate)],
    ["原内容逻辑估计", restoreBytes(value.resources.baseline_original_bytes_estimate)],
    ["内容可用性", value.content_availability === "pruned" ? "历史已裁剪，内容不可由本预览确认恢复" : "未验证"],
    ["结果范围", value.entries_truncated || value.cas_references_truncated ? "表或块引用已截断，完整数量保留" : "在显示预算内完整"],
  ];
  for (const [label, detail] of summary) {
    const term = document.createElement("dt");
    const description = document.createElement("dd");
    term.textContent = label; description.textContent = detail;
    fields["restore-summary"].append(term, description);
  }
  fields["restore-summary"].hidden = false;
  for (const values of rows) {
    const row = document.createElement("tr");
    for (const detail of values) {
      const cell = document.createElement("td"); cell.textContent = detail; row.appendChild(cell);
    }
    fields["restore-rows"].appendChild(row);
  }
  fields["restore-results"].hidden = false;
}

function clearExportTests(detail = "连接待测试") {
  for (const result of exportResults.values()) result.textContent = detail;
  fields["probe-result"].hidden = true;
}

function showGatewayAvailability() {
  if (!gatewayConfigured) {
    setStatus("gateway", gatewayDisabled ? "配置已关闭" : "未启用",
      gatewayDisabled ? "WebDAV 已关闭；当前页面不会测试已关闭的导出。" : "当前模块配置未启用 WebDAV。");
  } else if (!ownerReady) {
    setStatus("gateway", "配置已开 · 服务未就绪",
      activeOwner ? "后台资源尚未就绪，导出暂不能测试。" : "服务停止或状态未确认；导出配置继续保留，运行可访问性未确认。");
  } else if (!liveGateway) {
    setStatus("gateway", "配置已开 · 监听待确认", "后台资源已就绪；尚无活动监听摘要，可测试选中的导出。");
  } else {
    setStatus("gateway", "监听已登记 · 待测试", "后台登记了活动监听。每个导出的账号认证和可访问性仍需连接测试。");
  }
}

function showOwner(value) {
  if (!value || value.format_version !== 1 || value.kernel_owner_authenticated !== true ||
      typeof value.stop_requested !== "boolean" || typeof value.ready !== "boolean" ||
      !Number.isSafeInteger(value.owner_pid) || value.owner_pid < 1) {
    throw new Error("Invalid lifecycle response");
  }
  activeOwner = !value.stop_requested;
  ownerReady = activeOwner && value.ready;
  currentOwnerPid = value.owner_pid;
  if (!ownerReady) {
    clearRuntime(value.stop_requested ? "服务正在停止，旧运行摘要已清除。" : "资源尚未就绪，旧运行摘要已清除。");
    clearExportTests("服务未就绪");
    showGatewayAvailability();
  }
  if (value.stop_requested) {
    setStatus("service", "正在停止", "停止请求已接受。进程退出后可确认停止。");
  } else if (value.ready) {
    setStatus("service", "已就绪", "本机后台资源已就绪。", "ready");
  } else {
    setStatus("service", "等待资源", "已连接后台进程，当前资源尚未就绪。");
  }
}

const count = (value) => Number.isSafeInteger(value) && value >= 0;
const identifier = (value, length) => typeof value === "string" && value.length === length &&
  !/[^0-9a-f]/.test(value);
function requireCounts(value, names) {
  if (!value || typeof value !== "object" || names.some((name) => !count(value[name]))) {
    throw new Error("Invalid bounded summary count");
  }
}
function requireFlags(value, names) {
  if (names.some((name) => typeof value[name] !== "boolean")) throw new Error("Invalid bounded summary flag");
}
function showSummary(category, rows) {
  const target = fields[`${category}-summary`];
  target.textContent = "";
  for (const [name, value] of rows) {
    const label = document.createElement("dt");
    const detail = document.createElement("dd");
    label.textContent = name;
    detail.textContent = String(value);
    target.append(label, detail);
  }
  target.hidden = false;
}

function metadataCapabilitiesView(capabilities) {
  const view = {
    capabilities: "捕获未知 / 应用未知 / 校验未知", precision: "未知",
    certification: "未知", declared: false,
  };
  if (capabilities === undefined || capabilities === null) return view;
  const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  const names = ["format_version", "capture", "apply", "verify", "timestamp_precision_ns", "unsupported", "certification"];
  if (!object(capabilities) || Object.keys(capabilities).length < 3 ||
      Object.keys(capabilities).length > names.length ||
      Object.keys(capabilities).some((key) => !names.includes(key))) {
    return view;
  }
  if (Object.hasOwn(capabilities, "format_version") && capabilities.format_version !== 1) return view;
  const labels = {capture: "捕获", apply: "应用", verify: "校验"};
  const states = {supported: "支持", unsupported: "不支持", unknown: "未知"};
  const reasons = {platform: "平台", filesystem: "文件系统", permission: "权限", api: "接口"};
  const fieldNames = {modified: "时间", creation: "创建时间", readonly: "只读", unix_executable: "可执行位"};
  const fieldOrder = ["modified", "creation", "readonly", "unix_executable"];
  const segments = [];
  let allUnknown = true;
  for (const phase of ["capture", "apply", "verify"]) {
    const stage = capabilities[phase];
    if (!object(stage) || Object.keys(stage).length < 2 || Object.keys(stage).length > fieldOrder.length ||
        Object.keys(stage).some((key) => !fieldOrder.includes(key)) ||
        !Object.hasOwn(stage, "modified") || !Object.hasOwn(stage, "readonly")) return view;
    const parts = [];
    for (const field of fieldOrder) {
      if (!Object.hasOwn(stage, field)) continue;
      if (!["supported", "unsupported", "unknown"].includes(stage[field])) return view;
      if (stage[field] !== "unknown") allUnknown = false;
      parts.push(`${fieldNames[field]}${states[stage[field]]}`);
    }
    segments.push(`${labels[phase]} ${parts.join("、")}`);
  }
  const reasonSegments = [];
  if (capabilities.unsupported !== undefined && capabilities.unsupported !== null) {
    if (!object(capabilities.unsupported) || Object.keys(capabilities.unsupported).length > 2 ||
        Object.keys(capabilities.unsupported).some((key) => !["creation", "unix_executable"].includes(key))) {
      return view;
    }
    for (const field of ["creation", "unix_executable"]) {
      if (!Object.hasOwn(capabilities.unsupported, field)) continue;
      const reason = capabilities.unsupported[field];
      if (typeof reason !== "string" || !Object.hasOwn(reasons, reason)) return view;
      reasonSegments.push(`${fieldNames[field]}=${reasons[reason]}`);
    }
  }
  let certification = "未知";
  if (capabilities.certification !== undefined && capabilities.certification !== null) {
    const certifications = {
      windows_ntfs_actual_grouped_acceptance: "Windows NTFS 实际分组验收",
      unix_implemented_not_verified_in_this_release: "Unix 已实现，本版本未实测",
      unsupported_platform: "当前平台不支持",
    };
    if (typeof capabilities.certification !== "string" ||
        !Object.hasOwn(certifications, capabilities.certification)) return view;
    certification = certifications[capabilities.certification];
  }
  let precision = "未知";
  const value = capabilities.timestamp_precision_ns;
  if (value !== undefined && value !== null) {
    if (typeof value !== "number" || !Number.isFinite(value) || !Number.isInteger(value) || value <= 0) {
      return view;
    }
    precision = Number.isSafeInteger(value) ? `${value} ns（后台声明）` : "未知（整数超出客户端精确范围）";
  }
  if (!allUnknown) {
    let text = segments.join(" / ");
    if (reasonSegments.length) text += `（未支持原因：${reasonSegments.join("、")}）`;
    view.capabilities = text;
  }
  view.precision = precision;
  view.certification = certification;
  view.declared = true;
  return view;
}

function entryMetadataView(metadata, capabilities = undefined) {
  const capabilityView = metadataCapabilitiesView(capabilities);
  const view = {
    modified: "未知", readonly: "未知",
    capabilities: capabilityView.capabilities, precision: capabilityView.precision,
  };
  if (metadata === undefined || metadata === null) return view;
  const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  if (!object(metadata) || Object.keys(metadata).length !== 3 ||
      Object.keys(metadata).some((key) => !["format_version", "modified", "readonly"].includes(key)) ||
      metadata.format_version !== 1 || typeof metadata.readonly !== "boolean") {
    throw new Error("Invalid source entry metadata format");
  }
  const modified = metadata.modified;
  if (!object(modified) || Object.keys(modified).length !== 2 ||
      Object.keys(modified).some((key) => !["seconds", "nanoseconds"].includes(key)) ||
      typeof modified.seconds !== "number" || !Number.isFinite(modified.seconds) ||
      !Number.isInteger(modified.seconds) || !Number.isSafeInteger(modified.nanoseconds) ||
      modified.nanoseconds < 0 || modified.nanoseconds >= 1000000000) {
    throw new Error("Invalid source modification timestamp");
  }
  view.readonly = metadata.readonly ? "是" : "否";
  if (!Number.isSafeInteger(modified.seconds)) {
    view.modified = "未知（整数超出客户端精确范围）";
    return view;
  }
  const fraction = String(modified.nanoseconds).padStart(9, "0");
  const milliseconds = modified.seconds * 1000;
  const time = Number.isSafeInteger(milliseconds) ? new Date(milliseconds) : null;
  if (time && Number.isFinite(time.valueOf()) && time.getUTCFullYear() >= 1 && time.getUTCFullYear() <= 9999) {
    const whole = time.toISOString().slice(0, 19).replace("T", " ");
    view.modified = `${whole}.${fraction} UTC`;
  } else {
    view.modified = `Unix 秒 ${modified.seconds}；纳秒 ${fraction}`;
  }
  // Source values and supported capabilities do not certify an execution result.
  return view;
}

function showWorkspaceEntries(local) {
  fields["workspace-rows"].textContent = "";
  fields["workspace-files"].hidden = true;
  const capabilityView = metadataCapabilitiesView(local.metadata_capabilities);
  if (local.entries === undefined || local.entries === null) {
    fields["workspace-files-detail"].textContent = "后台尚未提供文件元数据列表；当前值未知。" +
      (capabilityView.declared ?
        ` 元数据能力：${capabilityView.capabilities}；认证：${capabilityView.certification}；时间精度：${capabilityView.precision}。` : "");
    return;
  }
  if (!Array.isArray(local.entries) || local.entries.length > 128 ||
      local.entries.length > local.total_entries ||
      (!local.entries_truncated && local.entries.length !== local.total_entries)) {
    throw new Error("Invalid bounded workspace entry sample");
  }
  const fragment = document.createDocumentFragment();
  for (const entry of local.entries) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry) ||
        typeof entry.path !== "string" || !entry.path.length || utf8ByteLength(entry.path) > 4096 ||
        entry.path.includes("\u0000") || !["file", "directory"].includes(entry.kind)) {
      throw new Error("Invalid workspace entry");
    }
    const metadata = entryMetadataView(entry.metadata, local.metadata_capabilities);
    const values = [entry.path, entry.kind === "file" ? "文件" : "目录", restoreBytes(entry.logical_bytes),
      metadata.modified, metadata.readonly, metadata.capabilities, metadata.precision];
    const row = document.createElement("tr");
    for (const value of values) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.appendChild(cell);
    }
    fragment.appendChild(row);
  }
  fields["workspace-rows"].appendChild(fragment);
  fields["workspace-files"].hidden = false;
  fields["workspace-files-detail"].textContent =
    `${local.entries.length} / ${local.total_entries} 个路径${local.entries_truncated ? "（已截取）" : ""}。` +
    (capabilityView.declared ?
      `修改时间和只读属性来自源元数据；捕获、应用、校验分别声明支持能力，支持不代表已应用或已校验。认证：${capabilityView.certification}；时间精度：${capabilityView.precision}。` :
      "修改时间和只读属性来自源元数据；捕获、应用、校验与文件系统时间精度尚未报告。");
}

function showRecovery(local, age) {
  const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  const optional = (value, name, valid) => {
    if (!Object.hasOwn(value, name)) return undefined;
    if (!valid(value[name])) throw new Error("Invalid recovery metadata field");
    return value[name];
  };
  const flag = (value) => typeof value === "boolean";
  const time = (value) => {
    if (value === undefined) return "未知";
    if (value === null) return "未裁剪";
    const date = new Date(value);
    return Number.isNaN(date.valueOf()) ? `${value} ms (Unix epoch)` :
      date.toISOString().replace("T", " ").replace(".000Z", " UTC");
  };
  const seen = new Set();
  function snapshotText(snapshot, pruned) {
    if (!object(snapshot) || !identifier(snapshot.snapshot_id, 64) ||
        typeof snapshot.state !== "string" || !snapshot.state.length || utf8ByteLength(snapshot.state) > 64 ||
        snapshot.state.includes("\0") || !flag(snapshot.current) || seen.has(snapshot.snapshot_id)) {
      throw new Error("Invalid recovery snapshot");
    }
    seen.add(snapshot.snapshot_id);
    const created = optional(snapshot, "created_at_ms", count);
    const locked = optional(snapshot, "locked", flag);
    const retained = optional(snapshot, "content_retained", flag);
    const prunedAt = optional(snapshot, "pruned_at_ms", (value) => value === null || count(value));
    if ((retained === true && prunedAt !== undefined && prunedAt !== null) ||
        (retained === false && (snapshot.current || locked === true || prunedAt === null)) ||
        (prunedAt !== undefined && prunedAt !== null &&
          (snapshot.current || locked === true || created !== undefined && created > prunedAt)) ||
        (pruned && (snapshot.current || locked === true || retained === true)) ||
        (!pruned && retained === false)) throw new Error("Contradictory recovery snapshot");
    return `${snapshot.snapshot_id}；原状态 ${snapshot.state}；快照创建时间 ${time(created)}；` +
      `${snapshot.current ? "当前" : "历史"} / ${locked === undefined ? "锁定未知" : locked ? "锁定" : "未锁定"}；` +
      `${retained === undefined ? "保留状态未知" : retained ? "已保留；内容未验" : "内容已修剪"}；裁剪时间 ${time(prunedAt)}`;
  }
  const rows = [["采样距今", `${age} ms；不代表当前内容可恢复`]];
  if (Object.hasOwn(local, "history_metadata")) {
    const limit = optional(local, "history_metadata_limit", (value) => value === 1);
    const truncated = optional(local, "history_metadata_truncated", flag);
    if (!Array.isArray(local.history_metadata) || local.history_metadata.length > (limit ?? 1) ||
        local.history_metadata.length > local.total_snapshots ||
        truncated !== undefined && (truncated !== (local.total_snapshots > local.history_metadata.length) ||
          local.history_metadata.length !== Math.min(1, local.total_snapshots))) {
      throw new Error("Invalid retained history summary");
    }
    for (const snapshot of local.history_metadata) rows.push(["最近保留快照", snapshotText(snapshot, false)]);
    rows.push(["保留列表范围", truncated === undefined ? "摘要是否截取未知" :
      truncated ? "摘要最近 1 条；其余保留历史未展示" : "摘要最多最近 1 条"]);
  } else {
    rows.push(["保留快照元数据", "旧版本未提供；创建时间、锁定和保留状态未知"]);
  }
  const recovery = local.recovery;
  let guide = "在独立终端人工选择保留来源并再核对内容，正常停止当前资源属主后，显式执行 " +
    "syncd restore --data-dir <数据目录> --snapshot <保留快照> --path <相对文件>。占用路径保留冲突副本。" +
    "完整只读恢复预览当前尚未提供；本页不创建恢复预备状态。";
  if (recovery !== undefined && recovery !== null) {
    if (!object(recovery)) throw new Error("Invalid recovery summary");
    const retained = optional(recovery, "retained_snapshots", count);
    const pruned = optional(recovery, "pruned_snapshots", count);
    const consistent = optional(recovery, "metadata_snapshot_consistent", flag);
    for (const name of ["historical_content_hashes_verified", "restoration_performed",
      "native_authority", "cleanup_authority", "pending_resume_authority"]) {
      if (optional(recovery, name, flag) === true) throw new Error("Unsupported recovery claim or authority");
    }
    if (retained !== undefined && retained !== local.total_snapshots) throw new Error("Retained count differs");
    rows.push(["保留 / 内容已修剪快照", `${retained ?? "未知"} / ${pruned ?? "未知"}`]);
    rows.push(["元数据一致性", consistent === true ? "同一元数据快照；历史内容未验" : "未知；未确认"]);
    rows.push(["历史内容 hash", Object.hasOwn(recovery, "historical_content_hashes_verified") ?
      "未验证；保留不等于已验证可恢复" : "未知；旧载荷未提供"]);
    rows.push(["恢复 / 原生 / 清理 / pending 权限",
      ["restoration_performed", "native_authority", "cleanup_authority", "pending_resume_authority"]
        .every((name) => Object.hasOwn(recovery, name)) ? "未执行 / 无 / 无 / 无" : "未知；本页不执行恢复或清理"]);
    const limit = optional(recovery, "pruned_history_limit", (value) => value === 1);
    const truncated = optional(recovery, "pruned_history_truncated", flag);
    if (Object.hasOwn(recovery, "pruned_history")) {
      if (!Array.isArray(recovery.pruned_history) || recovery.pruned_history.length > (limit ?? 1) ||
          pruned !== undefined && (recovery.pruned_history.length > pruned ||
            truncated !== undefined && (truncated !== (pruned > recovery.pruned_history.length) ||
              recovery.pruned_history.length !== Math.min(1, pruned)))) throw new Error("Invalid pruned summary");
      for (const snapshot of recovery.pruned_history) rows.push(["最近裁剪审计", snapshotText(snapshot, true)]);
    }
    rows.push(["裁剪审计范围", !Object.hasOwn(recovery, "pruned_history") ? "未知；旧载荷未提供" :
      truncated === undefined ? "是否截取未知；内容已修剪" :
        truncated ? "摘要最近 1 条；其他裁剪审计未展示" : "摘要最多最近 1 条；内容已修剪"]);
    for (const [name, command] of [["restore_command", "restore"], ["whole_tree_restore_command", "tree-prepare"],
      ["recovered_archive_command", "recovered-local"]]) {
      if (Object.hasOwn(recovery, name) && recovery[name] !== null && recovery[name] !== command) {
        throw new Error("Invalid manual recovery command name");
      }
    }
    if (recovery.whole_tree_restore_command === "tree-prepare") {
      guide += " Windows 整树 tree-prepare 需要显式预算，会写入预备状态，不是只读预览。";
    }
    if (recovery.recovered_archive_command === "recovered-local") {
      guide += " Windows 原归档可手动使用 recovered-local --descriptor <归档描述文件> inspect 预检。";
    }
  } else rows.push(["恢复元数据", "旧版本未提供；裁剪、验证和执行权限均未知"]);
  showSummary("recovery", rows);
  fields["recovery-guide"].textContent = guide;
  setStatus("recovery", "历史元数据", "摘要只展示最近保留和裁剪各 1 条，真实总数分别列出。" +
    "后台保留列表最多 128 条、裁剪审计最多 16 条；本页不检查历史内容、不执行恢复。");
}

function validSocket(value) {
  if (typeof value !== "string") return false;
  try { if (utf8ByteLength(value) > 128) return false; } catch (error) { return false; }
  const match = /^(\[[0-9a-fA-F:.]+\]|(?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$/.exec(value);
  if (!match || Number(match[2]) < 1 || Number(match[2]) > 65535) return false;
  try {
    const address = new URL(`http://${value}/`);
    if (!match[1].startsWith("[") && match[1].split(".").some((part) => Number(part) > 255)) return false;
    return Boolean(address.hostname) && !address.username && !address.password;
  } catch (error) { return false; }
}

function showConnection(observation) {
  if (!observation) return;
  requireCounts(observation, ["age_ms", "stale_after_ms"]);
  requireFlags(observation, ["current"]);
  const sample = observation.actual;
  requireCounts(sample, ["observation_format_version", "udp_sent_bytes", "udp_received_bytes",
    "udp_sent_datagrams", "udp_received_datagrams", "rtt_us", "path_lost_packets", "path_lost_bytes"]);
  requireFlags(sample, ["active", "initiated"]);
  if (sample.observation_format_version !== 1 || !identifier(sample.peer_device, 64) ||
      !identifier(sample.space_id, 32) || !identifier(sample.session_binding, 64) ||
      sample.sample_scope !== "latest_authenticated_connection" || sample.meter_unit !== "inner_quic_udp_payload_bytes" ||
      sample.route_attribution !== "unknown" || sample.outer_wire_bytes !== null || sample.billing_bytes !== null ||
      observation.stale_after_ms !== 30000 || observation.current !== (observation.age_ms <= observation.stale_after_ms) ||
      !["active", "finished", "failed", "dropped", "stale"].includes(sample.lifecycle) ||
      sample.active !== (sample.lifecycle === "active") || (sample.active && !observation.current) ||
      (sample.lifecycle === "stale" && observation.current) ||
      !["endpoint_bind", "connection_local_ip"].includes(sample.local_socket_scope) ||
      (sample.local_socket !== null && !validSocket(sample.local_socket)) || !validSocket(sample.remote_socket)) {
    throw new Error("Invalid authenticated connection sample");
  }
  const states = {
    active: "采样时活动", finished: "传输已结束", failed: "传输失败",
    dropped: "会话已释放", stale: "样本过旧",
  };
  showSummary("network", [
    ["样本范围", "最近一次已鉴权会话"], ["采样距今 / 过旧门槛", `${observation.age_ms} / ${observation.stale_after_ms} ms`],
    ["对端设备", sample.peer_device], ["空间", sample.space_id], ["会话绑定标识", sample.session_binding],
    ["连接方向", sample.initiated ? "本机发起" : "本机接入"],
    ["本机 UDP 端点", `${sample.local_socket ?? "未观察到"} (${sample.local_socket_scope})`],
    ["对端 UDP 端点", sample.remote_socket],
    ["内层 UDP 发送 / 接收载荷", `${sample.udp_sent_bytes} / ${sample.udp_received_bytes} B`],
    ["UDP 发送 / 接收报文", `${sample.udp_sent_datagrams} / ${sample.udp_received_datagrams}`],
    ["QUIC RTT", `${sample.rtt_us} us`],
    ["当前 QUIC 路径丢包", `${sample.path_lost_packets} 报文 / ${sample.path_lost_bytes} B`],
  ]);
  setStatus("network", states[sample.lifecycle],
    "QUINN 内层 UDP 载荷包含协议开销与重传；样本不代表所有连接，当前可达性未测试。" +
    "实际 LAN/P2P/中继路径、外层 wire 和中继费用保持未知。逻辑交付与请求预留预算分别计量。");
}

function showEasyTier(observation) {
  if (!observation) return;
  requireCounts(observation, ["age_ms", "stale_after_ms"]);
  requireFlags(observation, ["current"]);
  const sample = observation.actual;
  requireCounts(sample, ["observation_format_version", "child_pid", "peer_count"]);
  requireFlags(sample, ["owner_bound", "peers_truncated", "authenticated_sync_device"]);
  const loopback = validSocket(sample.rpc_portal) &&
    (sample.rpc_portal.startsWith("[::1]:") || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}:/.test(sample.rpc_portal));
  const reasons = ["rpc_not_observed", "configuration_pin_unavailable", "rpc_ownership_unavailable",
    "rpc_query_unavailable", "rpc_ownership_changed", "rpc_listener_changed", "configuration_pin_changed",
    "rpc_window_expired", "observation_clock_unavailable", "invalid_peer_output",
    "sampler_unavailable", "process_owner_unavailable", "sample_stale"];
  if (sample.observation_format_version !== 1 || sample.sample_scope !== "managed_easytier_peers" ||
      sample.pinned_version !== "2.6.4" || !identifier(sample.generation, 32) ||
      !identifier(sample.process_start, 16) || !["core_pin", "cli_pin", "config_pin"].every((key) => identifier(sample[key], 64)) ||
      sample.child_pid < 1 || sample.child_pid > 4294967295 || sample.peer_count > 4096 || !loopback ||
      sample.authenticated_sync_device !== false || sample.route_attribution !== "unassociated_with_sync_connection" ||
      sample.outer_wire_bytes !== null || sample.billing_bytes !== null ||
      observation.stale_after_ms !== 10000 || observation.current !== (observation.age_ms <= observation.stale_after_ms) ||
      !["available", "unavailable", "stale"].includes(sample.lifecycle) || sample.owner_bound !== (sample.lifecycle === "available") ||
      (sample.owner_bound && (!observation.current || sample.process_start === "0000000000000000")) ||
      (sample.lifecycle === "stale" && (observation.current || sample.unavailable_reason !== "sample_stale")) ||
      (sample.owner_bound ? sample.unavailable_reason !== null : !reasons.includes(sample.unavailable_reason)) ||
      !Array.isArray(sample.peers) || sample.peers.length !== Math.min(4, sample.peer_count) ||
      sample.peers_truncated !== (sample.peer_count > 4) || (!sample.owner_bound && sample.peer_count !== 0)) {
    throw new Error("Invalid managed EasyTier sample");
  }
  const rows = [
    ["样本范围", "本机受管启动代的 overlay peer；未关联到同步连接"],
    ["采样距今 / 门槛", `${observation.age_ms} / ${observation.stale_after_ms} ms`],
    ["受管启动代 / PID", `${sample.generation} / ${sample.child_pid}`],
    ["RPC 端点 / 固定版本", `${sample.rpc_portal} / ${sample.pinned_version}`],
    ["peer 显示", `${sample.peers.length} / ${sample.peer_count}${sample.peers_truncated ? "（已截取）" : ""}`],
  ];
  const ids = new Set();
  for (const peer of sample.peers) {
    requireCounts(peer, ["overlay_peer_id"]);
    if (peer.overlay_peer_id > 4294967295 || ids.has(peer.overlay_peer_id) ||
        (peer.ipv4 !== null && (typeof peer.ipv4 !== "string" || !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(peer.ipv4) ||
          peer.ipv4.split(".").some((part) => Number(part) > 255)))) {
      throw new Error("Invalid EasyTier overlay peer");
    }
    ids.add(peer.overlay_peer_id);
    const names = { local: "本机 overlay", p2p: "overlay P2P", unknown: "overlay 路径未知" };
    let path = typeof peer.path === "string" && Object.hasOwn(names, peer.path) ? names[peer.path] : null;
    if (!path) {
      const relay = peer.path?.relay;
      if (typeof peer.path !== "object" || peer.path === null || Object.keys(peer.path).length !== 1 ||
          typeof relay !== "object" || relay === null || Object.keys(relay).length !== 1 ||
          !Number.isSafeInteger(relay.hops) || relay.hops < 2 || relay.hops > 64) {
        throw new Error("Invalid EasyTier overlay path");
      }
      path = `overlay 中继（${relay.hops} 跳）`;
    }
    rows.push([`overlay peer ${peer.overlay_peer_id}`, `${peer.ipv4 ?? "未观察到 IPv4"}；${path}`]);
  }
  showSummary("easytier", rows);
  const states = { available: "采样时属主已验证", unavailable: "不可用；旧 peer 已清除", stale: "样本过旧；旧 peer 已清除" };
  setStatus("easytier", states[sample.lifecycle],
    (sample.unavailable_reason ? "子进程、RPC 或采样无法验证，当前路径保持未知。" : "当前链路可达性未测试。") +
    "overlay ID 不是 SyncExtend 设备身份，未关联到同步连接；不授予 P2P 费用豁免。外层 wire 和费用未知。");
}

const exactFields = (value, names) => value !== null && typeof value === "object" &&
  !Array.isArray(value) && Object.keys(value).length === names.length &&
  names.every((name) => Object.hasOwn(value, name));
const auditDigests = ["image_digest", "catalog_digest", "rows_digest", "source_digest",
  "registry_digest"];

function showNativeHistoryAudit(value, expectedSpace) {
  if (value === undefined || value === null) {
    fields["native-audit-summary"].textContent = "";
    fields["native-audit-summary"].hidden = true;
    setStatus("native-audit", "未知",
      "当前 owner 未提供显式 schema69 镜像审计。KSU 页面不自行读取任意主机路径，也不把未知当作通过。");
    return;
  }
  if (!identifier(expectedSpace, 32) || !exactFields(value, ["audit", "status", "request_sha256",
      "schema", "space", "image_digest", "catalog_digest", "rows_digest", "source_digest",
      "registry_digest", "tables", "owners", "projection", "limits", "read_only",
      "native_authority", "raw_rows_included", "host_paths_included"]) ||
      value.audit !== "native_history_source" || value.status !== "ok" || value.schema !== 69 ||
      value.space !== expectedSpace || !identifier(value.request_sha256, 64) ||
      auditDigests.some((name) => !identifier(value[name], 64)) ||
      value.read_only !== true || value.native_authority !== false ||
      value.raw_rows_included !== false || value.host_paths_included !== false) {
    throw new Error("Invalid native history audit");
  }
  const tables = value.tables;
  if (!exactFields(tables, ["count", "families", "slices", "rows", "logical_bytes",
      "sample_limit", "truncated", "sample"]) ||
      tables.count !== 141 || tables.families !== 22 || tables.slices !== 27 ||
      !count(tables.rows) || !count(tables.logical_bytes) || !count(tables.sample_limit) ||
      tables.sample_limit > 4 || !Array.isArray(tables.sample) ||
      tables.sample.length > tables.sample_limit || typeof tables.truncated !== "boolean" ||
      tables.truncated !== (tables.sample.length < tables.count) ||
      tables.sample.some((row) => !exactFields(row, ["table", "rows", "logical_bytes"]) ||
        typeof row.table !== "string" || !row.table.length || utf8ByteLength(row.table) > 64 ||
        !count(row.rows) || !count(row.logical_bytes))) {
    throw new Error("Invalid native history audit table summary");
  }
  if (!count(value.owners) || value.owners < 1) throw new Error("Invalid native history owners");
  const projection = value.projection;
  if (!exactFields(projection, ["portable_rows", "root_columns", "sample_limit", "truncated", "sample"]) ||
      !count(projection.portable_rows) || !count(projection.root_columns) ||
      !count(projection.sample_limit) || projection.sample_limit > 4 ||
      !Array.isArray(projection.sample) || projection.sample.length > projection.sample_limit ||
      typeof projection.truncated !== "boolean" ||
      projection.truncated !== (projection.sample.length < projection.root_columns) ||
      projection.root_columns > 64 ||
      projection.sample.some((row) => !exactFields(row, ["table", "column"]) ||
        typeof row.table !== "string" || !row.table.length || utf8ByteLength(row.table) > 64 ||
        typeof row.column !== "string" || !row.column.length || utf8ByteLength(row.column) > 64)) {
    throw new Error("Invalid native history audit projection");
  }
  const limits = value.limits;
  const limitFields = ["max_image_bytes", "max_entries", "inventory_max_rows",
    "inventory_max_logical_bytes", "max_rows", "max_logical_bytes", "max_vm_instructions",
    "max_query_secs"];
  if (!exactFields(limits, limitFields) || !limitFields.every((name) => count(limits[name])) ||
      limits.max_image_bytes < 1 || limits.max_image_bytes > 256 * 1024 * 1024 ||
      limits.max_vm_instructions < 1000 || limits.max_vm_instructions > 250000000 ||
      limits.max_query_secs < 1 || limits.max_query_secs > 300) {
    throw new Error("Invalid native history audit limits");
  }
  if (jsonUtf8ByteLength(value) > 3072) {
    throw new Error("Native history audit exceeds the display budget");
  }
  showSummary("native-audit", [
    ["空间 / schema", `${value.space} / ${value.schema}`],
    ["镜像摘要", value.image_digest],
    ["catalog / rows", `${value.catalog_digest} / ${value.rows_digest}`],
    ["source / registry", `${value.source_digest} / ${value.registry_digest}`],
    ["表摘要", `${tables.count} 表 / ${tables.families} 家族 / ${tables.slices} 切片；` +
      `${tables.rows} 行；${tables.logical_bytes} B；样本 ${tables.sample.length}/${tables.count}`],
    ["owner / 投影", `${value.owners} owner；${projection.portable_rows} 可移植行；` +
      `${projection.root_columns} root 列`],
    ["显式预算", `镜像 ${limits.max_image_bytes} B；行 ${limits.max_rows}；` +
      `字节 ${limits.max_logical_bytes} B；VM ${limits.max_vm_instructions}；查询 ${limits.max_query_secs}s`],
  ]);
  setStatus("native-audit", "只读审计通过",
    "仅聚合计数与摘要；不含原始行、secret 或绝对主机路径。不授权恢复、清理或 native 写入。", "ready");
}

function showDashboard(owner) {
  clearRuntime();
  const value = owner.dashboard;
  if (!value) {
    const detail = owner.dashboard_state === "over_limit" ?
      "运行摘要超过协议上限；当前状态保持未知。" :
      owner.dashboard_state === "no_observation" ?
        "当前角色尚未提供工作区或存储样本。" :
        "当前后台版本尚未提供可用摘要；可刷新服务状态。";
    clearRuntime(detail);
    showGatewayAvailability();
    return;
  }
  if (!ownerReady || owner.dashboard_state !== "available" ||
      value.dashboard_format_version !== 1 || value.remote_backup_complete !== false ||
      jsonUtf8ByteLength(value) > 3072) {
    throw new Error("Invalid owner dashboard");
  }
  if (value.observation) {
    const observation = value.observation;
    requireCounts(observation, ["age_ms"]);
    const local = observation.local;
    requireCounts(local, ["total_entries", "total_snapshots", "outstanding_mutations",
      "outstanding_publications", "conflict_admissions_count"]);
    requireFlags(local, ["entries_truncated", "snapshots_truncated", "conflict_admissions_truncated"]);
    if (!identifier(local.space_id, 32) || !identifier(local.device_id, 64) ||
        local.remote_backup_complete !== false || local.conflict_admissions_count > 128) {
      throw new Error("Invalid workspace summary");
    }
    const chunks = local.chunks;
    requireCounts(chunks, ["checked_chunks", "checked_bytes", "total_current_chunks", "unavailable_chunks_count"]);
    requireFlags(chunks, ["all_current_chunks_checked"]);
    if (chunks.checked_chunks > 64 || chunks.checked_bytes > 16 * 1024 * 1024 ||
        chunks.checked_chunks > chunks.total_current_chunks || chunks.unavailable_chunks_count > chunks.checked_chunks ||
        chunks.all_current_chunks_checked !== (chunks.checked_chunks === chunks.total_current_chunks)) {
      throw new Error("Invalid chunk coverage");
    }
    const leases = local.read_leases;
    requireCounts(leases, ["total", "active", "expired_pending_recovery"]);
    requireFlags(leases, ["explicit_recovery_required"]);
    if (leases.active > leases.total || leases.expired_pending_recovery > leases.active ||
        leases.explicit_recovery_required !== (leases.expired_pending_recovery > 0)) {
      throw new Error("Invalid lease summary");
    }
    showSummary("workspace", [
      ["空间", local.space_id], ["设备", local.device_id], ["采样距今", `${observation.age_ms} ms`],
      ["路径 / 历史快照", `${local.total_entries} / ${local.total_snapshots}`],
      ["待处理文件 / 发布", `${local.outstanding_mutations} / ${local.outstanding_publications}`],
      ["冲突样本", `${local.conflict_admissions_count}${local.conflict_admissions_truncated ? "（已截取）" : ""}`],
      ["当前块检查", `${chunks.checked_chunks} / ${chunks.total_current_chunks}；不可读取 ${chunks.unavailable_chunks_count}`],
      ["读租约：总数 / 活跃 / 到期", `${leases.total} / ${leases.active} / ${leases.expired_pending_recovery}`],
    ]);
    setStatus("workspace", "已有样本",
      `${chunks.all_current_chunks_checked ? "已检查当前块。" : "块检查仅为部分抽样。"} ` +
      `${leases.explicit_recovery_required ? "到期租约仍受保护，需要显式回收。" : "没有到期待回收租约。"} ` +
      `${local.entries_truncated || local.snapshots_truncated ? "后台列表已有截取。 " : ""}远端备份尚未确认。`);
    showWorkspaceEntries(local);
    showRecovery(local, observation.age_ms);
  }
  if (value.storage) {
    const observation = value.storage;
    requireCounts(observation, ["age_ms"]);
    const storage = observation.actual;
    requireCounts(storage, ["protected_chunks", "protected_bytes", "physical_cas_bytes",
      "stored_byte_limit", "request_byte_limit", "charged_logical_delivery_bytes", "traffic_byte_limit",
      "checked_chunks", "checked_bytes", "unavailable_chunks_count", "total_snapshot_reports"]);
    requireFlags(storage, ["expired", "all_protected_chunks_checked", "snapshot_reports_truncated",
      "journal_snapshot_consistent", "cross_database_snapshot_consistent"]);
    if (!identifier(storage.space_id, 32) || !identifier(storage.device_id, 64) ||
        !["full", "staging"].includes(storage.role) || storage.backup_complete !== false ||
        storage.content_complete_certified !== false || storage.checked_chunks > 64 ||
        storage.checked_bytes > 16 * 1024 * 1024 || storage.checked_chunks > storage.protected_chunks ||
        storage.unavailable_chunks_count > storage.checked_chunks ||
        storage.all_protected_chunks_checked !== (storage.checked_chunks === storage.protected_chunks)) {
      throw new Error("Invalid storage summary");
    }
    showSummary("storage", [
      ["角色", storage.role === "staging" ? "暂存" : "完整存储角色（完整性未认证）"],
      ["采样距今", `${observation.age_ms} ms`],
      ["受保护内容", `${storage.protected_bytes} B`],
      ["实际块文件 / 容量", `${storage.physical_cas_bytes} / ${storage.stored_byte_limit} B`],
      ["单次请求上限", `${storage.request_byte_limit} B`],
      ["逻辑交付累计 / 额度", `${storage.charged_logical_delivery_bytes} / ${storage.traffic_byte_limit} B`],
      ["受保护块检查", `${storage.checked_chunks} / ${storage.protected_chunks}；不可读取 ${storage.unavailable_chunks_count}`],
      ["快照报告总数", storage.total_snapshot_reports],
    ]);
    setStatus("storage", storage.expired ? "策略已到期" : "已有样本",
      `${storage.expired ? "新接收会拒绝；受保护内容不会自动清理。 " : ""}` +
      "逻辑交付按请求、内容和方向去重；不等于重试字节或中继计费。" +
      `${storage.cross_database_snapshot_consistent ? "" : "独立数据库分别采样，跨库一致性未确认。"}`,
      storage.expired ? "warn" : "neutral");
  }
  if (value.webdav) {
    const gateway = value.webdav;
    requireCounts(gateway, ["export_count"]);
    if (gateway.listening !== true || gateway.authenticated !== true ||
        !["http", "https"].includes(gateway.scheme) || typeof gateway.address !== "string" ||
        utf8ByteLength(gateway.address) > 128) throw new Error("Invalid live gateway summary");
    liveGateway = gateway;
  }
  showConnection(value.connection);
  showEasyTier(value.easytier);
  showNativeHistoryAudit(value.native_history_audit,
    value.observation ? value.observation.local.space_id : undefined);
  showGatewayAvailability();
}

function exportRow(item) {
  if (!item || !validExportName(item.name) ||
      typeof item.writable !== "boolean" || typeof item.url !== "string") {
    throw new Error("Invalid export response");
  }
  const address = new URL(item.url);
  if (!(["http:", "https:"].includes(address.protocol)) || address.username || address.password || address.search ||
      address.hash || !/^(127(?:\.\d{1,3}){3}|\[::1\])$/.test(address.hostname) ||
      address.pathname !== `/${item.name}/`) {
    throw new Error("Invalid export address");
  }

  const row = document.createElement("li");
  const heading = document.createElement("div");
  const name = document.createElement("span");
  const access = document.createElement("span");
  const scope = document.createElement("div");
  const url = document.createElement("code");
  const probe = document.createElement("button");
  const result = document.createElement("span");
  heading.className = "export-summary";
  access.className = "export-access";
  name.textContent = item.name;
  access.textContent = item.writable ? "配置允许写入（连接测试仅验证读取）" : "只读";
  scope.className = "export-scope";
  if (item.space_id === undefined && item.subtree === undefined) {
    scope.textContent = "导出范围未知";
  } else {
    if (!identifier(item.space_id, 32) || (item.subtree !== null && !validRestorePath(item.subtree))) {
      throw new Error("Invalid export scope");
    }
    scope.textContent = `空间 ${item.space_id} · ${item.subtree === null ? "整个工作树" : `子目录 ${item.subtree}`}`;
  }
  url.textContent = address.href;
  probe.type = "button";
  probe.className = "export-probe";
  probe.textContent = "测试连接";
  probe.setAttribute("aria-label", `测试 ${item.name} 的连接`);
  probe.addEventListener("click", () => testExport(item.name, address.href));
  probe.disabled = true;
  result.className = "export-result";
  result.textContent = ownerReady ? "连接待测试" : "服务未就绪";
  exportResults.set(item.name, result);
  heading.append(name, access);
  row.append(heading, scope, url, probe, result);
  return { row, probe };
}

function showGateway(value) {
  if (!value || value.format_version !== 1 || !Object.prototype.hasOwnProperty.call(value, "webdav")) {
    throw new Error("Invalid gateway response");
  }
  fields["export-edit-select"].textContent = "";
  clearExportEditor();
  if (value.webdav && Array.isArray(value.webdav.exports) && value.webdav.exports.length <= 64) {
    for (const item of value.webdav.exports) {
      if (!validExportName(item?.name)) throw new Error("Invalid existing export name");
      const option = document.createElement("option"); option.value = item.name; option.textContent = item.name;
      fields["export-edit-select"].appendChild(option);
    }
  }
  if (!value.webdav || value.webdav.enabled === false) {
    gatewayConfigured = false;
    gatewayDisabled = value.webdav?.enabled === false;
    showGatewayAvailability();
    return;
  }
  if (value.webdav.enabled !== true || !Array.isArray(value.webdav.exports) ||
      value.webdav.exports.length < 1 || value.webdav.exports.length > 64) {
    throw new Error("Invalid gateway export list");
  }
  const rows = value.webdav.exports.map(exportRow);
  gatewayConfigured = true;
  gatewayDisabled = false;
  for (const { row, probe } of rows) {
    fields.exports.appendChild(row);
    probeButtons.push(probe);
  }
  fields.exports.hidden = false;
  showGatewayAvailability();
}

async function refresh() {
  if (busy) return;
  hideConfirmation();
  setBusy(true);
  stoppedVerified = false;
  toggleContext = null;
  clearExportEditor();
  activeOwner = false;
  ownerReady = false;
  currentOwnerPid = null;
  gatewayConfigured = false;
  gatewayDisabled = false;
  exportResults = new Map();
  probeButtons = [];
  fields.exports.textContent = "";
  fields.exports.hidden = true;
  fields["probe-result"].hidden = true;
  clearRuntime("正在读取当前后台属主的摘要。");
  try {
    await readJson("status").then((value) => {
      showOwner(value);
      if (ownerReady) {
        try { showDashboard(value); }
        catch (error) { clearRuntime("运行摘要无法验证；当前观察保持未知。"); }
      }
    }).catch(() => {
      clearRuntime("没有收到经过验证的当前后台属主状态。");
      setStatus("service", "无法读取", "未收到服务状态。若已停止，可使用“确认已停止”。", "warn");
    });
    await readJson("gateway").then(showGateway).catch(() => {
      setStatus("gateway", "无法读取", "请检查模块私有目录中的部署和网关配置。", "warn");
    });
    if (ownerReady) {
      await readJson("preview-context").then(showRestoreContext).catch(() => {
        clearRestorePreview("无法读取当前部署的选择预览。请检查已有管理配置和 dashboard 权限。", true);
      });
    }
  } finally {
    setBusy(false);
  }
}

async function testExport(name, expectedUrl) {
  if (busy || !ownerReady) return;
  hideConfirmation();
  setBusy(true);
  const result = fields["probe-result"];
  result.hidden = false;
  result.textContent = `正在测试 ${name}…`;
  const expectedOwnerPid = currentOwnerPid;
  try {
    const value = await readJson("probe", name);
    if (value.owner_pid !== expectedOwnerPid) {
      activeOwner = false;
      ownerReady = false;
      clearRuntime("后台属主已变化；请刷新当前服务状态。");
      clearExportTests("属主变化，需重新测试");
      throw new Error("Live owner changed");
    }
    showOwner(value);
    if (!ownerReady || value.webdav?.export !== name || value.webdav.export_accessible !== true ||
        value.webdav.remote_backup_complete !== false || new URL(value.webdav.url).href !== expectedUrl) {
      throw new Error("Export did not match the live gateway");
    }
    result.textContent = `${name} 可访问，已验证本机认证；远端备份需在对端确认。`;
    result.hidden = false;
    exportResults.get(name).textContent = "本机认证连接测试通过";
    setStatus("gateway", "选中导出测试通过", `${name} 可访问。其他导出需分别测试；远端备份尚未确认。`, "ready");
  } catch (error) {
    result.textContent = `${name} 无法通过连接测试。请刷新状态，并检查导出和账号配置。`;
    result.hidden = false;
    exportResults.get(name).textContent = "连接测试未通过";
    setStatus("gateway", "连接测试未通过", "当前导出可访问性未确认。请刷新属主状态并检查配置和账号。", "warn");
  } finally {
    setBusy(false);
  }
}

fields.refresh.addEventListener("click", refresh);
fields["restore-space"].addEventListener("change", async () => {
  if (busy || !ownerReady || !restoreContext?.spaces?.includes(fields["restore-space"].value)) return;
  const space = fields["restore-space"].value;
  setBusy(true);
  clearRestorePreview("正在读取所选空间的当前 owner 历史…");
  try { showRestoreContext(await readJson("preview-context", space)); }
  catch (error) { clearRestorePreview("所选空间的上下文不可用，请刷新当前 owner 状态。", true); }
  finally { setBusy(false); }
});
for (const name of ["snapshot", "selection", "extra-policy", "occupied-policy"]) {
  fields[`restore-${name}`].addEventListener("change", () => {
    clearRestorePreview("选择已改变，请重新生成只读预览。");
    setBusy(busy);
  });
}
for (const name of ["prefix", "paths"]) {
  fields[`restore-${name}`].addEventListener("input", () => {
    clearRestorePreview("路径已改变，请重新生成只读预览。");
  });
}
fields["restore-preview"].addEventListener("click", async () => {
  if (busy || !ownerReady || !restoreContext?.available) return;
  const context = restoreContext;
  setBusy(true);
  clearRestorePreview("正在读取当前 owner 的同事务历史元数据…");
  try {
    const request = restoreRequest(context);
    if (jsonUtf8ByteLength(request) > 65536) throw new Error("Preview request exceeds byte limit");
    const bytes = new TextEncoder().encode(JSON.stringify(request));
    const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
    const value = await readJson("preview", hex);
    if (!ownerReady || restoreContext?.owner_generation !== context.owner_generation) {
      throw new Error("Preview owner changed");
    }
    showRestorePreview(value, request);
  } catch (error) {
    clearRestorePreview("预览被拒绝或属主已变化。请刷新状态，检查相对路径和请求大小后重试。", true);
  } finally { setBusy(false); }
});
fields["ask-stop"].addEventListener("click", () => {
  if (!busy && activeOwner) {
    fields["stop-confirmation"].hidden = false;
    fields.stop.focus();
  }
});
fields["cancel-stop"].addEventListener("click", hideConfirmation);
fields.stop.addEventListener("click", async () => {
  if (busy || !activeOwner || fields["stop-confirmation"].hidden) return;
  hideConfirmation();
  setBusy(true);
  stoppedVerified = false;
  toggleContext = null;
  clearExportEditor();
  try {
    const value = await readJson("stop");
    if (!value || value.stop_requested !== true) throw new Error("Stop was not accepted");
    showOwner(value);
    fields["probe-result"].hidden = true;
  } catch (error) {
    activeOwner = false;
    ownerReady = false;
    clearRuntime("停止请求未确认；旧运行摘要已清除。");
    clearExportTests("状态未确认");
    showGatewayAvailability();
    setStatus("service", "未确认停止", "无法确认停止请求，请刷新状态。", "warn");
  } finally {
    setBusy(false);
  }
});
fields["verify-stop"].addEventListener("click", async () => {
  if (busy) return;
  hideConfirmation();
  setBusy(true);
  stoppedVerified = false;
  clearExportEditor();
  try {
    const value = await readJson("stopped");
    if (!value || value.control_owner_terminal !== true || value.stale_pid_adopted !== false) {
      throw new Error("The service is not confirmed stopped");
    }
    activeOwner = false;
    ownerReady = false;
    currentOwnerPid = null;
    clearRuntime("当前后台服务已停止，旧运行摘要已清除。");
    clearExportTests("服务已停止");
    showGatewayAvailability();
    fields["probe-result"].hidden = true;
    setStatus("service", "已停止", "当前没有持有模块控制权的后台服务。", "ready");
    stoppedVerified = true;
  } catch (error) {
    activeOwner = false;
    ownerReady = false;
    currentOwnerPid = null;
    clearRuntime("停止状态未确认；旧运行摘要已清除。");
    clearExportTests("状态未确认");
    showGatewayAvailability();
    setStatus("service", "未确认停止", "后台服务可能仍在运行或正在退出。", "warn");
  } finally {
    setBusy(false);
  }
});

function showToggleContext(value) {
  const request = value?.request;
  const requestFields = ["format_version", "module_config_digest", "deployment_digest", "gateway_digest",
    "control_device", "control_inode", "control_uid", "expected_enabled", "enable"];
  if (!value || value.format_version !== 1 || value.scope !== "fixed_ksu_instance" ||
      typeof value.enabled !== "boolean" || value.configuration_changed !== false ||
      value.control_owner_stopped !== false || value.requires_explicit_stop !== true ||
      value.requires_explicit_restart !== true || value.remote_backup_complete !== false ||
      !request || !exactFields(request, requestFields) || request.format_version !== 1 ||
      !["module_config_digest", "deployment_digest", "gateway_digest"].every((key) => restoreId(request[key], 64)) ||
      !["control_device", "control_inode"].every((key) => typeof request[key] === "string" &&
        /^(0|[1-9][0-9]{0,19})$/.test(request[key]) && BigInt(request[key]) <= 18446744073709551615n) ||
      !Number.isSafeInteger(request.control_uid) || request.control_uid < 0 || request.control_uid > 4294967295 ||
      request.expected_enabled !== value.enabled || request.enable !== !value.enabled) {
    throw new Error("Existing KSU gateway binding unavailable");
  }
  toggleContext = value;
  fields["toggle-gateway"].textContent = value.enabled ? "禁用网关监听" : "启用网关监听";
  fields["toggle-detail"].textContent = `网关配置当前${value.enabled ? "启用" : "禁用"}。` +
    "停止并确认后可修改；轮询同步配置与账号保持原值。修改后需手动启动，再刷新核对实际服务。";
}

fields["toggle-context"].addEventListener("click", async () => {
  if (busy) return;
  setBusy(true);
  toggleContext = null;
  clearExportEditor();
  try { showToggleContext(await readJson("toggle-context")); }
  catch (error) { fields["toggle-detail"].textContent = "已有网关开关不可用。需启用的模块、已有账号与导出及轮询部署；请检查私有配置。"; }
  finally { setBusy(false); }
});

fields["toggle-gateway"].addEventListener("click", async () => {
  if (busy || !stoppedVerified || !toggleContext) return;
  const request = toggleContext.request;
  toggleContext = null;
  clearExportEditor();
  setBusy(true);
  fields["toggle-detail"].textContent = "正在核对停止状态与原始配置，保存既有网关开关…";
  try {
    const bytes = new TextEncoder().encode(JSON.stringify(request));
    if (bytes.length > 2048) throw new Error("Toggle request exceeds bound");
    const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
    const value = await readJson("toggle", hex);
    if (value?.may_have_committed === true) throw new Error("Configuration requires reinspection");
    if (!value || value.format_version !== 1 || value.scope !== "fixed_ksu_instance" ||
        value.update_confirmed !== true || value.configuration_changed !== true ||
        value.enabled !== request.enable || value.control_owner_stopped !== true ||
        value.service_started !== false || value.requires_explicit_restart !== true ||
        value.remote_backup_complete !== false || !restoreId(value.gateway_digest, 64) ||
        typeof value.backup !== "string" || !value.backup.startsWith("/data/adb/sync-extend/")) {
      throw new Error("Toggle was not confirmed");
    }
    clearRuntime("网关开关已保存，后台服务尚未启动。旧运行摘要已清除。");
    clearExportTests("开关已保存，等待启动并测试");
    await readJson("toggle-context").then(showToggleContext);
    fields["toggle-detail"].textContent = `网关${request.enable ? "启用" : "禁用"}配置已保存，完整旧配置已私有备份。请点击“启动已有部署”，再刷新状态。`;
  } catch (error) {
    toggleContext = null;
    clearExportEditor();
    stoppedVerified = false;
    fields["toggle-detail"].textContent = "本次修改未确认，配置可能已保存。请先重新读取网关开关并确认停止，再决定下一步；不要直接重试。";
  } finally { setBusy(false); }
});

fields["start-webdav"].addEventListener("click", async () => {
  if (busy || !stoppedVerified || !toggleContext) return;
  setBusy(true);
  stoppedVerified = false;
  toggleContext = null;
  clearExportEditor();
  try {
    const value = await readJson("start-webdav");
    if (!value || value.format_version !== 1 || value.scope !== "fixed_ksu_instance" ||
        value.start_requested !== true || value.service_started !== false || value.remote_backup_complete !== false) {
      throw new Error("Start request not confirmed");
    }
    setStatus("service", "已请求启动", "启动请求已提交。请刷新状态，等待后台报告就绪；请求回执不代表已运行。");
    fields["toggle-detail"].textContent = "已请求启动已有部署。刷新读取实际服务状态，并逐个测试需要的导出。";
  } catch (error) {
    setStatus("service", "启动未确认", "请刷新状态。设备需已解锁，模块和原有轮询部署需有效。", "warn");
  } finally { setBusy(false); }
});


function clearExportEditor(detail = "原编辑上下文已清除。确认停止后重新读取目录与权限。") {
  exportEditContext = null; exportAccountControls = [];
  fields["export-edit-accounts"].textContent = "";
  fields["export-edit-current"].textContent = "尚未读取绑定的原配置。";
  fields["export-edit-path"].value = ""; fields["export-edit-writable"].checked = false;
  fields["export-edit-detail"].textContent = detail;
}

function showExportEditContext(value) {
  const request = value?.request, binding = request?.binding;
  const u64 = (v) => typeof v === "string" && /^(0|[1-9][0-9]{0,19})$/.test(v) && BigInt(v) <= 18446744073709551615n;
  if (!value || value.format_version !== 1 || value.scope !== "fixed_ksu_instance" ||
      value.configuration_changed !== false || value.service_started !== false || value.control_owner_stopped !== true ||
      value.empty_path_means_worktree_root !== true || value.requires_explicit_restart !== true || value.remote_backup_complete !== false ||
      !request || !exactFields(request, ["format_version", "binding", "export_name", "path", "writable", "accounts"]) || request.format_version !== 1 ||
      !validExportName(request.export_name) || request.export_name !== fields["export-edit-select"].value ||
      typeof request.path !== "string" || utf8ByteLength(request.path) > 4096 || typeof request.writable !== "boolean" ||
      !binding || !exactFields(binding, ["module_config_digest", "deployment_digest", "gateway_digest", "control_device", "control_inode", "control_uid", "export_digest", "grants_digest", "directories", "metadata_directories"]) ||
      !["module_config_digest", "deployment_digest", "gateway_digest", "export_digest", "grants_digest"].every(key => restoreId(binding[key], 64)) ||
      !u64(binding.control_device) || !u64(binding.control_inode) || !Number.isSafeInteger(binding.control_uid) || binding.control_uid < 0 || binding.control_uid > 4294967295 ||
      !["directories", "metadata_directories"].every(key => Array.isArray(binding[key]) && binding[key].length === 3 && binding[key].every(row => Array.isArray(row) && row.length === 4 && row.every(u64))) ||
      !Array.isArray(request.accounts) || request.accounts.length < 1 || request.accounts.length > 64 ||
      request.accounts.some(grant => !exactFields(grant, ["username", "access", "writable"]) || !validExportName(grant.username) || typeof grant.access !== "boolean" || typeof grant.writable !== "boolean" || (grant.writable && !grant.access)) ||
      new Set(request.accounts.map(grant => grant.username)).size !== request.accounts.length) throw new Error("Existing export context invalid");
  clearExportEditor(); exportEditContext = value;
  fields["export-edit-path"].value = request.path; fields["export-edit-writable"].checked = request.writable;
  fields["export-edit-current"].textContent = `当前：${request.export_name} · ${request.path || "整个工作区根（空路径）"} · ${request.writable ? "允许写入" : "只读"}。下方为拟保存值。`;
  for (const grant of request.accounts) {
    const row = document.createElement("div"); row.className = "export-account";
    const name = document.createElement("strong"); name.className = "export-account-name"; name.textContent = grant.username; row.appendChild(name);
    const access = document.createElement("input"), writable = document.createElement("input");
    access.type = writable.type = "checkbox"; access.checked = grant.access; writable.checked = grant.writable;
    for (const [input, text] of [[access, "允许读取此导出"], [writable, "允许写入此导出"]]) {
      const label = document.createElement("label"); label.className = "export-check";
      const caption = document.createElement("span"); caption.textContent = text; label.append(input, caption); row.appendChild(label);
    }
    fields["export-edit-accounts"].appendChild(row);
    access.addEventListener("change", () => { if (!access.checked) writable.checked = false; updateBusy(); });
    exportAccountControls.push({username: grant.username, access, writable});
  }
  fields["export-edit-detail"].textContent = "已核对当前配置与实际工作区锁。保存会再次核对摘要与目录身份；账号不可失去其最后一个读取授权。";
}

fields["export-edit-select"].addEventListener("change", () => { clearExportEditor(); updateBusy(); });
fields["export-edit-writable"].addEventListener("change", () => {
  updateBusy();
});
fields["export-edit-context"].addEventListener("click", async () => {
  if (busy || !stoppedVerified || !validExportName(fields["export-edit-select"].value)) return;
  clearExportEditor(); setBusy(true);
  try { showExportEditContext(await readJson("export-context", fields["export-edit-select"].value)); }
  catch (error) { clearExportEditor("无法核对既有导出、实际停止属主及工作区锁。请检查私有配置并重新确认停止。"); stoppedVerified = false; }
  finally { setBusy(false); }
});
fields["export-edit-save"].addEventListener("click", async () => {
  if (busy || !stoppedVerified || !exportEditContext) return;
  const request = JSON.parse(JSON.stringify(exportEditContext.request));
  request.path = fields["export-edit-path"].value; request.writable = fields["export-edit-writable"].checked;
  request.accounts = exportAccountControls.map(grant => ({username: grant.username, access: grant.access.checked, writable: grant.writable.checked}));
  let hex;
  try {
    assertValidUtf8Strings(request);
    if (utf8ByteLength(request.path) > 4096) throw new Error("Path too long");
    const bytes = new TextEncoder().encode(JSON.stringify(request));
    if (bytes.length > 32768) throw new Error("Export request exceeds bound");
    hex = Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
  } catch (error) { fields["export-edit-detail"].textContent = "拟保存的路径或请求超出文本预算，请缩短后再保存。"; return; }
  clearExportEditor("正在核对原配置、实际停止属主与目录身份，保存导出配置…");
  toggleContext = null; setBusy(true);
  try {
    const value = await readJson("export", hex);
    if (!value || value.format_version !== 1 || value.scope !== "fixed_ksu_instance" || value.update_confirmed !== true ||
        value.configuration_changed !== true || value.may_have_committed === true || value.export_name !== request.export_name ||
        value.path !== request.path || value.writable !== request.writable || value.control_owner_stopped !== true || value.service_started !== false ||
        value.requires_explicit_restart !== true || value.remote_backup_complete !== false || !restoreId(value.gateway_digest, 64) ||
        typeof value.backup !== "string" || !value.backup.startsWith("/data/adb/sync-extend/")) throw new Error("Export publication unconfirmed");
    clearRuntime("导出配置已保存，后台尚未启动。");
    // These cards describe the old configuration. Discard them until a fresh
    // gateway read rather than presenting old paths as the newly saved scope.
    fields.exports.textContent = ""; fields.exports.hidden = true;
    exportResults = new Map(); probeButtons = [];
    gatewayConfigured = false; gatewayDisabled = false;
    setStatus("gateway", "配置已保存", "旧导出列表已清除。请启动已有部署，再刷新读取当前配置并测试导出。");
    await readJson("toggle-context").then(showToggleContext);
    fields["export-edit-detail"].textContent = `导出 ${request.export_name} 已保存为 ${request.path || "整个工作区根（空路径）"}，旧配置已私有备份。请点击“启动已有部署”，再刷新并测试导出。`;
  } catch (error) {
    stoppedVerified = false; toggleContext = null;
    clearExportEditor("本次保存未确认，配置可能已改变。请重新确认停止并读取当前目录与权限，再决定下一步；不要直接重试。");
  } finally { setBusy(false); }
});

if (canUseBridge) {
  refresh();
} else {
  setBusy(false);
  setStatus("service", "未连接模块", "请在 KernelSU 管理器中打开此页面。", "warn");
  setStatus("gateway", "未连接模块", "网关配置由 KernelSU 模块提供。");
  setStatus("operation", "未连接模块", "请在 KernelSU 管理器中打开后执行本机调用。");
  clearRuntime("请在 KernelSU 管理器中连接当前模块后读取。");
}
