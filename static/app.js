const state = {
  env: null,
  samples: [],
  selectedSample: null,
  inspection: null,
  activeJobId: null,
  pollTimer: null,
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function showToast(msg) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add("hidden"), 3000);
}

function formatBytes(bytes) {
  if (bytes == null) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function api(url, options = {}) {
  const res = await fetch(url, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

/* ---------- Navigation Tabs ---------- */
function switchTab(tabName) {
  $$(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tabName}`));
}

$$(".tab").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));
$$(".subtab").forEach((btn) => {
  btn.addEventListener("click", () => {
    $$(".subtab").forEach((b) => b.classList.toggle("active", b === btn));
    $$(".subtab-panel").forEach((p) => p.classList.toggle("active", p.id === `subtab-${btn.dataset.subtab}`));
  });
});

/* ---------- Environment & Profiles ---------- */
async function loadEnvironment() {
  try {
    const env = await api("/api/status");
    state.env = env;

    const deps = env.dependencies || {};
    $("#env-badges").innerHTML = `
      <span class="badge ${deps.qiling ? "badge-ok" : "badge-warn"}">Qiling: ${deps.qiling ? "Ready" : "Missing"}</span>
      <span class="badge ${deps.capstone ? "badge-ok" : "badge-warn"}">Capstone: ${deps.capstone ? "Ready" : "Missing"}</span>
      <span class="badge ${deps.pefile ? "badge-ok" : "badge-info"}">pefile: ${deps.pefile ? "Installed" : "Fallback"}</span>
      <span class="badge badge-info">${escapeHtml(env.os)} · ${env.rootfs_count} rootfs</span>
    `;

    // Populate sandbox profiles
    const modeSelect = $("#sb-mode");
    modeSelect.innerHTML = env.profiles
      .filter((p) => p.id !== "shellcode")
      .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)} (${escapeHtml(p.os)})</option>`)
      .join("");
    updateProfileOptions();

    // Populate Environment tab
    $("#env-detail-cards").innerHTML = `
      <div class="stat-card"><span class="stat-label">Python</span><strong>${escapeHtml(env.python_version)}</strong></div>
      <div class="stat-card"><span class="stat-label">Host OS / Arch</span><strong>${escapeHtml(env.os)} / ${escapeHtml(env.arch)}</strong></div>
      <div class="stat-card"><span class="stat-label">Qiling Framework</span><strong>${deps.qiling ? "Installed" : "Not Installed"}</strong></div>
      <div class="stat-card"><span class="stat-label">Capstone Disasm</span><strong>${deps.capstone ? "Installed" : "Not Installed"}</strong></div>
      <div class="stat-card"><span class="stat-label">Windows DLLs</span><strong>${env.windows_rootfs_ready ? "Detected" : "Not Collected"}</strong></div>
    `;

    $("#rootfs-grid").innerHTML = (env.rootfs || [])
      .map((r) => `<div class="rootfs-chip">${escapeHtml(r.name)}</div>`)
      .join("") || `<div class="empty-state">No rootfs folders found.</div>`;
  } catch (err) {
    showToast(`Failed to load environment: ${err.message}`);
  }
}

function updateProfileOptions() {
  const mode = $("#sb-mode").value;
  const profile = state.env?.profiles?.find((p) => p.id === mode);
  $("#sb-mode-desc").textContent = profile ? profile.description : "";

  $("#opt-windows-sandbox").classList.toggle("hidden", mode !== "windows_sandbox");
  $("#opt-windows-disk").classList.toggle("hidden", mode !== "windows_disk");
  $("#opt-linux").classList.toggle("hidden", !mode.startsWith("linux_") && !mode.startsWith("freebsd_"));
}

$("#sb-mode").addEventListener("change", updateProfileOptions);

/* ---------- Samples ---------- */
async function loadSamples() {
  const data = await api("/api/samples");
  state.samples = data.samples || [];

  const list = $("#sample-list");
  if (!state.samples.length) {
    list.innerHTML = `<div class="empty-state">No binaries in exefiles/</div>`;
  } else {
    list.innerHTML = state.samples
      .map(
        (s) => `
        <div class="sample-item ${state.selectedSample === s.name ? "active" : ""}" data-name="${escapeHtml(s.name)}">
          <span class="sample-name">${escapeHtml(s.name)}</span>
          <span class="sample-size">${formatBytes(s.size)}</span>
        </div>`
      )
      .join("");
    $$(".sample-item").forEach((el) =>
      el.addEventListener("click", () => selectSample(el.dataset.name))
    );
  }

  const sbSelect = $("#sb-sample");
  const prev = sbSelect.value;
  sbSelect.innerHTML = state.samples
    .map((s) => `<option value="${escapeHtml(s.name)}">${escapeHtml(s.name)} (${formatBytes(s.size)})</option>`)
    .join("");
  if (prev && state.samples.some((s) => s.name === prev)) {
    sbSelect.value = prev;
  } else if (state.selectedSample) {
    sbSelect.value = state.selectedSample;
  }
}

async function selectSample(filename) {
  state.selectedSample = filename;
  $$(".sample-item").forEach((el) => el.classList.toggle("active", el.dataset.name === filename));
  $("#sb-sample").value = filename;

  try {
    const report = await api(`/api/inspect/${encodeURIComponent(filename)}`);
    state.inspection = report;
    renderInspection(report);
  } catch (err) {
    showToast(`Inspection error: ${err.message}`);
  }
}

function renderInspection(r) {
  $("#inspector-empty").classList.add("hidden");
  $("#inspector-content").classList.remove("hidden");

  $("#insp-filename").textContent = r.filename;
  $("#insp-meta").textContent = `${r.format} · ${r.arch}${r.bits ? ` (${r.bits}-bit)` : ""}`;
  $("#stat-format").textContent = r.format || "Unknown";
  $("#stat-arch").textContent = r.bits ? `${r.arch} (${r.bits}-bit)` : r.arch || "—";
  $("#stat-entry").textContent = r.entry_point || "N/A";
  $("#stat-size").textContent = formatBytes(r.size);
  $("#stat-entropy").textContent = `${r.entropy} / 8.0`;
  $("#stat-hint").textContent = r.platform_hint || "—";

  // Hashes
  $("#insp-hashes").innerHTML = ["md5", "sha1", "sha256"]
    .map(
      (k) => `
      <div class="hash-row">
        <strong>${k.toUpperCase()}</strong>
        <code>${escapeHtml(r.hashes?.[k] || "")}</code>
      </div>`
    )
    .join("");

  // Disassembly
  const disasm = r.disassembly || [];
  $("#insp-disasm-body").innerHTML = disasm.length
    ? disasm
        .map(
          (i) => `
          <tr>
            <td class="asm-addr">${escapeHtml(i.address)}</td>
            <td class="asm-bytes">${escapeHtml(i.bytes)}</td>
            <td class="asm-mnem">${escapeHtml(i.mnemonic)}</td>
            <td class="asm-op">${escapeHtml(i.op_str)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="4" class="muted">No disassembly available for this file.</td></tr>`;

  // Sections
  const sections = r.sections || [];
  $("#insp-sections-body").innerHTML = sections.length
    ? sections
        .map(
          (s) => `
          <tr>
            <td class="mono">${escapeHtml(s.name)}</td>
            <td class="mono">${escapeHtml(s.virtual_address)}</td>
            <td>${formatBytes(s.virtual_size)}</td>
            <td>${formatBytes(s.raw_size)}</td>
            <td>${s.entropy}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="muted">No section table parsed.</td></tr>`;

  // Imports
  const imports = r.imports || [];
  $("#insp-imports-body").innerHTML = imports.length
    ? imports
        .map(
          (imp) => `
          <div class="import-dll">
            <strong>${escapeHtml(imp.dll)}</strong>
            <ul>${imp.functions.map((fn) => `<li>${escapeHtml(fn)}</li>`).join("")}</ul>
          </div>`
        )
        .join("")
    : `<div class="empty-state">No PE import table available (install <code>pefile</code> for full Windows import parsing).</div>`;

  // Strings
  renderStrings();

  // Hexdump
  const hex = (r.hexdump || []).map((row) => `${row.offset}  ${row.hex}  |${row.ascii}|`).join("\n");
  $("#insp-hexdump-box").textContent = hex || "Empty file";
}

function renderStrings() {
  const all = state.inspection?.strings || [];
  const q = ($("#strings-filter").value || "").toLowerCase();
  const filtered = q ? all.filter((s) => s.toLowerCase().includes(q)) : all;
  $("#strings-count").textContent = `${filtered.length} / ${all.length} strings`;
  $("#insp-strings-box").textContent = filtered.join("\n") || "No matching strings.";
}

$("#strings-filter").addEventListener("input", renderStrings);

$("#send-to-sandbox-btn").addEventListener("click", () => {
  if (!state.inspection) return;
  $("#sb-sample").value = state.inspection.filename;

  const hint = state.inspection.platform_hint;
  const arch = (state.inspection.arch || "").toLowerCase();
  let mode = "windows_sandbox";
  if (hint === "windows_disk") mode = "windows_disk";
  else if (hint === "android") mode = arch === "arm64" ? "android_arm64" : "android_arm";
  else if (hint === "ios") mode = "ios_arm64";
  else if (hint === "freebsd") mode = "freebsd_x86_64";
  else if (hint === "linux") mode = arch === "arm" ? "linux_arm" : arch === "x86" ? "linux_x86" : "linux_x86_64";

  $("#sb-mode").value = mode;
  updateProfileOptions();
  switchTab("sandbox");
});

$("#delete-sample-btn").addEventListener("click", async () => {
  if (!state.selectedSample) return;
  if (!confirm(`Delete ${state.selectedSample} from exefiles/?`)) return;
  try {
    await api(`/api/samples/${encodeURIComponent(state.selectedSample)}`, { method: "DELETE" });
    showToast(`Deleted ${state.selectedSample}`);
    state.selectedSample = null;
    state.inspection = null;
    $("#inspector-content").classList.add("hidden");
    $("#inspector-empty").classList.remove("hidden");
    await loadSamples();
  } catch (err) {
    showToast(`Delete failed: ${err.message}`);
  }
});

/* ---------- File Upload ---------- */
async function uploadFile(file) {
  const fd = new FormData();
  fd.append("file", file);
  try {
    const res = await api("/api/samples/upload", { method: "POST", body: fd });
    showToast(`Uploaded ${res.filename}`);
    await loadSamples();
    await selectSample(res.filename);
  } catch (err) {
    showToast(`Upload failed: ${err.message}`);
  }
}

$("#file-upload-input").addEventListener("change", (e) => {
  if (e.target.files?.[0]) uploadFile(e.target.files[0]);
  e.target.value = "";
});

const dropzone = $("#upload-dropzone");
dropzone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropzone.classList.add("dragover");
});
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  if (e.dataTransfer.files?.[0]) uploadFile(e.dataTransfer.files[0]);
});

$("#refresh-samples-btn").addEventListener("click", loadSamples);

/* ---------- Sandbox Jobs ---------- */
async function startJob(payload) {
  try {
    const job = await api("/api/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    state.activeJobId = job.id;
    switchTab("sandbox");
    renderJob(job);
    startPollingJob(job.id);
    loadJobList();
  } catch (err) {
    showToast(`Failed to launch job: ${err.message}`);
  }
}

$("#sandbox-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const payload = {
    filename: $("#sb-sample").value,
    mode: $("#sb-mode").value,
    arch: $("#sb-arch").value,
    debugger: $("#sb-debugger").value,
    verbose: $("#sb-verbose").value,
    timeout: Number($("#sb-timeout").value) || 0,
    hook_getprocaddress: $("#sb-hook-gpa").checked,
    drive_id: Number($("#sb-drive-id").value) || 0,
    patch_addr: $("#sb-patch-addr").value.trim() || null,
    patch_hex: $("#sb-patch-hex").value.trim() || null,
    patch_target: $("#sb-patch-target").value.trim() || null,
    mem_snapshot: $("#sb-mem-snapshot").checked,
  };
  startJob(payload);
});

$("#stop-job-btn").addEventListener("click", async () => {
  if (!state.activeJobId) return;
  try {
    const job = await api(`/api/jobs/${state.activeJobId}/stop`, { method: "POST" });
    renderJob(job);
    loadJobList();
  } catch (err) {
    showToast(`Stop failed: ${err.message}`);
  }
});

function renderJob(job) {
  $("#active-job-meta").textContent = `Job #${job.id} · ${job.mode} · ${job.target} · debugger=${job.debugger}`;
  const badge = $("#active-job-status");
  badge.textContent = job.status.toUpperCase();
  badge.className = "badge " + (
    job.status === "completed" ? "badge-ok" :
    job.status === "running" ? "badge-info" :
    job.status === "stopped" ? "badge-warn" : "badge-err"
  );

  $("#stop-job-btn").classList.toggle("hidden", job.status !== "running");

  const term = $("#job-console");
  const logs = job.logs || [];
  term.textContent = logs.length ? logs.join("\n") : "[*] Waiting for output…";
  term.scrollTop = term.scrollHeight;
}

function startPollingJob(jobId) {
  clearInterval(state.pollTimer);
  state.pollTimer = setInterval(async () => {
    try {
      const job = await api(`/api/jobs/${jobId}`);
      if (state.activeJobId === jobId) renderJob(job);
      if (job.status !== "running") {
        clearInterval(state.pollTimer);
        loadJobList();
      }
    } catch {
      clearInterval(state.pollTimer);
    }
  }, 800);
}

async function loadJobList() {
  try {
    const data = await api("/api/jobs");
    const jobs = data.jobs || [];
    const container = $("#job-mini-list");
    if (!jobs.length) {
      container.innerHTML = `<div class="empty-state">No jobs yet</div>`;
      return;
    }
    container.innerHTML = jobs
      .slice(0, 8)
      .map(
        (j) => `
        <div class="job-mini-item" data-job="${escapeHtml(j.id)}">
          <div>
            <div class="sample-name">${escapeHtml(j.target)}</div>
            <div class="sample-size">${escapeHtml(j.mode)}</div>
          </div>
          <span class="badge ${
            j.status === "completed" ? "badge-ok" :
            j.status === "running" ? "badge-info" :
            j.status === "stopped" ? "badge-warn" : "badge-err"
          }">${escapeHtml(j.status)}</span>
        </div>`
      )
      .join("");
    $$(".job-mini-item").forEach((el) =>
      el.addEventListener("click", async () => {
        const job = await api(`/api/jobs/${el.dataset.job}`);
        state.activeJobId = job.id;
        renderJob(job);
        switchTab("sandbox");
        if (job.status === "running") startPollingJob(job.id);
      })
    );
  } catch {
    // ignore
  }
}

/* ---------- Shellcode Lab ---------- */
$("#sc-disasm-btn").addEventListener("click", async () => {
  try {
    const res = await api("/api/disasm/shellcode", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        hex: $("#sc-hex").value,
        arch: $("#sc-arch").value,
      }),
    });
    const body = $("#sc-disasm-body");
    body.innerHTML = res.instructions.length
      ? res.instructions
          .map(
            (i) => `
            <tr>
              <td class="asm-addr">${escapeHtml(i.address)}</td>
              <td class="asm-bytes">${escapeHtml(i.bytes)}</td>
              <td class="asm-mnem">${escapeHtml(i.mnemonic)}</td>
              <td class="asm-op">${escapeHtml(i.op_str)}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="muted">No instructions decoded (check Capstone installation or hex bytes).</td></tr>`;
  } catch (err) {
    showToast(`Disassembly failed: ${err.message}`);
  }
});

$("#sc-run-btn").addEventListener("click", () => {
  startJob({
    mode: "shellcode",
    target_os: $("#sc-os").value,
    arch: $("#sc-arch").value,
    shellcode_hex: $("#sc-hex").value,
    debugger: "nodebug",
    verbose: "disasm",
    timeout: 5000,
  });
});

/* ---------- Init ---------- */
(async function init() {
  await Promise.all([loadEnvironment(), loadSamples(), loadJobList()]);
  if (state.samples.length) {
    selectSample(state.samples[0].name);
  }
})();
