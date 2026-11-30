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
  el._timer = setTimeout(() => el.classList.add("hidden"), 2800);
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

/* Navigation */
function switchTab(tabName) {
  $$(".nav-tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  $$(".view").forEach((v) => v.classList.toggle("active", v.id === `tab-${tabName}`));
}

$$(".nav-tab").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));
$$(".subtab").forEach((btn) => {
  btn.addEventListener("click", () => {
    $$(".subtab").forEach((b) => b.classList.toggle("active", b === btn));
    $$(".subview").forEach((v) => v.classList.toggle("active", v.id === `subtab-${btn.dataset.subtab}`));
  });
});

/* Environment */
async function loadEnvironment() {
  try {
    const env = await api("/api/status");
    state.env = env;
    const deps = env.dependencies || {};

    $("#env-status-bar").innerHTML = `
      <span class="status-item"><span class="dot ${deps.qiling ? "dot-ok" : "dot-warn"}"></span>qiling</span>
      <span class="status-item"><span class="dot ${deps.capstone ? "dot-ok" : "dot-warn"}"></span>capstone</span>
      <span class="status-item"><span class="dot ${deps.pefile ? "dot-ok" : "dot-warn"}"></span>pefile</span>
      <span class="status-item">${escapeHtml(env.os)}</span>
    `;

    const modeSelect = $("#sb-mode");
    modeSelect.innerHTML = env.profiles
      .filter((p) => p.id !== "shellcode")
      .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)}</option>`)
      .join("");
    updateProfileOptions();

    $("#env-detail-cards").innerHTML = `
      <div class="kv"><span class="k">Python</span><span class="v mono">${escapeHtml(env.python_version)}</span></div>
      <div class="kv"><span class="k">Host</span><span class="v mono">${escapeHtml(env.os)} / ${escapeHtml(env.arch)}</span></div>
      <div class="kv"><span class="k">Qiling</span><span class="v">${deps.qiling ? "Installed" : "Not installed"}</span></div>
      <div class="kv"><span class="k">Capstone</span><span class="v">${deps.capstone ? "Installed" : "Not installed"}</span></div>
      <div class="kv"><span class="k">Windows DLLs</span><span class="v">${env.windows_rootfs_ready ? "Present" : "Missing"}</span></div>
    `;

    $("#rootfs-grid").innerHTML = (env.rootfs || [])
      .map((r) => `<div class="rootfs-item">${escapeHtml(r.name)}</div>`)
      .join("") || `<div class="empty-line">No rootfs directories found.</div>`;
  } catch (err) {
    showToast(`Environment error: ${err.message}`);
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

/* Samples */
async function loadSamples() {
  const data = await api("/api/samples");
  state.samples = data.samples || [];

  const list = $("#sample-list");
  if (!state.samples.length) {
    list.innerHTML = `<div class="empty-line">No binaries uploaded. Drop a file here or click Upload.</div>`;
  } else {
    list.innerHTML = state.samples
      .map(
        (s) => `
        <div class="file-row ${state.selectedSample === s.name ? "active" : ""}" data-name="${escapeHtml(s.name)}">
          <span class="file-name">${escapeHtml(s.name)}</span>
          <span class="file-size">${formatBytes(s.size)}</span>
        </div>`
      )
      .join("");
    $$(".file-row").forEach((el) => el.addEventListener("click", () => selectSample(el.dataset.name)));
  }

  const sbSelect = $("#sb-sample");
  const prev = sbSelect.value;
  if (!state.samples.length) {
    sbSelect.innerHTML = `<option value="">No uploaded binaries</option>`;
  } else {
    sbSelect.innerHTML = state.samples
      .map((s) => `<option value="${escapeHtml(s.name)}">${escapeHtml(s.name)}</option>`)
      .join("");
    if (prev && state.samples.some((s) => s.name === prev)) {
      sbSelect.value = prev;
    } else if (state.selectedSample) {
      sbSelect.value = state.selectedSample;
    }
  }
}

async function selectSample(filename) {
  state.selectedSample = filename;
  $$(".file-row").forEach((el) => el.classList.toggle("active", el.dataset.name === filename));
  $("#sb-sample").value = filename;

  try {
    const report = await api(`/api/inspect/${encodeURIComponent(filename)}`);
    state.inspection = report;
    renderInspection(report);
  } catch (err) {
    showToast(`Inspection failed: ${err.message}`);
  }
}

function renderInspection(r) {
  $("#inspector-empty").classList.add("hidden");
  $("#inspector-content").classList.remove("hidden");

  $("#insp-filename").textContent = r.filename;
  $("#insp-meta").textContent = `${r.format} ${r.arch}${r.bits ? ` (${r.bits}-bit)` : ""}`;
  $("#stat-format").textContent = r.format || "Unknown";
  $("#stat-arch").textContent = r.bits ? `${r.arch} (${r.bits}-bit)` : r.arch || "—";
  $("#stat-entry").textContent = r.entry_point || "—";
  $("#stat-size").textContent = formatBytes(r.size);
  $("#stat-entropy").textContent = `${r.entropy}`;
  $("#stat-hint").textContent = r.platform_hint || "—";

  $("#insp-hashes").innerHTML = ["md5", "sha1", "sha256"]
    .map((k) => `<span><strong>${k.toUpperCase()}</strong>${escapeHtml(r.hashes?.[k] || "")}</span>`)
    .join("");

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
    : `<tr><td colspan="4" class="muted">No disassembly available.</td></tr>`;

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
            <td class="mono">${s.entropy}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="muted">No sections parsed.</td></tr>`;

  const imports = r.imports || [];
  $("#insp-imports-body").innerHTML = imports.length
    ? imports
        .map(
          (imp) => `
          <div class="import-group">
            <strong>${escapeHtml(imp.dll)}</strong>
            <ul>${imp.functions.map((fn) => `<li>${escapeHtml(fn)}</li>`).join("")}</ul>
          </div>`
        )
        .join("")
    : `<div class="empty-line">No imports parsed.</div>`;

  renderStrings();

  const hex = (r.hexdump || []).map((row) => `${row.offset}  ${row.hex}  |${row.ascii}|`).join("\n");
  $("#insp-hexdump-box").textContent = hex || "";
}

function renderStrings() {
  const all = state.inspection?.strings || [];
  const q = ($("#strings-filter").value || "").toLowerCase();
  const filtered = q ? all.filter((s) => s.toLowerCase().includes(q)) : all;
  $("#strings-count").textContent = `${filtered.length} / ${all.length}`;
  $("#insp-strings-box").textContent = filtered.join("\n");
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
  if (!confirm(`Delete ${state.selectedSample}?`)) return;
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

/* Upload */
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

/* Jobs */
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
    showToast(`Job failed: ${err.message}`);
  }
}

$("#sandbox-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const sample = $("#sb-sample").value;
  if (!sample) {
    showToast("Upload and select a target binary first.");
    return;
  }
  startJob({
    filename: sample,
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
  });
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
  $("#active-job-meta").textContent = `#${job.id} ${job.mode} ${job.target}`;
  const tag = $("#active-job-status");
  tag.textContent = job.status;
  tag.className = `status-tag ${job.status}`;
  $("#stop-job-btn").classList.toggle("hidden", job.status !== "running");

  const term = $("#job-console");
  term.textContent = (job.logs || []).join("\n");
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
      container.innerHTML = `<div class="empty-line">No jobs run yet.</div>`;
      return;
    }
    container.innerHTML = jobs
      .slice(0, 12)
      .map(
        (j) => `
        <div class="job-row" data-job="${escapeHtml(j.id)}">
          <span class="file-name">${escapeHtml(j.target)}</span>
          <span class="status-tag ${escapeHtml(j.status)}">${escapeHtml(j.status)}</span>
        </div>`
      )
      .join("");
    $$(".job-row").forEach((el) =>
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

/* Shellcode */
$("#sc-disasm-btn").addEventListener("click", async () => {
  const hex = $("#sc-hex").value.trim();
  if (!hex) {
    showToast("Enter hex bytes first.");
    return;
  }
  try {
    const res = await api("/api/disasm/shellcode", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hex, arch: $("#sc-arch").value }),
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
      : `<tr><td colspan="4" class="muted">No instructions decoded.</td></tr>`;
  } catch (err) {
    showToast(`Disassembly error: ${err.message}`);
  }
});

$("#sc-run-btn").addEventListener("click", () => {
  const hex = $("#sc-hex").value.trim();
  if (!hex) {
    showToast("Enter hex bytes first.");
    return;
  }
  startJob({
    mode: "shellcode",
    target_os: $("#sc-os").value,
    arch: $("#sc-arch").value,
    shellcode_hex: hex,
    debugger: "nodebug",
    verbose: "disasm",
    timeout: 5000,
  });
});

/* Init */
(async function init() {
  await Promise.all([loadEnvironment(), loadSamples(), loadJobList()]);
})();
