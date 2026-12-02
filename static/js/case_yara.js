/* SandAnalyze Modular Frontend — Case Workspaces, Evidence Onboarding & Structural YARA Generator */
(function () {
  "use strict";

  async function loadCasesBar() {
    const sel = document.getElementById("case-select");
    if (!sel) return;
    try {
      const data = await api("/api/cases");
      const cases = data.cases || [];
      sel.innerHTML = cases
        .map((c) => `<option value="${escapeHtml(c.id)}"${c.active ? " selected" : ""}>${escapeHtml(c.name)} (${c.sample_count})</option>`)
        .join("");
      const expLink = document.getElementById("case-export-btn");
      if (expLink) expLink.href = `/api/cases/${encodeURIComponent(data.active_case || "default")}/export`;
    } catch (_) {}
  }
  window.refreshCasesBar = loadCasesBar;

  function ensureSidebarAndInspectorVisible() {
    // Ensure left Binaries rail is visible
    document.body.classList.remove("sidebar-collapsed");
    const rail = document.getElementById("upload-dropzone");
    if (rail) rail.classList.remove("hidden");
    // Ensure Inspector window is open & focused
    const inspWin = document.getElementById("win-inspector");
    if (inspWin && typeof openWindow === "function") {
      openWindow("inspector");
    }
  }

  function resetInspectorForCase(caseName) {
    if (typeof state !== "undefined") {
      state.selectedSample = null;
      state.inspection = null;
    }
    const emptyEl = document.getElementById("inspector-empty");
    const contentEl = document.getElementById("inspector-content");
    if (contentEl) contentEl.classList.add("hidden");
    if (emptyEl) {
      emptyEl.classList.remove("hidden");
      const titleEl = emptyEl.querySelector(".empty-title");
      const subEl = emptyEl.querySelector(".empty-sub");
      if (titleEl) titleEl.textContent = `Workspace: ${caseName}`;
      if (subEl) subEl.textContent = "Upload a binary, RAM dump, PCAP, disk image, or document into this workspace, or select a sample from the left Binaries list.";
    }
  }

  async function openCaseEvidenceModal(caseName) {
    ensureSidebarAndInspectorVisible();
    let samples = [];
    try {
      const data = await api("/api/samples");
      samples = data.samples || [];
    } catch (_) {}

    const backdrop = document.createElement("div");
    backdrop.className = "modal-backdrop";
    backdrop.innerHTML = `
      <div class="modal-card" style="width:min(640px,94vw);max-height:86vh;display:flex;flex-direction:column;">
        <div class="modal-head">
          <span class="mono" style="font-weight:600;">Workspace Ready — ${escapeHtml(caseName)}</span>
          <button type="button" class="btn-xs" id="cw-close-btn">Close</button>
        </div>
        <div class="modal-body" style="overflow:auto;padding:14px;display:flex;flex-direction:column;gap:12px;">
          <div class="activity-block" style="margin:0;">
            <div class="pane-head">1. Upload Evidence to This Workspace</div>
            <div id="cw-dropzone" style="padding:18px 14px;text-align:center;border:1px dashed var(--border-hi);margin:10px;border-radius:4px;background:var(--bg);cursor:pointer;">
              <div style="font-size:13px;margin-bottom:6px;">Drag &amp; drop a file here, or click to browse</div>
              <div class="muted mono" style="font-size:11px;margin-bottom:10px;">Supports PE, ELF, Mach-O, APK, RAM (.raw/.vmem/.dmp), PCAP, UFED, MBR/Disk, PDF, EML, Firmware</div>
              <label class="btn btn-sm btn-primary" style="cursor:pointer;">
                Upload File &amp; Inspect
                <input type="file" id="cw-file-input" hidden />
              </label>
            </div>
          </div>

          <div class="activity-block" style="margin:0;">
            <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
              <span>2. Or Select an Existing Sample to Inspect (${samples.length})</span>
              <input type="text" id="cw-sample-filter" class="kbn-select" placeholder="Filter samples..." style="width:170px !important;height:22px;" />
            </div>
            <div id="cw-sample-list" style="max-height:220px;overflow:auto;padding:6px;">
              ${samples.length
                ? samples.map((s) => `
                  <button type="button" class="cw-pick-btn" data-name="${escapeHtml(s.name)}" style="width:100%;display:flex;justify-content:space-between;align-items:center;padding:6px 10px;margin-bottom:4px;background:var(--bg);border:1px solid var(--border);border-radius:3px;color:var(--text);cursor:pointer;text-align:left;">
                    <span class="mono" style="font-size:12px;">${escapeHtml(s.name)}</span>
                    <span class="mono muted" style="font-size:11px;">${typeof formatBytes === "function" ? formatBytes(s.size) : `${s.size} B`}</span>
                  </button>`).join("")
                : `<div class="muted" style="padding:10px;font-size:12px;">No samples in this workspace yet. Upload a file above to begin inspection.</div>`}
            </div>
          </div>
        </div>
      </div>`;
    document.body.appendChild(backdrop);

    const closeModal = () => backdrop.remove();
    backdrop.querySelector("#cw-close-btn")?.addEventListener("click", closeModal);
    backdrop.addEventListener("click", (e) => { if (e.target === backdrop) closeModal(); });

    const handleUpload = async (file) => {
      if (!file) return;
      closeModal();
      if (typeof uploadFile === "function") {
        await uploadFile(file);
        await loadCasesBar();
      }
    };

    const fileInp = backdrop.querySelector("#cw-file-input");
    fileInp?.addEventListener("change", (e) => {
      if (e.target.files?.[0]) handleUpload(e.target.files[0]);
    });

    const dz = backdrop.querySelector("#cw-dropzone");
    dz?.addEventListener("click", (e) => {
      if (e.target.tagName !== "INPUT" && e.target.tagName !== "LABEL") fileInp?.click();
    });
    dz?.addEventListener("dragover", (e) => { e.preventDefault(); dz.style.borderColor = "#60a5fa"; });
    dz?.addEventListener("dragleave", () => { dz.style.borderColor = "var(--border-hi)"; });
    dz?.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.style.borderColor = "var(--border-hi)";
      if (e.dataTransfer?.files?.[0]) handleUpload(e.dataTransfer.files[0]);
    });

    backdrop.querySelector("#cw-sample-filter")?.addEventListener("input", (ev) => {
      const q = (ev.target.value || "").trim().toLowerCase();
      backdrop.querySelectorAll(".cw-pick-btn").forEach((b) => {
        b.style.display = !q || (b.dataset.name || "").toLowerCase().includes(q) ? "flex" : "none";
      });
    });

    backdrop.querySelectorAll(".cw-pick-btn").forEach((btn) =>
      btn.addEventListener("click", async () => {
        const fn = btn.dataset.name;
        closeModal();
        if (fn && typeof selectSample === "function") {
          await selectSample(fn);
        }
      })
    );
  }

  function initCaseWorkspaces() {
    const sel = document.getElementById("case-select");
    const newBtn = document.getElementById("case-new-btn");
    if (!sel) return;

    sel.addEventListener("change", async () => {
      const cid = sel.value || "default";
      const label = sel.options[sel.selectedIndex]?.textContent || cid;
      try {
        await api(`/api/cases/${encodeURIComponent(cid)}/select`, { method: "POST" });
        await loadCasesBar();
        if (typeof loadSamples === "function") await loadSamples();
        resetInspectorForCase(label);
        ensureSidebarAndInspectorVisible();
        if (typeof showToast === "function") showToast(`Switched workspace to case: ${cid}`);
      } catch (err) {
        if (typeof showToast === "function") showToast(`Case switch failed: ${err.message}`);
      }
    });

    newBtn?.addEventListener("click", async () => {
      const name = typeof uiPrompt === "function"
        ? await uiPrompt("New DFIR Case Workspace", "Enter a case name (e.g. Case-IR-2026):", "")
        : null;
      if (!name || !name.trim()) return;
      const cleanName = name.trim();
      try {
        const res = await api("/api/cases", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name: cleanName }),
        });
        const cid = res.case?.id;
        if (cid) {
          await api(`/api/cases/${encodeURIComponent(cid)}/select`, { method: "POST" });
        }
        await loadCasesBar();
        if (typeof loadSamples === "function") await loadSamples();
        resetInspectorForCase(cleanName);
        if (typeof showToast === "function") showToast(`Created & switched to case: ${cleanName}`);
        // Immediately open the Upload / Sample Picker modal for the new workspace
        await openCaseEvidenceModal(cleanName);
      } catch (err) {
        if (typeof showToast === "function") showToast(`Create case failed: ${err.message}`);
      }
    });

    loadCasesBar();
  }

  window.openStructuralYaraModal = async function (filename) {
    if (!filename) return;
    try {
      const res = await api(`/api/yara/generate/${encodeURIComponent(filename)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const bd = document.getElementById("yara-gen-backdrop");
      const fnInp = document.getElementById("yara-gen-filename");
      const codeEl = document.getElementById("yara-gen-code");
      if (fnInp) fnInp.value = res.filename || "structural_rule.yar";
      if (codeEl) codeEl.value = res.rule || "";
      if (bd) bd.classList.remove("hidden");
    } catch (err) {
      if (typeof showToast === "function") showToast(`YARA generation failed: ${err.message}`);
    }
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initCaseWorkspaces);
  } else {
    initCaseWorkspaces();
  }
})();
