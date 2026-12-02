/* SandAnalyze Modular Frontend — Case Workspaces & Structural YARA Generator */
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

  function initCaseWorkspaces() {
    const sel = document.getElementById("case-select");
    const newBtn = document.getElementById("case-new-btn");
    if (!sel) return;

    sel.addEventListener("change", async () => {
      const cid = sel.value || "default";
      try {
        await api(`/api/cases/${encodeURIComponent(cid)}/select`, { method: "POST" });
        await loadCasesBar();
        if (typeof loadSamples === "function") await loadSamples();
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
      try {
        const res = await api("/api/cases", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name: name.trim() }),
        });
        const cid = res.case?.id;
        if (cid) {
          await api(`/api/cases/${encodeURIComponent(cid)}/select`, { method: "POST" });
        }
        await loadCasesBar();
        if (typeof loadSamples === "function") await loadSamples();
        if (typeof showToast === "function") showToast(`Created & switched to case: ${name.trim()}`);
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
