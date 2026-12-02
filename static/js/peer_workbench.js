// SandAnalyze <-> SandAcquire Live Remote Endpoint Workbench (TLS 1.2/1.3 + AES-256-GCM)
// Allows pairing remote Windows/Android/macOS endpoints, browsing files/directories,
// running local triage on the endpoint, triggering remote disk/RAM acquisition,
// and streaming encrypted images directly into the active SandAnalyze case.

(function () {
  let _peers = [];
  let _activePeerId = null;
  let _peerJobTimer = null;

  function _esc(s) {
    return typeof escapeHtml === "function"
      ? escapeHtml(s)
      : String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  function _fmtB(b) {
    return typeof formatBytes === "function" ? formatBytes(b) : `${b || 0} B`;
  }
  function _toast(m) {
    if (typeof showToast === "function") showToast(m);
  }
  async function _req(url, opts = {}) {
    if (typeof api === "function") return api(url, opts);
    const r = await fetch(url, opts);
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
    return d;
  }

  function openLivePeersModal() {
    document.querySelectorAll(".peer-wb-backdrop").forEach((el) => el.remove());
    const backdrop = document.createElement("div");
    backdrop.className = "ui-modal-backdrop peer-wb-backdrop";
    backdrop.innerHTML = `
      <div class="ui-modal" style="width:min(1060px,calc(100vw - 28px));max-height:88vh;" role="dialog" aria-modal="true">
        <div class="ui-modal-head" style="height:38px;padding:0 12px;">
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="ui-modal-title mono">SandAcquire Live Peers</span>
            <span class="upd-status-pill ok">TLS 1.3 + AES-256-GCM</span>
          </div>
          <div style="display:flex;gap:6px;">
            <button type="button" class="btn-xs" id="peer-wb-refresh">Refresh</button>
            <button type="button" class="btn-xs" id="peer-wb-close">Close</button>
          </div>
        </div>
        <div class="ui-modal-body" style="padding:12px;overflow:auto;display:grid;grid-template-columns:280px 1fr;gap:12px;min-height:520px;">
          <!-- Left: Wazuh-Style Auto-Enroll + Manual Pair + Connected Endpoints -->
          <div style="display:flex;flex-direction:column;gap:10px;min-width:0;">
            <div class="activity-block kbn-table-card" style="margin:0;">
              <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;">
                <span>Auto-Enroll Agent (Wazuh-Style)</span>
                <button type="button" class="btn-xs btn-primary" id="peer-gen-tok-btn">Generate Token</button>
              </div>
              <div id="peer-enroll-box" style="padding:8px;font-size:11px;" class="muted mono">Click "Generate Token" to issue a 10-min enrollment code. SandAcquire auto-fetches its unique AES-256-GCM key &amp; TLS pin.</div>
            </div>
            <div class="activity-block kbn-table-card" style="margin:0;">
              <div class="pane-head kbn-table-head">Direct Pair (Inbound Peer)</div>
              <div style="padding:9px;display:flex;flex-direction:column;gap:7px;">
                <textarea id="peer-bundle-in" rows="2" placeholder='Paste Pairing Bundle JSON from SandAcquire (or fill fields below)' style="width:100%;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:3px;padding:6px;"></textarea>
                <input id="peer-url-in" type="text" placeholder="https://192.168.1.50:8766" style="height:26px;padding:0 8px;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:3px;" />
                <input id="peer-key-in" type="text" placeholder="64-hex AES-256-GCM Key" style="height:26px;padding:0 8px;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:3px;" />
                <input id="peer-fp-in" type="text" placeholder="TLS Cert SHA-256 (optional pin)" style="height:26px;padding:0 8px;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:3px;" />
                <button type="button" class="btn btn-sm btn-primary" id="peer-pair-btn">Pair &amp; Verify TLS+AES</button>
              </div>
            </div>
            <div class="activity-block kbn-table-card" style="margin:0;flex:1;min-height:180px;">
              <div class="pane-head kbn-table-head">Paired Endpoints</div>
              <div id="peer-list-box" style="padding:6px;display:flex;flex-direction:column;gap:5px;overflow:auto;"></div>
            </div>
          </div>

          <!-- Right: Remote Control Workspace -->
          <div id="peer-detail-pane" style="display:flex;flex-direction:column;gap:10px;min-width:0;overflow:auto;">
            <div class="activity-block" style="padding:18px;text-align:center;" class="muted">
              <div class="mono muted">Select or pair a SandAcquire endpoint on the left to browse remote files, inspect locally, or acquire disk/memory over TLS + AES-256-GCM.</div>
            </div>
          </div>
        </div>
      </div>`;
    document.body.appendChild(backdrop);

    let _listRefreshTimer = null;
    const closeModal = () => {
      if (_peerJobTimer) { clearInterval(_peerJobTimer); _peerJobTimer = null; }
      if (_listRefreshTimer) { clearInterval(_listRefreshTimer); _listRefreshTimer = null; }
      backdrop.remove();
    };
    backdrop.querySelector("#peer-wb-close").addEventListener("click", closeModal);
    backdrop.addEventListener("click", (e) => { if (e.target === backdrop) closeModal(); });

    const _peerCall = (peer, cmd, payload = {}) => {
      if (peer.mode === "reverse") {
        return _req(`/api/peers/reverse/${encodeURIComponent(peer.id)}/exec`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cmd, payload }),
        });
      }
      return _req(`/api/peers/${encodeURIComponent(peer.id)}/${cmd}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
    };

    const renderPeerList = () => {
      const box = backdrop.querySelector("#peer-list-box");
      if (!_peers.length) {
        box.innerHTML = `<div class="muted mono" style="padding:8px;font-size:11px;">No paired endpoints yet. Generate an Auto-Enroll token above or pair a direct peer.</div>`;
        return;
      }
      box.innerHTML = _peers.map((p) => `
        <div class="peer-item" data-id="${_esc(p.id)}" style="padding:7px 8px;border-radius:3px;border:1px solid ${p.id === _activePeerId ? "#3b82f6" : "var(--border)"};background:${p.id === _activePeerId ? "rgba(59,130,246,0.12)" : "var(--bg)"};cursor:pointer;display:flex;flex-direction:column;gap:3px;">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
            <strong class="mono" style="font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${_esc(p.name)}</strong>
            <span class="kbn-src-badge">${_esc(p.os || "?")}/${_esc(p.arch || "?")}</span>
          </div>
          <div class="mono muted" style="font-size:10px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${p.mode === "reverse" ? `Agent: ${_esc(p.id)}` : _esc(p.url)}</div>
          <div style="display:flex;justify-content:space-between;align-items:center;margin-top:2px;">
            ${p.mode === "reverse"
              ? `<span class="rh-status-pill valid" style="font-size:9px;padding:1px 5px;">AUTO-ENROLLED</span>`
              : `<span class="mono muted" style="font-size:9.5px;">TLS: ${_esc((p.tls_fingerprint || "").slice(0, 12))}…</span>`}
            <button type="button" class="btn-xs peer-del-btn" data-id="${_esc(p.id)}" data-mode="${_esc(p.mode || "direct")}">Remove</button>
          </div>
        </div>`).join("");

      box.querySelectorAll(".peer-item").forEach((el) => {
        el.addEventListener("click", (ev) => {
          if (ev.target.closest(".peer-del-btn")) return;
          _activePeerId = el.dataset.id;
          renderPeerList();
          renderActivePeer();
        });
      });
      box.querySelectorAll(".peer-del-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = btn.dataset.id;
          const mode = btn.dataset.mode;
          try {
            if (mode === "reverse") {
              await _req(`/api/peers/reverse/${encodeURIComponent(id)}`, { method: "DELETE" });
            } else {
              await _req(`/api/peers/${encodeURIComponent(id)}`, { method: "DELETE" });
            }
            if (_activePeerId === id) _activePeerId = null;
            await loadPeers(true);
          } catch (err) {
            _toast(err.message);
          }
        });
      });
    };

    const renderActivePeer = async () => {
      const pane = backdrop.querySelector("#peer-detail-pane");
      const peer = _peers.find((p) => p.id === _activePeerId);
      if (!peer) {
        pane.innerHTML = `<div class="activity-block" style="padding:18px;"><div class="mono muted">Select or pair a SandAcquire endpoint on the left.</div></div>`;
        return;
      }
      pane.innerHTML = `
        <div class="upd-meta-bar">
          <span class="mono"><strong>${_esc(peer.name)}</strong> · <span class="kbn-src-badge">${_esc(peer.os)}/${_esc(peer.arch)}</span> · <span class="muted">${_esc(peer.url)}</span></span>
          <div style="display:flex;gap:6px;">
            <button type="button" class="btn-xs" id="peer-tab-acq">Disk &amp; Memory Acquisition</button>
            <button type="button" class="btn-xs" id="peer-tab-fs">Remote File Explorer</button>
          </div>
        </div>
        <div id="peer-tab-body" style="display:flex;flex-direction:column;gap:10px;"></div>`;

      const showAcqTab = async () => {
        const body = pane.querySelector("#peer-tab-body");
        body.innerHTML = `
          <div class="activity-block kbn-table-card" style="margin:0;">
            <div class="pane-head kbn-table-head">Remote Disks, Partitions &amp; Memory Sources</div>
            <div id="peer-devs-box" class="kbn-table-scroll" style="max-height:200px;padding:8px;"><span class="muted mono">Querying encrypted peer devices...</span></div>
          </div>
          <div class="activity-block kbn-table-card" style="margin:0;">
            <div class="pane-head kbn-table-head">Remote Acquisition Command</div>
            <div style="padding:10px;display:grid;grid-template-columns:120px 1fr 1fr 90px;gap:8px;align-items:end;">
              <div><label class="rh-meta-k">Mode</label><select id="ra-mode" class="kbn-select" style="width:100%;height:28px;"><option value="disk">disk</option><option value="mem">mem</option><option value="both">both</option></select></div>
              <div><label class="rh-meta-k">Source (click row above or pid:PID)</label><input id="ra-src" type="text" value="auto" style="width:100%;height:28px;padding:0 8px;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:3px;" /></div>
              <div><label class="rh-meta-k">Remote Output Path (optional)</label><input id="ra-out" type="text" placeholder="Auto on endpoint" style="width:100%;height:28px;padding:0 8px;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:3px;" /></div>
              <div><label class="rh-meta-k">Max MB</label><input id="ra-max" type="number" min="0" value="0" style="width:100%;height:28px;padding:0 8px;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:3px;" /></div>
            </div>
            <div style="padding:0 10px 10px;display:flex;justify-content:flex-end;">
              <button type="button" class="btn btn-sm btn-primary" id="ra-start-btn">Start Remote Acquisition</button>
            </div>
          </div>
          <div id="ra-job-box"></div>`;

        try {
          const d = await _peerCall(peer, "devices", {});
          const all = [...(d.disks || []), ...(d.memory || [])];
          const db = body.querySelector("#peer-devs-box");
          db.style.padding = "0";
          db.innerHTML = `<table class="kbn-table"><thead><tr><th style="width:85px;">Kind</th><th>Path</th><th style="width:90px;">Size</th><th style="width:85px;">Access</th></tr></thead><tbody>${all.map((x) => `
            <tr class="kbn-row sev-info ra-dev-row" data-kind="${_esc(x.kind)}" data-path="${_esc(x.path)}" style="cursor:pointer;">
              <td><span class="kbn-cat-badge">${_esc(x.kind)}</span></td>
              <td class="mono">${_esc(x.path)} <span class="muted" style="font-size:10.5px;">${_esc(x.label)}</span></td>
              <td class="mono muted">${x.size_bytes > 0 ? _fmtB(x.size_bytes) : "dynamic"}</td>
              <td><span class="fa-badge ${x.readable ? "sev-info" : "sev-high"}">${x.readable ? "OK" : "NO-PERM"}</span></td>
            </tr>`).join("")}</tbody></table>`;
          db.querySelectorAll(".ra-dev-row").forEach((tr) => tr.addEventListener("click", () => {
            body.querySelector("#ra-src").value = tr.dataset.path;
            body.querySelector("#ra-mode").value = (tr.dataset.kind === "memory" || tr.dataset.kind === "process") ? "mem" : "disk";
          }));
        } catch (err) {
          body.querySelector("#peer-devs-box").innerHTML = `<div class="mono" style="color:#f87171;">${_esc(err.message)}</div>`;
        }

        const renderRemoteJob = (job) => {
          const jb = body.querySelector("#ra-job-box");
          if (!jb || !job || job.status === "idle") return;
          if (job.status === "running") {
            const pct = job.percent > 0 ? Math.min(100, Math.round(job.percent)) : 30;
            jb.innerHTML = `<div class="ui-loading-box" style="max-width:none;width:100%;"><div class="ui-loading-top"><span class="ui-spinner"></span><span class="ui-loading-label">Remote acquiring ${_esc(job.source)} (${_fmtB(job.bytes_written)} · ${(job.speed_mbps || 0).toFixed(1)} MB/s)</span></div><div class="ui-loading-bar-row"><div class="ui-loading-bar-track"><div class="ui-loading-bar-fill" style="width:${pct}%;"></div></div><span class="ui-loading-pct">${pct}%</span></div></div>`;
          } else if (job.status === "done" && job.manifest) {
            const m = job.manifest;
            jb.innerHTML = `
              <div class="activity-block kbn-table-card" style="margin:0;">
                <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;">
                  <span style="color:#34d399;">Remote Acquisition Complete (${_fmtB(m.bytes_written)})</span>
                  <div style="display:flex;gap:6px;">
                    <button type="button" class="btn-xs" id="ra-local-insp-btn">Inspect Locally on Endpoint</button>
                    <button type="button" class="btn-xs btn-primary" id="ra-pull-btn">Pull to SandAnalyze &amp; Inspect</button>
                  </div>
                </div>
                <div class="rh-meta-grid">
                  <div class="rh-meta-cell"><span class="rh-meta-k">Remote File</span><span class="rh-meta-v">${_esc(m.output_file)}</span></div>
                  <div class="rh-meta-cell"><span class="rh-meta-k">SHA-256</span><span class="rh-meta-v">${_esc(m.raw_sha256)}</span></div>
                  <div class="rh-meta-cell"><span class="rh-meta-k">MD5</span><span class="rh-meta-v">${_esc(m.raw_md5)}</span></div>
                </div>
                <div id="ra-post-box" style="padding:8px 10px;"></div>
              </div>`;
            jb.querySelector("#ra-local-insp-btn").addEventListener("click", () => runLocalInspect(peer, m.output_file, jb.querySelector("#ra-post-box")));
            jb.querySelector("#ra-pull-btn").addEventListener("click", () => runPullToSandAnalyze(peer, m.output_file, jb.querySelector("#ra-post-box"), closeModal));
          } else if (job.status === "error") {
            jb.innerHTML = `<div class="fa-card sev-high"><div class="fa-head"><span class="fa-badge sev-high">ERROR</span><span class="fa-type">Remote Acquisition Failed</span></div><div class="fa-detail mono">${_esc(job.error)}</div></div>`;
          }
        };

        body.querySelector("#ra-start-btn").addEventListener("click", async () => {
          try {
            const res = await _peerCall(peer, "acquire", {
              mode: body.querySelector("#ra-mode").value,
              source: body.querySelector("#ra-src").value.trim() || "auto",
              out_path: body.querySelector("#ra-out").value.trim(),
              max_mb: Number(body.querySelector("#ra-max").value) || 0,
              skip_errors: true,
            });
            renderRemoteJob(res.job);
            if (_peerJobTimer) clearInterval(_peerJobTimer);
            _peerJobTimer = setInterval(async () => {
              try {
                const jr = await _peerCall(peer, "job", {});
                renderRemoteJob(jr.job);
                if (jr.job && jr.job.status !== "running") { clearInterval(_peerJobTimer); _peerJobTimer = null; }
              } catch (_) {}
            }, 900);
          } catch (err) {
            _toast(err.message);
          }
        });
      };

      const showFsTab = async (startPath = "") => {
        const body = pane.querySelector("#peer-tab-body");
        body.innerHTML = `
          <div style="display:flex;gap:6px;align-items:center;">
            <input id="rfs-path" type="text" value="${_esc(startPath || peer.cwd || "")}" placeholder="Remote directory path" style="flex:1;height:28px;padding:0 8px;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:3px;" />
            <button type="button" class="btn-xs" id="rfs-up-btn">Up</button>
            <button type="button" class="btn-xs btn-primary" id="rfs-go-btn">Browse</button>
          </div>
          <div class="activity-block kbn-table-card" style="margin:0;">
            <div class="pane-head kbn-table-head">Remote Filesystem (Encrypted over TLS + AES-256-GCM)</div>
            <div id="rfs-tbl-box" class="kbn-table-scroll" style="max-height:280px;padding:8px;"><span class="muted mono">Listing remote directory...</span></div>
          </div>
          <div id="rfs-insp-box"></div>`;

        let curParent = "";
        const loadDir = async (p) => {
          const tb = body.querySelector("#rfs-tbl-box");
          tb.innerHTML = `<span class="muted mono" style="padding:8px;display:block;">Listing ${_esc(p || "(cwd)")}...</span>`;
          try {
            const d = await _peerCall(peer, "fs/list", { path: p });
            body.querySelector("#rfs-path").value = d.path || p;
            curParent = d.parent || "";
            const rows = d.entries || [];
            tb.style.padding = "0";
            tb.innerHTML = `<table class="kbn-table"><thead><tr><th>Name</th><th style="width:90px;">Size</th><th style="width:150px;">Modified</th><th style="width:190px;">Actions</th></tr></thead><tbody>${rows.map((e) => `
              <tr class="kbn-row sev-info">
                <td class="mono">${e.is_dir ? `<a href="#" class="rfs-dir-link" data-path="${_esc(e.path)}" style="color:#60a5fa;text-decoration:none;font-weight:600;">[DIR] ${_esc(e.name)}</a>` : _esc(e.name)}</td>
                <td class="mono muted">${e.is_dir ? "—" : _fmtB(e.size)}</td>
                <td class="mono kbn-ts">${_esc((e.mtime || "").replace("T", " ").replace("Z", ""))}</td>
                <td>${e.is_dir ? "" : `<button type="button" class="btn-xs rfs-insp-btn" data-path="${_esc(e.path)}">Inspect Locally</button>${peer.mode === "reverse" ? "" : ` <button type="button" class="btn-xs btn-primary rfs-pull-btn" data-path="${_esc(e.path)}">Pull</button>`}`}</td>
              </tr>`).join("")}</tbody></table>`;
            tb.querySelectorAll(".rfs-dir-link").forEach((a) => a.addEventListener("click", (ev) => { ev.preventDefault(); loadDir(a.dataset.path); }));
            tb.querySelectorAll(".rfs-insp-btn").forEach((b) => b.addEventListener("click", () => runLocalInspect(peer, b.dataset.path, body.querySelector("#rfs-insp-box"))));
            tb.querySelectorAll(".rfs-pull-btn").forEach((b) => b.addEventListener("click", () => runPullToSandAnalyze(peer, b.dataset.path, body.querySelector("#rfs-insp-box"), closeModal)));
          } catch (err) {
            tb.innerHTML = `<div class="mono" style="color:#f87171;padding:8px;">${_esc(err.message)}</div>`;
          }
        };

        body.querySelector("#rfs-go-btn").addEventListener("click", () => loadDir(body.querySelector("#rfs-path").value.trim()));
        body.querySelector("#rfs-up-btn").addEventListener("click", () => { if (curParent) loadDir(curParent); });
        loadDir(startPath);
      };

      pane.querySelector("#peer-tab-acq").addEventListener("click", showAcqTab);
      pane.querySelector("#peer-tab-fs").addEventListener("click", () => showFsTab(""));
      showAcqTab();
    };

    const runLocalInspect = async (peer, rpath, box) => {
      if (!box) return;
      box.innerHTML = `<div class="ui-loading-box" style="max-width:none;width:100%;"><div class="ui-loading-top"><span class="ui-spinner"></span><span class="ui-loading-label">Running local triage on endpoint (${_esc(rpath)})...</span></div></div>`;
      try {
        const d = await _peerCall(peer, "fs/inspect", { path: rpath });
        box.innerHTML = `
          <div class="activity-block kbn-table-card" style="margin:0;">
            <div class="pane-head kbn-table-head">Endpoint Local Triage — ${_esc(d.name)} <span class="kbn-src-badge">${_esc(d.magic)}</span></div>
            <div class="rh-meta-grid">
              <div class="rh-meta-cell"><span class="rh-meta-k">Size</span><span class="rh-meta-v">${_fmtB(d.size)}</span></div>
              <div class="rh-meta-cell"><span class="rh-meta-k">Shannon Entropy</span><span class="rh-meta-v">${d.entropy} / 8.0</span></div>
              <div class="rh-meta-cell"><span class="rh-meta-k">SHA-256 ${d.hash_partial ? "(first 64MB)" : ""}</span><span class="rh-meta-v">${_esc(d.sha256)}</span></div>
              <div class="rh-meta-cell"><span class="rh-meta-k">MD5</span><span class="rh-meta-v">${_esc(d.md5)}</span></div>
            </div>
            <pre class="upd-log-pre" style="max-height:90px;">Header Hex: ${_esc(d.header_hex || "")}</pre>
          </div>`;
      } catch (err) {
        box.innerHTML = `<div class="mono" style="color:#f87171;">${_esc(err.message)}</div>`;
      }
    };

    const runPullToSandAnalyze = async (peer, rpath, box, onDoneClose) => {
      if (peer.mode === "reverse") {
        _toast("Reverse-connect pull: inspect locally or enable direct peer listener for large streaming pulls.");
        return;
      }
      if (box) {
        box.innerHTML = `<div class="ui-loading-box" style="max-width:none;width:100%;"><div class="ui-loading-top"><span class="ui-spinner"></span><span class="ui-loading-label">Streaming ${_esc(rpath)} over TLS + AES-256-GCM into SandAnalyze uploads/...</span></div><div class="ui-loading-bar-row"><div class="ui-loading-bar-track"><div class="ui-loading-bar-fill" style="width:55%;"></div></div><span class="ui-loading-pct">TLS</span></div></div>`;
      }
      try {
        const res = await _req(`/api/peers/${encodeURIComponent(peer.id)}/fs/pull`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: rpath }),
        });
        _toast(`Pulled ${res.filename} (${_fmtB(res.size)}) over TLS + AES-256-GCM`);
        if (typeof loadSamples === "function") await loadSamples();
        if (typeof selectSample === "function") {
          onDoneClose();
          await selectSample(res.filename);
        }
      } catch (err) {
        if (box) box.innerHTML = `<div class="mono" style="color:#f87171;">Pull failed: ${_esc(err.message)}</div>`;
      }
    };

    const loadPeers = async (rerenderDetail = true) => {
      try {
        const [rDirect, rRev] = await Promise.all([
          _req("/api/peers"),
          _req("/api/peers/reverse/agents").catch(() => ({ agents: [] })),
        ]);
        const directPeers = (rDirect.peers || []).map((p) => ({ ...p, mode: "direct" }));
        const revPeers = (rRev.agents || []).map((a) => ({
          id: a.agent_id,
          name: a.hostname || a.agent_id,
          url: `reverse://${a.agent_id}`,
          os: a.os,
          arch: a.arch,
          version: a.version,
          cwd: a.cwd,
          last_seen_utc: a.last_seen_utc,
          mode: "reverse",
        }));
        const prevCount = _peers.length;
        _peers = [...revPeers, ...directPeers];
        if (!_activePeerId && _peers.length) _activePeerId = _peers[0].id;
        renderPeerList();
        if (rerenderDetail || (prevCount === 0 && _peers.length > 0)) renderActivePeer();
      } catch (err) {
        _toast(`Failed to load peers: ${err.message}`);
      }
    };

    backdrop.querySelector("#peer-wb-refresh").addEventListener("click", loadPeers);
    backdrop.querySelector("#peer-gen-tok-btn")?.addEventListener("click", async (ev) => {
      const b = ev.currentTarget;
      const box = backdrop.querySelector("#peer-enroll-box");
      b.disabled = true;
      try {
        const res = await _req("/api/peers/enroll/token", { method: "POST" });
        const cmd = `sandacquire -connect ${window.location.origin} -enroll-token ${res.token}`;
        box.innerHTML = `
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:5px;">
            <span class="kbn-src-badge" style="font-size:12px;">${_esc(res.token)}</span>
            <button type="button" class="btn-xs" id="peer-copy-enroll-cmd">Copy CLI</button>
          </div>
          <div class="mono" style="font-size:10px;word-break:break-all;color:var(--text);">${_esc(cmd)}</div>`;
        box.querySelector("#peer-copy-enroll-cmd")?.addEventListener("click", () => {
          navigator.clipboard?.writeText(cmd).catch(() => {});
          _toast(`Copied enrollment command (${res.token})`);
        });
      } catch (err) {
        _toast(err.message);
      } finally {
        b.disabled = false;
      }
    });
    backdrop.querySelector("#peer-pair-btn").addEventListener("click", async (ev) => {
      const b = ev.currentTarget;
      b.disabled = true;
      b.textContent = "Verifying TLS+AES...";
      try {
        const r = await _req("/api/peers", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            bundle: backdrop.querySelector("#peer-bundle-in").value.trim(),
            url: backdrop.querySelector("#peer-url-in").value.trim(),
            key_hex: backdrop.querySelector("#peer-key-in").value.trim(),
            tls_fingerprint: backdrop.querySelector("#peer-fp-in").value.trim(),
          }),
        });
        _peers = r.peers || [];
        _activePeerId = r.peer?.id || _activePeerId;
        backdrop.querySelector("#peer-bundle-in").value = "";
        backdrop.querySelector("#peer-url-in").value = "";
        backdrop.querySelector("#peer-key-in").value = "";
        backdrop.querySelector("#peer-fp-in").value = "";
        _toast(`Paired ${r.peer?.name || "endpoint"} (TLS + AES-256-GCM verified)`);
        renderPeerList();
        renderActivePeer();
      } catch (err) {
        _toast(err.message);
      } finally {
        b.disabled = false;
        b.textContent = "Pair & Verify TLS+AES";
      }
    });

    loadPeers(true);
    _listRefreshTimer = setInterval(() => loadPeers(false), 5000);
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelector("#live-peers-btn")?.addEventListener("click", openLivePeersModal);
  });
  window.openLivePeersModal = openLivePeersModal;
})();
