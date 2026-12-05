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
    // If already open and minimized, simply restore it without losing state!
    const existing = document.querySelector(".peer-wb-backdrop");
    if (existing) {
      existing.style.display = "flex";
      document.querySelector(".peer-min-dock")?.remove();
      return;
    }
    document.querySelectorAll(".peer-min-dock").forEach((el) => el.remove());

    const backdrop = document.createElement("div");
    backdrop.className = "ui-modal-backdrop peer-wb-backdrop";
    backdrop.innerHTML = `
      <div class="ui-modal" style="width:min(1080px,calc(100vw - 28px));max-height:88vh;" role="dialog" aria-modal="true">
        <div class="ui-modal-head" style="height:38px;padding:0 12px;">
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="ui-modal-title mono">SandAcquire Agents</span>
            <span class="upd-status-pill ok">TLS 1.3 + AES-256-GCM</span>
            <span class="kbn-cat-badge" id="peer-live-sync">LIVE · 2s</span>
          </div>
          <div style="display:flex;gap:6px;align-items:center;">
            <button type="button" class="btn-xs" id="peer-drawer-toggle" title="Toggle right Paired Endpoints panel">Paired Endpoints &raquo;</button>
            <button type="button" class="btn-xs" id="peer-wb-refresh">Refresh</button>
            <button type="button" class="btn-xs" id="peer-wb-min" title="Minimize to floating dock">_</button>
            <button type="button" class="btn-xs" id="peer-wb-close">Close</button>
          </div>
        </div>
        <div class="ui-modal-body" id="peer-wb-grid" style="padding:12px;overflow:auto;display:grid;grid-template-columns:1fr 295px;gap:12px;min-height:540px;">
          <!-- Main Left: Remote Control Workspace -->
          <div id="peer-detail-pane" style="display:flex;flex-direction:column;gap:10px;min-width:0;overflow:auto;">
            <div class="activity-block" style="padding:18px;text-align:center;">
              <div class="mono muted">Select or pair a SandAcquire endpoint from the right panel to browse remote files, inspect locally, or acquire disk/memory over TLS + AES-256-GCM.</div>
            </div>
          </div>

          <!-- Right Collapsible Drawer: Paired Endpoints + Auto-Enroll + Direct Pair -->
          <div id="peer-right-drawer" style="display:flex;flex-direction:column;gap:10px;min-width:0;border-left:1px solid var(--border);padding-left:12px;">
            <div class="activity-block kbn-table-card" style="margin:0;flex:1;min-height:170px;">
              <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;">
                <span>Paired Endpoints</span>
                <span class="kbn-hits-badge" id="peer-drawer-cnt">0</span>
              </div>
              <div id="peer-list-box" style="padding:6px;display:flex;flex-direction:column;gap:5px;overflow:auto;"></div>
            </div>
            <div class="activity-block kbn-table-card" style="margin:0;">
              <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;">
                <span>Auto-Enroll Agent</span>
                <button type="button" class="btn-xs btn-primary" id="peer-gen-tok-btn">Generate Token</button>
              </div>
              <div id="peer-enroll-box" style="padding:8px;font-size:11px;" class="muted mono">Click "Generate Token" to issue a 10-min enrollment code. SandAcquire auto-fetches its unique AES-256-GCM key &amp; TLS pin.</div>
            </div>
          </div>
        </div>
      </div>`;
    document.body.appendChild(backdrop);

    let _drawerOpen = true;
    backdrop.querySelector("#peer-drawer-toggle")?.addEventListener("click", (ev) => {
      _drawerOpen = !_drawerOpen;
      const drawer = backdrop.querySelector("#peer-right-drawer");
      const grid = backdrop.querySelector("#peer-wb-grid");
      if (drawer) drawer.style.display = _drawerOpen ? "flex" : "none";
      if (grid) grid.style.gridTemplateColumns = _drawerOpen ? "1fr 295px" : "1fr";
      ev.currentTarget.innerHTML = _drawerOpen ? "Paired Endpoints &raquo;" : "&laquo; Paired Endpoints";
    });

    let _listRefreshTimer = null;
    const closeModal = () => {
      if (_peerJobTimer) { clearInterval(_peerJobTimer); _peerJobTimer = null; }
      if (_listRefreshTimer) { clearInterval(_listRefreshTimer); _listRefreshTimer = null; }
      document.querySelectorAll(".peer-min-dock").forEach((el) => el.remove());
      backdrop.remove();
    };
    const minimizeModal = () => {
      backdrop.style.display = "none";
      document.querySelectorAll(".peer-min-dock").forEach((el) => el.remove());
      const dock = document.createElement("div");
      dock.className = "peer-min-dock";
      dock.style.cssText = "position:fixed;bottom:14px;right:14px;z-index:9998;display:flex;align-items:center;gap:8px;padding:7px 12px;background:var(--surface-2);border:1px solid #3b82f6;border-radius:4px;box-shadow:0 10px 28px rgba(0,0,0,0.7);cursor:pointer;";
      dock.innerHTML = `
        <span style="width:8px;height:8px;border-radius:50%;background:#34d399;display:inline-block;"></span>
        <span class="mono" style="font-size:11.5px;font-weight:600;color:var(--text);">SandAcquire Agents</span>
        <span class="kbn-cat-badge" id="peer-dock-cnt">${_peers.length} online</span>
        <button type="button" class="btn-xs btn-primary" id="peer-dock-restore">Restore</button>`;
      dock.addEventListener("click", () => {
        backdrop.style.display = "flex";
        dock.remove();
      });
      document.body.appendChild(dock);
    };
    backdrop.querySelector("#peer-wb-min")?.addEventListener("click", minimizeModal);
    backdrop.querySelector("#peer-wb-close").addEventListener("click", closeModal);
    backdrop.addEventListener("click", (e) => { if (e.target === backdrop) minimizeModal(); });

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

    const _fmtAgo = (iso) => {
      if (!iso) return { text: "live", online: true };
      const sec = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
      if (!Number.isFinite(sec)) return { text: "live", online: true };
      if (sec <= 15) return { text: `online · ${sec}s ago`, online: true };
      if (sec < 60) return { text: `${sec}s ago`, online: true };
      return { text: `${Math.round(sec / 60)}m ago`, online: false };
    };

    const renderPeerList = () => {
      const box = backdrop.querySelector("#peer-list-box");
      const cntEl = backdrop.querySelector("#peer-drawer-cnt");
      const dockCnt = document.querySelector("#peer-dock-cnt");
      if (cntEl) cntEl.textContent = String(_peers.length);
      if (dockCnt) dockCnt.textContent = `${_peers.length} online`;
      if (!_peers.length) {
        box.innerHTML = `<div class="muted mono" style="padding:8px;font-size:11px;">Waiting for agents (live 2s poll)... Generate an Auto-Enroll token below.</div>`;
        return;
      }
      box.innerHTML = _peers.map((p) => {
        const ago = _fmtAgo(p.last_seen_utc);
        const dotColor = ago.online ? "#34d399" : "#f59e0b";
        return `
        <div class="peer-item" data-id="${_esc(p.id)}" style="padding:7px 8px;border-radius:3px;border:1px solid ${p.id === _activePeerId ? "#3b82f6" : "var(--border)"};background:${p.id === _activePeerId ? "rgba(59,130,246,0.12)" : "var(--bg)"};cursor:pointer;display:flex;flex-direction:column;gap:3px;">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;">
            <span style="display:inline-flex;align-items:center;gap:6px;min-width:0;">
              <span style="width:7px;height:7px;border-radius:50%;background:${dotColor};flex:0 0 auto;"></span>
              <strong class="mono" style="font-size:11.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${_esc(p.name)}</strong>
            </span>
            <span class="kbn-src-badge">${_esc(p.os || "?")}/${_esc(p.arch || "?")}</span>
          </div>
          <div class="mono muted" style="font-size:10px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${p.mode === "reverse" ? `Agent: ${_esc(p.id)}` : _esc(p.url)}</div>
          <div style="display:flex;justify-content:space-between;align-items:center;margin-top:2px;">
            <span class="rh-status-pill ${ago.online ? "valid" : "tampered"}" style="font-size:9px;padding:1px 5px;">${_esc(ago.text.toUpperCase())}</span>
            <button type="button" class="btn-xs peer-del-btn" data-id="${_esc(p.id)}" data-mode="${_esc(p.mode || "direct")}">Remove</button>
          </div>
        </div>`;
      }).join("");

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
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <button type="button" class="btn-xs" id="peer-tab-acq">Disk &amp; Memory</button>
            <button type="button" class="btn-xs" id="peer-tab-fs">File Explorer</button>
            <button type="button" class="btn-xs" id="peer-tab-net">Network Capture (PCAP)</button>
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
            <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
              <span>Remote Acquisition Command</span>
              <div class="kbn-seg-group" id="ra-mode-seg">
                <button type="button" class="kbn-seg-btn active" data-mode="disk">Disk Image</button>
                <button type="button" class="kbn-seg-btn" data-mode="mem">Memory Image</button>
                <button type="button" class="kbn-seg-btn" data-mode="both">Disk + Memory</button>
              </div>
            </div>
            <div style="padding:10px;display:grid;grid-template-columns:1.25fr 1fr 95px;gap:10px;align-items:end;">
              <div style="display:flex;flex-direction:column;gap:4px;">
                <label class="rh-meta-k">Source Target</label>
                <div style="display:flex;gap:5px;">
                  <input id="ra-src" type="text" value="auto" style="flex:1;min-width:0;height:28px;padding:0 8px;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:3px;" />
                  <button type="button" class="btn-xs" id="ra-pick-proc-btn" style="height:28px;white-space:nowrap;">Pick Process</button>
                </div>
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;">
                <label class="rh-meta-k">Remote Output Path (optional)</label>
                <input id="ra-out" type="text" placeholder="Auto on endpoint" style="width:100%;height:28px;padding:0 8px;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:3px;" />
              </div>
              <div style="display:flex;flex-direction:column;gap:4px;">
                <label class="rh-meta-k">Max MB</label>
                <input id="ra-max" type="number" min="0" value="0" style="width:100%;height:28px;padding:0 8px;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:3px;" />
              </div>
            </div>
            <div style="padding:8px 10px;border-top:1px solid var(--border);background:#101013;display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
              <label style="display:inline-flex;align-items:center;gap:6px;cursor:pointer;font-size:11px;color:var(--text);" class="mono">
                <input type="checkbox" id="ra-autopull-chk" checked />
                <span>Auto-transfer to Binaries &amp; Inspect on completion</span>
              </label>
              <button type="button" class="btn btn-sm btn-primary" id="ra-start-btn">Start Remote Acquisition</button>
            </div>
          </div>
          <div id="ra-proc-picker-box"></div>
          <div id="ra-job-box"></div>`;

        let raMode = "disk";
        const setRaMode = (m) => {
          raMode = m;
          body.querySelectorAll("#ra-mode-seg .kbn-seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.mode === m));
        };
        body.querySelectorAll("#ra-mode-seg .kbn-seg-btn").forEach((b) =>
          b.addEventListener("click", () => setRaMode(b.dataset.mode))
        );

        const openRemoteProcPicker = async () => {
          setRaMode("mem");
          document.querySelectorAll(".ra-proc-modal-backdrop").forEach((el) => el.remove());
          const pModal = document.createElement("div");
          pModal.className = "ui-modal-backdrop ra-proc-modal-backdrop";
          pModal.style.zIndex = "10010";
          pModal.innerHTML = `
            <div class="ui-modal" style="width:min(960px,calc(100vw - 32px));max-height:86vh;" role="dialog" aria-modal="true">
              <div class="ui-modal-head" style="height:40px;padding:0 14px;">
                <div style="display:flex;align-items:center;gap:8px;min-width:0;">
                  <span class="ui-modal-title mono">Live Processes — ${_esc(peer.name)}</span>
                  <span class="kbn-src-badge">${_esc(peer.os || "?")}/${_esc(peer.arch || "?")}</span>
                </div>
                <div style="display:flex;gap:6px;align-items:center;">
                  <button type="button" class="btn-xs" id="ra-proc-refresh">Refresh</button>
                  <button type="button" class="btn-xs" id="ra-proc-close">Close</button>
                </div>
              </div>
              <div style="padding:10px 12px;background:var(--bg);border-bottom:1px solid var(--border);display:flex;flex-direction:column;gap:8px;">
                <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                  <div class="kbn-search-box" style="flex:1;min-width:240px;">
                    <span class="kbn-search-tag">FILTER</span>
                    <input id="ra-proc-filter" type="text" class="kbn-search-input" placeholder="Search PID, process name, user, or command path..." />
                    <span class="kbn-hits-badge mono" id="ra-proc-cnt">Loading...</span>
                  </div>
                  <div class="kbn-seg-group" id="ra-proc-sort-grp">
                    <button type="button" class="kbn-seg-btn active" data-sort="rss">Sort: RSS</button>
                    <button type="button" class="kbn-seg-btn" data-sort="pid">PID</button>
                    <button type="button" class="kbn-seg-btn" data-sort="name">Name</button>
                  </div>
                </div>
                <div class="rh-meta-grid" id="ra-proc-kpis" style="padding:0;background:transparent;border:none;"></div>
              </div>
              <div class="ui-modal-body" id="ra-proc-body" style="padding:0;overflow:auto;min-height:300px;">
                <div style="padding:16px;">
                  <div class="ui-loading-box" style="max-width:none;width:100%;"><div class="ui-loading-top"><span class="ui-spinner"></span><span class="ui-loading-label">Listing live processes on ${_esc(peer.name)}...</span></div></div>
                </div>
              </div>
            </div>`;
          document.body.appendChild(pModal);

          const onKey = (e) => { if (e.key === "Escape") closeProcModal(); };
          const closeProcModal = () => {
            document.removeEventListener("keydown", onKey);
            pModal.remove();
          };
          document.addEventListener("keydown", onKey);
          pModal.querySelector("#ra-proc-close")?.addEventListener("click", closeProcModal);
          pModal.addEventListener("click", (e) => { if (e.target === pModal) closeProcModal(); });

          let rawList = [];
          let sortBy = "rss";

          const renderProcTable = () => {
            const pBody = pModal.querySelector("#ra-proc-body");
            const cntEl = pModal.querySelector("#ra-proc-cnt");
            const q = (pModal.querySelector("#ra-proc-filter")?.value || "").trim().toLowerCase();
            const list = [...rawList].sort((a, b) => {
              if (sortBy === "pid") return (a.pid || 0) - (b.pid || 0);
              if (sortBy === "name") return String(a.name || "").localeCompare(String(b.name || ""));
              return (b.rss_kb || 0) - (a.rss_kb || 0);
            });
            const filtered = q
              ? list.filter((p) => `${p.pid} ${p.ppid || ""} ${p.name} ${p.user || ""} ${p.cmd || ""}`.toLowerCase().includes(q))
              : list;
            if (cntEl) cntEl.textContent = `${filtered.length} / ${rawList.length} procs`;
            const maxRss = Math.max(1, ...rawList.map((p) => Number(p.rss_kb) || 0));

            pBody.innerHTML = `
              <div class="kbn-table-scroll" style="max-height:58vh;">
                <table class="kbn-table">
                  <thead>
                    <tr>
                      <th style="width:96px;">PID / PPID</th>
                      <th>Process &amp; Command Path</th>
                      <th style="width:115px;">User</th>
                      <th style="width:175px;">Memory (RSS)</th>
                      <th style="width:76px;">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    ${filtered.length ? filtered.map((p) => {
                      const rssKb = Number(p.rss_kb) || 0;
                      const pct = rssKb > 0 ? Math.max(4, Math.round((rssKb / maxRss) * 100)) : 0;
                      return `
                        <tr class="kbn-row sev-info ra-proc-row" data-pid="${_esc(p.pid)}" data-name="${_esc(p.name)}" style="cursor:pointer;" title="Click to select pid:${_esc(p.pid)}">
                          <td style="padding:8px 10px;">
                            <div><span class="kbn-src-badge">${_esc(p.pid)}</span></div>
                            <div class="mono muted" style="font-size:10px;margin-top:3px;">PPID ${_esc(p.ppid ?? "—")}</div>
                          </td>
                          <td style="padding:8px 10px;">
                            <div class="mono" style="font-weight:700;font-size:12px;color:var(--text);">${_esc(p.name)}</div>
                            <div class="mono muted" style="font-size:10.5px;margin-top:2px;word-break:break-all;line-height:1.35;">${_esc(p.cmd || "—")}</div>
                          </td>
                          <td style="padding:8px 10px;"><span class="kbn-cat-badge">${_esc(p.user || "—")}</span></td>
                          <td style="padding:8px 10px;">
                            <div class="rh-count-cell">
                              <span class="rh-count-num" style="min-width:66px;">${rssKb ? _fmtB(rssKb * 1024) : "—"}</span>
                              <div class="rh-bar-track"><div class="rh-bar-fill" style="width:${pct}%;"></div></div>
                            </div>
                          </td>
                          <td style="padding:8px 10px;"><button type="button" class="btn-xs btn-primary">Select</button></td>
                        </tr>`;
                    }).join("") : `<tr><td colspan="5" class="muted mono" style="padding:14px;">No processes match "${_esc(q)}".</td></tr>`}
                  </tbody>
                </table>
              </div>`;

            pBody.querySelectorAll(".ra-proc-row").forEach((tr) =>
              tr.addEventListener("click", () => {
                body.querySelector("#ra-src").value = `pid:${tr.dataset.pid}`;
                setRaMode("mem");
                _toast(`Selected PID ${tr.dataset.pid} (${tr.dataset.name})`);
                closeProcModal();
              })
            );
          };

          const loadProcs = async () => {
            const pBody = pModal.querySelector("#ra-proc-body");
            const kpis = pModal.querySelector("#ra-proc-kpis");
            pBody.innerHTML = `<div style="padding:16px;"><div class="ui-loading-box" style="max-width:none;width:100%;"><div class="ui-loading-top"><span class="ui-spinner"></span><span class="ui-loading-label">Listing live processes on ${_esc(peer.name)}...</span></div></div></div>`;
            try {
              const pr = await _peerCall(peer, "procs", {});
              rawList = pr.processes || [];
              const totalRss = rawList.reduce((acc, p) => acc + (Number(p.rss_kb) || 0), 0);
              const uniqUsers = new Set(rawList.map((p) => p.user).filter(Boolean)).size;
              const topProc = rawList[0];
              if (kpis) {
                kpis.innerHTML = `
                  <div class="rh-meta-cell"><span class="rh-meta-k">Processes</span><span class="rh-meta-v">${rawList.length}</span></div>
                  <div class="rh-meta-cell"><span class="rh-meta-k">Total RSS</span><span class="rh-meta-v">${_fmtB(totalRss * 1024)}</span></div>
                  <div class="rh-meta-cell"><span class="rh-meta-k">Users</span><span class="rh-meta-v">${uniqUsers || "—"}</span></div>
                  <div class="rh-meta-cell"><span class="rh-meta-k">Top Memory</span><span class="rh-meta-v">${topProc ? `${_esc(topProc.name)} (${_esc(topProc.pid)})` : "—"}</span></div>`;
              }
              renderProcTable();
              pModal.querySelector("#ra-proc-filter")?.focus();
            } catch (err) {
              pBody.innerHTML = `<div class="mono" style="color:#f87171;padding:16px;">Failed to list remote processes: ${_esc(err.message)}</div>`;
            }
          };

          pModal.querySelector("#ra-proc-filter")?.addEventListener("input", renderProcTable);
          pModal.querySelectorAll("#ra-proc-sort-grp .kbn-seg-btn").forEach((b) =>
            b.addEventListener("click", () => {
              pModal.querySelectorAll("#ra-proc-sort-grp .kbn-seg-btn").forEach((x) => x.classList.remove("active"));
              b.classList.add("active");
              sortBy = b.dataset.sort;
              renderProcTable();
            })
          );
          pModal.querySelector("#ra-proc-refresh")?.addEventListener("click", loadProcs);
          loadProcs();
        };
        body.querySelector("#ra-pick-proc-btn")?.addEventListener("click", openRemoteProcPicker);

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
            if (tr.dataset.kind === "process" || tr.dataset.path === "pid:<PID>") {
              openRemoteProcPicker();
              return;
            }
            body.querySelector("#ra-src").value = tr.dataset.path;
            setRaMode(tr.dataset.kind === "memory" ? "mem" : "disk");
          }));
        } catch (err) {
          body.querySelector("#peer-devs-box").innerHTML = `<div class="mono" style="color:#f87171;">${_esc(err.message)}</div>`;
        }

        let _jobFinishedRendered = false;
        const renderRemoteJob = (job) => {
          const jb = body.querySelector("#ra-job-box");
          if (!jb || !job || job.status === "idle") return;
          if (job.status === "running") {
            _jobFinishedRendered = false;
            const pct = job.percent > 0 ? Math.min(100, Math.round(job.percent)) : 30;
            jb.innerHTML = `<div class="ui-loading-box" style="max-width:none;width:100%;"><div class="ui-loading-top"><span class="ui-spinner"></span><span class="ui-loading-label">Remote acquiring ${_esc(job.source)} (${_fmtB(job.bytes_written)} · ${(job.speed_mbps || 0).toFixed(1)} MB/s)</span></div><div class="ui-loading-bar-row"><div class="ui-loading-bar-track"><div class="ui-loading-bar-fill" style="width:${pct}%;"></div></div><span class="ui-loading-pct">${pct}%</span></div></div>`;
          } else if (job.status === "done" && job.manifest) {
            if (_jobFinishedRendered) return;
            _jobFinishedRendered = true;
            const m = job.manifest;
            jb.innerHTML = `
              <div class="activity-block kbn-table-card" style="margin:0;">
                <div class="pane-head kbn-table-head" style="height:auto;min-height:36px;padding:8px 12px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
                  <span style="display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap;">
                    <span style="color:#34d399;font-weight:700;">Remote Acquisition Complete</span>
                    <span class="kbn-cat-badge">${_fmtB(m.bytes_written)}</span>
                    ${m.verified ? `<span class="rh-status-pill valid">SHA-256 VERIFIED</span>` : ""}
                  </span>
                  <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;">
                    <button type="button" class="btn-xs" id="ra-local-insp-btn">Inspect Locally</button>
                    <button type="button" class="btn-xs btn-primary" id="ra-pull-btn">Pull &amp; Inspect</button>
                  </div>
                </div>
                <div class="rh-meta-grid" style="padding:10px 12px;gap:8px;">
                  <div class="rh-meta-cell copyable ra-copy-meta" data-label="Remote File" data-copy="${_esc(m.output_file)}" title="Click to copy: ${_esc(m.output_file)}">
                    <span class="rh-meta-k">Remote File</span>
                    <span class="rh-meta-v">${_esc(m.output_file)}</span>
                  </div>
                  <div class="rh-meta-cell copyable ra-copy-meta" data-label="SHA-256" data-copy="${_esc(m.raw_sha256)}" title="Click to copy: ${_esc(m.raw_sha256)}">
                    <span class="rh-meta-k">SHA-256</span>
                    <span class="rh-meta-v">${_esc(m.raw_sha256)}</span>
                  </div>
                  <div class="rh-meta-cell copyable ra-copy-meta" data-label="MD5" data-copy="${_esc(m.raw_md5)}" title="Click to copy: ${_esc(m.raw_md5)}">
                    <span class="rh-meta-k">MD5</span>
                    <span class="rh-meta-v">${_esc(m.raw_md5)}</span>
                  </div>
                </div>
                <div id="ra-post-box" style="padding:10px 12px;"></div>
              </div>`;
            jb.querySelectorAll(".ra-copy-meta").forEach((cell) =>
              cell.addEventListener("click", () => {
                const v = cell.dataset.copy || "";
                if (!v) return;
                navigator.clipboard?.writeText(v).catch(() => {});
                _toast(`Copied ${cell.dataset.label}: ${v.slice(0, 32)}${v.length > 32 ? "..." : ""}`);
              })
            );
            const postBox = jb.querySelector("#ra-post-box");
            jb.querySelector("#ra-local-insp-btn").addEventListener("click", () => runLocalInspect(peer, m.output_file, postBox));
            jb.querySelector("#ra-pull-btn").addEventListener("click", () => runPullToSandAnalyze(peer, m.output_file, postBox, closeModal, true));
            if (body.querySelector("#ra-autopull-chk")?.checked && m.output_file) {
              runPullToSandAnalyze(peer, m.output_file, postBox, closeModal, true);
            }
          } else if (job.status === "error") {
            if (_jobFinishedRendered) return;
            _jobFinishedRendered = true;
            jb.innerHTML = `<div class="fa-card sev-high"><div class="fa-head"><span class="fa-badge sev-high">ERROR</span><span class="fa-type">Remote Acquisition Failed</span></div><div class="fa-detail mono">${_esc(job.error)}</div></div>`;
          }
        };

        body.querySelector("#ra-start-btn").addEventListener("click", async () => {
          _jobFinishedRendered = false;
          if (_peerJobTimer) { clearTimeout(_peerJobTimer); _peerJobTimer = null; }
          try {
            const res = await _peerCall(peer, "acquire", {
              mode: raMode,
              source: body.querySelector("#ra-src").value.trim() || "auto",
              out_path: body.querySelector("#ra-out").value.trim(),
              max_mb: Number(body.querySelector("#ra-max").value) || 0,
              skip_errors: true,
            });
            renderRemoteJob(res.job);
            const pollNext = async () => {
              if (!document.body.contains(backdrop)) return;
              try {
                const jr = await _peerCall(peer, "job", {});
                renderRemoteJob(jr.job);
                if (jr.job && jr.job.status === "running") {
                  _peerJobTimer = setTimeout(pollNext, 1200);
                } else {
                  _peerJobTimer = null;
                }
              } catch (_) {
                _peerJobTimer = setTimeout(pollNext, 2000);
              }
            };
            if (!res.job || res.job.status === "running") {
              _peerJobTimer = setTimeout(pollNext, 1200);
            }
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
                <td>${e.is_dir ? "" : `<button type="button" class="btn-xs rfs-insp-btn" data-path="${_esc(e.path)}">Inspect Locally</button> <button type="button" class="btn-xs btn-primary rfs-pull-btn" data-path="${_esc(e.path)}">Pull</button>`}</td>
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

      const showNetTab = async () => {
        const body = pane.querySelector("#peer-tab-body");
        body.innerHTML = `
          <div class="activity-block kbn-table-card" style="margin:0;">
            <div class="pane-head kbn-table-head">Remote Network Interfaces (click to select)</div>
            <div id="rnet-ifaces-box" class="kbn-table-scroll" style="max-height:175px;padding:8px;"><span class="muted mono">Querying endpoint network interfaces...</span></div>
          </div>
          <div class="activity-block kbn-table-card" style="margin:0;">
            <div class="pane-head kbn-table-head">Remote Live PCAP Capture &rarr; Save on SandAnalyze Server</div>
            <div style="padding:10px;display:grid;grid-template-columns:1fr 120px 130px auto;gap:8px;align-items:end;">
              <div><label class="rh-meta-k">Interface</label><input id="rnet-iface" type="text" value="${peer.os === "darwin" ? "en0" : "any"}" style="width:100%;height:28px;padding:0 8px;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border-strong);border-radius:3px;" /></div>
              <div><label class="rh-meta-k">Duration (sec)</label><select id="rnet-dur" class="kbn-select" style="width:100%;height:28px;"><option value="5">5 sec</option><option value="10" selected>10 sec</option><option value="30">30 sec</option><option value="60">60 sec</option></select></div>
              <div><label class="rh-meta-k">Max Packets</label><select id="rnet-maxp" class="kbn-select" style="width:100%;height:28px;"><option value="1000">1,000</option><option value="3000" selected>3,000</option><option value="10000">10,000</option><option value="0">Unlimited</option></select></div>
              <button type="button" class="btn btn-sm btn-primary" id="rnet-start-btn" style="height:28px;">Capture PCAP</button>
            </div>
          </div>
          <div id="rnet-result-box"></div>`;

        try {
          const d = await _peerCall(peer, "net/ifaces", {});
          const ifs = d.interfaces || [];
          const ib = body.querySelector("#rnet-ifaces-box");
          ib.style.padding = "0";
          ib.innerHTML = `<table class="kbn-table"><thead><tr><th style="width:110px;">Interface</th><th>IP Addresses</th><th style="width:130px;">MAC</th><th style="width:70px;">State</th></tr></thead><tbody>${ifs.map((x) => `
            <tr class="kbn-row ${x.up ? "sev-info" : ""} rnet-if-row" data-if="${_esc(x.name)}" style="cursor:pointer;">
              <td><span class="kbn-src-badge">${_esc(x.name)}</span></td>
              <td class="mono muted" style="font-size:11px;">${_esc((x.addrs || []).join(", ") || "—")}</td>
              <td class="mono muted" style="font-size:10.5px;">${_esc(x.mac || "—")}</td>
              <td><span class="fa-badge ${x.up ? "sev-info" : "sev-medium"}">${x.up ? "UP" : "DOWN"}</span></td>
            </tr>`).join("")}</tbody></table>`;
          ib.querySelectorAll(".rnet-if-row").forEach((tr) =>
            tr.addEventListener("click", () => { body.querySelector("#rnet-iface").value = tr.dataset.if; })
          );
        } catch (err) {
          body.querySelector("#rnet-ifaces-box").innerHTML = `<div class="mono" style="color:#f87171;">${_esc(err.message)}</div>`;
        }

        body.querySelector("#rnet-start-btn").addEventListener("click", async (ev) => {
          const b = ev.currentTarget;
          const rbox = body.querySelector("#rnet-result-box");
          const iface = body.querySelector("#rnet-iface").value.trim() || "any";
          const dur = Number(body.querySelector("#rnet-dur").value) || 10;
          const rawMaxp = Number(body.querySelector("#rnet-maxp").value);
          const maxp = Number.isFinite(rawMaxp) && rawMaxp >= 0 ? rawMaxp : 3000;
          b.disabled = true;
          b.textContent = "Capturing...";
          let elapsed = 0;
          rbox.innerHTML = `
            <div class="ui-loading-box" style="max-width:none;width:100%;">
              <div class="ui-loading-top"><span class="ui-spinner"></span><span class="ui-loading-label">Capturing live traffic on ${_esc(peer.name)} (${_esc(iface)}) for ${dur}s &amp; streaming encrypted PCAP...</span></div>
              <div class="ui-loading-bar-row"><div class="ui-loading-bar-track"><div class="ui-loading-bar-fill" style="width:6%;"></div></div><span class="ui-loading-pct">0/${dur}s</span></div>
            </div>`;
          const fill = rbox.querySelector(".ui-loading-bar-fill");
          const pctEl = rbox.querySelector(".ui-loading-pct");
          const iv = setInterval(() => {
            elapsed = Math.min(dur, elapsed + 1);
            const pct = Math.min(95, Math.round((elapsed / dur) * 95));
            if (fill) fill.style.width = `${pct}%`;
            if (pctEl) pctEl.textContent = `${elapsed}/${dur}s`;
          }, 1000);
          try {
            const res = await _peerCall(peer, "net/capture", { iface, duration_sec: dur, max_packets: maxp });
            clearInterval(iv);
            if (!res.ok) {
              rbox.innerHTML = `<div class="fa-card sev-high"><div class="fa-head"><span class="fa-badge sev-high">ERROR</span><span class="fa-type">Remote PCAP Capture Failed</span></div><div class="fa-detail mono">${_esc(res.error || "Unknown error")}</div></div>`;
              return;
            }
            if (typeof loadSamples === "function") await loadSamples();
            rbox.innerHTML = `
              <div class="activity-block kbn-table-card" style="margin:0;">
                <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;">
                  <span style="color:#34d399;">PCAP Saved on SandAnalyze Server (${_fmtB(res.size || 0)})</span>
                  <button type="button" class="btn-xs btn-primary" id="rnet-open-pcap-btn">Open PCAP in SandAnalyze</button>
                </div>
                <div class="rh-meta-grid">
                  <div class="rh-meta-cell"><span class="rh-meta-k">Saved Filename</span><span class="rh-meta-v">${_esc(res.filename)}</span></div>
                  <div class="rh-meta-cell"><span class="rh-meta-k">Capture Engine</span><span class="rh-meta-v">${_esc(res.method || "libpcap")}</span></div>
                  <div class="rh-meta-cell"><span class="rh-meta-k">SHA-256</span><span class="rh-meta-v">${_esc(res.sha256 || "—")}</span></div>
                </div>
              </div>`;
            rbox.querySelector("#rnet-open-pcap-btn")?.addEventListener("click", async () => {
              if (typeof selectSample === "function" && res.filename) {
                closeModal();
                await selectSample(res.filename);
              }
            });
            _toast(`Captured & saved ${res.filename} (${_fmtB(res.size || 0)})`);
          } catch (err) {
            clearInterval(iv);
            rbox.innerHTML = `<div class="fa-card sev-high"><div class="fa-head"><span class="fa-badge sev-high">ERROR</span><span class="fa-type">Capture Error</span></div><div class="fa-detail mono">${_esc(err.message)}</div></div>`;
          } finally {
            clearInterval(iv);
            b.disabled = false;
            b.textContent = "Capture PCAP";
          }
        });
      };

      pane.querySelector("#peer-tab-acq").addEventListener("click", showAcqTab);
      pane.querySelector("#peer-tab-fs").addEventListener("click", () => showFsTab(""));
      pane.querySelector("#peer-tab-net").addEventListener("click", showNetTab);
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

    const runPullToSandAnalyze = async (peer, rpath, box, onDoneClose, deleteLocal = false) => {
      const baseName = String(rpath || "").replace(/\\/g, "/").split("/").pop() || rpath;
      let progIv = null;
      if (box) {
        box.innerHTML = `
          <div class="ui-loading-box" style="max-width:none;width:100%;box-shadow:none;padding:10px 12px;">
            <div class="ui-loading-top" style="justify-content:space-between;">
              <span style="display:inline-flex;align-items:center;gap:8px;min-width:0;">
                <span class="ui-spinner"></span>
                <span class="ui-loading-label mono" style="font-size:11.5px;">Transferring <strong>${_esc(baseName)}</strong> into SandAnalyze uploads/...</span>
              </span>
              <span class="kbn-src-badge" style="flex:0 0 auto;">AES-256-GCM</span>
            </div>
            <div class="ui-loading-bar-row">
              <div class="ui-loading-bar-track"><div class="ui-loading-bar-fill" style="width:8%;"></div></div>
              <span class="ui-loading-pct" style="flex:0 0 38px;">8%</span>
            </div>
          </div>`;
        let pct = 5;
        const fill = box.querySelector(".ui-loading-bar-fill");
        const pctEl = box.querySelector(".ui-loading-pct");
        const lblEl = box.querySelector(".ui-loading-label");
        progIv = setInterval(async () => {
          if (peer.mode === "reverse") {
            try {
              const p = await _req(`/api/peers/reverse/${encodeURIComponent(peer.id)}/upload_progress`);
              if (p && p.active && p.received > 0) {
                if (p.total > 0) {
                  pct = Math.min(99, Math.max(pct, Math.round((p.received / p.total) * 100)));
                  if (lblEl) lblEl.innerHTML = `Transferring <strong>${_esc(baseName)}</strong> (${_fmtB(p.received)} / ${_fmtB(p.total)})...`;
                } else {
                  pct = Math.min(95, pct + 2);
                  if (lblEl) lblEl.innerHTML = `Transferring <strong>${_esc(baseName)}</strong> (${_fmtB(p.received)} received)...`;
                }
                if (fill) fill.style.width = `${pct}%`;
                if (pctEl) pctEl.textContent = `${pct}%`;
                return;
              }
            } catch {}
          }
          pct = Math.min(92, pct + Math.max(1, Math.round((93 - pct) * 0.06)));
          if (fill) fill.style.width = `${pct}%`;
          if (pctEl) pctEl.textContent = `${pct}%`;
        }, 500);
      }
      try {
        let res;
        if (peer.mode === "reverse") {
          res = await _peerCall(peer, "fs/push", { path: rpath, delete_after_push: Boolean(deleteLocal) });
          if (!res || !res.ok) throw new Error(res?.error || "Reverse transfer failed");
        } else {
          res = await _req(`/api/peers/${encodeURIComponent(peer.id)}/fs/pull`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ path: rpath }),
          });
        }
        if (progIv) clearInterval(progIv);
        const fill = box?.querySelector(".ui-loading-bar-fill");
        const pctEl = box?.querySelector(".ui-loading-pct");
        if (fill) fill.style.width = "100%";
        if (pctEl) pctEl.textContent = "100%";
        _toast(`Transferred ${res.filename} (${_fmtB(res.size)})${res.deleted_local ? " · local copy cleaned" : ""} — opening in Inspector...`);
        if (typeof loadSamples === "function") await loadSamples();
        if (typeof selectSample === "function" && res.filename) {
          onDoneClose();
          await selectSample(res.filename);
        }
      } catch (err) {
        if (progIv) clearInterval(progIv);
        if (box) box.innerHTML = `<div class="fa-card sev-high"><div class="fa-head"><span class="fa-badge sev-high">ERROR</span><span class="fa-type">Transfer Failed</span></div><div class="fa-detail mono">${_esc(err.message)}</div></div>`;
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

    loadPeers(true);
    _listRefreshTimer = setInterval(() => loadPeers(false), 2000);
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.querySelector("#live-peers-btn")?.addEventListener("click", openLivePeersModal);
  });
  window.openLivePeersModal = openLivePeersModal;
})();
