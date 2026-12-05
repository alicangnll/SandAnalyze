// SandAnalyze GitHub Update Manager UI & Pure-Python PCAP Forensics Renderer
// Extracted from static/app.js for cleaner frontend modularization.

let _lastUpdateState = null;
let _updateNotifiedOnce = false;

function _isTrLang() {
  return (typeof state !== "undefined" && state.lang === "tr");
}

function renderUpdatePill(st) {
  _lastUpdateState = st || _lastUpdateState;
  const pill = $("#update-pill");
  const txt = $("#update-pill-text");
  const btn = $("#update-pill-btn");
  if (!pill || !txt || !btn || !st) return;

  const isTr = _isTrLang();
  if (st.restart_required) {
    pill.classList.remove("hidden");
    pill.classList.add("upgraded");
    txt.textContent = isTr ? `Güncellendi (v${st.current_version})` : `Updated (v${st.current_version})`;
    btn.textContent = isTr ? "Yeniden Başlat" : "Restart";
  } else if (st.update_available) {
    pill.classList.remove("hidden", "upgraded");
    const targetLabel = st.latest_version && st.latest_version !== st.current_version
      ? `v${st.latest_version}`
      : (st.latest_sha || "new");
    txt.textContent = isTr ? `Yeni Sürüm: ${targetLabel}` : `Update: ${targetLabel}`;
    btn.textContent = isTr ? "Güncelle" : "Upgrade";
    if (!_updateNotifiedOnce) {
      _updateNotifiedOnce = true;
      showToast(isTr
        ? `GitHub üzerinde yeni SandAnalyze sürümü bulundu (${targetLabel}). Üst menüden güncelleyebilirsiniz.`
        : `New SandAnalyze version available on GitHub (${targetLabel}). Click Upgrade in the top bar.`);
    }
  } else {
    pill.classList.add("hidden");
  }
}

async function pollUpdateStatus(force = false) {
  try {
    const st = await api(`/api/update/status${force ? "?force=1" : ""}`);
    renderUpdatePill(st);
    return st;
  } catch (_) {
    return null;
  }
}

function openUpdateModal(initialState) {
  document.querySelectorAll(".upd-modal-backdrop").forEach((el) => el.remove());
  const st = initialState || _lastUpdateState || {};
  const isTr = _isTrLang();
  const backdrop = document.createElement("div");
  backdrop.className = "ui-modal-backdrop upd-modal-backdrop";
  backdrop.innerHTML = `
    <div class="ui-modal upd-modal" role="dialog" aria-modal="true">
      <div class="ui-modal-head">
        <div style="display:flex;align-items:center;gap:8px;min-width:0;">
          <span class="ui-modal-title mono">${isTr ? "SandAnalyze GitHub Güncelleme Yöneticisi" : "SandAnalyze GitHub Update Manager"}</span>
          <span id="upd-head-pill" class="upd-status-pill muted">—</span>
        </div>
        <div style="display:flex;gap:6px;align-items:center;">
          <button type="button" class="btn-xs" id="upd-recheck-btn">${isTr ? "Tekrar Kontrol Et" : "Check Again"}</button>
          <button type="button" class="btn-xs" id="upd-close-btn">${isTr ? "Kapat" : "Close"}</button>
        </div>
      </div>
      <div class="ui-modal-body" id="upd-modal-body"></div>
      <div class="ui-modal-foot" id="upd-modal-foot"></div>
    </div>`;
  document.body.appendChild(backdrop);

  const onKey = (e) => { if (e.key === "Escape") closeModal(); };
  const closeModal = () => {
    document.removeEventListener("keydown", onKey);
    backdrop.remove();
  };
  document.addEventListener("keydown", onKey);
  backdrop.querySelector("#upd-close-btn")?.addEventListener("click", closeModal);
  backdrop.addEventListener("click", (e) => { if (e.target === backdrop) closeModal(); });

  const renderBody = (cur, logText = "", errText = "") => {
    const body = backdrop.querySelector("#upd-modal-body");
    const foot = backdrop.querySelector("#upd-modal-foot");
    const headPill = backdrop.querySelector("#upd-head-pill");
    if (!body || !foot) return;

    const pillCls = cur.restart_required
      ? "ok"
      : (cur.update_available ? "warn" : (cur.status === "offline" ? "muted" : "ok"));
    const statusText = cur.restart_required
      ? (isTr ? "YENİDEN BAŞLATMA GEREKLİ" : "RESTART REQUIRED")
      : cur.update_available
        ? (isTr ? "GÜNCELLEME MEVCUT" : "UPDATE AVAILABLE")
        : cur.status === "offline"
          ? (isTr ? "ÇEVRİMDIŞI" : "OFFLINE")
          : (isTr ? "GÜNCEL" : "UP TO DATE");

    if (headPill) {
      headPill.className = `upd-status-pill ${pillCls}`;
      headPill.textContent = statusText;
    }

    const pubDate = cur.published_at ? cur.published_at.replace("T", " ").replace("Z", " UTC") : "";

    body.innerHTML = `
      <div class="upd-ver-grid">
        <div class="upd-ver-card">
          <span class="rh-meta-k">${isTr ? "Mevcut Sürüm" : "Current Installed"}</span>
          <div class="upd-ver-num">
            <span>v${escapeHtml(cur.current_version || "?")}</span>
            <span class="kbn-cat-badge">${escapeHtml(cur.current_sha || "release")}</span>
          </div>
        </div>
        <div class="upd-ver-arrow" aria-hidden="true">&rarr;</div>
        <div class="upd-ver-card ${cur.restart_required ? "done" : (cur.update_available ? "highlight" : "")}">
          <span class="rh-meta-k">${isTr ? "GitHub Son Sürüm" : "Latest on GitHub"}</span>
          <div class="upd-ver-num">
            <span style="color:${cur.update_available ? "#fbbf24" : "#34d399"};">v${escapeHtml(cur.latest_version || "?")}</span>
            <span class="kbn-src-badge">${escapeHtml(cur.latest_sha || "latest")}</span>
          </div>
        </div>
      </div>

      <div class="upd-meta-bar">
        <span class="mono muted">Repo: <strong style="color:var(--text);">${escapeHtml(cur.repo || "—")}</strong> · Branch: <span class="kbn-cat-badge">${escapeHtml(cur.branch || "main")}</span></span>
        ${pubDate ? `<span class="mono muted" style="font-size:11px;">${escapeHtml(pubDate)}</span>` : ""}
      </div>

      ${cur.release_notes ? `
        <div class="activity-block kbn-table-card" style="margin:0;">
          <div class="pane-head kbn-table-head">${isTr ? "Sürüm Notları / Son Commit" : "Release Notes / Latest Commit"}</div>
          <pre class="upd-notes-pre">${escapeHtml(cur.release_notes)}</pre>
        </div>` : ""}

      <div id="upd-progress-slot"></div>
      <div id="upd-log-box">
        ${errText ? `
          <div class="fa-card sev-high">
            <div class="fa-head"><span class="fa-badge sev-high">ERROR</span><span class="fa-type">${isTr ? "Güncelleme Hatası" : "Upgrade Error"}</span></div>
            <div class="fa-detail mono">${escapeHtml(errText)}</div>
          </div>` : ""}
        ${logText ? `
          <div class="activity-block kbn-table-card" style="margin:0;">
            <div class="pane-head kbn-table-head">Upgrade Log</div>
            <pre class="upd-log-pre">${escapeHtml(logText)}</pre>
          </div>` : ""}
      </div>`;

    foot.innerHTML = `
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
        ${/^https:\/\//i.test(cur.release_url || "") ? `<a class="btn btn-sm" href="${escapeHtml(cur.release_url)}" target="_blank" rel="noopener noreferrer">GitHub Release &nearr;</a>` : ""}
        <span class="muted" style="font-size:11px;">${isTr ? "uploads/, cases/ ve .env korunur." : "uploads/, cases/ & .env are preserved."}</span>
      </div>
      <div style="display:flex;align-items:center;gap:8px;">
        ${cur.restart_required
          ? `<button type="button" class="btn btn-sm btn-primary" id="upd-restart-btn">${isTr ? "Sunucuyu Yeniden Başlat" : "Restart Server Now"}</button>`
          : `<button type="button" class="btn btn-sm btn-primary" id="upd-upgrade-btn" ${cur.status === "offline" ? "disabled" : ""}>${isTr ? "Güncelle (GitHub'dan Çek)" : "Upgrade Now (Pull from GitHub)"}</button>`}
      </div>`;

    foot.querySelector("#upd-upgrade-btn")?.addEventListener("click", async (ev) => {
      const b = ev.currentTarget;
      const slot = body.querySelector("#upd-progress-slot");
      b.disabled = true;
      b.textContent = isTr ? "Güncelleniyor..." : "Upgrading...";
      let timer = null;
      if (slot) {
        slot.innerHTML = `
          <div class="ui-loading-box" style="max-width:none;width:100%;box-shadow:none;">
            <div class="ui-loading-top"><span class="ui-spinner"></span><span class="ui-loading-label">${isTr ? "GitHub'dan güncelleme indiriliyor ve uygulanıyor..." : "Downloading & applying update from GitHub..."}</span></div>
            <div class="ui-loading-bar-row"><div class="ui-loading-bar-track"><div class="ui-loading-bar-fill" style="width:10%;"></div></div><span class="ui-loading-pct">10%</span></div>
          </div>`;
        let pct = 10;
        const fill = slot.querySelector(".ui-loading-bar-fill");
        const pctEl = slot.querySelector(".ui-loading-pct");
        timer = setInterval(() => {
          pct = Math.min(95, pct + Math.max(2, Math.round((96 - pct) * 0.14)));
          if (fill) fill.style.width = `${pct}%`;
          if (pctEl) pctEl.textContent = `${pct}%`;
        }, 240);
      }
      try {
        const res = await api("/api/update/upgrade", { method: "POST" });
        if (timer) clearInterval(timer);
        const fresh = await pollUpdateStatus(false);
        renderBody(fresh || { ...cur, restart_required: res.restart_required, update_available: false, current_version: res.new_version, current_sha: res.new_sha }, res.log || res.message || "");
        showToast(res.message || (isTr ? "Güncelleme tamamlandı." : "Upgrade completed."));
      } catch (err) {
        if (timer) clearInterval(timer);
        renderBody(cur, "", err.message || "Upgrade failed");
      }
    });

    foot.querySelector("#upd-restart-btn")?.addEventListener("click", async (ev) => {
      const b = ev.currentTarget;
      const slot = body.querySelector("#upd-progress-slot");
      b.disabled = true;
      b.textContent = isTr ? "Yeniden başlatılıyor..." : "Restarting...";
      if (slot) {
        slot.innerHTML = `
          <div class="ui-loading-box" style="max-width:none;width:100%;box-shadow:none;">
            <div class="ui-loading-top"><span class="ui-spinner"></span><span class="ui-loading-label">${isTr ? "Sunucu yeniden başlatılıyor, bağlantı bekleniyor..." : "Restarting server, waiting for reconnect..."}</span></div>
            <div class="ui-loading-bar-row"><div class="ui-loading-bar-track"><div class="ui-loading-bar-fill" style="width:65%;"></div></div><span class="ui-loading-pct">65%</span></div>
          </div>`;
      }
      try {
        await api("/api/update/restart", { method: "POST" });
        showToast(isTr ? "Sunucu yeniden başlatılıyor, sayfa yenilenecek..." : "Server restarting, reloading page...");
        setTimeout(() => {
          const iv = setInterval(async () => {
            try {
              // 401 means the restarted server is back and issued fresh bootstrap credentials.
              const r = await fetch("/api/status", { cache: "no-store" });
              if (r.ok || r.status === 401) { clearInterval(iv); window.location.reload(); }
            } catch (_) {}
          }, 900);
        }, 1200);
      } catch (err) {
        showToast(`Restart failed: ${err.message}`);
        b.disabled = false;
        b.textContent = isTr ? "Sunucuyu Yeniden Başlat" : "Restart Server Now";
      }
    });
  };

  backdrop.querySelector("#upd-recheck-btn")?.addEventListener("click", async (ev) => {
    const b = ev.currentTarget;
    const orig = b.textContent;
    b.disabled = true;
    b.textContent = isTr ? "Kontrol ediliyor..." : "Checking...";
    try {
      const fresh = await api("/api/update/check", { method: "POST" });
      renderUpdatePill(fresh);
      renderBody(fresh);
    } catch (err) {
      showToast(`Check failed: ${err.message}`);
    } finally {
      b.disabled = false;
      b.textContent = orig;
    }
  });

  renderBody(st);
}

function initUpdateChecker() {
  $("#update-pill-btn")?.addEventListener("click", () => openUpdateModal(_lastUpdateState));
  $("#version-check-btn")?.addEventListener("click", async () => {
    const st = await pollUpdateStatus(true);
    openUpdateModal(st || _lastUpdateState);
  });
  setTimeout(() => pollUpdateStatus(false), 2500);
  setInterval(() => pollUpdateStatus(false), 15 * 60 * 1000);
}

// Pure-Python PCAP / PCAPNG Network Forensics Renderer (Summary card)
function renderPcapForensicsBlock(pcap) {
  if (!pcap || !pcap.summary) return "";
  const s = pcap.summary;
  const anoms = pcap.anomalies || [];
  const tls = pcap.tls || [];
  const dns = pcap.dns || [];
  const http = pcap.http || [];
  const flows = pcap.flows || [];
  return `
    <div class="activity-block kbn-table-card">
      <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;">
        <span>Network Forensics (${escapeHtml(pcap.format || "PCAP")} · ${s.packet_count || 0} packets · ${s.flow_count || 0} flows)</span>
        <span class="rh-status-pill ${anoms.length ? "tampered" : "valid"}">${anoms.length ? `${anoms.length} ANOMALIES` : "NO ANOMALIES"}</span>
      </div>
      <div class="rh-meta-grid">
        <div class="rh-meta-cell"><span class="rh-meta-k">Packets / Volume</span><span class="rh-meta-v">${s.packet_count || 0} · ${formatBytes(s.total_bytes || 0)}</span></div>
        <div class="rh-meta-cell"><span class="rh-meta-k">Duration</span><span class="rh-meta-v">${s.duration_sec || 0}s</span></div>
        <div class="rh-meta-cell"><span class="rh-meta-k">TLS / JA3</span><span class="rh-meta-v">${s.tls_count || 0}</span></div>
        <div class="rh-meta-cell"><span class="rh-meta-k">DNS / HTTP</span><span class="rh-meta-v">${s.dns_count || 0} / ${s.http_count || 0}</span></div>
      </div>
      ${anoms.length ? `<div class="fa-list" style="padding:8px 10px;border-bottom:1px solid var(--border);">${anoms.map((a) => `<div class="fa-card sev-${a.severity === "high" ? "high" : "medium"}"><div class="fa-head"><span class="fa-badge sev-${a.severity === "high" ? "high" : "medium"}">${escapeHtml(a.severity.toUpperCase())}</span><span class="fa-type">${escapeHtml(a.title)}</span></div><div class="fa-detail mono">${escapeHtml(a.detail)}</div></div>`).join("")}</div>` : ""}
      ${tls.length ? `
        <div class="pane-head kbn-table-head">TLS ClientHello — SNI &amp; JA3 Fingerprints (${tls.length})</div>
        <div class="kbn-table-scroll" style="max-height:200px;">
          <table class="kbn-table">
            <thead><tr><th>Source &rarr; Destination</th><th>SNI</th><th>JA3 MD5</th><th>Ver</th></tr></thead>
            <tbody>${tls.slice(0, 40).map((t) => `<tr class="kbn-row sev-info"><td class="mono">${escapeHtml(t.src)} &rarr; ${escapeHtml(t.dst)}:${t.dst_port}</td><td><span class="kbn-src-badge">${escapeHtml(t.sni || "—")}</span></td><td class="mono">${escapeHtml(t.ja3)}</td><td class="mono muted">${escapeHtml(t.tls_version)}</td></tr>`).join("")}</tbody>
          </table>
        </div>` : ""}
      ${dns.length ? `
        <div class="pane-head kbn-table-head">DNS Queries &amp; Responses (${dns.length})</div>
        <div class="kbn-table-scroll" style="max-height:200px;">
          <table class="kbn-table">
            <thead><tr><th>Kind</th><th>Query Name</th><th>Type</th><th>Label Entropy</th></tr></thead>
            <tbody>${dns.slice(0, 50).map((d) => `<tr class="kbn-row ${d.label_entropy >= 3.85 ? "sev-high" : "sev-info"}"><td><span class="kbn-cat-badge">${escapeHtml(d.kind)}</span></td><td class="mono">${escapeHtml(d.qname)}</td><td class="mono muted">${escapeHtml(d.qtype)}</td><td class="mono">${d.label_entropy}</td></tr>`).join("")}</tbody>
          </table>
        </div>` : ""}
      ${http.length ? `
        <div class="pane-head kbn-table-head">Cleartext HTTP Requests (${http.length})</div>
        <div class="kbn-table-scroll" style="max-height:180px;">
          <table class="kbn-table">
            <thead><tr><th>Method</th><th>Host</th><th>URI</th><th>User-Agent</th></tr></thead>
            <tbody>${http.slice(0, 40).map((h) => `<tr class="kbn-row sev-info"><td><span class="kbn-src-badge">${escapeHtml(h.method)}</span></td><td class="mono">${escapeHtml(h.host)}</td><td class="mono muted">${escapeHtml(h.uri)}</td><td class="mono muted">${escapeHtml(h.user_agent || "—")}</td></tr>`).join("")}</tbody>
          </table>
        </div>` : ""}
      ${flows.length ? `
        <div class="pane-head kbn-table-head">Top Network Flows (${flows.length})</div>
        <div class="kbn-table-scroll" style="max-height:220px;">
          <table class="kbn-table">
            <thead><tr><th>Proto</th><th>Endpoint Flow</th><th>Pkts</th><th>Bytes</th><th>Beacon CV</th></tr></thead>
            <tbody>${flows.slice(0, 40).map((fl) => `<tr class="kbn-row ${fl.beacon_cv != null && fl.beacon_cv <= 0.15 ? "sev-high" : "sev-info"}"><td><span class="kbn-cat-badge">${escapeHtml(fl.proto)}</span></td><td class="mono">${escapeHtml(fl.src_ip)}:${fl.src_port} &rarr; ${escapeHtml(fl.dst_ip)}:${fl.dst_port}</td><td class="mono">${fl.packets}</td><td class="mono muted">${formatBytes(fl.bytes)}</td><td class="mono">${fl.beacon_cv != null ? fl.beacon_cv : "—"}</td></tr>`).join("")}</tbody>
          </table>
        </div>` : ""}
    </div>`;
}
