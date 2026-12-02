/* SandAnalyze Modular Frontend — Kibana Discover Super Timeline & SVG Histogram */
async function loadSuperTimeline(filename = null) {
  const host = $("#insp-timeline-body");
  if (!host) return;
  const url = filename ? `/api/timeline/${encodeURIComponent(filename)}` : "/api/timeline";
  setLoading("#subtab-timeline", true, filename ? `Building Super Timeline (${filename})...` : "Building Workspace Super Timeline...");
  try {
    const data = await api(url);
    renderSuperTimeline(data, filename);
  } catch (err) {
    host.innerHTML = `<div class="activity-block"><div class="pane-head">Super Timeline Error</div><pre>${escapeHtml(err.message)}</pre></div>`;
  } finally {
    setLoading("#subtab-timeline", false);
  }
}

function renderSuperTimeline(tl, scopeFilename) {
  const host = $("#insp-timeline-body");
  if (!host) return;
  const events = tl.events || [];
  const sources = tl.sources || [];

  // Parse timestamps to epoch ms and build chronological stacked-bar buckets
  const parseTsMs = (s) => {
    if (!s) return NaN;
    const norm = String(s).replace(" UTC", "Z").replace(" ", "T");
    const ms = Date.parse(norm.endsWith("Z") ? norm : `${norm}Z`);
    return Number.isFinite(ms) ? ms : NaN;
  };
  const fmtAxisTs = (ms, spanMs) => {
    const d = new Date(ms);
    const pad = (n) => String(n).padStart(2, "0");
    if (spanMs <= 36 * 3600 * 1000) {
      return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
    }
    if (spanMs <= 90 * 86400 * 1000) {
      return `${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
    }
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  };

  const stamped = events.map((ev, idx) => ({ ev, idx, ms: parseTsMs(ev.timestamp) })).filter((x) => Number.isFinite(x.ms));
  let chartHtml = "";
  const bucketRanges = [];
  const srcCounts = {};
  let highCnt = 0, medCnt = 0, infoCnt = 0;
  events.forEach((ev) => {
    srcCounts[ev.source || "Other"] = (srcCounts[ev.source || "Other"] || 0) + 1;
    if (ev.severity === "high") highCnt++;
    else if (ev.severity === "medium") medCnt++;
    else infoCnt++;
  });

  if (stamped.length) {
    let minMs = stamped[0].ms, maxMs = stamped[0].ms;
    stamped.forEach((x) => {
      if (x.ms < minMs) minMs = x.ms;
      if (x.ms > maxMs) maxMs = x.ms;
    });
    const spanMs = Math.max(1000, maxMs - minMs);
    const numBuckets = stamped.length <= 8 ? Math.max(1, stamped.length) : 44;
    const buckets = Array.from({ length: numBuckets }, (_, bi) => ({
      bi,
      start: minMs + (spanMs * bi) / numBuckets,
      end: minMs + (spanMs * (bi + 1)) / numBuckets,
      high: 0,
      med: 0,
      info: 0,
      total: 0,
    }));
    stamped.forEach((x) => {
      const bi = Math.min(numBuckets - 1, Math.floor(((x.ms - minMs) / spanMs) * numBuckets));
      const b = buckets[bi];
      b.total++;
      if (x.ev.severity === "high") b.high++;
      else if (x.ev.severity === "medium") b.med++;
      else b.info++;
    });
    buckets.forEach((b) => bucketRanges.push({ start: b.start, end: b.end }));

    const maxCnt = Math.max(1, ...buckets.map((b) => b.total));
    const peakB = buckets.reduce((a, b) => (b.total > a.total ? b : a), buckets[0]);
    const W = 920, H = 132, padL = 36, padR = 14, padT = 14, padB = 24;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const slotW = plotW / numBuckets;
    const barW = Math.max(4, Math.min(28, slotW - 3));

    const gridLines = [0, 0.5, 1].map((frac) => {
      const y = (padT + plotH * (1 - frac)).toFixed(1);
      const lbl = Math.round(maxCnt * frac);
      return `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="rgba(255,255,255,0.06)" stroke-dasharray="2,3" />
              <text x="${padL - 6}" y="${Number(y) + 3}" text-anchor="end" fill="#6b7280" font-size="9" font-family="var(--mono)">${lbl}</text>`;
    }).join("");

    const barsSvg = buckets.map((b) => {
      const cx = padL + b.bi * slotW + (slotW - barW) / 2;
      if (!b.total) {
        return `<rect class="tml-bar-hit" data-bi="${b.bi}" x="${cx.toFixed(1)}" y="${padT}" width="${barW.toFixed(1)}" height="${plotH}" fill="transparent" />`;
      }
      const hInfo = (b.info / maxCnt) * plotH;
      const hMed = (b.med / maxCnt) * plotH;
      const hHigh = (b.high / maxCnt) * plotH;
      let curY = padT + plotH;
      const segs = [];
      if (hInfo > 0) {
        curY -= hInfo;
        segs.push(`<rect x="${cx.toFixed(1)}" y="${curY.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(1.5, hInfo).toFixed(1)}" rx="1" fill="#3b82f6" opacity="0.82" />`);
      }
      if (hMed > 0) {
        curY -= hMed;
        segs.push(`<rect x="${cx.toFixed(1)}" y="${curY.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(1.5, hMed).toFixed(1)}" rx="1" fill="#f59e0b" opacity="0.9" />`);
      }
      if (hHigh > 0) {
        curY -= hHigh;
        segs.push(`<rect x="${cx.toFixed(1)}" y="${curY.toFixed(1)}" width="${barW.toFixed(1)}" height="${Math.max(1.5, hHigh).toFixed(1)}" rx="1" fill="#ef4444" opacity="0.95" />`);
      }
      const tip = `${fmtAxisTs(b.start, spanMs)} .. ${fmtAxisTs(b.end, spanMs)} UTC · ${b.total} events (H:${b.high} M:${b.med} I:${b.info})`;
      return `<g class="tml-bar-grp" data-bi="${b.bi}" data-tip="${escapeHtml(tip)}" style="cursor:pointer;">
                <rect class="tml-bar-bg" x="${(cx - 1).toFixed(1)}" y="${padT}" width="${(barW + 2).toFixed(1)}" height="${plotH}" rx="2" fill="transparent" />
                ${segs.join("")}
              </g>`;
    }).join("");

    const ticks = [0, 0.25, 0.5, 0.75, 1].map((frac) => {
      const x = (padL + plotW * frac).toFixed(1);
      const anchor = frac === 0 ? "start" : frac === 1 ? "end" : "middle";
      return `<text x="${x}" y="${H - 6}" text-anchor="${anchor}" fill="#7c8594" font-size="9" font-family="var(--mono)">${escapeHtml(fmtAxisTs(minMs + spanMs * frac, spanMs))}</text>`;
    }).join("");

    chartHtml = `
      <div class="activity-block" style="margin-bottom:8px;">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <span>Chronological Event Density Chart (UTC · Click any bar to filter time slice)</span>
          <div style="display:flex;gap:10px;align-items:center;font-size:11px;" class="mono">
            <span id="tml-chart-hover" class="muted">Hover bar for details</span>
            <button type="button" class="btn-xs hidden" id="tml-clear-bucket">Clear Time Filter</button>
          </div>
        </div>
        <div class="entropy-stats-row">
          <div class="entropy-stat"><span class="k">Time Range (UTC)</span><span class="v mono" style="font-size:11px;">${escapeHtml(fmtAxisTs(minMs, spanMs))} &rarr; ${escapeHtml(fmtAxisTs(maxMs, spanMs))}</span></div>
          <div class="entropy-stat"><span class="k">Total Events</span><span class="v mono" id="tml-visible-cnt">${events.length}</span></div>
          <div class="entropy-stat"><span class="k">Peak Bucket</span><span class="v mono">${peakB.total} <span class="muted">(${escapeHtml(fmtAxisTs(peakB.start, spanMs))})</span></span></div>
          <div class="entropy-stat"><span class="k">Severity (H / M / I)</span><span class="v mono"><span style="color:#f87171;">${highCnt}</span> / <span style="color:#fbbf24;">${medCnt}</span> / <span style="color:#60a5fa;">${infoCnt}</span></span></div>
        </div>
        <div class="tml-chart-wrap">
          <svg class="tml-svg" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
            ${gridLines}
            <line x1="${padL}" y1="${padT + plotH}" x2="${W - padR}" y2="${padT + plotH}" stroke="rgba(255,255,255,0.14)" />
            ${barsSvg}
            ${ticks}
          </svg>
        </div>
        <div class="tml-legend-bar">
          <span class="tml-leg-item"><i style="background:#ef4444;"></i>High (${highCnt})</span>
          <span class="tml-leg-item"><i style="background:#f59e0b;"></i>Medium (${medCnt})</span>
          <span class="tml-leg-item"><i style="background:#3b82f6;"></i>Info (${infoCnt})</span>
          <span class="muted" style="margin:0 4px;">|</span>
          ${Object.entries(srcCounts).map(([sn, cnt]) => `<button type="button" class="btn-xs tml-src-pill" data-src="${escapeHtml(sn)}">${escapeHtml(sn)} (${cnt})</button>`).join("")}
        </div>
      </div>`;
  }

  const isAllScope = !scopeFilename;
  host.innerHTML = `
    <div class="kbn-wrap">
      <!-- Kibana Discover-style Query & Scope Bar -->
      <div class="kbn-toolbar">
        <div class="kbn-query-row">
          <div class="kbn-search-box">
            <span class="kbn-search-tag">FILTER</span>
            <input type="text" id="tml-text-filter" class="kbn-search-input" placeholder="Search timestamp, source, category, process, hive, IP, detail..." />
            <span class="kbn-hits-badge mono" id="tml-hits-badge">${events.length} hits</span>
          </div>
          <div class="kbn-seg-group" role="group">
            <button type="button" class="kbn-seg-btn${!isAllScope ? " active" : ""}" id="tml-scope-single">Selected File</button>
            <button type="button" class="kbn-seg-btn${isAllScope ? " active" : ""}" id="tml-scope-all">All Samples</button>
          </div>
        </div>
        <div class="kbn-filter-row">
          <div class="kbn-seg-group" role="group">
            <button type="button" class="kbn-sev-btn active" data-sev="all">All (${events.length})</button>
            <button type="button" class="kbn-sev-btn sev-high" data-sev="high">High (${highCnt})</button>
            <button type="button" class="kbn-sev-btn sev-med" data-sev="medium">Med (${medCnt})</button>
            <button type="button" class="kbn-sev-btn sev-info" data-sev="info">Info (${infoCnt})</button>
          </div>
          <select id="tml-src-filter" class="kbn-select">
            <option value="all">Source: All (${sources.length})</option>
            ${sources.map((sr) => `<option value="${escapeHtml(sr)}">Source: ${escapeHtml(sr)} (${srcCounts[sr] || 0})</option>`).join("")}
          </select>
          <span class="kbn-scope-label mono muted">${escapeHtml(scopeFilename || "Workspace Merge")}</span>
        </div>
      </div>

      ${chartHtml}

      <!-- Kibana Discover Document Table -->
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head">
          <span>Timeline Events — Click any row to expand structured fields</span>
          <span class="mono muted" id="tml-showing-label">Showing ${events.length} of ${events.length} UTC events</span>
        </div>
        ${events.length ? `
          <div class="kbn-table-scroll">
            <table class="kbn-table">
              <thead>
                <tr>
                  <th style="width:26px;"></th>
                  <th style="width:175px;">@timestamp (UTC)</th>
                  <th style="width:82px;">Source</th>
                  <th style="width:128px;">Category</th>
                  <th style="width:130px;">Sample</th>
                  <th>Message / Event Detail</th>
                </tr>
              </thead>
              <tbody>
                ${events.map((ev, idx) => {
                  const sev = ev.severity === "high" ? "high" : (ev.severity === "medium" ? "medium" : "info");
                  const ms = parseTsMs(ev.timestamp);
                  const searchTxt = `${ev.timestamp} ${ev.source} ${ev.category} ${ev.sample} ${ev.detail} ${sev}`.toLowerCase();
                  return `
                    <tr class="tml-row kbn-row sev-${sev}" data-idx="${idx}" data-sev="${sev}" data-ms="${Number.isFinite(ms) ? ms : ""}" data-src="${escapeHtml(ev.source)}" data-search="${escapeHtml(searchTxt)}">
                      <td class="kbn-exp-cell"><span class="kbn-chev">&#9656;</span></td>
                      <td class="mono kbn-ts">${escapeHtml(ev.timestamp)}</td>
                      <td><span class="kbn-src-badge">${escapeHtml(ev.source)}</span></td>
                      <td><span class="kbn-cat-badge">${escapeHtml(ev.category)}</span></td>
                      <td class="mono muted kbn-sample" title="${escapeHtml(ev.sample)}">${escapeHtml(ev.sample)}</td>
                      <td class="mono kbn-msg">${escapeHtml(ev.detail)}</td>
                    </tr>
                    <tr class="kbn-detail-row hidden" data-detail-for="${idx}">
                      <td colspan="6">
                        <div class="kbn-doc-grid">
                          <div class="kbn-doc-k">@timestamp</div><div class="kbn-doc-v mono">${escapeHtml(ev.timestamp)}</div>
                          <div class="kbn-doc-k">event.source</div><div class="kbn-doc-v mono">${escapeHtml(ev.source)}</div>
                          <div class="kbn-doc-k">event.category</div><div class="kbn-doc-v mono">${escapeHtml(ev.category)}</div>
                          <div class="kbn-doc-k">event.severity</div><div class="kbn-doc-v mono"><span class="fa-badge sev-${sev}">${sev.toUpperCase()}</span></div>
                          <div class="kbn-doc-k">file.sample</div><div class="kbn-doc-v mono">${escapeHtml(ev.sample)}</div>
                          <div class="kbn-doc-k">message</div><div class="kbn-doc-v mono" style="white-space:pre-wrap;">${escapeHtml(ev.detail)}</div>
                        </div>
                      </td>
                    </tr>`;
                }).join("")}
              </tbody>
            </table>
          </div>` : `<pre style="margin:0;padding:12px;">No timestamped forensic events recovered for this selection.</pre>`}
      </div>
    </div>`;

  let activeBucketIdx = null;
  let activeSev = "all";
  $("#tml-scope-single")?.addEventListener("click", () => state.selectedSample && loadSuperTimeline(state.selectedSample));
  $("#tml-scope-all")?.addEventListener("click", () => loadSuperTimeline(null));

  const applyTmlFilter = () => {
    const q = ($("#tml-text-filter")?.value || "").trim().toLowerCase();
    const sr = $("#tml-src-filter")?.value || "all";
    const range = activeBucketIdx !== null ? bucketRanges[activeBucketIdx] : null;
    let vis = 0;
    $$(".tml-row").forEach((r) => {
      const okSrc = sr === "all" || r.dataset.src === sr;
      const okSev = activeSev === "all" || r.dataset.sev === activeSev;
      const okTxt = !q || (r.dataset.search || "").includes(q);
      let okTime = true;
      if (range) {
        const ms = Number(r.dataset.ms);
        okTime = Number.isFinite(ms) && ms >= range.start && ms <= range.end + 1;
      }
      const show = okSrc && okSev && okTxt && okTime;
      r.classList.toggle("hidden", !show);
      if (!show) {
        const det = host.querySelector(`.kbn-detail-row[data-detail-for="${r.dataset.idx}"]`);
        if (det) det.classList.add("hidden");
        r.classList.remove("expanded");
      }
      if (show) vis++;
    });
    const cntEl = $("#tml-visible-cnt");
    if (cntEl) cntEl.textContent = vis === events.length ? String(events.length) : `${vis} / ${events.length}`;
    const hitsEl = $("#tml-hits-badge");
    if (hitsEl) hitsEl.textContent = `${vis} hits`;
    const showEl = $("#tml-showing-label");
    if (showEl) showEl.textContent = `Showing ${vis} of ${events.length} UTC events`;
    $("#tml-clear-bucket")?.classList.toggle("hidden", activeBucketIdx === null);
    $$(".tml-bar-grp").forEach((g) => g.classList.toggle("active", Number(g.dataset.bi) === activeBucketIdx));
  };

  $$(".tml-row").forEach((r) =>
    r.addEventListener("click", () => {
      const det = host.querySelector(`.kbn-detail-row[data-detail-for="${r.dataset.idx}"]`);
      if (!det) return;
      const isOpen = !det.classList.contains("hidden");
      det.classList.toggle("hidden", isOpen);
      r.classList.toggle("expanded", !isOpen);
    })
  );
  $$(".kbn-sev-btn").forEach((b) =>
    b.addEventListener("click", () => {
      activeSev = b.dataset.sev || "all";
      $$(".kbn-sev-btn").forEach((x) => x.classList.toggle("active", x === b));
      applyTmlFilter();
    })
  );
  $$(".tml-bar-grp").forEach((g) => {
    g.addEventListener("mouseenter", () => {
      const h = $("#tml-chart-hover");
      if (h) h.textContent = g.dataset.tip || "";
    });
    g.addEventListener("click", () => {
      const bi = Number(g.dataset.bi);
      activeBucketIdx = activeBucketIdx === bi ? null : bi;
      applyTmlFilter();
    });
  });
  $("#tml-clear-bucket")?.addEventListener("click", () => {
    activeBucketIdx = null;
    applyTmlFilter();
  });
  $$(".tml-src-pill").forEach((b) =>
    b.addEventListener("click", () => {
      const sel = $("#tml-src-filter");
      if (!sel) return;
      sel.value = sel.value === b.dataset.src ? "all" : b.dataset.src;
      applyTmlFilter();
    })
  );
  $("#tml-text-filter")?.addEventListener("input", applyTmlFilter);
  $("#tml-src-filter")?.addEventListener("change", applyTmlFilter);
}

