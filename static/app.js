const state = {
  env: null,
  samples: [],
  selectedSample: null,
  inspection: null,
  activeJobId: null,
  pollTimer: null,
  qdbSessionId: null,
  qdbPollTimer: null,
  qdbHistory: [],
  qdbHistoryIdx: -1,
  castEvents: [],
  castDuration: 0,
  castPlaying: false,
  castIndex: 0,
  castTimer: null,
  cfgData: null,
  cfgLoadedFor: null,
  cfgMode: "cfg",
  cgData: null,
  cfgPanX: 20,
  cfgPanY: 20,
  cfgZoom: 1,
  decData: null,
  decLoadedFor: null,
  xrefsData: null,
  annotations: null,
  topZ: 20,
  aiMessages: [],
  lang: "en",
  level: "expert",
  dismissedTips: new Set(),
  dismissedSubtips: new Set(),
  activeInspectorSubtab: "disasm",
  i18n: {},
};

const LANG_COOKIE = "sandanalyze_lang";
const LEVEL_COOKIE = "sandanalyze_level";
const LANG_KEY = "sandanalyze_lang_v1";
const SUPPORTED_LANGS = ["en", "tr", "ar", "ru", "es", "pt"];
const SUPPORTED_LEVELS = ["expert", "beginner"];
const localeCache = {};

function setSecureCookie(name, value, maxAgeSeconds = 31536000) {
  const safeName = encodeURIComponent(String(name));
  const safeVal = encodeURIComponent(String(value));
  const secureFlag = window.location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${safeName}=${safeVal}; Path=/; Max-Age=${maxAgeSeconds}; SameSite=Lax${secureFlag}`;
}

function getCookie(name) {
  const prefix = `${encodeURIComponent(String(name))}=`;
  const parts = (document.cookie || "").split(";");
  for (const part of parts) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      try {
        return decodeURIComponent(trimmed.slice(prefix.length));
      } catch (_) {
        return null;
      }
    }
  }
  return null;
}

function t(key, fallback = "") {
  return state.i18n[key] ?? fallback ?? key;
}

function resolveSubtipKey(subtab) {
  const s = String(subtab || "disasm");
  if (s === "sections_info") return "sections";
  if (s === "imports_info") return "imports";
  if (s === "tls_callbacks") return "tls";
  if (s.startsWith("elf_")) return "elf";
  if (s.startsWith("macho_")) return "macho";
  return s;
}

function updateInspectorSubtip(subtab) {
  if (subtab) state.activeInspectorSubtab = subtab;
  const box = $("#inspector-subtip");
  const txt = $("#inspector-subtip-text");
  if (!box || !txt) return;
  const key = resolveSubtipKey(state.activeInspectorSubtab);
  const fullKey = `subtip.${key}`;
  const content = state.i18n[fullKey];
  const show = state.level === "beginner" && !!content && !state.dismissedSubtips.has(key);
  if (content) txt.textContent = content;
  box.dataset.subtipKey = key;
  box.classList.toggle("hidden", !show);
}

function applyLevelVisibility() {
  const sel = $("#level-select");
  if (sel && sel.value !== state.level) sel.value = state.level;
  const isBeginner = state.level === "beginner";
  $$(".beginner-tip[data-tip-win]").forEach((el) => {
    const winId = el.dataset.tipWin;
    const show = isBeginner && !state.dismissedTips.has(winId);
    el.classList.toggle("hidden", !show);
  });
  updateInspectorSubtip(state.activeInspectorSubtab);
}

function setUserLevel(level, persist = true, resetDismissed = false) {
  const normalized = SUPPORTED_LEVELS.includes(level) ? level : "expert";
  state.level = normalized;
  if (resetDismissed) {
    state.dismissedTips.clear();
    state.dismissedSubtips.clear();
  }
  if (persist) {
    setSecureCookie(LEVEL_COOKIE, normalized);
  }
  applyLevelVisibility();
}

function applyTranslations() {
  document.documentElement.lang = state.lang;
  document.documentElement.dir = state.lang === "ar" ? "rtl" : "ltr";
  const sel = $("#lang-select");
  if (sel && sel.value !== state.lang) sel.value = state.lang;

  $$("[data-i18n]").forEach((el) => {
    const key = el.dataset.i18n;
    if (key && state.i18n[key] != null) {
      el.textContent = state.i18n[key];
    }
  });
  $$("[data-i18n-placeholder]").forEach((el) => {
    const key = el.dataset.i18nPlaceholder;
    if (key && state.i18n[key] != null) {
      el.setAttribute("placeholder", state.i18n[key]);
    }
  });
  $$(".beginner-tip-close").forEach((btn) => {
    btn.title = t("tip.dismiss", "Dismiss");
  });
  updateInspectorSubtip(state.activeInspectorSubtab);
}

async function loadLanguage(lang, persist = true) {
  const code = SUPPORTED_LANGS.includes(lang) ? lang : "en";
  if (!localeCache[code]) {
    try {
      const res = await fetch(`/static/locales/${code}.json`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      localeCache[code] = await res.json();
    } catch (_) {
      if (code !== "en") return loadLanguage("en", false);
      localeCache[code] = {};
    }
  }
  state.lang = code;
  state.i18n = localeCache[code];
  if (persist) {
    setSecureCookie(LANG_COOKIE, code);
    try { localStorage.setItem(LANG_KEY, code); } catch (_) {}
  }
  applyTranslations();
  if (persist && state.env && typeof loadEnvironment === "function") loadEnvironment();
  if (persist && state.inspection && typeof renderInspection === "function") renderInspection(state.inspection);
  if (typeof updateSelectedTargetUI === "function") updateSelectedTargetUI();
}

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function showToast(msg, variant = null) {
  const el = $("#toast");
  const text = String(msg ?? "");
  const mode = variant || (/error|failed|denied|invalid|not found/i.test(text) ? "error" : /saved|uploaded|deleted|copied|imported|extracted|unpacked|renamed|applied/i.test(text) ? "ok" : "info");
  el.textContent = text;
  el.className = `toast ${mode === "error" ? "toast-error" : mode === "ok" ? "toast-ok" : ""}`;
  clearTimeout(el._timer);
  el._timer = setTimeout(() => el.classList.add("hidden"), mode === "error" ? 4200 : 2800);
}

/* Custom Matte Dark Workbench Modal (replaces browser alert/confirm/prompt) */
function openUiModal({ title = "Confirm", message = "", mode = "confirm", defaultValue = "", placeholder = "", confirmText = "Confirm", cancelText = "Cancel", danger = false } = {}) {
  return new Promise((resolve) => {
    const backdrop = $("#ui-modal-backdrop");
    const modal = $("#ui-modal");
    const titleEl = $("#ui-modal-title");
    const msgEl = $("#ui-modal-msg");
    const inp = $("#ui-modal-input");
    const okBtn = $("#ui-modal-ok");
    const cancelBtn = $("#ui-modal-cancel");
    const xBtn = $("#ui-modal-x");

    modal.classList.toggle("danger", !!danger);
    titleEl.textContent = title;
    msgEl.textContent = message;
    okBtn.textContent = confirmText;
    cancelBtn.textContent = cancelText;
    okBtn.className = `btn btn-sm ${danger ? "btn-danger-solid" : "btn-primary"}`;
    cancelBtn.classList.toggle("hidden", mode === "alert");

    if (mode === "prompt") {
      inp.classList.remove("hidden");
      inp.value = defaultValue;
      inp.placeholder = placeholder;
    } else {
      inp.classList.add("hidden");
      inp.value = "";
    }

    backdrop.classList.remove("hidden");

    const cleanup = (val) => {
      backdrop.classList.add("hidden");
      okBtn.removeEventListener("click", onOk);
      cancelBtn.removeEventListener("click", onCancel);
      xBtn.removeEventListener("click", onCancel);
      backdrop.removeEventListener("click", onBackdrop);
      document.removeEventListener("keydown", onKey);
      resolve(val);
    };

    const onOk = () => cleanup(mode === "prompt" ? inp.value : true);
    const onCancel = () => cleanup(mode === "prompt" ? null : false);
    const onBackdrop = (e) => { if (e.target === backdrop) onCancel(); };
    const onKey = (e) => {
      if (e.key === "Escape") { e.preventDefault(); onCancel(); }
      else if (e.key === "Enter") { e.preventDefault(); onOk(); }
    };

    okBtn.addEventListener("click", onOk);
    cancelBtn.addEventListener("click", onCancel);
    xBtn.addEventListener("click", onCancel);
    backdrop.addEventListener("click", onBackdrop);
    document.addEventListener("keydown", onKey);

    requestAnimationFrame(() => {
      if (mode === "prompt") {
        inp.focus();
        inp.select();
      } else {
        okBtn.focus();
      }
    });
  });
}

function uiConfirm(message, { title = t("modal.confirm_action", "Confirm Action"), confirmText = t("btn.delete", "Delete"), danger = true } = {}) {
  return openUiModal({ title, message, mode: "confirm", confirmText, danger });
}

function uiPrompt(message, defaultValue = "", { title = t("modal.input", "Input"), confirmText = t("modal.save", "Save"), placeholder = "" } = {}) {
  return openUiModal({ title, message, mode: "prompt", defaultValue, confirmText, placeholder, danger: false });
}

function uiAlert(message, { title = t("modal.notice", "Notice"), danger = false } = {}) {
  return openUiModal({ title, message, mode: "alert", confirmText: t("modal.ok", "OK"), danger });
}

/* Per-Window / Pane Matte Loading Overlay with Progress Bar + Right-Side Percentage */
function setLoadingProgress(target, pct, label = null) {
  const el = typeof target === "string" ? $(target) : target;
  const ov = el?.querySelector(":scope > .ui-loading-overlay");
  if (!ov) return;
  if (ov._autoTimer) {
    clearInterval(ov._autoTimer);
    ov._autoTimer = null;
  }
  const clamped = Math.max(0, Math.min(100, Math.round(pct)));
  const fill = ov.querySelector(".ui-loading-bar-fill");
  const pctEl = ov.querySelector(".ui-loading-pct");
  const lbl = ov.querySelector(".ui-loading-label");
  if (fill) fill.style.width = `${clamped}%`;
  if (pctEl) pctEl.textContent = `${clamped}%`;
  if (label !== null && lbl) lbl.textContent = label;
}

function setLoading(target, active, label = "Loading...", { manualProgress = false } = {}) {
  const el = typeof target === "string" ? $(target) : target;
  if (!el) return;
  let ov = el.querySelector(":scope > .ui-loading-overlay");
  if (active) {
    el.classList.add("ui-loading-host");
    if (!ov) {
      ov = document.createElement("div");
      ov.className = "ui-loading-overlay";
      ov.innerHTML = `
        <div class="ui-loading-box">
          <div class="ui-loading-top"><span class="ui-spinner"></span><span class="ui-loading-label"></span></div>
          <div class="ui-loading-bar-row">
            <div class="ui-loading-bar-track"><div class="ui-loading-bar-fill"></div></div>
            <span class="ui-loading-pct">0%</span>
          </div>
        </div>`;
      el.appendChild(ov);
    }
    const lbl = ov.querySelector(".ui-loading-label");
    if (lbl) lbl.textContent = label;
    if (ov._autoTimer) {
      clearInterval(ov._autoTimer);
      ov._autoTimer = null;
    }
    if (!manualProgress) {
      let cur = 6;
      const fill = ov.querySelector(".ui-loading-bar-fill");
      const pctEl = ov.querySelector(".ui-loading-pct");
      if (fill) fill.style.width = `${cur}%`;
      if (pctEl) pctEl.textContent = `${cur}%`;
      ov._autoTimer = setInterval(() => {
        cur = Math.min(95, cur + Math.max(1, Math.round((96 - cur) * 0.14)));
        if (fill) fill.style.width = `${cur}%`;
        if (pctEl) pctEl.textContent = `${cur}%`;
        if (cur >= 95 && ov._autoTimer) {
          clearInterval(ov._autoTimer);
          ov._autoTimer = null;
        }
      }, 220);
    }
  } else if (ov) {
    if (ov._autoTimer) {
      clearInterval(ov._autoTimer);
      ov._autoTimer = null;
    }
    ov.remove();
  }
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
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/* Theme-Matched Multi-Architecture Assembly & Pseudo-C Syntax Highlighters */
function asmMnemonicClass(mnemonic) {
  const m = (mnemonic || "").trim().toLowerCase().replace(/^(?:rep[enz]*|lock)\s+/, "");
  if (/^(\.method|invoke-[a-z/]+|call|lcall|bl|blx|blr|jal|jalr|bal|c\.jalr?|bla|bctrl|syscall|int|svc|ecall|sc)$/.test(m)) return "asm-mnem-call";
  if (/^(return(?:-[a-z]+)?|throw|ret[a-z]*|iret[dq]?|bx|hlt|ud2|brk|ebreak|c\.ebreak|trap)$/.test(m)) return "asm-mnem-ret";
  if (/^(goto(?:\/\d+)?|if-[a-z]+|j[a-z]+|c\.jr?|loop[a-z]*|b(\.[a-z]+)?|br|ba|bc|bclr|cbz|cbnz|tbz|tbnz|beq[lz]?|bne[lz]?|blt[uz]?l?|bge[uz]?l?|bgt[uz]?l?|ble[uz]?l?|bdnz|bdz|c\.beqz|c\.bnez)$/.test(m)) return "asm-mnem-jmp";
  if (/^(cmp[a-z-]*|test|tst|cmn|ucomis[sd]|comis[sd]|fcmp|slt[iu]*|set[a-z]+|cmov[a-z]+|csel|cset|csinc|instance-of|check-cast)$/.test(m)) return "asm-mnem-cmp";
  if (/^(push[a-z]*|pop[a-z]*|enter|leave|stp|ldp|stm[a-z]*|ldm[a-z]*|monitor-[a-z]+)$/.test(m)) return "asm-mnem-stack";
  if (/^([v]?[a-z]+(?:ss|sd|ps|pd)|f(?:add|sub|mul|div|mov|cvt[a-z]*)|cvt[a-z0-9]+|p(?:xor|add|sub|mov)[a-z]*|mov(?:aps|ups|dqa|dqu))$/.test(m)) return "asm-mnem-simd";
  if (/^([isa](?:get|put)(?:-[a-z]+)?|new-(?:instance|array)|array-length|ldr[a-z]*|str[a-z]*|lw[zu]?|lh[zu]?|lb[zu]?|ld|sw|sh|sb|sd|stw|sth|stb|std|c\.l[wd]|c\.s[wd]|lea|adrp?|lui|lis|auipc)$/.test(m)) return "asm-mnem-mem";
  if (/^(const(?:-[a-z]+)?(?:\/\w+)?|move(?:-[a-z]+)?(?:\/\w+)?|mov[a-z]*|mv|c\.mv|li|c\.li|la|move|mr|xchg)$/.test(m)) return "asm-mnem-mov";
  return "asm-mnem-arith";
}

function highlightAsmMnemonic(mnemonic) {
  return `<span class="${asmMnemonicClass(mnemonic)}">${escapeHtml(mnemonic)}</span>`;
}

function highlightAsmOperands(opStr) {
  const raw = String(opStr ?? "");
  if (!raw) return "";
  const tokenRe = /"(?:\\.|[^"\\])*"|:[a-z]+_[0-9a-fA-F]+|L[A-Za-z0-9_/$]+;(?:->[A-Za-z0-9_<>:$()/\[;]+)?|\b(?:byte|word|dword|qword|xmmword|ymmword|zmmword|oword|tbyte)\s+ptr\b|\b(?:lsl|lsr|asr|ror|uxtb|uxth|uxtw|uxtx|sxtb|sxth|sxtw|sxtx)\b|(?:#?-?0x[0-9a-fA-F]+L?\b)|(?:#-?\d+\b)|(?:\$(?:zero|at|gp|sp|fp|ra|v[01]|a[0-3]|t[0-9]|s[0-8]|k[01]|f(?:[0-2]?\d|3[01])|[0-2]?\d|3[01])\b)|[\[\]{}()]|[,+\-*:!]|\b(?:r(?:[0-9]|[12]\d|3[01])[dwb]?|e?[abcd]x|e?[sd]i|e?[sb]p|e?ip|r[abcd]x|r[sd]i|r[sb]p|rip|[abcd][hl]|[cdefgs]s|xmm\d+|ymm\d+|zmm\d+|st\d?|cr[0-7]|ctr|xer|x(?:[0-2]?\d|30)|w(?:[0-2]?\d|30)|v(?:[0-2]?\d|3[01])(?:\.\d+[bhsd])?|p(?:1?\d)|[qds](?:[0-2]?\d|3[01])|a[0-7]|t[0-6]|s(?:1[01]|[0-9])|zero|gp|tp|sp|lr|pc|fp|ra|cpsr|spsr|xzr|wzr)\b|\b(?:-?\d+)\b/gi;
  let out = "";
  let last = 0;
  let m;
  while ((m = tokenRe.exec(raw)) !== null) {
    if (m.index > last) out += escapeHtml(raw.slice(last, m.index));
    const tok = m[0];
    const low = tok.toLowerCase();
    if (tok.startsWith('"')) {
      out += `<span class="c-str">${escapeHtml(tok)}</span>`;
    } else if (tok.startsWith(":")) {
      out += `<span class="c-lbl">${escapeHtml(tok)}</span>`;
    } else if (/^L[A-Za-z0-9_/$]+;/.test(tok)) {
      out += `<span class="c-fn">${escapeHtml(tok)}</span>`;
    } else if (/ptr$/i.test(tok) || /^(?:lsl|lsr|asr|ror|uxtb|uxth|uxtw|uxtx|sxtb|sxth|sxtw|sxtx)$/.test(low)) {
      out += `<span class="asm-size">${escapeHtml(tok)}</span>`;
    } else if (/^#?-?0x|^#-?\d|^-?\d+$/.test(tok)) {
      out += `<span class="asm-imm">${escapeHtml(tok)}</span>`;
    } else if (/^[\[\]{}()]$/.test(tok)) {
      out += `<span class="asm-mem">${escapeHtml(tok)}</span>`;
    } else if (/^[,+\-*:!]$/.test(tok)) {
      out += `<span class="asm-punct">${escapeHtml(tok)}</span>`;
    } else if (/^(?:rsp|rbp|esp|ebp|rip|eip|sp|fp|lr|pc|ra|\$sp|\$fp|\$ra|\$gp|[cdefgs]s|cpsr|spsr|ctr|xer)$/.test(low)) {
      out += `<span class="asm-reg-sp">${escapeHtml(tok)}</span>`;
    } else if (/^(?:xmm|ymm|zmm|st\d|\$f\d|v\d+\.|[qd]\d)/.test(low)) {
      out += `<span class="asm-reg-simd">${escapeHtml(tok)}</span>`;
    } else {
      out += `<span class="asm-reg">${escapeHtml(tok)}</span>`;
    }
    last = tokenRe.lastIndex;
  }
  if (last < raw.length) out += escapeHtml(raw.slice(last));
  return out;
}

function highlightPseudoC(code) {
  const lines = String(code || "").split("\n");
  const tokRe = /(\/\/.*$|\/\*[\s\S]*?\*\/|L?"(?:\\.|[^"\\])*"|\b(?:if|else|goto|return|while|for|do|switch|case|break|continue|sizeof|__asm)\b|\b(?:__cdecl|__stdcall|__fastcall|__thiscall|__sysv_abi|__aapcs64|__aapcs|__mips_o32|__mips_n64|__riscv|__ppc_sysv)\b|\b(?:void|int8_t|int16_t|int32_t|int64_t|uint8_t|uint16_t|uint32_t|uint64_t|uintptr_t|size_t|__m128|char|short|int|long|float|double|unsigned|signed|bool)\b|\b(?:loc|L)_[0-9a-fA-F]+:?|\b(?:var|arg|stack)_[0-9a-fA-F]+\b|\b(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:ULL|UL|LL|U)?)\b|\b([A-Za-z_][A-Za-z0-9_]*)(?=\s*\()|(?:<<=|>>=|==|!=|<=|>=|\+=|-=|\*=|\/=|&=|\|=|\^=|<<|>>|&&|\|\||->|\+\+|--))/g;
  return lines
    .map((line, i) => {
      let html = "";
      let last = 0;
      tokRe.lastIndex = 0;
      let m;
      while ((m = tokRe.exec(line)) !== null) {
        if (m.index > last) html += escapeHtml(line.slice(last, m.index));
        const tok = m[0];
        if (tok.startsWith("//") || tok.startsWith("/*")) {
          html += `<span class="c-cmt">${escapeHtml(tok)}</span>`;
        } else if (tok.startsWith('"') || tok.startsWith('L"')) {
          html += `<span class="c-str">${escapeHtml(tok)}</span>`;
        } else if (/^(?:loc|L)_[0-9a-fA-F]+:?$/.test(tok)) {
          html += `<span class="c-lbl">${escapeHtml(tok)}</span>`;
        } else if (/^__(?:cdecl|stdcall|fastcall|thiscall|sysv_abi|aapcs64|aapcs|mips_o32|mips_n64|riscv|ppc_sysv)$/.test(tok)) {
          html += `<span class="c-cc">${escapeHtml(tok)}</span>`;
        } else if (/^(?:if|else|goto|return|while|for|do|switch|case|break|continue|sizeof|__asm)$/.test(tok)) {
          html += `<span class="c-kw">${escapeHtml(tok)}</span>`;
        } else if (/^(?:void|int8_t|int16_t|int32_t|int64_t|uint8_t|uint16_t|uint32_t|uint64_t|uintptr_t|size_t|__m128|char|short|int|long|float|double|unsigned|signed|bool)$/.test(tok)) {
          html += `<span class="c-type">${escapeHtml(tok)}</span>`;
        } else if (/^(?:var|arg|stack)_[0-9a-fA-F]+$/.test(tok)) {
          html += `<span class="c-var">${escapeHtml(tok)}</span>`;
        } else if (/^(?:0x[0-9a-fA-F]+|\d)/.test(tok)) {
          html += `<span class="c-num">${escapeHtml(tok)}</span>`;
        } else if (m[1]) {
          html += `<span class="c-fn">${escapeHtml(tok)}</span>`;
        } else {
          html += `<span class="c-op">${escapeHtml(tok)}</span>`;
        }
        last = tokRe.lastIndex;
      }
      if (last < line.length) html += escapeHtml(line.slice(last));
      return `<span class="code-line"><span class="code-ln">${i + 1}</span>${html}</span>`;
    })
    .join("");
}

async function api(url, options = {}) {
  const res = await fetch(url, options);
  if (res.status === 401) showLoginGate();
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

/* Authentication gate: the JWT lives in an HttpOnly cookie and never reaches JavaScript */
let _loginGateShown = false;

function showLoginGate(message = "") {
  const gate = $("#login-gate");
  if (!gate) return;
  if (!_loginGateShown) {
    _loginGateShown = true;
    $("#boot-splash")?.remove();
    $("#auth-user-btn")?.classList.add("hidden");
    $("#login-error")?.classList.add("hidden");
  }
  if (message) {
    const err = $("#login-error");
    if (err) {
      err.textContent = message;
      err.classList.remove("hidden");
    }
  }
  gate.classList.remove("hidden");
  setTimeout(() => $("#login-password")?.focus(), 0);
}

async function submitLogin() {
  const btn = $("#login-submit");
  const err = $("#login-error");
  btn.disabled = true;
  err.classList.add("hidden");
  try {
    const res = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: $("#login-username").value.trim(), password: $("#login-password").value }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const fallback = res.status === 429
        ? "Too many failed sign-in attempts. Wait before trying again."
        : "Invalid username or password.";
      showLoginGate(res.status === 429 ? data.error || t("login.locked", fallback) : t("login.error", fallback));
      return;
    }
    // The session cookie is set (HttpOnly): reboot the workbench so every module loads authenticated.
    window.location.reload();
  } catch (_) {
    showLoginGate(t("login.network_error", "Sign-in request failed. Is the server reachable?"));
  } finally {
    btn.disabled = false;
  }
}

let sessionSaveSuppressed = false;

async function signOut() {
  sessionSaveSuppressed = true; // the unload handler must not write the snapshot back
  try {
    await api("/api/auth/logout", { method: "POST" });
  } catch (_) {}
  // The session snapshot holds sample names and the AI conversation: do not leave it for the next person.
  try {
    localStorage.removeItem(SESSION_KEY);
  } catch (_) {}
  window.location.reload();
}

$("#login-form")?.addEventListener("submit", (e) => {
  e.preventDefault();
  submitLogin();
});
$("#auth-user-btn")?.addEventListener("click", signOut);

/* Floating / Draggable / Resizable / Snappable Window Manager */
const LAYOUT_KEY = "sandanalyze_win_layout_v1";

function focusWindow(winId) {
  const el = $(`#win-${winId}`);
  if (!el) return;
  state.topZ += 1;
  el.style.zIndex = String(state.topZ);
  $$(".win").forEach((w) => w.classList.toggle("focused", w === el));
}

function syncNavTabs() {
  $$(".nav-tab").forEach((btn) => {
    const w = $(`#win-${btn.dataset.win}`);
    btn.classList.toggle("active", !!(w && w.classList.contains("open")));
  });
}

function saveWindowLayout() {
  const layout = {};
  $$(".win").forEach((w) => {
    layout[w.dataset.win] = {
      open: w.classList.contains("open"),
      minimized: w.classList.contains("minimized"),
      left: w.style.left,
      top: w.style.top,
      width: w.style.width,
      height: w.style.height,
      z: w.style.zIndex,
    };
  });
  try {
    localStorage.setItem(LAYOUT_KEY, JSON.stringify(layout));
  } catch {
    // ignore
  }
}

function snapWindow(winId, pos) {
  const desktop = $("#desktop");
  const w = $(`#win-${winId}`);
  if (!desktop || !w) return;
  const dw = desktop.clientWidth || 1000;
  const dh = desktop.clientHeight || 680;
  const pad = 6;
  const halfW = Math.floor((dw - pad * 3) / 2);
  const halfH = Math.floor((dh - pad * 3) / 2);
  const fullW = dw - pad * 2;
  const fullH = dh - pad * 2;

  const rects = {
    left: [pad, pad, halfW, fullH],
    right: [pad * 2 + halfW, pad, halfW, fullH],
    tl: [pad, pad, halfW, halfH],
    tr: [pad * 2 + halfW, pad, halfW, halfH],
    bl: [pad, pad * 2 + halfH, halfW, halfH],
    br: [pad * 2 + halfW, pad * 2 + halfH, halfW, halfH],
    max: [pad, pad, fullW, fullH],
  };
  const [x, y, width, height] = rects[pos] || rects.max;
  w.style.left = `${x}px`;
  w.style.top = `${y}px`;
  w.style.width = `${width}px`;
  w.style.height = `${height}px`;
  focusWindow(winId);
  saveWindowLayout();
  if (winId === "graph" && state.cfgData) requestAnimationFrame(fitCfgToViewport);
}

function openWindow(winId, snapIfHidden = null) {
  const w = $(`#win-${winId}`);
  if (!w) return;
  const wasOpen = w.classList.contains("open");
  w.classList.add("open");
  if (!wasOpen && (!w.style.width || snapIfHidden)) {
    const desktop = $("#desktop");
    const dw = desktop.clientWidth || 1000;
    const dh = desktop.clientHeight || 680;
    if (snapIfHidden) {
      snapWindow(winId, snapIfHidden);
    } else {
      const idx = $$(".win.open").length;
      w.style.left = `${24 + (idx % 6) * 28}px`;
      w.style.top = `${20 + (idx % 6) * 24}px`;
      w.style.width = `${Math.min(720, Math.floor(dw * 0.58))}px`;
      w.style.height = `${Math.min(540, Math.floor(dh * 0.78))}px`;
    }
  }
  w.classList.remove("minimized");
  focusWindow(winId);
  renderMinimizedDock();
  syncNavTabs();
  saveWindowLayout();
  if (winId === "graph" && state.selectedSample && state.cfgLoadedFor !== state.selectedSample) {
    loadCfg(state.selectedSample);
  }
  if (winId === "decompiler" && state.selectedSample && state.decLoadedFor !== state.selectedSample) {
    loadDecompiler(state.selectedSample);
  }
}

function minimizeWindow(winId) {
  const w = $(`#win-${winId}`);
  if (!w) return;
  w.classList.add("minimized");
  w.classList.remove("focused");
  renderMinimizedDock();
  syncNavTabs();
  saveWindowLayout();
}

function restoreWindow(winId) {
  const w = $(`#win-${winId}`);
  if (!w) return;
  w.classList.remove("minimized");
  w.classList.add("open");
  focusWindow(winId);
  renderMinimizedDock();
  syncNavTabs();
  saveWindowLayout();
}

function renderMinimizedDock() {
  const dock = $("#minimized-dock");
  if (!dock) return;
  const minimized = $$(".win.open.minimized");
  dock.innerHTML = minimized
    .map((w) => {
      const id = w.dataset.win;
      const title = w.querySelector(".win-title")?.textContent?.trim() || id;
      return `<div class="min-dock-chip" data-restore="${escapeHtml(id)}" title="Restore ${escapeHtml(title)}">
        <span>${escapeHtml(title)}</span>
        <span class="min-dock-close" data-min-close="${escapeHtml(id)}" title="Close">x</span>
      </div>`;
    })
    .join("");
  dock.querySelectorAll(".min-dock-chip").forEach((chip) => {
    chip.addEventListener("click", (e) => {
      const closeId = e.target.closest?.("[data-min-close]")?.dataset.minClose;
      if (closeId) {
        closeWindow(closeId);
        return;
      }
      restoreWindow(chip.dataset.restore);
    });
  });
}

function closeWindow(winId) {
  const w = $(`#win-${winId}`);
  if (!w) return;
  w.classList.remove("open", "focused", "minimized");
  renderMinimizedDock();
  syncNavTabs();
  saveWindowLayout();
}

function switchTab(winId) {
  openWindow(winId);
}

function initWindowManager() {
  const desktop = $("#desktop");

  // Main left sidebar toggle
  $("#main-sidebar-toggle")?.addEventListener("click", (e) => {
    const wb = $(".workbench");
    const collapsed = wb.classList.toggle("rail-collapsed");
    e.currentTarget.classList.toggle("active", collapsed);
    const span = e.currentTarget.querySelector("span");
    if (span) {
      span.dataset.i18n = collapsed ? "nav.show_sidebar" : "nav.sidebar";
      span.textContent = t(span.dataset.i18n, collapsed ? "Show Sidebar" : "Sidebar");
    }
    if (state.cfgData) requestAnimationFrame(fitCfgToViewport);
  });

  // Top menubar window toggles
  $$(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = btn.dataset.win;
      const w = $(`#win-${id}`);
      if (w.classList.contains("open") && w.classList.contains("focused")) {
        closeWindow(id);
      } else {
        openWindow(id);
      }
    });
  });

  // Layout presets
  $("#layout-split-btn").addEventListener("click", () => {
    const openWins = $$(".win.open");
    if (!openWins.length) return;
    if (openWins.length === 1) {
      snapWindow(openWins[0].dataset.win, "max");
    } else {
      snapWindow(openWins[0].dataset.win, "left");
      snapWindow(openWins[1].dataset.win, "right");
    }
  });

  $("#layout-grid-btn").addEventListener("click", () => {
    const openWins = $$(".win.open");
    const slots = ["tl", "tr", "bl", "br"];
    openWins.slice(0, 4).forEach((w, i) => snapWindow(w.dataset.win, slots[i]));
  });

  $("#layout-cascade-btn").addEventListener("click", () => {
    const openWins = $$(".win.open");
    const dw = desktop.clientWidth || 1000;
    const dh = desktop.clientHeight || 680;
    openWins.forEach((w, i) => {
      w.style.left = `${16 + i * 30}px`;
      w.style.top = `${16 + i * 28}px`;
      w.style.width = `${Math.floor(dw * 0.6)}px`;
      w.style.height = `${Math.floor(dh * 0.72)}px`;
      focusWindow(w.dataset.win);
    });
    saveWindowLayout();
  });

  // Drag, resize, snap, focus, close per window
  $$(".win").forEach((winEl) => {
    const winId = winEl.dataset.win;
    const titlebar = winEl.querySelector(".win-titlebar");
    const resizeHandle = winEl.querySelector(".win-resize");

    winEl.addEventListener("mousedown", () => focusWindow(winId));

    winEl.querySelectorAll("[data-snap]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        snapWindow(winId, btn.dataset.snap);
      });
    });

    const closeBtn = winEl.querySelector("[data-close]");
    if (closeBtn && !winEl.querySelector(".win-min")) {
      const minBtn = document.createElement("button");
      minBtn.type = "button";
      minBtn.className = "win-btn win-min";
      minBtn.title = "Minimize to bottom-right";
      minBtn.textContent = "_";
      minBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        minimizeWindow(winId);
      });
      closeBtn.parentNode.insertBefore(minBtn, closeBtn);
    }

    closeBtn?.addEventListener("click", (e) => {
      e.stopPropagation();
      closeWindow(winId);
    });

    winEl.querySelector(".win-pane-toggle")?.addEventListener("click", (e) => {
      e.stopPropagation();
      const btn = e.currentTarget;
      const collapsed = winEl.classList.toggle("pane-collapsed");
      const lbl = (btn.dataset.paneLabel || "menu").toLowerCase();
      const span = btn.querySelector("span");
      const key = `${collapsed ? "pane.show_" : "pane.hide_"}${lbl}`;
      if (span) {
        span.dataset.i18n = key;
        span.textContent = t(key, `${collapsed ? "Show" : "Hide"} ${btn.dataset.paneLabel || "Menu"}`);
      }
      if (winId === "graph" && state.cfgData) requestAnimationFrame(fitCfgToViewport);
    });

    // Drag window by titlebar
    titlebar.addEventListener("mousedown", (e) => {
      if (e.target.closest("button")) return;
      e.preventDefault();
      focusWindow(winId);
      const startX = e.clientX;
      const startY = e.clientY;
      const origLeft = winEl.offsetLeft;
      const origTop = winEl.offsetTop;

      const onMove = (ev) => {
        const nextL = Math.max(0, origLeft + (ev.clientX - startX));
        const nextT = Math.max(0, origTop + (ev.clientY - startY));
        winEl.style.left = `${nextL}px`;
        winEl.style.top = `${nextT}px`;
      };
      const onUp = () => {
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", onUp);
        saveWindowLayout();
      };
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    });

    // Double-click titlebar to maximize
    titlebar.addEventListener("dblclick", (e) => {
      if (e.target.closest("button")) return;
      snapWindow(winId, "max");
    });

    // 8-direction resize (all 4 edges + 4 corners)
    const startResize = (dir, e) => {
      e.preventDefault();
      e.stopPropagation();
      focusWindow(winId);
      const startX = e.clientX;
      const startY = e.clientY;
      const origW = winEl.offsetWidth;
      const origH = winEl.offsetHeight;
      const origL = winEl.offsetLeft;
      const origT = winEl.offsetTop;
      const minW = 320;
      const minH = 220;
      document.body.classList.add("win-resizing");

      const onMove = (ev) => {
        const dx = ev.clientX - startX;
        const dy = ev.clientY - startY;

        if (dir.includes("e")) {
          winEl.style.width = `${Math.max(minW, origW + dx)}px`;
        }
        if (dir.includes("s")) {
          winEl.style.height = `${Math.max(minH, origH + dy)}px`;
        }
        if (dir.includes("w")) {
          const newW = Math.max(minW, origW - dx);
          const appliedDx = origW - newW;
          const nextL = Math.max(0, origL + appliedDx);
          winEl.style.left = `${nextL}px`;
          winEl.style.width = `${origW + (origL - nextL)}px`;
        }
        if (dir.includes("n")) {
          const newH = Math.max(minH, origH - dy);
          const appliedDy = origH - newH;
          const nextT = Math.max(0, origT + appliedDy);
          winEl.style.top = `${nextT}px`;
          winEl.style.height = `${origH + (origT - nextT)}px`;
        }
      };

      const onUp = () => {
        document.body.classList.remove("win-resizing");
        window.removeEventListener("mousemove", onMove);
        window.removeEventListener("mouseup", onUp);
        saveWindowLayout();
        if (winId === "graph" && state.cfgData) requestAnimationFrame(fitCfgToViewport);
      };
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    };

    if (resizeHandle) {
      resizeHandle.addEventListener("mousedown", (e) => startResize("se", e));
    }
    ["n", "s", "e", "w", "ne", "nw", "sw", "se"].forEach((dir) => {
      const edge = document.createElement("div");
      edge.className = `win-edge win-edge-${dir}`;
      edge.addEventListener("mousedown", (e) => startResize(dir, e));
      winEl.appendChild(edge);
    });
  });

  // Restore saved layout or apply default Split (Inspector Left + AI Assistant Right)
  let restored = false;
  try {
    const saved = JSON.parse(localStorage.getItem(LAYOUT_KEY) || "null");
    if (saved && typeof saved === "object") {
      Object.entries(saved).forEach(([id, cfg]) => {
        const w = $(`#win-${id}`);
        if (!w) return;
        w.classList.toggle("open", !!cfg.open);
        if (cfg.left) w.style.left = cfg.left;
        if (cfg.top) w.style.top = cfg.top;
        if (cfg.width) w.style.width = cfg.width;
        if (cfg.height) w.style.height = cfg.height;
        if (cfg.z) {
          w.style.zIndex = cfg.z;
          state.topZ = Math.max(state.topZ, Number(cfg.z) || 20);
        }
      });
      restored = true;
    }
  } catch {
    // ignore
  }

  if (!restored) {
    const dw = desktop.clientWidth || 1100;
    const dh = desktop.clientHeight || 680;
    const leftW = Math.floor((dw - 18) * 0.62);
    const rightW = dw - 18 - leftW;
    const insp = $("#win-inspector");
    const ai = $("#win-ai");
    insp.classList.add("open");
    insp.style.left = "6px";
    insp.style.top = "6px";
    insp.style.width = `${leftW}px`;
    insp.style.height = `${dh - 12}px`;

    ai.classList.add("open");
    ai.style.left = `${leftW + 12}px`;
    ai.style.top = "6px";
    ai.style.width = `${rightW}px`;
    ai.style.height = `${dh - 12}px`;
    focusWindow("inspector");
  }
  syncNavTabs();
}

function switchMemForensicsTab(mfTab) {
  const target = mfTab || state.mfSubTab || "overview";
  state.mfSubTab = target;
  $$("#insp-memforensics-body .mf-subtab-btn").forEach((b) => b.classList.toggle("active", b.dataset.mftab === target));
  $$("#insp-memforensics-body .mf-subtab-pane").forEach((p) => p.classList.toggle("hidden", p.dataset.mftabPane !== target));
  $$("#inspector-tree .die-node[data-subtab='memforensics']").forEach((n) => {
    const isBranch = n.classList.contains("die-branch");
    n.classList.toggle("active", !isBranch && n.dataset.mftab === target);
  });
}

function switchUfedTab(ufedTab) {
  const target = ufedTab || state.ufedSubTab || "overview";
  state.ufedSubTab = target;
  $$("#insp-ufed-body .mf-subtab-btn").forEach((b) => b.classList.toggle("active", b.dataset.ufedtab === target));
  $$("#insp-ufed-body .mf-subtab-pane").forEach((p) => p.classList.toggle("hidden", p.dataset.ufedtabPane !== target));
  $$("#inspector-tree .die-node[data-subtab='ufed']").forEach((n) => {
    const isBranch = n.classList.contains("die-branch");
    n.classList.toggle("active", !isBranch && n.dataset.ufedtab === target);
  });
}

function switchPcapTab(pcapTab) {
  const target = pcapTab || state.pcapSubTab || "overview";
  state.pcapSubTab = target;
  $$("#insp-pcap-body .mf-subtab-btn").forEach((b) => b.classList.toggle("active", b.dataset.pcaptab === target));
  $$("#insp-pcap-body .mf-subtab-pane").forEach((p) => p.classList.toggle("hidden", p.dataset.pcaptabPane !== target));
  $$("#inspector-tree .die-node[data-subtab='pcap']").forEach((n) => {
    const isBranch = n.classList.contains("die-branch");
    n.classList.toggle("active", !isBranch && n.dataset.pcaptab === target);
  });
}

function switchDockerTab(dockerTab) {
  const target = dockerTab || state.dockerSubTab || "overview";
  state.dockerSubTab = target;
  $$("#insp-docker-body .mf-subtab-btn").forEach((b) => b.classList.toggle("active", b.dataset.dockertab === target));
  $$("#insp-docker-body .mf-subtab-pane").forEach((p) => p.classList.toggle("hidden", p.dataset.dockertabPane !== target));
  $$("#inspector-tree .die-node[data-subtab='docker']").forEach((n) => {
    const isBranch = n.classList.contains("die-branch");
    n.classList.toggle("active", !isBranch && n.dataset.dockertab === target);
  });
}

function switchMbrTab(mbrTab) {
  const target = mbrTab || state.mbrSubTab || "overview";
  state.mbrSubTab = target;
  $$("#insp-mbr-body .mf-subtab-btn").forEach((b) => b.classList.toggle("active", b.dataset.mbrtab === target));
  $$("#insp-mbr-body .mf-subtab-pane").forEach((p) => p.classList.toggle("hidden", p.dataset.mbrtabPane !== target));
  $$("#inspector-tree .die-node[data-subtab='mbr']").forEach((n) => {
    const isBranch = n.classList.contains("die-branch");
    n.classList.toggle("active", !isBranch && n.dataset.mbrtab === target);
  });
}

function switchInspectorView(subtab, mfTab, ufedTab, pcapTab, dockerTab, mbrTab) {
  $$("#inspector-tree .die-node").forEach((n) => {
    if (subtab === "memforensics") {
      const targetMf = mfTab || state.mfSubTab || "overview";
      n.classList.toggle("active", n.dataset.subtab === "memforensics" && !n.classList.contains("die-branch") && n.dataset.mftab === targetMf);
    } else if (subtab === "ufed") {
      const targetUf = ufedTab || state.ufedSubTab || "overview";
      n.classList.toggle("active", n.dataset.subtab === "ufed" && !n.classList.contains("die-branch") && n.dataset.ufedtab === targetUf);
    } else if (subtab === "pcap") {
      const targetPc = pcapTab || state.pcapSubTab || "overview";
      n.classList.toggle("active", n.dataset.subtab === "pcap" && !n.classList.contains("die-branch") && n.dataset.pcaptab === targetPc);
    } else if (subtab === "docker") {
      const targetDk = dockerTab || state.dockerSubTab || "overview";
      n.classList.toggle("active", n.dataset.subtab === "docker" && !n.classList.contains("die-branch") && n.dataset.dockertab === targetDk);
    } else if (subtab === "mbr") {
      const targetMb = mbrTab || state.mbrSubTab || "overview";
      n.classList.toggle("active", n.dataset.subtab === "mbr" && !n.classList.contains("die-branch") && n.dataset.mbrtab === targetMb);
    } else {
      n.classList.toggle("active", n.dataset.subtab === subtab);
    }
  });
  $$("#win-inspector .subview").forEach((v) => v.classList.toggle("active", v.id === `subtab-${subtab}`));
  updateInspectorSubtip(subtab);
  if (subtab === "memforensics") switchMemForensicsTab(mfTab || state.mfSubTab || "overview");
  if (subtab === "ufed") switchUfedTab(ufedTab || state.ufedSubTab || "overview");
  if (subtab === "pcap") switchPcapTab(pcapTab || state.pcapSubTab || "overview");
  if (subtab === "docker") switchDockerTab(dockerTab || state.dockerSubTab || "overview");
  if (subtab === "mbr") switchMbrTab(mbrTab || state.mbrSubTab || "overview");
  if (subtab === "timeline" && state.selectedSample) {
    loadSuperTimeline(state.selectedSample);
  }
  if (subtab === "xrefs" && state.selectedSample && state.xrefsData?.forSample !== state.selectedSample) {
    loadXrefs(state.selectedSample);
  }
  if (subtab === "notes" && state.selectedSample) {
    loadAnnotations(state.selectedSample);
  }
  if (subtab === "diff") {
    populateDiffSelect();
  }
  if (subtab === "apk_java" && state.selectedSample && state.apkJavaData?.forSample !== state.selectedSample) {
    loadApkJavaProject(state.selectedSample);
  }
  if (DEEP_VIEWS[subtab] && state.selectedSample) {
    loadDeepAnalysis(subtab);
  }
}

$$("#inspector-tree .die-node").forEach((btn) => {
  btn.addEventListener("click", (e) => {
    const groupName = btn.dataset.toggleGroup;
    if (groupName && (e.target.classList.contains("die-caret") || btn.classList.contains("active"))) {
      const grp = btn.closest(".die-group");
      if (grp) grp.classList.toggle("collapsed");
    }
    if (btn.dataset.subtab) {
      switchInspectorView(btn.dataset.subtab, btn.dataset.mftab || null, btn.dataset.ufedtab || null, btn.dataset.pcaptab || null, btn.dataset.dockertab || null, btn.dataset.mbrtab || null);
    }
  });
});

$$(".jtab").forEach((btn) => {
  btn.addEventListener("click", () => {
    $$(".jtab").forEach((b) => b.classList.toggle("active", b === btn));
    $$(".jview").forEach((v) => v.classList.toggle("active", v.id === `jtab-${btn.dataset.jtab}`));
  });
});

$$(".qtab").forEach((btn) => {
  btn.addEventListener("click", () => {
    $$(".qtab").forEach((b) => b.classList.toggle("active", b === btn));
    $$(".qview").forEach((v) => v.classList.toggle("active", v.id === `qtab-${btn.dataset.qtab}`));
    if (btn.dataset.qtab === "cast" && state.qdbSessionId) loadQdbCast(state.qdbSessionId);
    if (btn.dataset.qtab === "log" && state.qdbSessionId) loadQdbLog(state.qdbSessionId);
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
      .filter((p) => p.id !== "shellcode" && p.id !== "reverseeasy_shellcode")
      .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)}</option>`)
      .join("");
    updateProfileOptions();

    const qdbMode = $("#qdb-mode");
    qdbMode.innerHTML = env.profiles
      .filter((p) => p.engine === "qiling" && p.id !== "shellcode")
      .map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)}</option>`)
      .join("");

    // Real state of the two Windows profiles: DLLs present and writable by the service user.
    const win = env.windows_rootfs || {};
    const winArches = Object.keys(win);
    const winReady = winArches.filter((arch) => win[arch]?.ready);
    const winBroken = winArches.filter((arch) => !win[arch]?.ready);
    const winLabel = !winBroken.length
      ? t("dyn.win_ready", "Present (x86_64 + x86)")
      : winReady.length
        ? t("dyn.win_partial", "Present ({arch} only)").replace("{arch}", winReady.join(", "))
        : winArches.some((arch) => win[arch]?.dlls_present)
          ? t("dyn.win_readonly", "Present, not writable")
          : t("dyn.win_missing", "Missing");

    $("#env-detail-cards").innerHTML = `
      <div class="kv"><span class="k">Python</span><span class="v mono">${escapeHtml(env.python_version)}</span></div>
      <div class="kv"><span class="k">${escapeHtml(t("dyn.k_host", "Host"))}</span><span class="v mono">${escapeHtml(env.os)} / ${escapeHtml(env.arch)}</span></div>
      <div class="kv"><span class="k">Qiling / ReverseEasy</span><span class="v">${deps.qiling ? "Ready" : "Not installed"}</span></div>
      <div class="kv"><span class="k">Capstone</span><span class="v">${deps.capstone ? "Installed" : "Not installed"}</span></div>
      <div class="kv"><span class="k">${escapeHtml(t("dyn.k_win_dlls", "Windows DLLs"))}</span><span class="v">${escapeHtml(winLabel)}</span></div>
    `;

    const rootfsItems = (env.rootfs || []).map((r) => `<div class="rootfs-item">${escapeHtml(r.name)}</div>`);
    if (winBroken.length) {
      // The Docker image ships Windows DLLs and installs them into the rootfs volume on start;
      // elsewhere the rootfs has to be built or collected first.
      const bundled = Boolean(env.windows_rootfs_bundled);
      const needsDlls = winBroken.some((arch) => !win[arch].dlls_present);
      const ownerCmd = "docker run --rm --cap-drop=ALL --cap-add=CHOWN --cap-add=DAC_OVERRIDE -v <project>_rootfs:/rootfs alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc chown -R 10001:10001 /rootfs";
      const [hintKey, commands] = !needsDlls
        ? bundled
          ? ["dyn.win_hint_owner", [ownerCmd]]
          : ["dyn.win_hint_local_owner", ["chmod -R u+w examples/rootfs/x8664_windows examples/rootfs/x86_windows"]]
        : bundled
          ? ["dyn.win_hint_bundled", ["docker compose up -d --force-recreate sandanalyze", "docker compose logs sandanalyze"]]
          : ["dyn.win_hint", ["bash examples/scripts/setup_windows_rootfs.sh"]];
      rootfsItems.push(
        `<div class="rootfs-hint"><span>${escapeHtml(t(hintKey, ""))}</span>` +
          commands.map((cmd) => `<code>${escapeHtml(cmd)}</code>`).join("") +
          "</div>",
      );
    }
    $("#rootfs-grid").innerHTML = rootfsItems.join("") || `<div class="empty-line">${escapeHtml(t("dyn.no_rootfs", "No rootfs directories found."))}</div>`;
  } catch (err) {
    showToast(`Environment error: ${err.message}`);
  }
}

function updateProfileOptions() {
  const mode = $("#sb-mode").value;
  const profile = state.env?.profiles?.find((p) => p.id === mode);
  const isReverseEasy = mode.startsWith("reverseeasy_");
  $("#sb-mode-desc").textContent = profile ? profile.description : "";

  $("#opt-reverseeasy").classList.toggle("hidden", !isReverseEasy);
  $("#opt-qiling-common").classList.toggle("hidden", isReverseEasy);
  $("#opt-qiling-arch-dbg").classList.toggle("hidden", isReverseEasy);
  $("#opt-qiling-verbose").classList.toggle("hidden", isReverseEasy);
  $("#opt-windows-sandbox").classList.toggle("hidden", mode !== "windows_sandbox");
  $("#opt-windows-disk").classList.toggle("hidden", mode !== "windows_disk");
  $("#opt-linux").classList.toggle("hidden", !mode.startsWith("linux_") && !mode.startsWith("freebsd_"));
}

$("#sb-mode").addEventListener("change", updateProfileOptions);

function updateSelectedTargetUI() {
  const name = state.selectedSample;
  const r = state.inspection;
  const pill = $("#global-target-indicator");

  if (!name) {
    pill.classList.add("hidden");
    pill.textContent = "";
    const noneTxt = t("form.none_selected", "None (select from sidebar)");
    $("#sb-target-name").textContent = noneTxt;
    $("#qdb-target-name").textContent = noneTxt;
    $("#yara-target-name").textContent = noneTxt;
    $("#sb-target-banner").classList.add("empty");
    $("#qdb-target-banner").classList.add("empty");
    $("#yara-target-banner").classList.add("empty");
    $("#graph-workspace").classList.add("hidden");
    $("#graph-empty").classList.remove("hidden");
    state.cfgData = null;
    state.cfgLoadedFor = null;
    $("#dec-workspace").classList.add("hidden");
    $("#dec-empty").classList.remove("hidden");
    state.decData = null;
    state.decLoadedFor = null;
    return;
  }

  const metaSuffix = r ? ` · ${r.format} ${r.arch}${r.bits ? ` (${r.bits}-bit)` : ""}` : "";
  pill.textContent = `${name}${metaSuffix}`;
  pill.classList.remove("hidden");

  $("#sb-target-name").textContent = `${name}${metaSuffix}`;
  $("#qdb-target-name").textContent = `${name}${metaSuffix}`;
  $("#yara-target-name").textContent = `${name}${metaSuffix}`;
  $("#sb-target-banner").classList.remove("empty");
  $("#qdb-target-banner").classList.remove("empty");
  $("#yara-target-banner").classList.remove("empty");

  if (r) {
    const hint = r.platform_hint;
    const arch = (r.arch || "").toLowerCase();
    let qilingMode = "windows_sandbox";
    if (hint === "windows_disk") qilingMode = "windows_disk";
    else if (hint === "android") qilingMode = arch === "arm64" ? "android_arm64" : "android_arm";
    else if (hint === "ios") qilingMode = "ios_arm64";
    else if (hint === "macos") qilingMode = "macos_x86_64";
    else if (hint === "freebsd") qilingMode = "freebsd_x86_64";
    else if (hint === "linux") {
      if (arch === "arm64") qilingMode = "linux_arm64";
      else if (arch === "arm") qilingMode = "linux_arm";
      else if (arch === "mips") qilingMode = r.endian === "big" ? "linux_mips" : "linux_mipsel";
      else if (arch === "powerpc") qilingMode = "linux_powerpc";
      else if (arch === "risc-v") qilingMode = r.bits === 32 ? "linux_riscv32" : "linux_riscv64";
      else if (arch === "x86") qilingMode = "linux_x86";
      else qilingMode = "linux_x86_64";
    }

    const sbMode = hint === "windows" ? "reverseeasy_pe" : qilingMode;

    if ($("#sb-mode").querySelector(`option[value="${sbMode}"]`)) {
      $("#sb-mode").value = sbMode;
      updateProfileOptions();
    }
    if ($("#qdb-mode").querySelector(`option[value="${qilingMode}"]`)) {
      $("#qdb-mode").value = qilingMode;
    }
  }
}

/* Samples */
async function loadSamples() {
  const data = await api("/api/samples");
  state.samples = data.samples || [];

  const list = $("#sample-list");
  if (!state.samples.length) {
    list.innerHTML = `<div class="empty-line">${escapeHtml(t("rail.no_binaries", "No binaries uploaded. Drop a file here or click Upload."))}</div>`;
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

  if (state.selectedSample && !state.samples.some((s) => s.name === state.selectedSample)) {
    state.selectedSample = null;
    state.inspection = null;
  }
  updateSelectedTargetUI();
}

let sampleSelectSeq = 0;

async function selectSample(filename) {
  const seq = ++sampleSelectSeq;
  state.selectedSample = filename;
  state.cfgLoadedFor = null;
  state.decLoadedFor = null;
  state.xrefsData = null;
  state.apkJavaData = null;
  decHistory.length = 0;
  $("#dec-back-btn")?.classList.add("hidden");
  $("#dec-search-results")?.classList.add("hidden");
  if ($("#yara-matches-body")) {
    $("#yara-matches-body").innerHTML = `<tr><td colspan="4" class="muted">${escapeHtml(t("msg.no_yara_matches", "Click 'Scan Selected Binary' to scan with all rules in yara/."))}</td></tr>`;
  }
  if ($("#yara-scan-meta")) $("#yara-scan-meta").textContent = "";

  $$(".file-row").forEach((el) => el.classList.toggle("active", el.dataset.name === filename));
  updateSelectedTargetUI();
  saveSessionState();

  // Launch ALL open windows in parallel immediately (do not block Pseudo-Code / Graph behind Inspector!)
  const tasks = [];

  if ($("#win-decompiler")?.classList.contains("open")) {
    tasks.push(loadDecompiler(filename));
  }
  if ($("#win-graph")?.classList.contains("open")) {
    tasks.push(loadCfg(filename));
  }

  tasks.push(
    (async () => {
      setLoading("#win-inspector .win-body", true, `${t("loading.inspecting", "Inspecting binary...")} (${filename})`);
      try {
        const report = await api(`/api/inspect/${encodeURIComponent(filename)}`);
        if (seq !== sampleSelectSeq) return; // User already switched to another binary
        state.inspection = report;
        renderInspection(report);
        updateSelectedTargetUI();
        // Refresh active dynamic Inspector subtab if currently visible
        const activeSub = state.activeInspectorSubtab;
        if (activeSub === "xrefs" && typeof loadXrefs === "function") {
          loadXrefs(filename);
        } else if (activeSub === "apk_java" && (report.format || "").startsWith("APK") && typeof loadApkJavaProject === "function") {
          loadApkJavaProject(filename);
        }
      } catch (err) {
        if (seq === sampleSelectSeq) showToast(`Inspection failed: ${err.message}`);
      } finally {
        if (seq === sampleSelectSeq) setLoading("#win-inspector .win-body", false);
      }
    })()
  );

  await Promise.allSettled(tasks);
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

  const fmt = r.format || "";
  const isPe = fmt.startsWith("PE");
  const isElf = fmt === "ELF";
  const isMacho = fmt === "Mach-O";
  const isApk = fmt.startsWith("APK") || fmt.startsWith("DEX");
  const isNative = isPe || isElf || isMacho;
  $$("#inspector-tree .pe-only-tree").forEach((el) => el.classList.toggle("hidden", !isPe));
  $$("#inspector-tree .elf-only-tree").forEach((el) => el.classList.toggle("hidden", !isElf));
  $$("#inspector-tree .macho-only-tree").forEach((el) => el.classList.toggle("hidden", !isMacho));
  $$("#inspector-tree .apk-only-tree").forEach((el) => el.classList.toggle("hidden", !isApk));
  $$("#inspector-tree .dotnet-only-tree").forEach((el) => el.classList.toggle("hidden", !r.dotnet_info));
  $$("#inspector-tree .gorust-only-tree").forEach((el) => el.classList.toggle("hidden", !r.gorust_info));
  $$("#inspector-tree .ios-only-tree").forEach((el) => el.classList.toggle("hidden", !r.ios_info));
  $$("#inspector-tree .native-only-tree").forEach((el) => el.classList.toggle("hidden", !isNative));

  // Context-aware DFIR sidebar visibility: only show forensic groups matching the selected file
  const hasMem = Boolean(r.memory_forensics);
  const hasUfed = Boolean(r.ufed_info);
  const hasPcap = Boolean(r.pcap_info);
  const hasDocker = Boolean(r.docker_info);
  const hasMbr = Boolean(r.mbr_info);
  const hasWinArt = Boolean(r.win_artifact_info || r.browser_info);
  const hasUnixArt = Boolean(r.unix_artifact_info) || isMacho;
  const hasDoc = Boolean(r.doc_info);
  const fnLow = (r.filename || "").toLowerCase();
  const isFwCandidate =
    /\.(bin|fw|rom|img|squashfs|uimage|dtb|trx|chk|dd)$/.test(fnLow) ||
    (!isPe && !isElf && !isMacho && !isApk && !hasMem && !hasUfed && !hasPcap && !hasDocker && !hasWinArt && !hasDoc && !hasUnixArt);
  const isCarveCandidate = hasMem || hasMbr || isFwCandidate || (r.size || 0) >= 65536;

  const setVis = (sel, show) => $$(sel).forEach((el) => el.classList.toggle("hidden", !show));
  setVis('#inspector-tree .die-group[data-group="memforensics"]', hasMem);
  setVis('#inspector-tree .die-group[data-group="ufed"]', hasUfed);
  setVis('#inspector-tree .die-group[data-group="pcap"]', hasPcap);
  setVis('#inspector-tree .die-group[data-group="docker"]', hasDocker);
  setVis('#inspector-tree .die-group[data-group="mbr"]', hasMbr);
  setVis('#inspector-tree .die-node[data-subtab="winartifact"]', hasWinArt);
  setVis('#inspector-tree .die-node[data-subtab="unixart"]', hasUnixArt);
  setVis('#inspector-tree .die-node[data-subtab="doc"]', hasDoc);
  setVis('#inspector-tree .die-node[data-subtab="firmware"]', isFwCandidate);
  setVis('#inspector-tree .die-node[data-subtab="carver"]', isCarveCandidate);

  // Clean up adjacent / leading / trailing .die-sep dividers in the sidebar
  const treeEl = $("#inspector-tree");
  if (treeEl) {
    let prevVisibleWasSep = true;
    let lastVisibleSep = null;
    Array.from(treeEl.children).forEach((ch) => {
      if (ch.classList.contains("die-sep")) {
        if (prevVisibleWasSep) {
          ch.classList.add("hidden");
        } else {
          ch.classList.remove("hidden");
          prevVisibleWasSep = true;
          lastVisibleSep = ch;
        }
      } else if (!ch.classList.contains("hidden")) {
        prevVisibleWasSep = false;
        lastVisibleSep = null;
      }
    });
    if (lastVisibleSep) lastVisibleSep.classList.add("hidden");
  }

  // If the currently active Inspector subtab is now hidden, switch to the file's primary view
  const curActiveNode = $("#inspector-tree .die-node.active");
  if (curActiveNode && (curActiveNode.classList.contains("hidden") || curActiveNode.closest(".die-group.hidden"))) {
    const primaryTab = hasMem ? "memforensics" : hasUfed ? "ufed" : hasPcap ? "pcap" : hasDocker ? "docker" : hasMbr ? "mbr" : hasWinArt ? "winartifact" : hasDoc ? "doc" : hasUnixArt ? "unixart" : "summary";
    switchInspectorView(primaryTab);
  }

  state.xrefsData = null;
  state.apkJavaData = null;
  const expJavaBtn = $("#dec-export-java-btn");
  if (expJavaBtn) {
    expJavaBtn.classList.toggle("hidden", !isApk);
    expJavaBtn.href = `/api/apk/java/${encodeURIComponent(r.filename)}/download`;
  }
  renderElfMachoViews(r);
  renderDotnet(r);
  renderGoRust(r);
  renderMemForensics(r.memory_forensics || null);
  renderUfed(r.ufed_info || null);
  renderPcap(r.pcap_info || null);
  renderDocker(r.docker_info || null);
  renderMbr(r.mbr_info || null);
  renderWinArtifact(r.win_artifact_info || r.browser_info || null);
  renderDoc(r.doc_info || null);
  renderFirmware(null);
  renderUnixArtifact(r.unix_artifact_info || null);
  renderCarver(null);
  renderDecoderWorkbench();
  renderPivotGraph(null);
  populateDiffSelect();
  loadAnnotations(r.filename);

  // 1. Disasm (with IDA-style inline String / API / Constant annotations)
  const disasm = r.disassembly || [];
  $("#insp-disasm-body").innerHTML = disasm.length
    ? disasm
        .map(
          (i) => `
          <tr>
            <td class="asm-addr">${escapeHtml(i.address)}</td>
            <td class="asm-bytes">${escapeHtml(i.bytes)}</td>
            <td class="asm-mnem">${highlightAsmMnemonic(i.mnemonic)}</td>
            <td class="asm-op">${highlightAsmOperands(i.op_str)}${i.comment ? ` <span class="asm-comment">; ${escapeHtml(i.comment)}</span>` : ""}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="4" class="muted">${escapeHtml(t("dyn.no_disasm", "No disassembly available."))}</td></tr>`;

  // 2. Hex (initial slice)
  $("#hex-offset-input").value = "0x0";
  const hexRows = r.hexdump || [];
  $("#insp-hexdump-box").textContent = hexRows.map((row) => `${row.offset}  ${row.hex}  |${row.ascii}|`).join("\n");
  $("#hex-range-info").textContent = `0x0 – 0x${Math.min(r.size || 0, hexRows.length * 16).toString(16)} / ${formatBytes(r.size || 0)}`;

  // 3. Summary & Hashes
  renderSummary(r);

  // 4. Strings
  renderStrings();

  // 5. Signatures (Packers/Compilers + Authenticode)
  renderSignatures(r);

  // 6. Memory Map (Charts + Table)
  renderMemoryMap(r);

  // 7. Entropy Profile
  renderEntropy(r);

  // 8. Extractor
  renderExtractor(r);

  // 9. Reset Search table
  $("#insp-search-count").textContent = "";
  $("#insp-search-body").innerHTML = `<tr><td colspan="4" class="muted">${escapeHtml(t("msg.search_empty", "Enter a pattern and click Search."))}</td></tr>`;

  // 10. PE Headers (DOS Header, DOS Stub, File Header, Optional Header, Data Directories)
  const dosHdr = r.dos_header || [];
  $("#insp-dos-header-body").innerHTML = dosHdr.length
    ? dosHdr
        .map(
          (f) => `<tr><td>${escapeHtml(f.offset)}</td><td><strong>${escapeHtml(f.name)}</strong></td><td class="muted">${escapeHtml(f.type)}</td><td>${escapeHtml(f.value)}</td><td class="muted">${escapeHtml(f.desc)}</td></tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="muted">${escapeHtml(t("dyn.no_dos_hdr", "No IMAGE_DOS_HEADER available."))}</td></tr>`;

  const stub = r.dos_stub;
  if (stub && stub.size > 0) {
    const stubHex = (stub.hexdump || []).map((row) => `${row.offset}  ${row.hex}  |${row.ascii}|`).join("\n");
    const stubAsm = (stub.disassembly || []).map((i) => `${i.address}  ${i.bytes.padEnd(20)}  ${i.mnemonic} ${i.op_str}`).join("\n");
    $("#insp-dos-stub-body").innerHTML = `
      <div class="activity-block"><div class="pane-head">${escapeHtml(t("dyn.dos_stub_hex", "DOS Stub Hex"))} (${stub.offset}, ${stub.size} B)</div><pre>${escapeHtml(stubHex)}</pre></div>
      <div class="activity-block"><div class="pane-head">${escapeHtml(t("dyn.realmode_disasm", "16-bit Real Mode Disassembly"))}</div><pre>${escapeHtml(stubAsm || "No 16-bit instructions decoded.")}</pre></div>
    `;
  } else {
    $("#insp-dos-stub-body").innerHTML = `<div class="empty-line">${escapeHtml(t("dyn.no_dos_stub", "No DOS stub present."))}</div>`;
  }

  const fileHdr = r.file_header || [];
  $("#insp-file-header-body").innerHTML = fileHdr.length
    ? fileHdr
        .map((f) => `<tr><td><strong>${escapeHtml(f.name)}</strong></td><td class="muted">${escapeHtml(f.type)}</td><td>${escapeHtml(f.value)}</td><td class="muted">${escapeHtml(f.desc)}</td></tr>`)
        .join("")
    : `<tr><td colspan="4" class="muted">${escapeHtml(t("dyn.no_file_hdr", "No IMAGE_FILE_HEADER available."))}</td></tr>`;

  const optHdr = r.optional_header || [];
  $("#insp-opt-header-body").innerHTML = optHdr.length
    ? optHdr
        .map((f) => `<tr><td><strong>${escapeHtml(f.name)}</strong></td><td class="muted">${escapeHtml(f.type)}</td><td>${escapeHtml(f.value)}</td><td class="muted">${escapeHtml(f.desc)}</td></tr>`)
        .join("")
    : `<tr><td colspan="4" class="muted">${escapeHtml(t("dyn.no_opt_hdr", "No IMAGE_OPTIONAL_HEADER available."))}</td></tr>`;

  const dirs = r.data_directories || [];
  $("#insp-data-dirs-body").innerHTML = dirs.length
    ? dirs
        .map(
          (d) => `
          <tr class="${d.size > 0 ? "" : "muted"}">
            <td>${d.index}</td>
            <td>${escapeHtml(d.name)}</td>
            <td>${escapeHtml(d.rva)}</td>
            <td>${formatBytes(d.size)}</td>
            <td>${escapeHtml(d.section)}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="5" class="muted">${escapeHtml(t("dyn.no_data_dirs", "No IMAGE_DIRECTORY_ENTRIES available."))}</td></tr>`;

  // 11. Sections & Sections Info
  const sections = r.sections || [];
  $("#insp-sections-body").innerHTML = sections.length
    ? sections
        .map(
          (s) => `
          <tr>
            <td><strong>${escapeHtml(s.name)}</strong></td>
            <td>${escapeHtml(s.virtual_address)}</td>
            <td>${formatBytes(s.virtual_size)}</td>
            <td>${escapeHtml(s.raw_offset || "—")}</td>
            <td>${formatBytes(s.raw_size)}</td>
            <td>${escapeHtml(s.perms || "—")}</td>
            <td class="muted">${escapeHtml(s.characteristics || "—")}</td>
            <td>${s.entropy}</td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="8" class="muted">${escapeHtml(t("dyn.no_sections", "No sections parsed."))}</td></tr>`;

  if (sections.length) {
    const rwx = sections.filter((s) => (s.perms || "").includes("w") && (s.perms || "").includes("x")).map((s) => s.name);
    const highEnt = sections.filter((s) => s.entropy >= 7.0).map((s) => `${s.name} (${s.entropy})`);
    const lines = [
      `Section Count       : ${sections.length}`,
      `RWX Sections        : ${rwx.length ? rwx.join(", ") : "None"}`,
      `High Entropy (>=7.0): ${highEnt.length ? highEnt.join(", ") : "None"}`,
      `Total Virtual Size  : ${formatBytes(sections.reduce((a, b) => a + (b.virtual_size || 0), 0))}`,
      `Total Raw Size      : ${formatBytes(sections.reduce((a, b) => a + (b.raw_size || 0), 0))}`,
    ];
    $("#insp-sections-info-body").innerHTML = `<div class="activity-block"><div class="pane-head">${escapeHtml(t("dyn.sections_summary", "Sections Summary"))}</div><pre>${escapeHtml(lines.join("\n"))}</pre></div>`;
  } else {
    $("#insp-sections-info-body").innerHTML = `<div class="empty-line">${escapeHtml(t("dyn.no_section_info", "No section information available."))}</div>`;
  }

  // 12. Imports & Imports Info
  $("#imports-filter").value = "";
  renderImports();
  const imports = r.imports || [];
  const totalApis = imports.reduce((acc, g) => acc + (g.functions?.length || 0), 0);
  const suspiciousList = [
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread",
    "NtUnmapViewOfSection", "LoadLibrary", "GetProcAddress", "CreateProcess", "WinExec", "ShellExecute",
    "URLDownloadToFile", "InternetOpen", "CryptEncrypt", "CryptAcquireContext", "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent", "SetWindowsHookEx", "RegSetValue", "CreateService",
  ];
  const foundSusp = [];
  imports.forEach((g) => {
    (g.functions || []).forEach((fn) => {
      if (suspiciousList.some((s) => fn.toLowerCase().includes(s.toLowerCase()))) {
        foundSusp.push(`${g.dll}!${fn}`);
      }
    });
  });
  const impInfoLines = [
    `Imported DLLs       : ${imports.length}`,
    `Imported Functions  : ${totalApis}`,
    `Imphash             : ${r.imphash || "—"}`,
    `Notable / High-Risk : ${foundSusp.length ? foundSusp.join(", ") : "None flagged"}`,
  ];
  $("#insp-imports-info-body").innerHTML = `<div class="activity-block"><div class="pane-head">${escapeHtml(t("dyn.imports_analysis", "Imports Analysis"))}</div><pre>${escapeHtml(impInfoLines.join("\n"))}</pre></div>`;

  // 13. Exports
  const exports = r.exports || [];
  $("#insp-exports-body").innerHTML = exports.length
    ? exports.map((e) => `<tr><td>${e.ordinal}</td><td>${escapeHtml(e.address)}</td><td>${escapeHtml(e.name)}</td></tr>`).join("")
    : `<tr><td colspan="3" class="muted">${escapeHtml(t("dyn.no_exports", "No exports present."))}</td></tr>`;

  // 14. Exceptions (.pdata)
  const excs = r.exceptions || [];
  $("#insp-exceptions-body").innerHTML = excs.length
    ? excs
        .map((e) => `<tr><td>${e.index}</td><td>${escapeHtml(e.begin)}</td><td>${escapeHtml(e.end)}</td><td>${formatBytes(e.size)}</td><td>${escapeHtml(e.unwind_info)}</td></tr>`)
        .join("")
    : `<tr><td colspan="5" class="muted">${escapeHtml(t("dyn.no_exceptions", "No IMAGE_DIRECTORY_ENTRY_EXCEPTION (.pdata) entries present."))}</td></tr>`;

  // 15. TLS & TLS Callbacks
  if (r.tls) {
    const tlsLines = Object.entries(r.tls).map(([k, v]) => `${k.padEnd(24)} : ${v}`).join("\n");
    $("#insp-tls-body").innerHTML = `<div class="activity-block"><div class="pane-head">IMAGE_TLS_DIRECTORY</div><pre>${escapeHtml(tlsLines)}</pre></div>`;
  } else {
    $("#insp-tls-body").innerHTML = `<div class="empty-line">${escapeHtml(t("dyn.no_tls", "No TLS directory present."))}</div>`;
  }
  // 16. iOS / IPA static analysis
  renderIosInfo(r.ios_info);

  const tlsCbs = r.tls_callbacks || [];
  $("#insp-tls-cb-body").innerHTML = tlsCbs.length
    ? tlsCbs.map((cb) => `<tr><td>${escapeHtml(cb.index)}</td><td>${escapeHtml(cb.va)}</td><td>${escapeHtml(cb.rva)}</td><td>${escapeHtml(cb.section)}</td></tr>`).join("")
    : `<tr><td colspan="4" class="muted">${escapeHtml(t("dyn.no_tls_cb", "No TLS callbacks present."))}</td></tr>`;
}

/* iOS / IPA static analysis */
function renderIosInfo(info) {
  const host = $("#insp-ios-body");
  if (!host) return;
  if (!info) {
    host.innerHTML = `<div class="empty-line">${escapeHtml(t("dyn.not_available", "Not available."))}</div>`;
    return;
  }
  const blocks = [];
  const isApp = info.kind === "ipa";
  const plain = (value) => (Array.isArray(value) ? value.join(", ") : value && typeof value === "object" ? JSON.stringify(value) : value);
  const show = (value) => (value === null || value === undefined || value === "" ? "—" : escapeHtml(String(plain(value))));
  const block = (title, body) => blocks.push(`<div class="activity-block"><div class="pane-head">${escapeHtml(title)}</div>${body}</div>`);
  const strip = (entries) => `<div class="kv-strip ios-kv">${cards(entries)}</div>`;
  const table = (headers, rows) => `<div class="table-scroll"><table class="grid-table mono wrap-table"><thead><tr>${headers.map((header) => `<th>${escapeHtml(header)}</th>`).join("")}</tr></thead><tbody>${rows.length ? rows.join("") : `<tr><td colspan="${headers.length}" class="muted">${escapeHtml(t("ios.none", "None found."))}</td></tr>`}</tbody></table></div>`;
  const cards = (entries) => entries
    .filter(([, value]) => value !== null && value !== undefined && value !== "" && !(Array.isArray(value) && !value.length))
    .map(([label, value]) => `<div class="kv"><span class="k">${escapeHtml(label)}</span><span class="v">${show(value)}</span></div>`)
    .join("");
  const list = (title, items) => {
    if (items && items.length) block(title, `<pre>${escapeHtml(items.join("\n"))}</pre>`);
  };
  const toggle = (label, on) => `<div class="kv"><span class="k">${escapeHtml(label)}</span><span class="v"><span class="ios-pill ${on ? "on" : "off"}">${on ? "ON" : "OFF"}</span></span></div>`;

  const signature = info.code_signature || {};
  const directories = signature.code_directories || [];
  const security = info.security || {};
  const team = directories.map((entry) => entry.team_id).find(Boolean) || "";
  const signedLabel = !signature.present
    ? t("ios.not_signed", "Not code-signed")
    : security.ad_hoc
      ? t("ios.adhoc_signed", "Ad-hoc (no Apple certificate)")
      : team ? `${t("ios.team_signed", "Team")} ${team}` : t("ios.signed_no_team", "Signed (no team identifier)");
  const distribution = { development: t("ios.development", "Development"), "ad hoc": t("ios.adhoc", "Ad hoc"), enterprise: t("ios.enterprise", "Enterprise"), "app store": t("ios.appstore", "App Store") };

  blocks.push(`<div class="activity-block"><pre class="ios-summary">${escapeHtml(info.summary || "")}</pre><div class="kv-strip ios-kv">${cards(isApp
    ? [
        [t("ios.app", "App"), info.display_name || info.name],
        [t("ios.bundle_id", "Bundle ID"), info.bundle_id],
        [t("ios.version", "Version"), info.version ? `${info.version} (${info.build})` : ""],
        [t("ios.platform", "Platform"), `${info.platform || ""} ${info.minimum_os ? `${info.minimum_os}+` : ""}`.trim()],
        [t("ios.archs", "Architectures"), info.archs],
        [t("ios.signed", "Code signature"), `${signedLabel}${security.hardened_runtime ? ` · ${t("ios.hardened", "Hardened runtime")}` : ""}`],
        [t("ios.distribution", "Distribution"), distribution[info.distribution] || info.distribution],
      ]
    : [
        [t("ios.platform", "Platform"), `${info.platform || ""} ${info.minimum_os ? `${info.minimum_os}+` : ""}`.trim()],
        [t("ios.archs", "Architectures"), info.archs],
        [t("ios.uuid", "UUID"), info.uuid],
        [t("ios.signed", "Code signature"), `${signedLabel}${security.hardened_runtime ? ` · ${t("ios.hardened", "Hardened runtime")}` : ""}`],
      ])}</div></div>`);

  const findings = info.findings || [];
  block(
    t("ios.findings", "Findings"),
    findings.length
      ? `<div class="ios-findings">${findings
          .map((finding) => `<div class="fa-card sev-${escapeHtml(finding.severity)}"><div class="fa-head"><span class="fa-badge sev-${escapeHtml(finding.severity)}">${escapeHtml(finding.severity.toUpperCase())}</span><strong>${escapeHtml(finding.title)}</strong></div><span class="muted">${escapeHtml(finding.detail)}</span></div>`)
          .join("")}</div>`
      : `<div class="empty-line">${escapeHtml(t("ios.no_findings", "No findings."))}</div>`,
  );

  if (isApp && info.permissions && info.permissions.length) {
    block(
      t("ios.permissions", "Declared Permissions"),
      table(
        [t("ios.permission", "Permission"), t("ios.key", "Key"), t("ios.purpose", "Stated Purpose")],
        info.permissions.map((entry) => `<tr><td>${escapeHtml(entry.name)}</td><td>${escapeHtml(entry.key)}</td><td>${escapeHtml(entry.purpose)}</td></tr>`),
      ),
    );
  }

  const entitlements = Object.entries(info.entitlements || {});
  if (entitlements.length) {
    block(
      t("ios.entitlements", "Entitlements (what the app is allowed to do)"),
      table(
        [t("ios.key", "Key"), t("ios.value", "Value")],
        entitlements.map(([key, value]) => `<tr><td>${escapeHtml(key)}</td><td>${show(value)}</td></tr>`),
      ) + (info.entitlements_source ? `<div class="ios-note muted">${escapeHtml(t("ios.source", "Source"))}: ${escapeHtml(info.entitlements_source)}</div>` : ""),
    );
  }

  const provisioning = info.provisioning || {};
  if (isApp && provisioning.present) {
    const devices = provisioning.device_count ?? (provisioning.distribution === "enterprise" ? "all" : "");
    block(
      t("ios.provisioning", "Provisioning Profile"),
      strip([
        [t("ios.name", "Name"), provisioning.name],
        [t("ios.team", "Team"), [provisioning.team_name, provisioning.team_id].filter(Boolean).join(" · ")],
        [t("ios.distribution", "Distribution"), distribution[provisioning.distribution] || provisioning.distribution],
        [t("ios.devices", "Provisioned devices"), devices],
        [t("ios.created", "Created"), provisioning.created],
        [t("ios.expires", "Expires"), provisioning.expires ? `${String(provisioning.expires).slice(0, 10)}${provisioning.expired ? ` (${t("ios.expired", "expired")})` : ""}` : ""],
      ]) + (provisioning.certificates && provisioning.certificates.length
        ? `<pre>${escapeHtml(provisioning.certificates.map((cert) => `${cert.subject}\n    SHA-256 ${cert.sha256}`).join("\n"))}</pre>`
        : ""),
    );
  }

  const ats = info.transport_security || {};
  if (isApp && Object.keys(ats).length) {
    block(
      t("ios.ats", "App Transport Security"),
      `<div class="kv-strip ios-kv">${[
        [t("ios.ats_arbitrary", "Arbitrary loads allowed"), ats.allows_arbitrary_loads],
        [t("ios.ats_web", "Relaxed for web content"), ats.allows_arbitrary_loads_in_web_content],
        [t("ios.ats_media", "Relaxed for media"), ats.allows_arbitrary_loads_for_media],
        [t("ios.local_network", "Local networking allowed"), ats.allows_local_networking],
      ].map(([label, on]) => toggle(label, on)).join("")}</div>` +
        (ats.exception_domains && ats.exception_domains.length
          ? `<div class="ios-note">${escapeHtml(t("ios.ats_exceptions", "Exception domains"))}</div>` + table(
              [t("ios.domain", "Domain"), "HTTP", "TLS"],
              ats.exception_domains.map((domain) => `<tr><td>${escapeHtml(domain.domain)}${domain.includes_subdomains ? " *" : ""}</td><td>${domain.allows_insecure_http ? "allowed" : "—"}</td><td>${escapeHtml(domain.minimum_tls_version || "default")}</td></tr>`),
            )
          : ""),
    );
  }

  if (Object.keys(security).length) {
    const hardening = [
      ["PIE (ASLR)", security.pie],
      ["Stack Canary", security.stack_canary],
      ["ARC", security.arc],
      ["Heap Execution Blocked", security.heap_execution_blocked],
      [t("ios.hardened", "Hardened runtime"), security.hardened_runtime],
    ];
    block(
      t("ios.security", "Binary Security"),
      `<div class="mit-grid">${hardening
        .map(([label, on]) => {
          const unknown = on === null || on === undefined;
          return `<div class="mit-card ${unknown ? "" : on ? "mit-on" : "mit-off"}"><span class="mono">${escapeHtml(label)}</span><span class="mit-pill ${unknown ? "" : on ? "on" : "off"}">${unknown ? "n/a" : escapeHtml(on ? t("sum.enabled", "ENABLED") : t("sum.disabled", "DISABLED"))}</span></div>`;
        })
        .join("")}</div>` +
        `<div class="ios-section"></div><div class="kv-strip ios-kv">${cards([
          [t("ios.encryption", "FairPlay encryption"), security.encrypted ? "ON" : "OFF"],
          [t("ios.identifier", "Identifier"), directories.map((entry) => entry.identifier).find(Boolean) || ""],
          [t("ios.team_signed", "Team"), team || t("ios.none", "None found.")],
          [t("ios.hash_type", "Hash type"), [...new Set(directories.map((entry) => entry.hash_type))]],
          [t("ios.flags", "Flags"), [...new Set(directories.flatMap((entry) => entry.flags))]],
        ])}</div>`,
    );
  }

  block(
    t("ios.indicators", "Checks in the Code"),
    table(
      [t("ios.category", "Category"), t("ios.name", "Name"), t("ios.evidence", "Evidence"), t("ios.address", "Address")],
      (info.indicators || []).map((entry) => `<tr><td>${escapeHtml(String(entry.category).replace(/_/g, " "))}</td><td>${escapeHtml(entry.title)}</td><td>${escapeHtml(entry.evidence)}</td><td class="ios-nowrap">${escapeHtml(entry.vaddr || "—")}</td></tr>`),
    ),
  );

  if (info.ssl_pinning) {
    const pinning = info.ssl_pinning;
    block(
      t("ios.pinning", "TLS Certificate Pinning"),
      strip([
        [t("ios.verdict", "Verdict"), pinning.verdict],
        [t("ios.confidence", "Confidence"), pinning.confidence],
        [t("ios.pinning_frameworks", "Frameworks"), pinning.frameworks],
      ]),
    );
  }

  if (isApp) {
    block(
      t("ios.frameworks", "Embedded Frameworks"),
      table(
        [t("ios.name", "Name"), t("ios.version", "Version"), t("ios.archs", "Architectures"), t("ios.bundle_id", "Bundle ID")],
        (info.frameworks || []).map((framework) => `<tr><td>${escapeHtml(framework.name)}</td><td>${escapeHtml(framework.version)}</td><td>${escapeHtml((framework.archs || []).join(", "))}</td><td>${escapeHtml(framework.bundle_id)}</td></tr>`),
      ),
    );
    block(
      t("ios.extensions", "App Extensions"),
      table(
        [t("ios.name", "Name"), t("ios.point", "Extension point"), t("ios.archs", "Architectures"), t("ios.bundle_id", "Bundle ID")],
        (info.extensions || []).map((extension) => `<tr><td>${escapeHtml(extension.display_name || extension.name)}</td><td>${escapeHtml(extension.point)}</td><td>${escapeHtml((extension.archs || []).join(", "))}</td><td>${escapeHtml(extension.bundle_id)}</td></tr>`),
      ),
    );
    const privacy = (info.privacy || {}).app;
    if (privacy) {
      block(t("ios.privacy", "Privacy Manifest"), `<div class="kv-strip ios-kv">${toggle(t("ios.tracking", "Tracks you"), privacy.tracking)}</div><div class="ios-section"></div>` + table(
        [t("ios.key", "Key"), t("ios.value", "Value")],
        [
          privacy.tracking_domains.length ? `<tr><td>${escapeHtml(t("ios.tracking_domains", "Tracking domains"))}</td><td>${escapeHtml(privacy.tracking_domains.join(", "))}</td></tr>` : "",
          privacy.collected_data_types.length ? `<tr><td>${escapeHtml(t("ios.collected", "Collected data types"))}</td><td>${escapeHtml(privacy.collected_data_types.join(", "))}</td></tr>` : "",
          ...privacy.accessed_apis.map((entry) => `<tr><td>${escapeHtml(entry.api)}</td><td>${escapeHtml(entry.reasons.join(", "))}</td></tr>`),
        ].filter(Boolean),
      ));
    }
    const plist = Object.entries(info.info_plist || {});
    if (plist.length) {
      block(t("ios.plist", "Info.plist"), table([t("ios.key", "Key"), t("ios.value", "Value")], plist.map(([key, value]) => `<tr><td>${escapeHtml(key)}</td><td class="ios-wrap">${show(value)}</td></tr>`)));
    }
    list(t("ios.background", "Background Modes"), info.background_modes);
    list(t("ios.schemes", "URL Schemes"), [...(info.url_schemes || []).map((scheme) => `${scheme}://`), ...(info.query_schemes || []).map((scheme) => `${scheme}:// (query)`)]);
  }
  list(t("ios.libraries", "Linked Libraries"), (info.linked_libraries || []).map((item) => item.path));
  list(t("ios.urls", "Embedded URLs"), info.urls);
  host.innerHTML = blocks.join("");
}

/* Capability / ATT&CK mapping, bug-prone calls, crypto constants, embedded libraries and TLS pinning
   (ported from Spectra). Each view is loaded the first time it is opened for a sample. */
const DEEP_VIEWS = {
  capabilities: "insp-capabilities-body",
  dangerous_calls: "insp-dangerous-body",
  crypto: "insp-crypto-body",
  libraries: "insp-libraries-body",
  pinning: "insp-pinning-body",
};
const deepCache = {};

// `widths` are column widths in percent: a fixed layout keeps every column inside the panel.
function deepTable(headers, rows, widths = null) {
  const cols = widths ? `<colgroup>${widths.map((width) => `<col style="width:${width}%">`).join("")}</colgroup>` : "";
  return `<div class="table-scroll"><table class="grid-table mono wrap-table">${cols}<thead><tr>${headers.map((header) => `<th>${escapeHtml(header)}</th>`).join("")}</tr></thead><tbody>${rows.length ? rows.join("") : `<tr><td colspan="${headers.length}" class="muted">${escapeHtml(t("ios.none", "None found."))}</td></tr>`}</tbody></table></div>`;
}

const callerList = (callers) => (callers || []).map((caller) => caller.function || caller.address).filter(Boolean).join(", ") || "—";

function attackBlocks(view, deepBlock, observed) {
  const blocks = [];
  const countHeader = t("deep.count", "Count");
  const countCell = (entry) => (observed ? `<td>${Number(entry.count) || 1}</td>` : "");
  deepBlock(
    t("deep.techniques", "MITRE ATT&CK Techniques"),
    deepTable(
      [t("deep.technique_id", "ATT&CK ID"), t("deep.technique", "Technique"), t("deep.categories", "Categories")],
      (view.techniques || []).map((technique) => `<tr><td>${escapeHtml(technique.id)}</td><td>${escapeHtml(technique.name)}</td><td>${escapeHtml((technique.categories || []).join(", "))}</td></tr>`),
      [20, 40, 40],
    ),
  );
  deepBlock(
    t("deep.capabilities", "Capabilities"),
    deepTable(
      observed
        ? [t("deep.severity", "Severity"), t("deep.capability", "Capability"), t("deep.api", "API"), countHeader, t("tbl.description", "Description"), t("deep.callers", "Called by")]
        : [t("deep.severity", "Severity"), t("deep.capability", "Capability"), t("deep.api", "API"), t("tbl.description", "Description"), t("deep.callers", "Called by")],
      (view.capabilities || []).flatMap((capability) =>
        capability.apis.map((entry) => `<tr><td class="sev-text-${escapeHtml(entry.severity)}">${escapeHtml(entry.severity.toUpperCase())}</td><td>${escapeHtml(capability.category.replace(/_/g, " "))}</td><td>${escapeHtml(entry.api)}</td>${countCell(entry)}<td>${escapeHtml(entry.description || "")}</td><td>${escapeHtml(callerList(entry.callers))}</td></tr>`),
      ),
      observed ? [13, 15, 15, 11, 26, 20] : [16, 17, 17, 28, 22],
    ),
  );
  deepBlock(
    t("deep.antidebug_apis", "Anti-Debug APIs"),
    deepTable(
      observed
        ? [t("deep.severity", "Severity"), t("deep.api", "API"), countHeader, t("ios.category", "Category"), t("tbl.description", "Description"), t("deep.callers", "Called by")]
        : [t("deep.severity", "Severity"), t("deep.api", "API"), t("ios.category", "Category"), t("tbl.description", "Description"), t("deep.callers", "Called by")],
      (view.anti_debug_apis || []).map((entry) => `<tr><td class="sev-text-${escapeHtml(entry.severity)}">${escapeHtml(entry.severity.toUpperCase())}</td><td>${escapeHtml(entry.api)}</td>${countCell(entry)}<td>${escapeHtml(entry.category.replace(/_/g, " "))}</td><td>${escapeHtml(entry.description || "")}</td><td>${escapeHtml(callerList(entry.callers))}</td></tr>`),
      observed ? [13, 19, 11, 13, 23, 21] : [15, 21, 14, 26, 24],
    ),
  );
  return blocks;
}

function renderDeepAnalysis(name, data) {
  const host = document.getElementById(DEEP_VIEWS[name]);
  if (!host) return;
  const blocks = [];
  const deepBlock = (title, body) => blocks.push(`<div class="activity-block"><div class="pane-head">${escapeHtml(title)}</div>${body}</div>`);
  blocks.push(`<div class="activity-block"><pre class="ios-summary">${escapeHtml(data.summary || "")}</pre>${data.note ? `<div class="ios-note muted">${escapeHtml(data.note)}</div>` : ""}</div>`);
  if (name === "capabilities") {
    attackBlocks(data, deepBlock, false);
    const scan = data.anti_debug_instructions || {};
    if (scan.scanned) {
      deepBlock(
        t("deep.antidebug_code", "Anti-Debug Instructions in the Code"),
        deepTable(
          [t("tbl.instruction", "Instruction"), t("deep.severity", "Severity"), t("tbl.description", "Description"), t("deep.count", "Count"), t("deep.addresses", "Addresses")],
          Object.entries(scan.hits || {}).map(([instruction, hit]) => `<tr><td>${escapeHtml(instruction)}</td><td class="sev-text-${escapeHtml(hit.severity)}">${escapeHtml(String(hit.severity).toUpperCase())}</td><td>${escapeHtml(hit.description || "")}</td><td>${Number(hit.count)}</td><td>${escapeHtml((hit.addresses || []).join(", "))}</td></tr>`),
          [16, 11, 37, 8, 28],
        ) + `<div class="ios-note muted">${escapeHtml(scan.note || "")}${scan.truncated ? ` (${escapeHtml(scan.bytes_scanned || "")} ${escapeHtml(t("sum.bytes", "bytes"))})` : ""}</div>`,
      );
    } else if (scan.note) {
      deepBlock(t("deep.antidebug_code", "Anti-Debug Instructions in the Code"), `<div class="empty-line">${escapeHtml(scan.note)}</div>`);
    }
  } else if (name === "dangerous_calls") {
    deepBlock(t("deep.sinks", "Bug-Prone Calls (Sinks)"), deepTable([t("deep.api", "API"), t("deep.risk", "Risk"), t("deep.callers", "Called by")], (data.sinks || []).map((sink) => `<tr><td>${escapeHtml(sink.api)}</td><td>${escapeHtml(sink.risk)}</td><td>${escapeHtml(callerList(sink.callers))}</td></tr>`), [22, 56, 22]));
    deepBlock(t("deep.sources", "Input Sources"), deepTable([t("deep.api", "API"), t("tbl.description", "Description"), t("deep.callers", "Called by")], (data.sources || []).map((source) => `<tr><td>${escapeHtml(source.api)}</td><td>${escapeHtml(source.description)}</td><td>${escapeHtml(callerList(source.callers))}</td></tr>`), [22, 56, 22]));
  } else if (name === "crypto") {
    deepBlock(
      t("deep.algorithms", "Cryptographic Algorithms"),
      deepTable(
        [t("deep.algorithm", "Algorithm"), t("tbl.type", "Type"), t("deep.confidence", "Confidence"), t("deep.constants", "Constants Matched")],
        (data.algorithms || []).map((algorithm) => `<tr><td>${escapeHtml(algorithm.name)}</td><td>${escapeHtml(algorithm.category)}</td><td class="sev-text-${escapeHtml(algorithm.confidence === "high" ? "high" : algorithm.confidence === "low" ? "info" : "medium")}">${escapeHtml(algorithm.confidence)}</td><td>${escapeHtml((algorithm.constants_matched || []).join(", "))}</td></tr>`),
        [24, 12, 15, 49],
      ),
    );
    deepBlock(
      t("deep.occurrences", "Occurrences"),
      deepTable(
        [t("deep.algorithm", "Algorithm"), t("deep.constant", "Constant"), t("tbl.offset", "Offset"), t("ios.address", "Address"), t("tbl.section", "Section")],
        (data.detected || []).map((hit) => `<tr><td>${escapeHtml(hit.name)}</td><td>${escapeHtml(hit.constant)}</td><td class="mono">0x${Number(hit.file_offset).toString(16)}</td><td>${hit.vaddr !== undefined && hit.vaddr !== null ? "0x" + Number(hit.vaddr).toString(16) : "—"}</td><td>${escapeHtml(hit.section || "—")}</td></tr>`),
        [20, 33, 13, 16, 18],
      ),
    );
  } else if (name === "libraries") {
    deepBlock(
      t("deep.libraries", "Embedded Libraries"),
      deepTable(
        [t("deep.library", "Library"), t("tbl.version", "Version"), t("deep.evidence", "Evidence"), t("deep.note", "Note")],
        (data.libraries || []).map((entry) => `<tr><td>${escapeHtml(entry.library)}</td><td>${escapeHtml(entry.version)}</td><td>${escapeHtml((entry.evidence || []).join("\n"))}</td><td>${escapeHtml(entry.note || "")}</td></tr>`),
        [22, 13, 45, 20],
      ) + ((data.presence_only || []).length ? `<div class="ios-note muted">${escapeHtml(t("deep.presence_only", "Present without a version banner"))}: ${escapeHtml(data.presence_only.join(", "))}</div>` : ""),
    );
  } else if (name === "pinning") {
    const cards = [
      [t("ios.verdict", "Verdict"), data.verdict],
      [t("ios.confidence", "Confidence"), data.confidence],
      [t("ios.pinning_frameworks", "Frameworks"), (data.frameworks || []).join(", ")],
    ].filter(([, value]) => value)
      .map(([label, value]) => `<div class="kv"><span class="k">${escapeHtml(label)}</span><span class="v">${escapeHtml(value)}</span></div>`)
      .join("");
    if (cards) blocks.push(`<div class="activity-block"><div class="kv-strip ios-kv">${cards}</div></div>`);
    deepBlock(
      t("ios.evidence", "Evidence"),
      deepTable(
        [t("tbl.kind", "Kind"), t("tbl.name", "Name"), t("tbl.details", "Details"), t("tbl.type", "Type"), t("deep.callers", "Called by")],
        [16, 23, 26, 15, 20],
        (data.findings || []).map((finding) => {
          const callers = finding.callers || [];
          return `<tr><td>${escapeHtml(finding.kind.replace(/_/g, " "))}</td><td>${escapeHtml(finding.symbol || finding.value || "")}</td><td>${escapeHtml(finding.detail || "")}</td><td>${finding.kind === "verify_import" ? escapeHtml(finding.pinning_specific ? t("deep.pinning_specific", "Pinning-specific") : t("deep.generic_verify", "Generic verification")) : "—"}</td><td>${escapeHtml(callers.map((caller) => `${caller.name || "sub"} (${caller.address || "?"})`).join(", "))}</td></tr>`;
        }),
      ),
    );
    deepBlock(t("deep.hook_targets", "Hook / Patch Targets"), deepTable([t("ios.address", "Address"), t("ios.name", "Name"), t("deep.reason", "Reason")], (data.hook_targets || []).map((target) => `<tr><td class="mono">${escapeHtml(target.address || "—")}</td><td>${escapeHtml(target.name || "—")}</td><td>${escapeHtml(target.reason)}</td></tr>`), [18, 28, 54]));
    const methods = Object.entries(data.interception || {}).filter(([, entries]) => entries && entries.length);
    if (methods.length) {
      deepBlock(
        t("deep.interception", "Interception Notes"),
        methods.map(([method, entries]) => `<pre>${escapeHtml(method.toUpperCase())}\n${escapeHtml(entries.map((entry) => `  ${entry.framework}${entry.language ? ` (${entry.language})` : ""}: ${entry.technique}`).join("\n"))}</pre>`).join(""),
      );
    }
    if ((data.strings || []).length) {
      deepBlock(t("deep.tls_strings", "TLS-Related Strings"), `<pre>${escapeHtml(data.strings.map((entry) => entry.value).join("\n"))}</pre>`);
    }
  }
  host.innerHTML = blocks.join("");
}

async function loadDeepAnalysis(name) {
  const host = document.getElementById(DEEP_VIEWS[name]);
  if (!host || !state.selectedSample) return;
  const sample = state.selectedSample;
  if (deepCache[name]?.forSample === sample) {
    renderDeepAnalysis(name, deepCache[name].data);
    return;
  }
  host.innerHTML = `<div class="empty-line">${escapeHtml(t("deep.loading", "Analysing…"))}</div>`;
  try {
    const data = await api(`/api/inspect/${encodeURIComponent(sample)}/deep/${name}`);
    if (state.selectedSample !== sample) return; // the analyst moved on to another sample
    deepCache[name] = { forSample: sample, data };
    renderDeepAnalysis(name, data);
  } catch (err) {
    if (state.selectedSample === sample) host.innerHTML = `<div class="empty-line">${escapeHtml(err.message)}</div>`;
  }
}

async function loadJobCapabilities(jobId) {
  const host = $("#job-attack-body");
  if (!host) return;
  try {
    const view = await api(`/api/jobs/${jobId}/capabilities`);
    const blocks = [`<div class="activity-block"><div class="pane-head">${escapeHtml(t("deep.observed", "Capabilities Observed at Runtime"))}</div><pre class="ios-summary">${escapeHtml(view.summary || "")}</pre>${view.note ? `<div class="ios-note muted">${escapeHtml(view.note)}</div>` : ""}</div>`];
    attackBlocks(view, (title, body) => blocks.push(`<div class="activity-block"><div class="pane-head">${escapeHtml(title)}</div>${body}</div>`), true);
    host.innerHTML = blocks.join("");
  } catch (err) {
    // The report is written when the job ends, so the first load usually comes too early.
    const early = /not available/i.test(err.message);
    host.innerHTML = `<div class="empty-line">${escapeHtml(early ? t("deep.waiting", "The report is written when the job finishes.") : err.message)}</div>`;
  }
}

function renderMemoryMap(r) {
  const mmap = r.memory_map || [];
  const chartsEl = $("#insp-memmap-charts");
  const tbody = $("#insp-memmap-body");

  if (!mmap.length) {
    chartsEl.innerHTML = "";
    tbody.innerHTML = `<tr><td colspan="8" class="muted">${escapeHtml(t("dyn.no_memmap_fmt", "No virtual memory map available for this format."))}</td></tr>`;
    return;
  }

  const permColor = (p) => {
    const s = (p || "").toLowerCase();
    if (s.includes("w") && s.includes("x")) return "#d98282";
    if (s.includes("x")) return "#93b4d8";
    if (s.includes("w")) return "#c7b599";
    return "#71717a";
  };

  const permClass = (p) => {
    const s = (p || "").toLowerCase();
    if (s.includes("w") && s.includes("x")) return "perm-rwx";
    if (s.includes("x")) return "perm-rx";
    if (s.includes("w")) return "perm-rw";
    return "";
  };

  // Compute virtual address span
  const parsed = mmap.map((m) => ({
    ...m,
    va0: parseInt(m.va_start, 16) || 0,
    va1: parseInt(m.va_end, 16) || 0,
    rvaInt: parseInt(m.rva, 16) || 0,
    vsize: Math.max(1, m.virtual_size || 0),
    rsize: m.raw_size || 0,
  }));
  const minVa = Math.min(...parsed.map((p) => p.va0));
  const maxVa = Math.max(...parsed.map((p) => Math.max(p.va1, p.va0 + p.vsize)));
  const totalSpan = Math.max(1, maxVa - minVa);
  const totalVirt = parsed.reduce((a, b) => a + (b.virtual_size || 0), 0);
  const totalRaw = parsed.reduce((a, b) => a + (b.raw_size || 0), 0);
  const rwxCount = parsed.filter((p) => (p.perms || "").includes("w") && (p.perms || "").includes("x")).length;

  // 1. Proportional Virtual Layout SVG (using log-weighted widths so tiny headers & huge .rsrc both remain clickable/visible)
  const w = 720;
  const h = 112;
  const padL = 14;
  const padR = 14;
  const barY = 30;
  const barH = 44;
  const plotW = w - padL - padR;

  const weights = parsed.map((p) => Math.max(1, Math.log2(p.vsize + 16)));
  const weightSum = weights.reduce((a, b) => a + b, 0);

  let curX = padL;
  let segRects = "";
  let epMarker = "";
  const entryRva = parseInt(r.entry_point || "0", 16) || 0;
  const entryVa = (parseInt(r.image_base || "0", 16) || 0) + entryRva;

  parsed.forEach((p, idx) => {
    const sw = (weights[idx] / weightSum) * plotW;
    const col = permColor(p.perms);
    const label = sw > 44 ? escapeHtml(p.name) : "";
    const subLabel = sw > 68 ? escapeHtml(p.perms) : "";
    segRects += `
      <g class="memmap-seg" data-idx="${idx}" opacity="0.86">
        <rect x="${curX.toFixed(1)}" y="${barY}" width="${Math.max(2, sw - 2).toFixed(1)}" height="${barH}" rx="2" fill="${col}" fill-opacity="0.24" stroke="${col}" stroke-opacity="0.7" stroke-width="1"/>
        ${label ? `<text x="${(curX + sw / 2).toFixed(1)}" y="${barY + 19}" text-anchor="middle" fill="#e4e4e7" font-size="10" font-family="monospace" font-weight="600">${label}</text>` : ""}
        ${subLabel ? `<text x="${(curX + sw / 2).toFixed(1)}" y="${barY + 34}" text-anchor="middle" fill="#a1a1aa" font-size="9" font-family="monospace">${subLabel}</text>` : ""}
      </g>`;

    if (entryRva > 0 && entryVa >= p.va0 && entryVa < p.va1) {
      const rel = (entryVa - p.va0) / Math.max(1, p.va1 - p.va0);
      const ex = curX + rel * Math.max(2, sw - 2);
      epMarker = `
        <line x1="${ex.toFixed(1)}" y1="${barY - 12}" x2="${ex.toFixed(1)}" y2="${barY + barH + 8}" stroke="#e2b86b" stroke-width="1.4" stroke-dasharray="3 2"/>
        <text x="${ex.toFixed(1)}" y="${barY - 15}" text-anchor="middle" fill="#e2b86b" font-size="9" font-family="monospace">EP ${escapeHtml(r.entry_point)}</text>`;
    }

    curX += sw;
  });

  const mapSvg = `
    <svg class="memmap-svg" id="memmap-layout-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
      ${segRects}
      ${epMarker}
      <text x="${padL}" y="${h - 10}" fill="#6e6e78" font-size="9" font-family="monospace">0x${minVa.toString(16)}</text>
      <text x="${w - padR}" y="${h - 10}" text-anchor="end" fill="#6e6e78" font-size="9" font-family="monospace">0x${maxVa.toString(16)} (${formatBytes(totalSpan)} span)</text>
    </svg>
    <div class="entropy-tooltip">
      <span id="memmap-hover-info">Hover a region to inspect VA/Raw bounds. Click to jump to Hex.</span>
      <span>
        <span class="entropy-legend-item"><span class="entropy-swatch" style="background:#93b4d8"></span>r-x</span>
        <span class="entropy-legend-item" style="margin-left:8px"><span class="entropy-swatch" style="background:#c7b599"></span>rw-</span>
        <span class="entropy-legend-item" style="margin-left:8px"><span class="entropy-swatch" style="background:#71717a"></span>r--</span>
        <span class="entropy-legend-item" style="margin-left:8px"><span class="entropy-swatch" style="background:#d98282"></span>rwx</span>
      </span>
    </div>`;

  // 2. Virtual Size vs Raw Size Comparison Bars
  const maxSz = Math.max(1, ...parsed.map((p) => Math.max(p.virtual_size || 0, p.raw_size || 0)));
  const cmpRows = parsed
    .map((p) => {
      const vp = Math.max(1, Math.round(((p.virtual_size || 0) / maxSz) * 100));
      const rp = Math.max(0, Math.round(((p.raw_size || 0) / maxSz) * 100));
      return `
        <div class="memmap-cmp-row">
          <span>${escapeHtml(p.name)}</span>
          <div class="memmap-cmp-bars">
            <div class="memmap-bar-track" title="Virtual: ${formatBytes(p.virtual_size)}"><div class="memmap-bar-virt" style="width:${vp}%"></div></div>
            <div class="memmap-bar-track" title="Raw: ${formatBytes(p.raw_size)}"><div class="memmap-bar-raw" style="width:${rp}%"></div></div>
          </div>
          <span class="muted" style="text-align:right">V:${formatBytes(p.virtual_size)} / R:${formatBytes(p.raw_size)}</span>
        </div>`;
    })
    .join("");

  chartsEl.innerHTML = `
    <div class="activity-block">
      <div class="pane-head">${escapeHtml(t("dyn.va_layout", "Virtual Address Space Layout"))}</div>
      <div class="entropy-stats-row">
        <div class="entropy-stat"><span class="k">${escapeHtml(t("dyn.k_image_base", "Image Base"))}</span><span class="v">${escapeHtml(r.image_base || "—")}</span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("dyn.k_regions", "Regions"))}</span><span class="v">${parsed.length}</span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("dyn.k_virtual_total", "Virtual Total"))}</span><span class="v">${formatBytes(totalVirt)}</span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("dyn.k_raw_total", "Raw Total"))}</span><span class="v">${formatBytes(totalRaw)}</span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("dyn.k_rwx_regions", "RWX Regions"))}</span><span class="v" style="${rwxCount ? "color:#d98282" : ""}">${rwxCount}</span></div>
      </div>
      <div class="entropy-chart-wrap">${mapSvg}</div>
    </div>
    <div class="activity-block">
      <div class="pane-head">${escapeHtml(t("dyn.virt_vs_raw", "Virtual Size vs. Raw (Disk) Size"))}</div>
      <div>${cmpRows}</div>
      <div class="entropy-chart-wrap" style="padding-top:4px;padding-bottom:8px">
        <div class="entropy-legend" style="margin-top:0">
          <span class="entropy-legend-item"><span class="entropy-swatch" style="background:#a1a1aa"></span>Virtual Size (RAM)</span>
          <span class="entropy-legend-item"><span class="entropy-swatch" style="background:#52525b"></span>Raw Size (Disk)</span>
        </div>
      </div>
    </div>`;

  // Bind hover & click-to-Hex on SVG segments
  $$("#memmap-layout-svg .memmap-seg").forEach((seg) => {
    const p = parsed[Number(seg.dataset.idx)];
    if (!p) return;
    seg.addEventListener("mouseenter", () => {
      $("#memmap-hover-info").textContent = `${p.name}  |  ${p.va_start} – ${p.va_end}  |  V:${formatBytes(p.virtual_size)}  R:${formatBytes(p.raw_size)}  |  ${p.perms}`;
    });
    seg.addEventListener("click", () => {
      switchInspectorView("hexdump");
      loadHexAt(p.raw_offset || "0x0");
    });
  });

  // 3. Detailed Table
  tbody.innerHTML = parsed
    .map(
      (m) => `
      <tr>
        <td><strong>${escapeHtml(m.name)}</strong></td>
        <td>${escapeHtml(m.va_start)}</td>
        <td>${escapeHtml(m.va_end)}</td>
        <td>${escapeHtml(m.rva)}</td>
        <td>${formatBytes(m.virtual_size)}</td>
        <td><a href="#" class="memmap-hex-link" data-offset="${escapeHtml(m.raw_offset)}">${escapeHtml(m.raw_offset)}</a></td>
        <td>${formatBytes(m.raw_size)}</td>
        <td><span class="perm-tag ${permClass(m.perms)}">${escapeHtml(m.perms)}</span></td>
      </tr>`
    )
    .join("");

  $$(".memmap-hex-link").forEach((el) =>
    el.addEventListener("click", (e) => {
      e.preventDefault();
      switchInspectorView("hexdump");
      loadHexAt(el.dataset.offset);
    })
  );
}

function translateEntropyStatus(status) {
  const s = String(status || "");
  if (/packed|encrypted/i.test(s)) return t("ent.packed_high", s);
  if (/compressed/i.test(s)) return t("ent.compressed", s);
  if (/low/i.test(s)) return t("ent.low", s);
  if (/normal/i.test(s)) return t("ent.normal", s);
  return s || "—";
}

function renderDotnet(r) {
  const host = $("#insp-dotnet-body");
  if (!host) return;
  const dn = r.dotnet_info;
  if (!dn) {
    host.innerHTML = `<div class="empty-line">${escapeHtml(t("dyn.not_available", "Not available."))}</div>`;
    return;
  }
  const c = dn.counts || {};
  const metaLines = [
    `Assembly      : ${dn.assembly_name || "—"}`,
    `Runtime       : ${dn.runtime_version || "—"} (CLR ${dn.clr_version || "—"})`,
    `Entry Token   : ${dn.entry_point_token || "—"} ${dn.entry_point_name ? `(${dn.entry_point_name})` : ""}`,
    `Flags         : ${(dn.flags || []).join(", ") || "—"}`,
    `Streams       : ${(dn.streams || []).map((s) => `${s.name} (${formatBytes(s.size)})`).join(" · ") || "—"}`,
    `Counts        : Types=${c.types || 0} · Methods=${c.methods || 0} · TypeRefs=${c.type_refs || 0} · MemberRefs=${c.member_refs || 0} · #US=${c.user_strings || 0}`,
  ].join("\n");

  const blocks = [
    `<div class="activity-block"><div class="pane-head">.NET / CLR Metadata</div><pre>${escapeHtml(metaLines)}</pre></div>`,
  ];

  if (dn.assembly_refs?.length) {
    blocks.push(`<div class="activity-block"><div class="pane-head">Assembly References (${dn.assembly_refs.length})</div><pre>${escapeHtml(dn.assembly_refs.join("\n"))}</pre></div>`);
  }

  const methodsWithIl = (dn.methods || []).filter((m) => m.il && m.il.length);
  if (methodsWithIl.length) {
    const ilText = methodsWithIl
      .slice(0, 25)
      .map((m) => {
        const hdr = `// ${m.name} (${m.token} @ RVA ${m.rva}${m.is_entry ? " [ENTRY]" : ""})`;
        const body = m.il.map((i) => `  ${i.offset}: ${i.mnemonic.padEnd(14)} ${i.operand}`).join("\n");
        return `${hdr}\n${body}`;
      })
      .join("\n\n");
    blocks.push(`<div class="activity-block"><div class="pane-head">CIL / IL Method Disassembly (${methodsWithIl.length})</div><pre class="mono">${escapeHtml(ilText)}</pre></div>`);
  }

  if (dn.types?.length) {
    blocks.push(`<div class="activity-block"><div class="pane-head">TypeDef (${dn.types.length})</div><pre>${escapeHtml(dn.types.map((x) => `${x.token}  ${x.name}`).join("\n"))}</pre></div>`);
  }

  if (dn.user_strings?.length) {
    blocks.push(`<div class="activity-block"><div class="pane-head">#US User Strings (${dn.user_strings.length})</div><pre>${escapeHtml(dn.user_strings.join("\n"))}</pre></div>`);
  }

  host.innerHTML = blocks.join("");
}

function renderGoRust(r) {
  const host = $("#insp-gorust-body");
  if (!host) return;
  const gr = r.gorust_info;
  if (!gr) {
    host.innerHTML = `<div class="empty-line">${escapeHtml(t("dyn.not_available", "Not available."))}</div>`;
    return;
  }
  const blocks = [];
  if (gr.go) {
    const g = gr.go;
    const hdr = [
      `Language      : Go`,
      `Go Version    : ${g.go_version || "unknown"}`,
      `.gopclntab    : ${g.pclntab_offset || "—"} (format ${g.pclntab_version || "—"})`,
      `Total Funcs   : ${g.total_functions || 0}`,
      `BuildInfo     : ${g.has_buildinfo ? "present" : "not found"}`,
    ].join("\n");
    blocks.push(`<div class="activity-block"><div class="pane-head">Go Runtime & .gopclntab</div><pre>${escapeHtml(hdr)}</pre></div>`);
    if (g.packages?.length) {
      blocks.push(`<div class="activity-block"><div class="pane-head">Packages (${g.packages.length})</div><pre>${escapeHtml(g.packages.map((p) => `${p.name.padEnd(40)} ${p.count} funcs`).join("\n"))}</pre></div>`);
    }
    const showFns = (g.user_functions?.length ? g.user_functions : g.all_functions) || [];
    if (showFns.length) {
      const rows = showFns
        .slice(0, 150)
        .map((fn) => `<tr><td>${escapeHtml(fn.address)}</td><td>${escapeHtml(fn.name)}</td><td><button class="btn-xs gr-jump-dec" data-addr="${escapeHtml(fn.address)}">Pseudo-C</button></td></tr>`)
        .join("");
      blocks.push(`<div class="activity-block"><div class="pane-head">Recovered Go Functions (${showFns.length})</div><table class="grid-table mono"><thead><tr><th>Address</th><th>Function</th><th>Jump</th></tr></thead><tbody>${rows}</tbody></table></div>`);
    }
  }
  if (gr.rust) {
    const ru = gr.rust;
    const hdr = [
      `Language      : Rust`,
      `rustc Version : ${ru.rustc_version || "unknown"}`,
      `Crates        : ${ru.counts?.crates || 0}`,
      `Source Paths  : ${ru.counts?.source_paths || 0}`,
      `Demangled Sym : ${ru.counts?.demangled_symbols || 0}`,
    ].join("\n");
    blocks.push(`<div class="activity-block"><div class="pane-head">Rust Toolchain & Metadata</div><pre>${escapeHtml(hdr)}</pre></div>`);
    if (ru.crates?.length) {
      blocks.push(`<div class="activity-block"><div class="pane-head">Cargo Crates (${ru.crates.length})</div><pre>${escapeHtml(ru.crates.join("\n"))}</pre></div>`);
    }
    if (ru.source_paths?.length) {
      blocks.push(`<div class="activity-block"><div class="pane-head">Rust Source / Panic Paths (${ru.source_paths.length})</div><pre>${escapeHtml(ru.source_paths.join("\n"))}</pre></div>`);
    }
    if (ru.demangled_symbols?.length) {
      blocks.push(`<div class="activity-block"><div class="pane-head">Demangled Rust Symbols (${ru.demangled_symbols.length})</div><pre>${escapeHtml(ru.demangled_symbols.map((s) => s.demangled).join("\n"))}</pre></div>`);
    }
  }
  host.innerHTML = blocks.join("");
  $$(".gr-jump-dec").forEach((btn) =>
    btn.addEventListener("click", () => {
      if (!state.selectedSample) return;
      openWindow("decompiler");
      loadDecompiler(state.selectedSample, btn.dataset.addr, false);
    })
  );
}

async function loadMemForensics(filename) {
  if (!filename) return;
  const host = $("#insp-memforensics-body");
  if (host) host.innerHTML = `<div class="empty-line">Running Volatility-style RAM Forensics (psscan, malfind, netscan, cmdline, hivescan)...</div>`;
  try {
    const data = await api(`/api/memforensics/${encodeURIComponent(filename)}`);
    renderMemForensics(data);
  } catch (err) {
    if (host) host.innerHTML = `<div class="empty-line">RAM Forensics failed: ${escapeHtml(err.message)}</div>`;
  }
}

function renderMemForensics(mf) {
  const host = $("#insp-memforensics-body");
  if (!host) return;
  if (!mf) {
    host.innerHTML = `
      <div class="activity-block">
        <div class="pane-head">RAM / Memory Forensics (Volatility-Style)</div>
        <div style="padding:12px;">
          <p class="muted" style="margin:0 0 10px;">Supports Windows Crash Dumps (<code>PAGEDUMP</code>/<code>PAGEDU64</code>), Linux LiME (<code>EMiL</code>), ELF Core Dumps, VMware <code>.vmem</code>, and raw <code>.raw</code>/<code>.mem</code> images.</p>
          <button type="button" class="btn btn-primary btn-sm" id="mf-run-btn">Run RAM Forensics on Selected File</button>
        </div>
      </div>`;
    $("#mf-run-btn")?.addEventListener("click", () => state.selectedSample && loadMemForensics(state.selectedSample));
    return;
  }

  const s = mf.summary || {};
  const si = mf.system_info || {};
  const hdr = mf.header || {};
  const net = mf.network || {};
  const mh = mf.heuristics || {};
  const activeTab = state.mfSubTab || "overview";

  const panes = {
    overview: [],
    processes: [],
    files: [],
    heuristics: [],
    modules: [],
    network: [],
    registry: [],
  };

  // --- TAB 1: Overview & System ---
  panes.overview.push(`
    <div class="activity-block">
      <div class="pane-head">System &amp; Hardware Snapshot — ${escapeHtml(mf.format || "RAM")}</div>
      <div class="entropy-stats-row">
        <div class="entropy-stat"><span class="k">OS / Edition</span><span class="v">${escapeHtml(si.os || mf.os_hint || "Unknown")} (${mf.bits || 64}-bit)</span></div>
        <div class="entropy-stat"><span class="k">RAM Size</span><span class="v">${si.ram_mb ? `${si.ram_mb} MB` : formatBytes(mf.file_size || 0)}</span></div>
        <div class="entropy-stat"><span class="k">CPU Model</span><span class="v">${escapeHtml(si.cpu_model || "Unknown")}</span></div>
        <div class="entropy-stat"><span class="k">Hypervisor</span><span class="v">${escapeHtml(si.hypervisor || "—")}</span></div>
        <div class="entropy-stat"><span class="k">Hostname</span><span class="v">${escapeHtml(si.hostname || mf.hostname || "—")}</span></div>
        <div class="entropy-stat"><span class="k">Users</span><span class="v">${escapeHtml((mf.users || []).slice(0, 4).join(", ") || "—")}</span></div>
        <div class="entropy-stat"><span class="k">Procs / Files / Hives</span><span class="v">${s.process_count || 0} / ${s.file_count || 0} / ${s.hive_count || 0}</span></div>
        <div class="entropy-stat"><span class="k">URLs / .onion / IPs</span><span class="v">${s.url_count || 0} / ${s.onion_count || 0} / ${s.ip_count || 0}</span></div>
      </div>
      ${Object.keys(hdr).length ? `<pre style="margin:0;padding:8px 12px;border-top:1px solid var(--border);">${escapeHtml(JSON.stringify(hdr, null, 2))}</pre>` : ""}
      ${mf.kernel_banners?.length ? `<pre style="margin:0;padding:8px 12px;border-top:1px solid var(--border);color:#93c5fd;">${escapeHtml(mf.kernel_banners.join("\n"))}</pre>` : ""}
    </div>`);

  if (mf.alerts?.length) {
    const rank = { high: 0, medium: 1, info: 2 };
    const sortedAlerts = [...mf.alerts].sort((a, b) => (rank[String(a.severity || "info").toLowerCase()] ?? 2) - (rank[String(b.severity || "info").toLowerCase()] ?? 2));
    const nHigh = sortedAlerts.filter((a) => String(a.severity || "").toLowerCase() === "high").length;
    const nMed = sortedAlerts.filter((a) => String(a.severity || "").toLowerCase() === "medium").length;
    const nInfo = sortedAlerts.length - nHigh - nMed;
    const pills = [
      nHigh ? `<span class="fa-badge sev-high">${nHigh} HIGH</span>` : "",
      nMed ? `<span class="fa-badge sev-medium">${nMed} MEDIUM</span>` : "",
      nInfo ? `<span class="fa-badge sev-info">${nInfo} INFO</span>` : "",
    ].filter(Boolean).join(" ");

    panes.overview.push(`
      <div class="activity-block">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <span>Forensic Alerts (${sortedAlerts.length})</span>
          <span style="display:inline-flex;gap:5px;">${pills}</span>
        </div>
        <div class="fa-list">
          ${sortedAlerts.map((a) => {
            const sev = ["high", "medium", "info"].includes(String(a.severity || "").toLowerCase()) ? String(a.severity).toLowerCase() : "info";
            const cleanType = String(a.type || "alert").replace(/^heuristic:/, "").replace(/^structural:/, "").replace(/_/g, " ");
            return `
              <div class="fa-card sev-${sev}">
                <div class="fa-head">
                  <span class="fa-badge sev-${sev}">${sev.toUpperCase()}</span>
                  <span class="fa-type">${escapeHtml(cleanType)}</span>
                </div>
                <div class="fa-detail">${escapeHtml(a.detail || "")}</div>
              </div>`;
          }).join("")}
        </div>
      </div>`);
  }

  if (mf.envars && Object.keys(mf.envars).length) {
    const envEntries = Object.entries(mf.envars).sort((a, b) => a[0].localeCompare(b[0]));
    panes.overview.push(`
      <div class="activity-block">
        <div class="pane-head">envars — System &amp; User Environment Snapshot (${envEntries.length} · click any card to copy)</div>
        <div class="env-grid">
          ${envEntries.map(([k, v]) => `
            <div class="env-item mf-env-copy" data-kv="${escapeHtml(`${k}=${v}`)}" title="Click to copy ${escapeHtml(k)}">
              <span class="env-key">${escapeHtml(k)}</span>
              <span class="env-val">${escapeHtml(v)}</span>
            </div>`).join("")}
        </div>
      </div>`);
  }

  // --- TAB 2: Processes (Kibana-style pstree + live filter + psscan) ---
  panes.processes.push(`<div id="mf-proc-detail" class="activity-block hidden"></div>`);
  if (mf.process_tree?.length) {
    const renderTreeRows = (nodes, depth = 0) =>
      nodes
        .map((n) => {
          const indentPx = depth * 18;
          const branch = depth > 0 ? `<span class="muted" style="margin-right:4px;">└─</span>` : "";
          const hasPeb = Boolean(n.cr3 && n.peb);
          const kids = n.children?.length ? renderTreeRows(n.children, depth + 1) : "";
          const srch = `${n.name || ""} ${n.pid ?? ""} ${n.ppid ?? ""} ${n.create_time || ""} ${n.offset || ""}`.toLowerCase();
          return `
            <tr class="kbn-row sev-info mf-proc-row" data-off="${escapeHtml(n.offset)}" data-name="${escapeHtml(n.name)}" data-search="${escapeHtml(srch)}" title="Click to inspect process (PEB.Ldr, malfind, live procdump)" style="cursor:pointer;">
              <td class="mono" style="padding-left:${10 + indentPx}px;white-space:nowrap;">${branch}<strong>${escapeHtml(n.name)}</strong>${hasPeb ? ` <span class="kbn-src-badge" style="margin-left:4px;">PEB</span>` : ""}</td>
              <td class="mono" style="white-space:nowrap;"><span class="kbn-cat-badge">${n.pid ?? "—"}</span></td>
              <td class="mono muted" style="white-space:nowrap;">${n.ppid ?? "—"}</td>
              <td class="mono kbn-ts">${escapeHtml(n.create_time || "—")}</td>
              <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(n.offset)}" style="white-space:nowrap;text-decoration:underline dotted;">${escapeHtml(n.offset)}</td>
              <td style="white-space:nowrap;"><button type="button" class="btn-xs mf-proc-inspect-btn" data-name="${escapeHtml(n.name)}" data-off="${escapeHtml(n.offset)}">Inspect</button></td>
            </tr>${kids}`;
        })
        .join("");

    panes.processes.push(`
      <div class="kbn-toolbar" style="margin-bottom:8px;">
        <div class="kbn-query-row">
          <div class="kbn-search-box">
            <span class="kbn-search-tag">PSTREE</span>
            <input type="text" id="mf-proc-filter" class="kbn-search-input" placeholder="Filter process name, PID, PPID, create time, or offset..." />
            <span class="kbn-hits-badge mono" id="mf-proc-hits">${mf.processes?.length || 0} processes</span>
          </div>
        </div>
      </div>
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head">
          <span>pstree — Process Tree (${mf.processes?.length || 0} processes · click any process to inspect PEB / DLLs / malfind)</span>
        </div>
        <div class="kbn-table-scroll">
          <table class="kbn-table">
            <thead><tr><th>Process Hierarchy</th><th style="width:80px;">PID</th><th style="width:80px;">PPID</th><th style="width:175px;">Create Time (UTC)</th><th style="width:110px;">Offset</th><th style="width:76px;">Action</th></tr></thead>
            <tbody>${renderTreeRows(mf.process_tree)}</tbody>
          </table>
        </div>
      </div>`);
  }
  if (mf.processes?.length) {
    panes.processes.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head">psscan — Discovered Processes (${mf.processes.length})</div>
        <div class="kbn-table-scroll">
          <table class="kbn-table">
            <thead><tr><th style="width:110px;">Offset</th><th>Process</th><th style="width:80px;">PID</th><th>Source</th></tr></thead>
            <tbody>
              ${mf.processes.map((p) => `
                <tr class="kbn-row sev-info mf-proc-row" data-off="${escapeHtml(p.offset)}" data-name="${escapeHtml(p.name)}" data-search="${escapeHtml(`${p.name} ${p.pid ?? ""} ${p.offset} ${p.source}`.toLowerCase())}" title="Click to inspect process" style="cursor:pointer;">
                  <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(p.offset)}" style="cursor:pointer;white-space:nowrap;text-decoration:underline dotted;" title="Jump to Hex">${escapeHtml(p.offset)}</td>
                  <td class="mono"><strong>${escapeHtml(p.name)}</strong></td>
                  <td class="mono muted" style="white-space:nowrap;">${p.pid ?? "—"}</td>
                  <td><span class="kbn-cat-badge">${escapeHtml(p.source)}</span></td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>`);
  }
  if (panes.processes.length === 1) {
    panes.processes.push(`<div class="activity-block"><div class="pane-head">Processes</div><pre>No processes recovered from this memory image.</pre></div>`);
  }

  // --- TAB 3: Files (Linux-Style Dual-Pane File Manager) ---
  const allFilePaths = mf.executable_paths || [];
  if (allFilePaths.length) {
    panes.files.push(`
      <div class="lfm-shell" id="mf-lfm-shell">
        <div class="lfm-toolbar">
          <button type="button" class="btn-xs" id="lfm-up-btn" title="Parent directory (..)">..</button>
          <button type="button" class="btn-xs" id="lfm-root-btn" title="Root directory">/</button>
          <div class="lfm-breadcrumbs" id="lfm-breadcrumbs"></div>
          <button type="button" class="btn-xs" id="lfm-all-btn" title="Toggle flat search across all files">All (${allFilePaths.length})</button>
          <input type="text" id="mf-file-filter" placeholder="grep / filter..." style="width:170px;height:22px;font-size:11px;padding:1px 6px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:2px;font-family:var(--mono);" />
        </div>
        <div class="lfm-split">
          <div class="lfm-tree" id="lfm-tree"></div>
          <div class="lfm-main" id="lfm-main"></div>
        </div>
        <div class="lfm-status" id="lfm-status"></div>
      </div>`);
  } else {
    panes.files.push(`<div class="activity-block"><div class="pane-head">In-Memory Files</div><pre>No file paths recovered from this memory image.</pre></div>`);
  }

  // --- TAB 4: Pattern-Free Heuristics (Modern Card & KPI Layout) ---
  const hScore = mh.risk_score ?? 0;
  const hVerdict = mh.verdict || "LOW_ANOMALY";
  const hColor = hScore >= 55 ? "#f87171" : hScore >= 25 ? "#fbbf24" : "#34d399";
  const hSevCls = hScore >= 55 ? "sev-high" : hScore >= 25 ? "sev-medium" : "sev-info";
  const hFindings = mh.findings || [];
  panes.heuristics.push(`
    <div class="activity-block">
      <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
        <span>Pattern-Free Structural &amp; Behavioral Heuristics</span>
        <span class="fa-badge ${hSevCls}">${escapeHtml(hVerdict)} · ${hScore}/100</span>
      </div>
      <div class="entropy-stats-row">
        <div class="entropy-stat"><span class="k">Risk Score</span><span class="v mono" style="color:${hColor};">${hScore} / 100</span></div>
        <div class="entropy-stat"><span class="k">Findings</span><span class="v mono">${hFindings.length}</span></div>
        <div class="entropy-stat"><span class="k">Headerless Code</span><span class="v mono">${(mh.headerless_code_pages || []).length}</span></div>
        <div class="entropy-stat"><span class="k">XOR Unmasked</span><span class="v mono">${(mh.xor_pages || []).length}</span></div>
        <div class="entropy-stat"><span class="k">Cipher Hotspots</span><span class="v mono">${(mh.encrypted_hotspots || []).length}</span></div>
      </div>
      <div class="fa-list" style="padding:8px;">
        ${hFindings.length
          ? hFindings.map((f) => {
              const sv = f.severity === "high" ? "high" : (f.severity === "medium" ? "medium" : "info");
              return `
                <div class="fa-card sev-${sv}">
                  <div class="fa-head">
                    <span class="fa-badge sev-${sv}">${sv.toUpperCase()}</span>
                    <span class="fa-type">${escapeHtml(f.title)}</span>
                    <span class="kbn-cat-badge" style="margin-left:auto;">${escapeHtml(f.category || "heuristic")}</span>
                  </div>
                  <div class="fa-detail">${escapeHtml(f.detail)}</div>
                </div>`;
            }).join("")
          : `<div class="fa-card sev-info"><div class="fa-detail">No pattern-free structural, statistical, or behavioral anomalies detected.</div></div>`}
      </div>
    </div>`);
  if (mh.headerless_code_pages?.length) {
    panes.heuristics.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head">
          <span>Headerless Executable / Shellcode Pages (${mh.headerless_code_pages.length} · Capstone verified, no MZ/ELF/Mach-O magic)</span>
          <span class="fa-badge sev-high">UNBACKED CODE</span>
        </div>
        <div class="kbn-table-scroll">
          <table class="kbn-table">
            <thead><tr><th style="width:110px;">Offset</th><th style="width:82px;">Entropy</th><th style="width:82px;">Decode</th><th style="width:86px;">CF Ratio</th><th>Capstone Semantic Traits</th><th style="width:90px;">Action</th></tr></thead>
            <tbody>
              ${mh.headerless_code_pages.map((p) => {
                const traits = (p.traits || []).map((tr) => `<span class="kbn-cat-badge" style="margin:1px 3px 1px 0;">${escapeHtml(tr)}</span>`).join("");
                return `
                  <tr class="kbn-row sev-high">
                    <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(p.offset)}" style="cursor:pointer;white-space:nowrap;text-decoration:underline dotted;">${escapeHtml(p.offset)}</td>
                    <td class="mono" style="white-space:nowrap;">${p.entropy}</td>
                    <td class="mono" style="white-space:nowrap;"><span class="kbn-src-badge">${Math.round((p.decode_ratio || 0) * 100)}%</span></td>
                    <td class="mono muted" style="white-space:nowrap;">${Math.round((p.cf_ratio || 0) * 100)}%</td>
                    <td>${traits || `<span class="muted">—</span>`}</td>
                    <td style="white-space:nowrap;"><button type="button" class="btn-xs mf-hex-jump" data-off="${escapeHtml(p.offset)}">Hex View</button></td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>
      </div>`);
  }
  if (mh.xor_pages?.length) {
    panes.heuristics.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head">Auto-Unmasked Modal-Byte XOR Regions (${mh.xor_pages.length} · Zero-Key Recovery)</div>
        <div class="kbn-table-scroll">
          <table class="kbn-table">
            <thead><tr><th style="width:110px;">Offset</th><th style="width:74px;">Key</th><th style="width:84px;">Modal %</th><th style="width:120px;">Type</th><th>Unmasked Preview</th></tr></thead>
            <tbody>
              ${mh.xor_pages.map((x) => `
                <tr class="kbn-row sev-medium">
                  <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(x.offset)}" style="cursor:pointer;white-space:nowrap;text-decoration:underline dotted;">${escapeHtml(x.offset)}</td>
                  <td class="mono"><span class="kbn-src-badge">${escapeHtml(x.key)}</span></td>
                  <td class="mono muted">${Math.round((x.modal_ratio || 0) * 100)}%</td>
                  <td><span class="kbn-cat-badge">${escapeHtml(x.kind)}</span></td>
                  <td class="mono kbn-msg">${escapeHtml(x.preview || "")}</td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>`);
  }
  if (mh.encrypted_hotspots?.length) {
    panes.heuristics.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head">Uniform High-Entropy Ciphertext Hotspots (${mh.encrypted_hotspots.length})</div>
        <div class="kbn-table-scroll">
          <table class="kbn-table">
            <thead><tr><th style="width:115px;">Offset</th><th style="width:100px;">Shannon H</th><th>Pearson Chi-Square</th></tr></thead>
            <tbody>
              ${mh.encrypted_hotspots.map((e) => `
                <tr class="kbn-row sev-medium">
                  <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(e.offset)}" style="cursor:pointer;white-space:nowrap;text-decoration:underline dotted;">${escapeHtml(e.offset)}</td>
                  <td class="mono" style="color:#fbbf24;">${e.entropy}</td>
                  <td class="mono muted">${e.chi_square}</td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>`);
  }

  // --- TAB 5: Modules & Drivers (Kibana-style malfind / dlldump) ---
  if (mf.modules?.length) {
    const suspModCnt = mf.modules.filter((m) => m.suspicious).length;
    panes.modules.push(`
      <div class="kbn-toolbar" style="margin-bottom:8px;">
        <div class="kbn-query-row">
          <div class="kbn-search-box">
            <span class="kbn-search-tag">MODULES</span>
            <input type="text" id="mf-mod-filter" class="kbn-search-input" placeholder="Filter module name, type (PE/ELF/Mach-O), arch, or offset..." />
            <span class="kbn-hits-badge mono" id="mf-mod-hits">${mf.modules.length} modules</span>
          </div>
          <div class="kbn-seg-group" role="group">
            <button type="button" class="kbn-sev-btn mf-mod-kind-btn active" data-mkind="all">All (${mf.modules.length})</button>
            <button type="button" class="kbn-sev-btn sev-high mf-mod-kind-btn" data-mkind="suspicious">Suspicious (${suspModCnt})</button>
          </div>
        </div>
      </div>
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head">
          <span>malfind / dlldump — In-Memory PE / ELF / Mach-O Modules (${mf.modules.length} · click any row to inspect)</span>
        </div>
        <div class="kbn-table-scroll">
          <table class="kbn-table">
            <thead><tr><th>Module Name</th><th style="width:140px;">Type</th><th style="width:88px;">Arch</th><th style="width:92px;">Size</th><th style="width:110px;">Offset</th><th style="width:120px;">Action</th></tr></thead>
            <tbody>
              ${mf.modules.map((m) => {
                const srch = `${m.name || ""} ${m.kind || ""} ${m.arch || ""} ${m.offset || ""}`.toLowerCase();
                return `
                  <tr class="kbn-row ${m.suspicious ? "sev-high" : "sev-info"} mf-mod-row" data-name="${escapeHtml(m.name || "")}" data-off="${escapeHtml(m.offset)}" data-idx="${m.index}" data-susp="${m.suspicious ? "1" : "0"}" data-search="${escapeHtml(srch)}" title="Click to inspect module/driver details" style="cursor:pointer;">
                    <td class="mono"><strong>${escapeHtml(m.name || `module_${m.offset}`)}</strong>${m.suspicious ? ` <span class="fa-badge sev-high" style="margin-left:4px;">SUSPICIOUS</span>` : ""}</td>
                    <td><span class="kbn-src-badge">${escapeHtml(m.kind)}</span></td>
                    <td><span class="kbn-cat-badge">${escapeHtml(m.arch)}</span></td>
                    <td class="mono muted" style="white-space:nowrap;">${m.size_of_image ? formatBytes(m.size_of_image) : "—"}</td>
                    <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(m.offset)}" style="cursor:pointer;white-space:nowrap;text-decoration:underline dotted;" title="Jump to Hex">${escapeHtml(m.offset)}</td>
                    <td style="white-space:nowrap;"><button type="button" class="btn-xs mf-extract-btn" data-idx="${m.index}">Extract &amp; Load</button></td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>
      </div>`);
  }
  const drvList = mf.driver_entries?.length
    ? mf.driver_entries
    : (mf.drivers || []).map((dn) => ({ name: dn, path: dn, offset: "", kind: "Kernel Driver" }));
  if (drvList.length) {
    panes.modules.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head">modules / drivers — Kernel Drivers (${drvList.length} · click any driver to inspect)</div>
        <div class="kbn-table-scroll">
          <table class="kbn-table">
            <thead><tr><th style="width:180px;">Driver Name</th><th style="width:120px;">Type</th><th>Path</th><th style="width:110px;">Offset</th></tr></thead>
            <tbody>
              ${drvList.map((d) => `
                <tr class="kbn-row sev-info mf-mod-row" data-name="${escapeHtml(d.name)}" data-off="${escapeHtml(d.offset || "")}" data-idx="" data-susp="0" data-search="${escapeHtml(`${d.name} ${d.path || ""}`.toLowerCase())}" title="Click to inspect driver details" style="cursor:pointer;">
                  <td class="mono"><strong>${escapeHtml(d.name)}</strong></td>
                  <td><span class="kbn-cat-badge">${escapeHtml(d.kind || "Kernel Driver")}</span></td>
                  <td class="mono muted kbn-msg" title="${escapeHtml(d.path || d.name)}">${escapeHtml(d.path || d.name)}</td>
                  <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(d.offset || "")}" style="white-space:nowrap;${d.offset ? "cursor:pointer;text-decoration:underline dotted;" : ""}">${escapeHtml(d.offset || "—")}</td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>`);
  }
  if (!panes.modules.length) {
    panes.modules.push(`<div class="activity-block"><div class="pane-head">Modules &amp; Drivers</div><pre>No carved modules or kernel drivers found.</pre></div>`);
  }

  // --- TAB 6: Network & IOCs (ANY.RUN-Style Network Forensics Dashboard) ---
  const conns = net.connections || [];
  const httpReqs = net.http_requests || [];
  const netEndpoints = net.endpoints || [];
  const localIps = net.local_ips || [];
  const pt = net.pool_tags || {};
  const riskBadge = (r) => {
    const k = String(r || "info").toLowerCase();
    const c = k === "high" ? "#f87171" : k === "medium" ? "#fbbf24" : k === "low" ? "#34d399" : "#9ca3af";
    return `<span class="mono" style="color:${c};font-weight:600;">${escapeHtml(k.toUpperCase())}</span>`;
  };

  if (conns.length || httpReqs.length || netEndpoints.length || net.urls?.length || net.onions?.length || net.ips?.length) {
    panes.network.push(`
      <div class="activity-block">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <span>Network Intelligence &amp; Connections (click any row to inspect)</span>
          <div style="display:flex;gap:6px;align-items:center;">
            <select id="mf-net-risk-filter" style="height:22px;font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:2px;">
              <option value="all">All Risk Levels</option>
              <option value="high">High Risk Only</option>
              <option value="medium">Medium &amp; High</option>
            </select>
            <input type="text" id="mf-net-filter" placeholder="Filter IP, host, process, port..." style="width:200px;height:22px;font-size:11px;padding:1px 6px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:2px;font-family:var(--mono);" />
          </div>
        </div>
        <div class="entropy-stats-row">
          <div class="entropy-stat"><span class="k">Host / Victim IPs</span><span class="v mono">${escapeHtml(localIps.join(", ") || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Kernel Sockets</span><span class="v">${conns.length}</span></div>
          <div class="entropy-stat"><span class="k">HTTP Requests</span><span class="v">${httpReqs.length}</span></div>
          <div class="entropy-stat"><span class="k">Tor .onion C2</span><span class="v" style="color:${(net.onions?.length || 0) ? "#f87171" : "inherit"};">${net.onions?.length || 0}</span></div>
          <div class="entropy-stat"><span class="k">Endpoints / IOCs</span><span class="v">${netEndpoints.length}</span></div>
          <div class="entropy-stat"><span class="k">Pool Tags</span><span class="v mono">TCPA=${pt.TCPA || 0} TCPT=${pt.TCPT || 0} TcpE=${pt.TcpE || 0}</span></div>
        </div>
      </div>`);

    if (conns.length) {
      panes.network.push(`
        <div class="activity-block">
          <div class="pane-head">Connections &amp; Listening Sockets — Who, Whom, Port, Time &amp; Why (${conns.length})</div>
          <table class="data-table">
            <thead><tr><th>Risk</th><th>Process [PID]</th><th>Local Endpoint</th><th>Remote Endpoint</th><th>Proto / State</th><th>Service &amp; Purpose (Why)</th><th>Time (UTC)</th><th>Offset</th></tr></thead>
            <tbody>
              ${conns.map((c) => {
                const loc = `${c.local_ip}:${c.local_port}`;
                const rem = c.remote_port ? `${c.remote_ip}:${c.remote_port}` : c.remote_ip || "*";
                const searchBlob = `${c.process} ${c.pid} ${loc} ${rem} ${c.proto} ${c.state} ${c.service} ${c.purpose}`.toLowerCase();
                return `
                  <tr class="mf-net-row" data-ind="${escapeHtml(loc)}" data-off="${escapeHtml(c.offset)}" data-risk="${escapeHtml(c.risk || "info")}" data-search="${escapeHtml(searchBlob)}" style="cursor:pointer;" title="Click to inspect connection &amp; memory context">
                    <td>${riskBadge(c.risk)}</td>
                    <td class="mono mf-net-link">${escapeHtml(c.process || "—")} <span class="muted">[${c.pid ?? "—"}]</span></td>
                    <td class="mono">${escapeHtml(loc)}</td>
                    <td class="mono muted">${escapeHtml(rem)}</td>
                    <td class="mono">${escapeHtml(c.proto)} <span class="muted">${escapeHtml(c.state)}</span></td>
                    <td><strong>${escapeHtml(c.service || "")}</strong> — <span class="muted">${escapeHtml(c.purpose || "")}</span></td>
                    <td class="muted">${escapeHtml(c.create_time || "—")}</td>
                    <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(c.offset)}" style="cursor:pointer;text-decoration:underline dotted;">${escapeHtml(c.offset)}</td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>`);
    }

    if (httpReqs.length) {
      panes.network.push(`
        <div class="activity-block">
          <div class="pane-head">HTTP Requests — Recovered In-Memory Web Traffic (${httpReqs.length})</div>
          <table class="data-table">
            <thead><tr><th>Method</th><th>Host</th><th>Path</th><th>User-Agent</th><th>Offset</th></tr></thead>
            <tbody>
              ${httpReqs.map((h) => {
                const searchBlob = `${h.method} ${h.host} ${h.path} ${h.user_agent}`.toLowerCase();
                return `
                  <tr class="mf-net-row" data-ind="${escapeHtml(h.host)}" data-off="${escapeHtml(h.offset)}" data-risk="medium" data-search="${escapeHtml(searchBlob)}" style="cursor:pointer;" title="Click to inspect full HTTP headers">
                    <td class="mono"><strong>${escapeHtml(h.method)}</strong></td>
                    <td class="mono mf-net-link">${escapeHtml(h.host)}</td>
                    <td class="mono" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(h.path)}</td>
                    <td class="muted" style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(h.user_agent || "—")}</td>
                    <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(h.offset)}" style="cursor:pointer;text-decoration:underline dotted;">${escapeHtml(h.offset)}</td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>`);
    }

    if (netEndpoints.length) {
      const iocTypeNorm = (t) => {
        const s = String(t || "").toLowerCase();
        if (s.includes("onion") || s.includes("tor")) return "onion";
        if (s.includes("url") || s.includes("http")) return "url";
        if (s.includes("domain") || s.includes("host")) return "domain";
        if (s.includes("ip")) return "ip";
        return "other";
      };
      const iocCounts = { all: netEndpoints.length, onion: 0, url: 0, domain: 0, ip: 0, other: 0 };
      netEndpoints.forEach((e) => { iocCounts[iocTypeNorm(e.type)]++; });
      const iocTypeTabs = [
        { id: "all", label: "All", cnt: iocCounts.all },
        { id: "onion", label: ".onion", cnt: iocCounts.onion },
        { id: "url", label: "URLs", cnt: iocCounts.url },
        { id: "domain", label: "Domains", cnt: iocCounts.domain },
        { id: "ip", label: "IPs", cnt: iocCounts.ip },
        { id: "other", label: "Other", cnt: iocCounts.other },
      ].filter((x) => x.id === "all" || x.cnt > 0);

      panes.network.push(`
        <div class="activity-block kbn-table-card mf-ioc-card">
          <div class="pane-head kbn-table-head mf-ioc-head">
            <div class="mf-ioc-title-wrap">
              <span>Classified IOCs, Tor .onion, Domains, URLs &amp; IPs</span>
              <span class="kbn-cat-badge" id="mf-ioc-shown-cnt">${netEndpoints.length} / ${netEndpoints.length}</span>
            </div>
            <div class="mf-ioc-pills" role="tablist">
              ${iocTypeTabs.map((tb) => `
                <button type="button" class="btn-xs mf-ioc-type-btn ${tb.id === "all" ? "active" : ""}" data-ioctype="${tb.id}">
                  ${escapeHtml(tb.label)} <span class="muted">${tb.cnt}</span>
                </button>`).join("")}
            </div>
          </div>
          <div class="kbn-table-scroll" style="max-height:540px;">
            <table class="kbn-table mf-ioc-table">
              <thead>
                <tr>
                  <th style="width:118px;">Risk / Type</th>
                  <th>Indicator &amp; Scope</th>
                  <th style="width:38%;">Purpose &amp; RAM Context</th>
                  <th style="width:104px;text-align:right;">Offset</th>
                </tr>
              </thead>
              <tbody>
                ${netEndpoints.map((e) => {
                  const rLow = String(e.risk || "info").toLowerCase();
                  const sevCls = rLow === "high" ? "sev-high" : rLow === "medium" ? "sev-med" : "sev-info";
                  const tNorm = iocTypeNorm(e.type);
                  const searchBlob = `${e.indicator} ${e.type} ${e.scope} ${e.purpose} ${e.context}`.toLowerCase();
                  return `
                    <tr class="kbn-row ${sevCls} mf-net-row mf-ioc-row" data-ind="${escapeHtml(e.indicator)}" data-off="${escapeHtml(e.offset)}" data-risk="${escapeHtml(rLow)}" data-ioctype="${tNorm}" data-search="${escapeHtml(searchBlob)}" style="cursor:pointer;" title="Click to inspect RAM context &amp; related artifacts">
                      <td class="mf-ioc-cell-risk">
                        <span class="fa-badge ${sevCls}">${escapeHtml(rLow.toUpperCase())}</span>
                        <span class="mf-ioc-type-tag">${escapeHtml(e.type || "IOC")}</span>
                      </td>
                      <td class="mf-ioc-cell-ind">
                        <div class="mf-ioc-ind-row">
                          <span class="mono mf-net-link mf-ioc-ind-val" title="${escapeHtml(e.indicator)}">${escapeHtml(e.indicator)}</span>
                          <button type="button" class="btn-xs mf-ioc-copy-btn" data-copy="${escapeHtml(e.indicator)}" title="Copy indicator">Copy</button>
                        </div>
                        <div class="mf-ioc-scope-row">
                          <span class="kbn-src-badge">${escapeHtml(e.scope || "Unknown")}</span>
                        </div>
                      </td>
                      <td class="mf-ioc-cell-ctx">
                        <div class="mf-ioc-purpose">${escapeHtml(e.purpose || "—")}</div>
                        ${e.context ? `<div class="mono mf-ioc-context" title="${escapeHtml(e.context)}">${escapeHtml(e.context)}</div>` : ""}
                      </td>
                      <td class="mf-ioc-cell-off">
                        <span class="asm-addr mf-hex-jump" data-off="${escapeHtml(e.offset)}" style="cursor:pointer;text-decoration:underline dotted;" title="Jump to offset in Hex view">${escapeHtml(e.offset || "—")}</span>
                      </td>
                    </tr>`;
                }).join("")}
              </tbody>
            </table>
          </div>
        </div>`);
    }
  }
  const artList = mf.artifact_entries?.length
    ? mf.artifact_entries
    : [
        ...(mf.wallets || []).map((w) => ({ value: w, kind: "Bitcoin Wallet", risk: "high", source_file: "RAM", how_found: "Wallet scan", timestamp_utc: "", context: "", offset: "" })),
        ...(mf.emails || []).map((em) => ({ value: em, kind: "Email Address", risk: "medium", source_file: "RAM", how_found: "String scan", timestamp_utc: "", context: "", offset: "" })),
      ];
  if (artList.length) {
    panes.network.push(`
      <div class="activity-block">
        <div class="pane-head">Artifacts — Emails &amp; Crypto Wallets (${artList.length} · click any row to inspect source &amp; RAM context)</div>
        <table class="data-table">
          <thead><tr><th>Risk</th><th>Type</th><th>Email / Wallet</th><th>Source File / Module / Hive</th><th>How Found</th><th>Timestamp (UTC)</th><th>Offset</th></tr></thead>
          <tbody>
            ${artList.map((a) => {
              const sb = `${a.value} ${a.kind} ${a.source_file} ${a.how_found} ${a.context}`.toLowerCase();
              return `
                <tr class="mf-art-row" data-kind="email_wallet" data-val="${escapeHtml(a.value)}" data-off="${escapeHtml(a.offset || "")}" data-risk="${escapeHtml(a.risk || "medium")}" data-search="${escapeHtml(sb)}" style="cursor:pointer;" title="Click to inspect full source, RAM strings &amp; hex">
                  <td>${riskBadge(a.risk || "medium")}</td>
                  <td class="muted">${escapeHtml(a.kind)}</td>
                  <td class="mono mf-net-link">${escapeHtml(a.value)}</td>
                  <td class="mono">${escapeHtml(a.source_file || "—")}</td>
                  <td class="muted">${escapeHtml(a.how_found || "RAM scan")}</td>
                  <td class="muted">${escapeHtml(a.timestamp_utc || "—")}</td>
                  <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(a.offset || "")}" style="${a.offset ? "cursor:pointer;text-decoration:underline dotted;" : ""}">${escapeHtml(a.offset || "—")}</td>
                </tr>`;
            }).join("")}
          </tbody>
        </table>
      </div>`);
  }
  if (!panes.network.length) {
    panes.network.push(`<div class="activity-block"><div class="pane-head">Network &amp; IOCs</div><pre>No network artifacts recovered.</pre></div>`);
  }

  // --- TAB 7: Cmdlines & Registry (ANY.RUN-Style Execution & Persistence Dashboard) ---
  const cmds = mf.cmdlines || [];
  const hives = mf.hives || [];
  const persList = mf.persistence_entries?.length
    ? mf.persistence_entries
    : (mf.persistence || []).map((k) => ({ key: k, category: "Registry Persistence", mitre: "T1547", purpose: "Registry persistence key", risk: "medium", offset: "" }));
  const highCmds = cmds.filter((c) => c.risk === "high").length;
  const highPers = persList.filter((p) => p.risk === "high").length;

  if (cmds.length || hives.length || persList.length) {
    panes.registry.push(`
      <div class="activity-block">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <span>Execution, Persistence &amp; Registry Forensics (click any row to inspect)</span>
          <div style="display:flex;gap:6px;align-items:center;">
            <select id="mf-reg-risk-filter" style="height:22px;font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:2px;">
              <option value="all">All Risk Levels</option>
              <option value="high">High Risk Only</option>
              <option value="medium">Medium &amp; High</option>
            </select>
            <input type="text" id="mf-reg-filter" placeholder="Filter command, MITRE, hive, key..." style="width:210px;height:22px;font-size:11px;padding:1px 6px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:2px;font-family:var(--mono);" />
          </div>
        </div>
        <div class="entropy-stats-row">
          <div class="entropy-stat"><span class="k">Command Lines</span><span class="v">${cmds.length}</span></div>
          <div class="entropy-stat"><span class="k">High-Risk Cmds</span><span class="v" style="color:${highCmds ? "#f87171" : "inherit"};">${highCmds}</span></div>
          <div class="entropy-stat"><span class="k">Persistence Keys</span><span class="v">${persList.length} (${highPers} high)</span></div>
          <div class="entropy-stat"><span class="k">Registry Hives (regf)</span><span class="v">${hives.length}</span></div>
        </div>
      </div>`);

    if (cmds.length) {
      panes.registry.push(`
        <div class="activity-block">
          <div class="pane-head">cmdline — Recovered Command Lines (${cmds.length})</div>
          <table class="data-table">
            <thead><tr><th>Risk</th><th>Binary</th><th>Command Line</th><th>MITRE / Category &amp; Why</th><th>Offset</th></tr></thead>
            <tbody>
              ${cmds.map((c) => {
                const sb = `${c.binary || ""} ${c.command} ${c.category || ""} ${c.mitre || ""} ${c.purpose || ""}`.toLowerCase();
                return `
                  <tr class="mf-art-row" data-kind="cmdline" data-val="${escapeHtml(c.command)}" data-off="${escapeHtml(c.offset)}" data-risk="${escapeHtml(c.risk || "medium")}" data-search="${escapeHtml(sb)}" style="cursor:pointer;" title="Click to inspect command context &amp; RAM hex">
                    <td>${riskBadge(c.risk || "medium")}</td>
                    <td class="mono">${escapeHtml(c.binary || "cmd")}</td>
                    <td class="mono mf-net-link" style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(c.command)}">${escapeHtml(c.command)}</td>
                    <td><strong>${escapeHtml(c.mitre || "T1059")}</strong> · ${escapeHtml(c.category || "Execution")} — <span class="muted">${escapeHtml(c.purpose || "")}</span></td>
                    <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(c.offset)}" style="cursor:pointer;text-decoration:underline dotted;">${escapeHtml(c.offset)}</td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>`);
    }

    if (persList.length) {
      panes.registry.push(`
        <div class="activity-block">
          <div class="pane-head">Registry Persistence &amp; Services (${persList.length})</div>
          <table class="data-table">
            <thead><tr><th>Risk</th><th>Category / MITRE</th><th>Registry Key / Path</th><th>Purpose (Why)</th><th>Offset</th></tr></thead>
            <tbody>
              ${persList.map((p) => {
                const sb = `${p.key} ${p.category} ${p.mitre} ${p.purpose}`.toLowerCase();
                return `
                  <tr class="mf-art-row" data-kind="persistence" data-val="${escapeHtml(p.key)}" data-off="${escapeHtml(p.offset || "")}" data-risk="${escapeHtml(p.risk || "medium")}" data-search="${escapeHtml(sb)}" style="cursor:pointer;" title="Click to inspect registry key context">
                    <td>${riskBadge(p.risk || "medium")}</td>
                    <td><strong>${escapeHtml(p.mitre || "T1547")}</strong> · <span class="muted">${escapeHtml(p.category || "Registry")}</span></td>
                    <td class="mono mf-net-link" style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(p.key)}">${escapeHtml(p.key)}</td>
                    <td class="muted">${escapeHtml(p.purpose || "")}</td>
                    <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(p.offset || "")}" style="${p.offset ? "cursor:pointer;text-decoration:underline dotted;" : ""}">${escapeHtml(p.offset || "—")}</td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>`);
    }

    if (hives.length) {
      panes.registry.push(`
        <div class="activity-block kbn-table-card">
          <div class="pane-head kbn-table-head">
            <span>hivescan — In-Memory Registry Hives (${hives.length} · parsed regf headers · click any row to inspect)</span>
          </div>
          <div class="kbn-table-scroll">
            <table class="kbn-table">
              <thead><tr><th style="width:155px;">Hive Type</th><th>Hive Path / Name</th><th style="width:120px;">Owner</th><th style="width:88px;">Size</th><th style="width:175px;">Last Write (UTC)</th><th style="width:110px;">Offset</th></tr></thead>
              <tbody>
                ${hives.map((h) => {
                  const sb = `${h.name} ${h.hive_type || ""} ${h.owner || ""} ${h.last_write_utc || ""}`.toLowerCase();
                  return `
                    <tr class="kbn-row sev-info mf-art-row" data-kind="hive" data-val="${escapeHtml(h.name)}" data-off="${escapeHtml(h.offset)}" data-risk="info" data-search="${escapeHtml(sb)}" style="cursor:pointer;" title="Click to inspect regf hive header &amp; subkey strings">
                      <td><span class="kbn-src-badge">${escapeHtml(h.hive_type || "Registry Hive")}</span></td>
                      <td class="mono kbn-msg" title="${escapeHtml(h.name)}">${escapeHtml(h.name)}</td>
                      <td><span class="kbn-cat-badge">${escapeHtml(h.owner || "—")}</span></td>
                      <td class="mono muted" style="white-space:nowrap;">${h.size ? formatBytes(h.size) : "—"}</td>
                      <td class="mono kbn-ts">${escapeHtml(h.last_write_utc || "—")}</td>
                      <td class="asm-addr mf-hex-jump" data-off="${escapeHtml(h.offset)}" style="cursor:pointer;white-space:nowrap;text-decoration:underline dotted;">${escapeHtml(h.offset)}</td>
                    </tr>`;
                }).join("")}
              </tbody>
            </table>
          </div>
        </div>`);
    }
  } else {
    panes.registry.push(`<div class="activity-block"><div class="pane-head">Cmdlines &amp; Registry</div><pre>No command lines or registry hives recovered.</pre></div>`);
  }

  const netCount = (net.onions?.length || 0) + (net.urls?.length || 0) + (net.ips?.length || 0);
  const regCount = (mf.cmdlines?.length || 0) + (mf.hives?.length || 0);
  const modCount = (mf.modules?.length || 0) + (mf.drivers?.length || 0);
  const tabDefs = [
    { id: "overview", label: "Overview", cnt: mf.alerts?.length || 0 },
    { id: "processes", label: "Processes", cnt: mf.processes?.length || 0 },
    { id: "files", label: "Files", cnt: s.file_count || 0 },
    { id: "heuristics", label: "Heuristics", cnt: `${hScore}` },
    { id: "modules", label: "Modules & Drivers", cnt: modCount },
    { id: "network", label: "Network & IOCs", cnt: netCount },
    { id: "registry", label: "Cmdlines & Registry", cnt: regCount },
  ];

  host.innerHTML = `
    <div class="mf-subtabs" role="tablist">
      ${tabDefs.map((tb) => `
        <button type="button" class="mf-subtab-btn${tb.id === activeTab ? " active" : ""}" data-mftab="${tb.id}" role="tab">
          ${escapeHtml(tb.label)}<span class="mf-subtab-cnt">${escapeHtml(String(tb.cnt))}</span>
        </button>`).join("")}
    </div>
    <div style="padding:8px;">
      ${tabDefs.map((tb) => `<div class="mf-subtab-pane${tb.id === activeTab ? "" : " hidden"}" data-mftab-pane="${tb.id}">${panes[tb.id].join("")}</div>`).join("")}
    </div>`;

  // Sub-tab switching (syncs with left sidebar tree)
  $$("#insp-memforensics-body .mf-subtab-btn").forEach((btn) =>
    btn.addEventListener("click", () => switchMemForensicsTab(btn.dataset.mftab))
  );
  $$("#insp-memforensics-body .mf-env-copy").forEach((el) =>
    el.addEventListener("click", () => {
      const kv = el.dataset.kv || "";
      if (navigator.clipboard && kv) navigator.clipboard.writeText(kv).catch(() => {});
      showToast(`Copied: ${kv}`);
    })
  );

  // Initialize Linux-Style Dual-Pane File Manager for filescan
  if (allFilePaths.length && $("#mf-lfm-shell")) {
    initLinuxFileManager(allFilePaths);
  }

  // Single-click any process row or Inspect button in pstree / psscan to open the Process Inspector Modal
  $$(".mf-proc-row").forEach((row) =>
    row.addEventListener("click", (e) => {
      if (e.target.closest(".mf-hex-jump, button, a")) return;
      if (!state.selectedSample) return;
      openMemProcessModal(row.dataset.name, row.dataset.off);
    })
  );
  $$(".mf-proc-inspect-btn").forEach((btn) =>
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      if (state.selectedSample) openMemProcessModal(btn.dataset.name, btn.dataset.off);
    })
  );
  $("#mf-proc-filter")?.addEventListener("input", (ev) => {
    const q = (ev.target.value || "").trim().toLowerCase();
    let vis = 0;
    $$(".mf-proc-row").forEach((r) => {
      const show = !q || (r.dataset.search || "").includes(q);
      r.classList.toggle("hidden", !show);
      if (show) vis++;
    });
    const hb = $("#mf-proc-hits");
    if (hb) hb.textContent = `${vis} rows`;
  });

  // Live search & Suspicious filter for malfind / Modules & Drivers
  let activeModKind = "all";
  const applyModFilter = () => {
    const q = ($("#mf-mod-filter")?.value || "").trim().toLowerCase();
    let vis = 0;
    $$(".mf-mod-row").forEach((r) => {
      const okK = activeModKind === "all" || r.dataset.susp === "1";
      const okQ = !q || (r.dataset.search || "").includes(q);
      const show = okK && okQ;
      r.classList.toggle("hidden", !show);
      if (show) vis++;
    });
    const hb = $("#mf-mod-hits");
    if (hb) hb.textContent = `${vis} modules`;
  };
  $("#mf-mod-filter")?.addEventListener("input", applyModFilter);
  $$(".mf-mod-kind-btn").forEach((b) =>
    b.addEventListener("click", () => {
      activeModKind = b.dataset.mkind || "all";
      $$(".mf-mod-kind-btn").forEach((x) => x.classList.toggle("active", x === b));
      applyModFilter();
    })
  );

  // Single-click any module / driver row in malfind / drivers to open the Module Inspector Modal
  $$(".mf-mod-row").forEach((row) =>
    row.addEventListener("click", (e) => {
      if (e.target.closest(".mf-hex-jump, .mf-extract-btn, button, a")) return;
      if (!state.selectedSample) return;
      openMemModuleModal(row.dataset.name, row.dataset.off, row.dataset.idx);
    })
  );

  // Single-click any network connection / HTTP / IOC row to open ANY.RUN-style Network Inspector Modal
  $$(".mf-net-row").forEach((row) =>
    row.addEventListener("click", (e) => {
      if (e.target.closest(".mf-hex-jump, button, a")) return;
      if (!state.selectedSample) return;
      openMemNetworkModal(row.dataset.ind, row.dataset.off);
    })
  );

  // Live text, risk & IOC type filter for Network & IOCs tab
  let activeIocType = "all";
  const applyNetFilter = () => {
    const q = ($("#mf-net-filter")?.value || "").trim().toLowerCase();
    const rk = $("#mf-net-risk-filter")?.value || "all";
    let iocTotal = 0;
    let iocVis = 0;
    $$(".mf-net-row").forEach((row) => {
      const rRisk = (row.dataset.risk || "info").toLowerCase();
      const riskOk = rk === "all" || (rk === "high" && rRisk === "high") || (rk === "medium" && (rRisk === "high" || rRisk === "medium"));
      const textOk = !q || (row.dataset.search || "").includes(q);
      const isIoc = row.classList.contains("mf-ioc-row");
      const typeOk = !isIoc || activeIocType === "all" || row.dataset.ioctype === activeIocType;
      const show = riskOk && textOk && typeOk;
      row.classList.toggle("hidden", !show);
      if (isIoc) {
        iocTotal++;
        if (show) iocVis++;
      }
    });
    const cntEl = $("#mf-ioc-shown-cnt");
    if (cntEl) cntEl.textContent = `${iocVis} / ${iocTotal}`;
  };
  $("#mf-net-filter")?.addEventListener("input", applyNetFilter);
  $("#mf-net-risk-filter")?.addEventListener("change", applyNetFilter);
  $$(".mf-ioc-type-btn").forEach((btn) =>
    btn.addEventListener("click", () => {
      activeIocType = btn.dataset.ioctype || "all";
      $$(".mf-ioc-type-btn").forEach((b) => b.classList.toggle("active", b === btn));
      applyNetFilter();
    })
  );
  $$(".mf-ioc-copy-btn").forEach((btn) =>
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const val = btn.dataset.copy || "";
      if (!val) return;
      navigator.clipboard?.writeText(val).catch(() => {});
      const prev = btn.textContent;
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = prev; }, 1100);
    })
  );

  // Single-click any cmdline / registry hive / persistence row to open Artifact Inspector Modal
  $$(".mf-art-row").forEach((row) =>
    row.addEventListener("click", (e) => {
      if (e.target.closest(".mf-hex-jump, button, a")) return;
      if (!state.selectedSample) return;
      openMemArtifactModal(row.dataset.kind, row.dataset.val, row.dataset.off);
    })
  );

  // Live text & risk filter for Cmdlines & Registry tab
  const applyRegFilter = () => {
    const q = ($("#mf-reg-filter")?.value || "").trim().toLowerCase();
    const rk = $("#mf-reg-risk-filter")?.value || "all";
    $$(".mf-art-row").forEach((row) => {
      const rRisk = (row.dataset.risk || "info").toLowerCase();
      const riskOk = rk === "all" || (rk === "high" && rRisk === "high") || (rk === "medium" && (rRisk === "high" || rRisk === "medium"));
      const textOk = !q || (row.dataset.search || "").includes(q);
      row.classList.toggle("hidden", !(riskOk && textOk));
    });
  };
  $("#mf-reg-filter")?.addEventListener("input", applyRegFilter);
  $("#mf-reg-risk-filter")?.addEventListener("change", applyRegFilter);

  $$(".mf-hex-jump").forEach((el) =>
    el.addEventListener("click", (e) => {
      e.stopPropagation();
      const off = parseInt(el.dataset.off || "0", 16);
      const hexTab = $$("#inspector-tree [data-subtab='hex']")[0];
      hexTab?.click();
      if (typeof loadHexSlice === "function") {
        loadHexSlice(state.selectedSample, Math.max(0, off - (off % 16)));
      }
      showToast(`Jumped to ${el.dataset.off} in Hex view`);
    })
  );
  $$(".mf-extract-btn").forEach((btn) =>
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      if (!state.selectedSample) return;
      try {
        const res = await api(`/api/inspect/${encodeURIComponent(state.selectedSample)}/extract`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ kind: "mem_module", index: Number(btn.dataset.idx) }),
        });
        showToast(res.message || `Extracted ${res.filename}`);
        await loadSamples();
        if (res.filename) selectSample(res.filename);
      } catch (err) {
        showToast(`Extract failed: ${err.message}`);
      }
    })
  );
}

function initLinuxFileManager(paths) {
  // Build nested virtual FS tree from Windows or POSIX recovered paths
  const root = { name: "/", path: "/", dirs: new Map(), files: [] };
  const normSegments = (raw) => {
    const clean = String(raw || "").trim().replace(/\\/g, "/").replace(/^\/+/, "");
    return clean.split("/").filter(Boolean);
  };
  const allFileObjs = [];
  for (const raw of paths) {
    const segs = normSegments(raw);
    if (!segs.length) continue;
    let cur = root;
    for (let i = 0; i < segs.length - 1; i++) {
      const s = segs[i];
      if (!cur.dirs.has(s)) {
        const p = cur.path === "/" ? `/${s}` : `${cur.path}/${s}`;
        cur.dirs.set(s, { name: s, path: p, dirs: new Map(), files: [] });
      }
      cur = cur.dirs.get(s);
    }
    const fname = segs[segs.length - 1];
    const ext = fname.includes(".") ? fname.split(".").pop().toLowerCase() : "";
    const isExec = ["exe", "dll", "sys", "ocx", "bat", "ps1", "vbs", "sh", "py", "dylib", "so", "kext", "app"].includes(ext);
    const fobj = { name: fname, ext: ext.toUpperCase() || "FILE", isExec, raw, dirPath: cur.path };
    if (!cur.files.some((f) => f.name === fname)) cur.files.push(fobj);
    allFileObjs.push(fobj);
  }

  const countSubtree = (node) => {
    let total = node.files.length;
    for (const d of node.dirs.values()) total += countSubtree(d);
    return total;
  };

  const getNodeByPath = (p) => {
    if (!p || p === "/") return root;
    const segs = p.replace(/^\/+/, "").split("/").filter(Boolean);
    let cur = root;
    for (const s of segs) {
      if (!cur.dirs.has(s)) return root;
      cur = cur.dirs.get(s);
    }
    return cur;
  };

  // Start at root (or first single-child root like C: if there is only one top drive)
  let currentPath = "/";
  let showAllMode = false;
  let filterQuery = "";

  const treeEl = $("#lfm-tree");
  const mainEl = $("#lfm-main");
  const crumbsEl = $("#lfm-breadcrumbs");
  const statusEl = $("#lfm-status");
  const filterInput = $("#mf-file-filter");
  const allBtn = $("#lfm-all-btn");

  const renderTree = () => {
    if (!treeEl) return;
    const rows = [];
    const walk = (node, depth) => {
      const cnt = countSubtree(node);
      const active = !showAllMode && currentPath === node.path;
      const pad = depth * 12;
      const caret = node.dirs.size ? "▾" : "·";
      rows.push(`
        <div class="lfm-tree-item${active ? " active" : ""}" data-path="${escapeHtml(node.path)}" style="padding-left:${6 + pad}px;" title="${escapeHtml(node.path)}">
          <span class="muted">${caret}</span>
          <span style="color:#93c5fd;">${escapeHtml(node.name === "/" ? "/" : `${node.name}/`)}</span>
          <span class="lfm-tree-cnt">${cnt}</span>
        </div>`);
      const sortedDirs = Array.from(node.dirs.values()).sort((a, b) => a.name.localeCompare(b.name));
      for (const child of sortedDirs) walk(child, depth + 1);
    };
    walk(root, 0);
    treeEl.innerHTML = rows.join("");
    treeEl.querySelectorAll(".lfm-tree-item").forEach((el) =>
      el.addEventListener("click", () => {
        showAllMode = false;
        currentPath = el.dataset.path || "/";
        render();
      })
    );
  };

  const renderBreadcrumbs = () => {
    if (!crumbsEl) return;
    if (showAllMode) {
      crumbsEl.innerHTML = `<button type="button" class="lfm-crumb" data-path="/">/</button><span class="lfm-crumb-sep">&gt;</span><span class="muted">all recovered files (${allFileObjs.length})</span>`;
    } else {
      const segs = currentPath.replace(/^\/+/, "").split("/").filter(Boolean);
      const parts = [`<button type="button" class="lfm-crumb" data-path="/">/</button>`];
      let acc = "";
      for (const s of segs) {
        acc += `/${s}`;
        parts.push(`<span class="lfm-crumb-sep">&gt;</span><button type="button" class="lfm-crumb" data-path="${escapeHtml(acc)}">${escapeHtml(s)}</button>`);
      }
      crumbsEl.innerHTML = parts.join("");
    }
    crumbsEl.querySelectorAll(".lfm-crumb").forEach((b) =>
      b.addEventListener("click", () => {
        showAllMode = false;
        currentPath = b.dataset.path || "/";
        render();
      })
    );
  };

  const renderMain = () => {
    if (!mainEl) return;
    const q = filterQuery.trim().toLowerCase();
    const rows = [];
    let dirCnt = 0;
    let fileCnt = 0;

    if (showAllMode || q) {
      const hits = allFileObjs.filter((f) => !q || f.raw.toLowerCase().includes(q) || f.name.toLowerCase().includes(q));
      fileCnt = hits.length;
      for (const f of hits) {
        const mode = f.isExec ? "-rwxr-xr-x" : "-rw-r--r--";
        rows.push(`
          <tr class="lfm-row lfm-file-row" data-raw="${escapeHtml(f.raw)}" title="Double-click to copy path">
            <td class="lfm-mode">${mode}</td>
            <td class="muted">${escapeHtml(f.ext)}</td>
            <td class="${f.isExec ? "lfm-exec-name" : ""}">${escapeHtml(f.name)}</td>
            <td class="muted">${escapeHtml(f.raw)}</td>
          </tr>`);
      }
    } else {
      const node = getNodeByPath(currentPath);
      if (currentPath !== "/") {
        const parentPath = currentPath.split("/").slice(0, -1).join("/") || "/";
        rows.push(`
          <tr class="lfm-row lfm-dir-row" data-path="${escapeHtml(parentPath)}">
            <td class="lfm-mode">drwxr-xr-x</td>
            <td class="muted">DIR</td>
            <td class="lfm-dir-name">..</td>
            <td class="muted">${escapeHtml(parentPath)}</td>
          </tr>`);
      }
      const sortedDirs = Array.from(node.dirs.values()).sort((a, b) => a.name.localeCompare(b.name));
      dirCnt = sortedDirs.length;
      for (const d of sortedDirs) {
        const subCnt = countSubtree(d);
        rows.push(`
          <tr class="lfm-row lfm-dir-row" data-path="${escapeHtml(d.path)}">
            <td class="lfm-mode">drwxr-xr-x</td>
            <td class="muted">DIR</td>
            <td class="lfm-dir-name">${escapeHtml(d.name)}/</td>
            <td class="muted">${subCnt} item(s)</td>
          </tr>`);
      }
      const sortedFiles = [...node.files].sort((a, b) => a.name.localeCompare(b.name));
      fileCnt = sortedFiles.length;
      for (const f of sortedFiles) {
        const mode = f.isExec ? "-rwxr-xr-x" : "-rw-r--r--";
        rows.push(`
          <tr class="lfm-row lfm-file-row" data-raw="${escapeHtml(f.raw)}" title="Double-click to copy path">
            <td class="lfm-mode">${mode}</td>
            <td class="muted">${escapeHtml(f.ext)}</td>
            <td class="${f.isExec ? "lfm-exec-name" : ""}">${escapeHtml(f.name)}</td>
            <td class="muted">${escapeHtml(f.raw)}</td>
          </tr>`);
      }
    }

    mainEl.innerHTML = `
      <table class="lfm-table">
        <thead><tr><th>Mode</th><th>Type</th><th>Name</th><th>Path / Info</th></tr></thead>
        <tbody>${rows.join("") || `<tr><td colspan="4" class="muted" style="padding:12px;">(empty directory)</td></tr>`}</tbody>
      </table>`;

    mainEl.querySelectorAll(".lfm-dir-row").forEach((r) =>
      r.addEventListener("click", () => {
        showAllMode = false;
        currentPath = r.dataset.path || "/";
        render();
      })
    );
    mainEl.querySelectorAll(".lfm-file-row").forEach((r) => {
      r.style.cursor = "pointer";
      r.title = "Click to read (text) or download (binary) · Double-click to copy path";
      r.addEventListener("click", () => {
        const rawPath = r.dataset.raw || "";
        if (!rawPath || !state.selectedSample) return;
        const base = rawPath.replace(/\\/g, "/").split("/").pop() || "artifact.bin";
        const q = `path=${encodeURIComponent(rawPath)}`;
        openForensicFileOrDownload(
          `/api/memforensics/${encodeURIComponent(state.selectedSample)}/file?${q}`,
          `/api/memforensics/${encodeURIComponent(state.selectedSample)}/file?${q}&download=1`,
          base,
          rawPath
        );
      });
      r.addEventListener("dblclick", (ev) => {
        ev.stopPropagation();
        const rawPath = r.dataset.raw || "";
        if (navigator.clipboard && rawPath) {
          navigator.clipboard.writeText(rawPath).catch(() => {});
        }
        showToast(`Copied path: ${rawPath}`);
      });
    });

    if (statusEl) {
      statusEl.innerHTML = `<span>pwd: ${escapeHtml(showAllMode ? "/* (all)" : currentPath)}</span><span>${dirCnt} dir(s), ${fileCnt} file(s)</span>`;
    }
  };

  const render = () => {
    if (allBtn) allBtn.classList.toggle("active", showAllMode);
    renderTree();
    renderBreadcrumbs();
    renderMain();
  };

  $("#lfm-up-btn")?.addEventListener("click", () => {
    showAllMode = false;
    if (currentPath !== "/") {
      currentPath = currentPath.split("/").slice(0, -1).join("/") || "/";
      render();
    }
  });
  $("#lfm-root-btn")?.addEventListener("click", () => {
    showAllMode = false;
    currentPath = "/";
    render();
  });
  allBtn?.addEventListener("click", () => {
    showAllMode = !showAllMode;
    render();
  });
  filterInput?.addEventListener("input", (e) => {
    filterQuery = e.target.value || "";
    renderMain();
  });

  render();
}

function openForensicFileOrDownload(viewUrl, downloadUrl, filename, fullPath = "") {
  showToast(`Opening ${filename}...`);
  api(viewUrl)
    .then((d) => {
      if (!d.is_text) {
        const a = document.createElement("a");
        a.href = downloadUrl;
        a.download = d.filename || filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        showToast(`Downloading binary: ${d.filename || filename} (${formatBytes(d.size || 0)})`);
        return;
      }
      document.querySelectorAll(".file-viewer-backdrop").forEach((el) => el.remove());
      const backdrop = document.createElement("div");
      backdrop.className = "ui-modal-backdrop file-viewer-backdrop";
      backdrop.innerHTML = `
        <div class="ui-modal" style="width:min(820px,calc(100vw - 32px));max-height:86vh;" role="dialog" aria-modal="true">
          <div class="ui-modal-head" style="height:36px;padding:0 12px;">
            <div style="display:flex;align-items:center;gap:8px;min-width:0;">
              <span class="ui-modal-title mono">${escapeHtml(d.filename || filename)}</span>
              <span class="kbn-cat-badge">${formatBytes(d.size || 0)}</span>
              ${d.source ? `<span class="kbn-src-badge">${escapeHtml(d.source)}</span>` : ""}
            </div>
            <div style="display:flex;gap:6px;">
              <button type="button" class="btn-xs" id="fv-copy-btn">Copy Text</button>
              <a class="btn-xs btn" href="${escapeHtml(downloadUrl)}" download="${escapeHtml(d.filename || filename)}">Download</a>
              <button type="button" class="btn-xs" id="fv-close-btn">Close</button>
            </div>
          </div>
          <div class="ui-modal-body" style="padding:10px;overflow:auto;">
            ${fullPath ? `<div class="mono muted" style="font-size:10.5px;margin-bottom:6px;word-break:break-all;">${escapeHtml(fullPath)} · SHA-256: ${escapeHtml((d.sha256 || "").slice(0, 24))}…</div>` : ""}
            <pre class="upd-notes-pre" style="max-height:64vh;white-space:pre-wrap;">${escapeHtml(d.text || "(empty file)")}</pre>
          </div>
        </div>`;
      document.body.appendChild(backdrop);
      const close = () => backdrop.remove();
      backdrop.querySelector("#fv-close-btn")?.addEventListener("click", close);
      backdrop.addEventListener("click", (e) => { if (e.target === backdrop) close(); });
      backdrop.querySelector("#fv-copy-btn")?.addEventListener("click", () => {
        navigator.clipboard?.writeText(d.text || "").catch(() => {});
        showToast(`Copied text of ${d.filename || filename}`);
      });
    })
    .catch((err) => {
      showToast(err.message || `Cannot open ${filename}`);
    });
}

async function openMemProcessModal(procName, procOffset) {
  if (!state.selectedSample) return;
  document.querySelectorAll(".mf-proc-modal-backdrop").forEach((el) => el.remove());

  const backdrop = document.createElement("div");
  backdrop.className = "ui-modal-backdrop mf-proc-modal-backdrop";
  backdrop.innerHTML = `
    <div class="ui-modal" style="width:min(860px,92vw);max-height:86vh;">
      <div class="win-titlebar" style="cursor:default;">
        <span class="win-title" id="mf-modal-title">Process Inspector — ${escapeHtml(procName || "Process")} @ ${escapeHtml(procOffset || "")}</span>
        <div class="win-controls" style="display:flex;gap:6px;align-items:center;">
          <button type="button" class="btn-xs" id="mf-modal-hex-btn">Jump to Hex</button>
          <button type="button" class="win-btn" id="mf-modal-close-btn" title="Close">x</button>
        </div>
      </div>
      <div id="mf-modal-body" style="padding:12px;overflow-y:auto;flex:1 1 auto;font-size:12px;">
        <div class="muted mono">Loading process artifacts...</div>
      </div>
    </div>`;
  document.body.appendChild(backdrop);

  const closeModal = () => {
    document.removeEventListener("keydown", onEsc);
    backdrop.remove();
  };
  const onEsc = (e) => {
    if (e.key === "Escape") closeModal();
  };
  document.addEventListener("keydown", onEsc);
  backdrop.addEventListener("click", (e) => {
    if (e.target === backdrop) closeModal();
  });
  backdrop.querySelector("#mf-modal-close-btn")?.addEventListener("click", closeModal);

  const formatHexRows = (hexStr, baseHex) => {
    if (!hexStr) return "—";
    const base = parseInt(baseHex || "0", 16) || 0;
    const rows = [];
    for (let i = 0; i < hexStr.length; i += 32) {
      const slice = hexStr.slice(i, i + 32);
      const bytes = [];
      let ascii = "";
      for (let j = 0; j < slice.length; j += 2) {
        const b = parseInt(slice.slice(j, j + 2), 16);
        bytes.push(slice.slice(j, j + 2));
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
      }
      const addr = `0x${(base + i / 2).toString(16).padStart(8, "0")}`;
      rows.push(`${addr}  ${bytes.join(" ").padEnd(47)}  ${ascii}`);
    }
    return rows.join("\n");
  };

  try {
    const d = await api(
      `/api/memforensics/${encodeURIComponent(state.selectedSample)}/process?offset=${encodeURIComponent(procOffset || "")}&name=${encodeURIComponent(procName || "")}`
    );
    const pr = d.process || {};
    const titleEl = backdrop.querySelector("#mf-modal-title");
    if (titleEl) {
      titleEl.textContent = `Process Inspector — ${pr.name || procName} (PID=${pr.pid ?? "—"}, PPID=${pr.ppid ?? "—"} @ ${d.offset || procOffset})`;
    }
    backdrop.querySelector("#mf-modal-hex-btn")?.addEventListener("click", () => {
      const off = parseInt(d.offset || procOffset || "0", 16);
      closeModal();
      $$("#inspector-tree [data-subtab='hex']")[0]?.click();
      if (typeof loadHexSlice === "function") loadHexSlice(state.selectedSample, Math.max(0, off - (off % 16)));
    });

    const parentHtml = d.parent
      ? `<button type="button" class="btn-xs mf-modal-drill" data-name="${escapeHtml(d.parent.name)}" data-off="${escapeHtml(d.parent.offset)}">${escapeHtml(d.parent.name)} (PID ${d.parent.pid ?? "—"})</button>`
      : `<span class="muted">—</span>`;
    const childrenHtml = d.children?.length
      ? d.children
          .map(
            (c) =>
              `<button type="button" class="btn-xs mf-modal-drill" data-name="${escapeHtml(c.name)}" data-off="${escapeHtml(c.offset)}">${escapeHtml(c.name)} (PID ${c.pid ?? "—"})</button>`
          )
          .join(" ")
      : `<span class="muted">None</span>`;

    const body = backdrop.querySelector("#mf-modal-body");
    if (body) {
      const canDump = Boolean(pr.cr3 && pr.peb);
      const malfindHtml = d.malfind?.length ? `
        <div class="activity-block" style="margin-bottom:8px;">
          <div class="pane-head" style="color:#f87171;">Hardware Page-Table malfind — Unbacked Code / Reflective PE (${d.malfind.length} hits)</div>
          <div class="fa-list" style="padding:8px;">
            ${d.malfind.map((m) => `
              <div class="fa-card sev-high">
                <div class="fa-head">
                  <span class="fa-badge sev-high">${escapeHtml(m.perms || "RWX")}</span>
                  <span class="fa-type">${escapeHtml(m.kind)}</span>
                  <span class="mono muted" style="margin-left:auto;">VA ${escapeHtml(m.va)} · PA ${escapeHtml(m.pa)}</span>
                  ${m.can_dump ? `<button type="button" class="btn-xs mf-procdump-btn" data-base="${escapeHtml(m.va)}">Dump PE</button>` : ""}
                </div>
                <div class="fa-detail">${escapeHtml(m.detail)}</div>
                ${m.disasm?.length ? `<pre style="margin:6px 0 0;padding:6px 8px;font-size:11px;">${escapeHtml(m.disasm.join("\n"))}</pre>` : ""}
              </div>`).join("")}
          </div>
        </div>` : "";

      body.innerHTML = `
        <div class="entropy-stats-row" style="margin-bottom:10px;">
          <div class="entropy-stat"><span class="k">Process</span><span class="v mono">${escapeHtml(pr.name || procName)}</span></div>
          <div class="entropy-stat"><span class="k">PID / PPID</span><span class="v mono">${pr.pid ?? "—"} / ${pr.ppid ?? "—"}</span></div>
          <div class="entropy-stat"><span class="k">Create Time</span><span class="v">${escapeHtml(pr.create_time || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Offset</span><span class="v mono">${escapeHtml(d.offset || procOffset || "—")}</span></div>
          <div class="entropy-stat"><span class="k">CR3 / Paging</span><span class="v mono">${escapeHtml(pr.cr3 || "—")} (${escapeHtml(pr.paging_mode || "—")})</span></div>
          <div class="entropy-stat"><span class="k">Path</span><span class="v mono">${escapeHtml(pr.path || "—")}</span></div>
        </div>
        ${canDump ? `
          <div style="margin-bottom:8px;display:flex;gap:8px;align-items:center;">
            <button type="button" class="btn btn-sm btn-primary mf-procdump-btn" data-base="">Live procdump (Reconstruct .EXE via CR3)</button>
            <span class="muted" style="font-size:11px;">Rebuilds disk-aligned PE from virtual memory into uploads/ for static &amp; CFG analysis</span>
          </div>` : ""}
        ${malfindHtml}
        <div class="activity-block" style="margin-bottom:8px;">
          <div class="pane-head">Process Lineage (click to inspect parent/child)</div>
          <div style="padding:8px 10px;display:flex;flex-direction:column;gap:6px;">
            <div><span class="muted">Parent:</span> ${parentHtml}</div>
            <div><span class="muted">Children (${(d.children || []).length}):</span> ${childrenHtml}</div>
          </div>
        </div>
        ${d.loaded_dlls?.length ? `
          <div class="activity-block" style="margin-bottom:8px;">
            <div class="pane-head">Loaded DLLs — PEB.Ldr / InLoadOrderModuleList (${d.loaded_dlls.length} modules · CR3 Page-Table Walk)</div>
            <div style="max-height:190px;overflow:auto;">
              <table class="data-table">
                <thead><tr><th>Base</th><th>Size</th><th>Module</th><th>Full Path</th><th>Dump</th></tr></thead>
                <tbody>
                  ${d.loaded_dlls.map((dl) => `<tr><td class="mono muted">${escapeHtml(dl.base)}</td><td class="mono muted">${formatBytes(dl.size || 0)}</td><td class="mono">${escapeHtml(dl.name)}</td><td class="mono muted">${escapeHtml(dl.path)}</td><td><button type="button" class="btn-xs mf-procdump-btn" data-base="${escapeHtml(dl.base)}">Dump</button></td></tr>`).join("")}
                </tbody>
              </table>
            </div>
          </div>` : ""}
        ${d.related_cmdlines?.length ? `
          <div class="activity-block" style="margin-bottom:8px;">
            <div class="pane-head">Related Command Lines (${d.related_cmdlines.length})</div>
            <pre style="margin:0;padding:8px 10px;max-height:130px;overflow:auto;">${escapeHtml(d.related_cmdlines.map((c) => `${c.offset}  ${c.command}`).join("\n"))}</pre>
          </div>` : ""}
        ${d.related_files?.length ? `
          <div class="activity-block" style="margin-bottom:8px;">
            <div class="pane-head">Related In-Memory Files (${d.related_files.length})</div>
            <pre style="margin:0;padding:8px 10px;max-height:130px;overflow:auto;">${escapeHtml(d.related_files.join("\n"))}</pre>
          </div>` : ""}
        <div class="activity-block" style="margin-bottom:8px;">
          <div class="pane-head">Local Memory Strings Around EPROCESS (${(d.local_strings || []).length})</div>
          <pre style="margin:0;padding:8px 10px;max-height:160px;overflow:auto;">${escapeHtml((d.local_strings || []).join("\n") || "No local strings recovered.")}</pre>
        </div>
        <div class="activity-block">
          <div class="pane-head">Raw EPROCESS / Structure Hex Dump (256 bytes @ ${escapeHtml(d.offset || procOffset || "")})</div>
          <pre style="margin:0;padding:8px 10px;max-height:170px;overflow:auto;">${escapeHtml(formatHexRows(d.eprocess_hex, d.offset || procOffset))}</pre>
        </div>`;

      body.querySelectorAll(".mf-modal-drill").forEach((btn) =>
        btn.addEventListener("click", () => openMemProcessModal(btn.dataset.name, btn.dataset.off))
      );
      body.querySelectorAll(".mf-procdump-btn").forEach((btn) =>
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          try {
            const res = await api(`/api/memforensics/${encodeURIComponent(state.selectedSample)}/procdump`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ offset: d.offset || procOffset, name: pr.name || procName, base_va: btn.dataset.base || null }),
            });
            showToast(res.message || `Reconstructed ${res.filename}`);
            await loadSamples();
            if (res.filename) {
              closeModal();
              selectSample(res.filename);
            }
          } catch (err) {
            showToast(`procdump failed: ${err.message}`);
            btn.disabled = false;
          }
        })
      );
    }
  } catch (err) {
    const body = backdrop.querySelector("#mf-modal-body");
    if (body) body.innerHTML = `<div style="color:#f87171;" class="mono">Process inspect failed: ${escapeHtml(err.message)}</div>`;
  }
}

async function openMemModuleModal(modName, modOffset, modIndex) {
  if (!state.selectedSample) return;
  document.querySelectorAll(".mf-proc-modal-backdrop").forEach((el) => el.remove());

  const backdrop = document.createElement("div");
  backdrop.className = "ui-modal-backdrop mf-proc-modal-backdrop";
  backdrop.innerHTML = `
    <div class="ui-modal" style="width:min(860px,92vw);max-height:86vh;">
      <div class="win-titlebar" style="cursor:default;">
        <span class="win-title" id="mf-mod-modal-title">Module / Driver Inspector — ${escapeHtml(modName || "Module")} ${modOffset ? `@ ${escapeHtml(modOffset)}` : ""}</span>
        <div class="win-controls" style="display:flex;gap:6px;align-items:center;">
          <button type="button" class="btn-xs hidden" id="mf-mod-extract-btn">Extract &amp; Load</button>
          <button type="button" class="btn-xs" id="mf-mod-hex-btn">Jump to Hex</button>
          <button type="button" class="win-btn" id="mf-mod-close-btn" title="Close">x</button>
        </div>
      </div>
      <div id="mf-mod-modal-body" style="padding:12px;overflow-y:auto;flex:1 1 auto;font-size:12px;">
        <div class="muted mono">Loading module / driver artifacts...</div>
      </div>
    </div>`;
  document.body.appendChild(backdrop);

  const closeModal = () => {
    document.removeEventListener("keydown", onEsc);
    backdrop.remove();
  };
  const onEsc = (e) => {
    if (e.key === "Escape") closeModal();
  };
  document.addEventListener("keydown", onEsc);
  backdrop.addEventListener("click", (e) => {
    if (e.target === backdrop) closeModal();
  });
  backdrop.querySelector("#mf-mod-close-btn")?.addEventListener("click", closeModal);

  const formatHexRows = (hexStr, baseHex) => {
    if (!hexStr) return "—";
    const base = parseInt(baseHex || "0", 16) || 0;
    const rows = [];
    for (let i = 0; i < hexStr.length; i += 32) {
      const slice = hexStr.slice(i, i + 32);
      const bytes = [];
      let ascii = "";
      for (let j = 0; j < slice.length; j += 2) {
        const b = parseInt(slice.slice(j, j + 2), 16);
        bytes.push(slice.slice(j, j + 2));
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
      }
      const addr = `0x${(base + i / 2).toString(16).padStart(8, "0")}`;
      rows.push(`${addr}  ${bytes.join(" ").padEnd(47)}  ${ascii}`);
    }
    return rows.join("\n");
  };

  try {
    const qs = new URLSearchParams();
    if (modOffset) qs.set("offset", modOffset);
    if (modName) qs.set("name", modName);
    if (modIndex !== undefined && modIndex !== null && String(modIndex) !== "") qs.set("index", String(modIndex));
    const d = await api(`/api/memforensics/${encodeURIComponent(state.selectedSample)}/module?${qs.toString()}`);
    const m = d.module || {};
    const titleEl = backdrop.querySelector("#mf-mod-modal-title");
    if (titleEl) {
      titleEl.textContent = `Module / Driver Inspector — ${m.name || modName} (${m.kind || "Module"} @ ${d.offset || modOffset || "—"})`;
    }
    backdrop.querySelector("#mf-mod-hex-btn")?.addEventListener("click", () => {
      const off = parseInt(d.offset || modOffset || "0", 16);
      closeModal();
      $$("#inspector-tree [data-subtab='hex']")[0]?.click();
      if (typeof loadHexSlice === "function") loadHexSlice(state.selectedSample, Math.max(0, off - (off % 16)));
    });
    const extBtn = backdrop.querySelector("#mf-mod-extract-btn");
    if (extBtn && d.index !== null && d.index !== undefined) {
      extBtn.classList.remove("hidden");
      extBtn.addEventListener("click", async () => {
        try {
          const res = await api(`/api/inspect/${encodeURIComponent(state.selectedSample)}/extract`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ kind: "mem_module", index: Number(d.index) }),
          });
          showToast(res.message || `Extracted ${res.filename}`);
          closeModal();
          await loadSamples();
          if (res.filename) selectSample(res.filename);
        } catch (err) {
          showToast(`Extract failed: ${err.message}`);
        }
      });
    }

    const body = backdrop.querySelector("#mf-mod-modal-body");
    if (body) {
      const secs = d.sections || [];
      body.innerHTML = `
        <div class="entropy-stats-row" style="margin-bottom:10px;">
          <div class="entropy-stat"><span class="k">Module / Driver</span><span class="v mono">${escapeHtml(m.name || modName)}</span></div>
          <div class="entropy-stat"><span class="k">Type</span><span class="v">${escapeHtml(m.kind || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Arch / Subsystem</span><span class="v">${escapeHtml(m.arch || "—")} / ${escapeHtml(d.subsystem || m.subsystem || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Offset</span><span class="v mono">${escapeHtml(d.offset || modOffset || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Image Size / Entry</span><span class="v mono">${m.size_of_image ? formatBytes(m.size_of_image) : "—"} / ${escapeHtml(d.entry_point || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Compile Time</span><span class="v">${escapeHtml(m.compile_time || "—")}</span></div>
        </div>
        ${d.pdb || m.path ? `
          <div class="activity-block" style="margin-bottom:8px;">
            <div class="pane-head">PDB / Driver Path</div>
            <pre style="margin:0;padding:8px 10px;">${escapeHtml([d.pdb ? `PDB:  ${d.pdb}` : "", m.path ? `Path: ${m.path}` : ""].filter(Boolean).join("\n"))}</pre>
          </div>` : ""}
        ${secs.length ? `
          <div class="activity-block" style="margin-bottom:8px;">
            <div class="pane-head">PE Sections (${secs.length})</div>
            <table class="data-table">
              <thead><tr><th>Name</th><th>Virtual Addr</th><th>Virtual Size</th><th>Raw Size</th></tr></thead>
              <tbody>
                ${secs.map((sc) => `<tr><td class="mono">${escapeHtml(sc.name)}</td><td class="mono">${escapeHtml(sc.va)}</td><td class="mono muted">${formatBytes(sc.vsize || 0)}</td><td class="mono muted">${formatBytes(sc.rsize || 0)}</td></tr>`).join("")}
              </tbody>
            </table>
          </div>` : ""}
        ${d.related_files?.length ? `
          <div class="activity-block" style="margin-bottom:8px;">
            <div class="pane-head">Related In-Memory Files (${d.related_files.length})</div>
            <pre style="margin:0;padding:8px 10px;max-height:130px;overflow:auto;">${escapeHtml(d.related_files.join("\n"))}</pre>
          </div>` : ""}
        <div class="activity-block" style="margin-bottom:8px;">
          <div class="pane-head">Local Memory Strings (${(d.local_strings || []).length})</div>
          <pre style="margin:0;padding:8px 10px;max-height:160px;overflow:auto;">${escapeHtml((d.local_strings || []).join("\n") || "No local strings recovered.")}</pre>
        </div>
        <div class="activity-block">
          <div class="pane-head">Raw Header Hex Dump (256 bytes @ ${escapeHtml(d.offset || modOffset || "")})</div>
          <pre style="margin:0;padding:8px 10px;max-height:170px;overflow:auto;">${escapeHtml(formatHexRows(d.header_hex, d.offset || modOffset))}</pre>
        </div>`;
    }
  } catch (err) {
    const body = backdrop.querySelector("#mf-mod-modal-body");
    if (body) body.innerHTML = `<div style="color:#f87171;" class="mono">Module inspect failed: ${escapeHtml(err.message)}</div>`;
  }
}

async function openMemNetworkModal(indicator, netOffset) {
  if (!state.selectedSample) return;
  document.querySelectorAll(".mf-proc-modal-backdrop").forEach((el) => el.remove());

  const backdrop = document.createElement("div");
  backdrop.className = "ui-modal-backdrop mf-proc-modal-backdrop";
  backdrop.innerHTML = `
    <div class="ui-modal" style="width:min(860px,92vw);max-height:86vh;">
      <div class="win-titlebar" style="cursor:default;">
        <span class="win-title" id="mf-net-modal-title">Network Event Inspector — ${escapeHtml(indicator || netOffset || "Artifact")}</span>
        <div class="win-controls" style="display:flex;gap:6px;align-items:center;">
          <button type="button" class="btn-xs" id="mf-net-hex-btn">Jump to Hex</button>
          <button type="button" class="win-btn" id="mf-net-close-btn" title="Close">x</button>
        </div>
      </div>
      <div id="mf-net-modal-body" style="padding:12px;overflow-y:auto;flex:1 1 auto;font-size:12px;">
        <div class="muted mono">Loading network event &amp; memory context...</div>
      </div>
    </div>`;
  document.body.appendChild(backdrop);

  const closeModal = () => {
    document.removeEventListener("keydown", onEsc);
    backdrop.remove();
  };
  const onEsc = (e) => {
    if (e.key === "Escape") closeModal();
  };
  document.addEventListener("keydown", onEsc);
  backdrop.addEventListener("click", (e) => {
    if (e.target === backdrop) closeModal();
  });
  backdrop.querySelector("#mf-net-close-btn")?.addEventListener("click", closeModal);

  const formatHexRows = (hexStr, baseHex) => {
    if (!hexStr) return "—";
    const base = parseInt(baseHex || "0", 16) || 0;
    const rows = [];
    for (let i = 0; i < hexStr.length; i += 32) {
      const slice = hexStr.slice(i, i + 32);
      const bytes = [];
      let ascii = "";
      for (let j = 0; j < slice.length; j += 2) {
        const b = parseInt(slice.slice(j, j + 2), 16);
        bytes.push(slice.slice(j, j + 2));
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
      }
      const addr = `0x${(base + i / 2).toString(16).padStart(8, "0")}`;
      rows.push(`${addr}  ${bytes.join(" ").padEnd(47)}  ${ascii}`);
    }
    return rows.join("\n");
  };

  try {
    const qs = new URLSearchParams();
    if (netOffset) qs.set("offset", netOffset);
    if (indicator) qs.set("indicator", indicator);
    const d = await api(`/api/memforensics/${encodeURIComponent(state.selectedSample)}/netitem?${qs.toString()}`);
    const cn = d.connection;
    const hr = d.http_request;
    const ep = d.endpoint;

    backdrop.querySelector("#mf-net-hex-btn")?.addEventListener("click", () => {
      const off = parseInt(d.offset || netOffset || "0", 16);
      closeModal();
      $$("#inspector-tree [data-subtab='hex']")[0]?.click();
      if (typeof loadHexSlice === "function") loadHexSlice(state.selectedSample, Math.max(0, off - (off % 16)));
    });

    const body = backdrop.querySelector("#mf-net-modal-body");
    if (body) {
      const procLink = cn && cn.process_offset
        ? `<button type="button" class="btn-xs" id="mf-net-open-proc" data-name="${escapeHtml(cn.process)}" data-off="${escapeHtml(cn.process_offset)}">${escapeHtml(cn.process)} (PID ${cn.pid})</button>`
        : `<span class="mono">${escapeHtml(cn ? `${cn.process} (PID ${cn.pid})` : "—")}</span>`;

      body.innerHTML = `
        <div class="entropy-stats-row" style="margin-bottom:10px;">
          <div class="entropy-stat"><span class="k">Indicator</span><span class="v mono">${escapeHtml(d.indicator || indicator || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Owner Process</span><span class="v">${procLink}</span></div>
          <div class="entropy-stat"><span class="k">Proto / State</span><span class="v mono">${escapeHtml(cn ? `${cn.proto} ${cn.state}` : (hr ? `HTTP ${hr.method}` : (ep?.type || "—")))}</span></div>
          <div class="entropy-stat"><span class="k">Time (UTC)</span><span class="v">${escapeHtml(cn?.create_time || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Scope / Risk</span><span class="v">${escapeHtml(ep ? `${ep.scope} (${ep.risk.toUpperCase()})` : (cn ? `${cn.service} (${(cn.risk || "info").toUpperCase()})` : "—"))}</span></div>
          <div class="entropy-stat"><span class="k">RAM Offset</span><span class="v mono">${escapeHtml(d.offset || netOffset || "—")}</span></div>
        </div>
        ${cn || ep ? `
          <div class="activity-block" style="margin-bottom:8px;">
            <div class="pane-head">Assessment — Why / Purpose</div>
            <pre style="margin:0;padding:8px 10px;">${escapeHtml(cn ? `${cn.service}: ${cn.purpose}\nSource: ${cn.source}\nLocal: ${cn.local_ip}:${cn.local_port} -> Remote: ${cn.remote_ip}${cn.remote_port ? ":" + cn.remote_port : ""}` : `${ep.purpose}\nContext: ${ep.context || "—"}`)}</pre>
          </div>` : ""}
        ${hr ? `
          <div class="activity-block" style="margin-bottom:8px;">
            <div class="pane-head">Recovered HTTP Request Headers</div>
            <pre style="margin:0;padding:8px 10px;max-height:170px;overflow:auto;">${escapeHtml(`${hr.method} ${hr.path} HTTP/1.1\n${hr.headers}`)}</pre>
          </div>` : ""}
        ${d.related_urls?.length ? `
          <div class="activity-block" style="margin-bottom:8px;">
            <div class="pane-head">Related URLs (${d.related_urls.length})</div>
            <pre style="margin:0;padding:8px 10px;max-height:130px;overflow:auto;">${escapeHtml(d.related_urls.join("\n"))}</pre>
          </div>` : ""}
        <div class="activity-block" style="margin-bottom:8px;">
          <div class="pane-head">Surrounding RAM Strings (${(d.local_strings || []).length})</div>
          <pre style="margin:0;padding:8px 10px;max-height:160px;overflow:auto;">${escapeHtml((d.local_strings || []).join("\n") || "No surrounding strings recovered.")}</pre>
        </div>
        <div class="activity-block">
          <div class="pane-head">Raw Memory Hex Dump (256 bytes @ ${escapeHtml(d.offset || netOffset || "")})</div>
          <pre style="margin:0;padding:8px 10px;max-height:160px;overflow:auto;">${escapeHtml(formatHexRows(d.raw_hex, d.offset || netOffset))}</pre>
        </div>`;

      body.querySelector("#mf-net-open-proc")?.addEventListener("click", (e) => {
        const b = e.currentTarget;
        openMemProcessModal(b.dataset.name, b.dataset.off);
      });
    }
  } catch (err) {
    const body = backdrop.querySelector("#mf-net-modal-body");
    if (body) body.innerHTML = `<div style="color:#f87171;" class="mono">Network inspect failed: ${escapeHtml(err.message)}</div>`;
  }
}

async function openMemArtifactModal(kind, value, artOffset) {
  if (!state.selectedSample) return;
  document.querySelectorAll(".mf-proc-modal-backdrop").forEach((el) => el.remove());

  const titleLabel = kind === "cmdline"
    ? "Command Line Inspector"
    : (kind === "hive"
      ? "Registry Hive (regf) Inspector"
      : (kind === "email_wallet" ? "Email / Crypto Wallet Inspector" : "Registry Persistence Inspector"));
  const backdrop = document.createElement("div");
  backdrop.className = "ui-modal-backdrop mf-proc-modal-backdrop";
  backdrop.innerHTML = `
    <div class="ui-modal" style="width:min(860px,92vw);max-height:86vh;">
      <div class="win-titlebar" style="cursor:default;">
        <span class="win-title">${escapeHtml(titleLabel)} — ${escapeHtml((value || "").slice(0, 64))}</span>
        <div class="win-controls" style="display:flex;gap:6px;align-items:center;">
          <button type="button" class="btn-xs" id="mf-art-hex-btn">Jump to Hex</button>
          <button type="button" class="win-btn" id="mf-art-close-btn" title="Close">x</button>
        </div>
      </div>
      <div id="mf-art-modal-body" style="padding:12px;overflow-y:auto;flex:1 1 auto;font-size:12px;">
        <div class="muted mono">Loading artifact &amp; memory context...</div>
      </div>
    </div>`;
  document.body.appendChild(backdrop);

  const closeModal = () => {
    document.removeEventListener("keydown", onEsc);
    backdrop.remove();
  };
  const onEsc = (e) => {
    if (e.key === "Escape") closeModal();
  };
  document.addEventListener("keydown", onEsc);
  backdrop.addEventListener("click", (e) => {
    if (e.target === backdrop) closeModal();
  });
  backdrop.querySelector("#mf-art-close-btn")?.addEventListener("click", closeModal);

  const formatHexRows = (hexStr, baseHex) => {
    if (!hexStr) return "—";
    const base = parseInt(baseHex || "0", 16) || 0;
    const rows = [];
    for (let i = 0; i < hexStr.length; i += 32) {
      const slice = hexStr.slice(i, i + 32);
      const bytes = [];
      let ascii = "";
      for (let j = 0; j < slice.length; j += 2) {
        const b = parseInt(slice.slice(j, j + 2), 16);
        bytes.push(slice.slice(j, j + 2));
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
      }
      const addr = `0x${(base + i / 2).toString(16).padStart(8, "0")}`;
      rows.push(`${addr}  ${bytes.join(" ").padEnd(47)}  ${ascii}`);
    }
    return rows.join("\n");
  };

  try {
    const qs = new URLSearchParams({ kind: kind || "artifact" });
    if (artOffset) qs.set("offset", artOffset);
    if (value) qs.set("value", value);
    const d = await api(`/api/memforensics/${encodeURIComponent(state.selectedSample)}/artifact?${qs.toString()}`);
    const meta = d.meta || {};

    backdrop.querySelector("#mf-art-hex-btn")?.addEventListener("click", () => {
      const off = parseInt(d.offset || artOffset || "0", 16);
      closeModal();
      $$("#inspector-tree [data-subtab='hex']")[0]?.click();
      if (typeof loadHexSlice === "function") loadHexSlice(state.selectedSample, Math.max(0, off - (off % 16)));
    });

    const body = backdrop.querySelector("#mf-art-modal-body");
    if (body) {
      let statsHtml = "";
      if (kind === "hive") {
        statsHtml = `
          <div class="entropy-stat"><span class="k">Hive Type</span><span class="v">${escapeHtml(meta.hive_type || "Registry Hive")}</span></div>
          <div class="entropy-stat"><span class="k">Owner / User</span><span class="v mono">${escapeHtml(meta.owner || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Last Write (UTC)</span><span class="v">${escapeHtml(meta.last_write_utc || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Hive Size / Ver</span><span class="v mono">${meta.size ? formatBytes(meta.size) : "—"} / ${escapeHtml(meta.version || "—")}</span></div>
          <div class="entropy-stat"><span class="k">RAM Offset</span><span class="v mono">${escapeHtml(d.offset || artOffset || "—")}</span></div>`;
      } else if (kind === "email_wallet") {
        statsHtml = `
          <div class="entropy-stat"><span class="k">Type</span><span class="v">${escapeHtml(meta.kind || "Artifact")}</span></div>
          <div class="entropy-stat"><span class="k">Source File / Module</span><span class="v mono">${escapeHtml(meta.source_file || "—")}</span></div>
          <div class="entropy-stat"><span class="k">How Found</span><span class="v">${escapeHtml(meta.how_found || "RAM scan")}</span></div>
          <div class="entropy-stat"><span class="k">Timestamp (UTC)</span><span class="v">${escapeHtml(meta.timestamp_utc || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Risk</span><span class="v mono">${escapeHtml(String(meta.risk || "medium").toUpperCase())}</span></div>
          <div class="entropy-stat"><span class="k">RAM Offset</span><span class="v mono">${escapeHtml(d.offset || artOffset || "—")}</span></div>`;
      } else {
        statsHtml = `
          <div class="entropy-stat"><span class="k">Category</span><span class="v">${escapeHtml(meta.category || kind)}</span></div>
          <div class="entropy-stat"><span class="k">MITRE ATT&amp;CK</span><span class="v mono">${escapeHtml(meta.mitre || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Risk</span><span class="v mono">${escapeHtml(String(meta.risk || "medium").toUpperCase())}</span></div>
          <div class="entropy-stat"><span class="k">RAM Offset</span><span class="v mono">${escapeHtml(d.offset || artOffset || "—")}</span></div>`;
      }

      body.innerHTML = `
        <div class="entropy-stats-row" style="margin-bottom:10px;">${statsHtml}</div>
        <div class="activity-block" style="margin-bottom:8px;">
          <div class="pane-head">${kind === "hive" ? "Hive Path" : (kind === "cmdline" ? "Full Command Line & Assessment" : "Registry Key & Assessment")}</div>
          <pre style="margin:0;padding:8px 10px;white-space:pre-wrap;">${escapeHtml(d.value || value)}${meta.purpose ? `\n\nWhy / Assessment: ${meta.purpose}` : ""}</pre>
        </div>
        <div class="activity-block" style="margin-bottom:8px;">
          <div class="pane-head">${kind === "hive" ? "Recovered Subkeys & Values Inside Hive Page" : "Surrounding RAM Strings"} (${(d.local_strings || []).length})</div>
          <pre style="margin:0;padding:8px 10px;max-height:190px;overflow:auto;">${escapeHtml((d.local_strings || []).join("\n") || "No surrounding strings recovered.")}</pre>
        </div>
        <div class="activity-block">
          <div class="pane-head">Raw Memory Hex Dump (256 bytes @ ${escapeHtml(d.offset || artOffset || "")})</div>
          <pre style="margin:0;padding:8px 10px;max-height:160px;overflow:auto;">${escapeHtml(formatHexRows(d.raw_hex, d.offset || artOffset))}</pre>
        </div>`;
    }
  } catch (err) {
    const body = backdrop.querySelector("#mf-art-modal-body");
    if (body) body.innerHTML = `<div style="color:#f87171;" class="mono">Artifact inspect failed: ${escapeHtml(err.message)}</div>`;
  }
}

async function loadUfed(filename) {
  const host = $("#insp-ufed-body");
  if (!host || !filename) return;
  setLoading("#subtab-ufed", true, `Analyzing Cellebrite UFED image (${filename})...`);
  try {
    const data = await api(`/api/ufed/${encodeURIComponent(filename)}`);
    renderUfed(data);
  } catch (err) {
    host.innerHTML = `<div class="activity-block"><div class="pane-head">Cellebrite UFED Error</div><pre>${escapeHtml(err.message)}</pre></div>`;
  } finally {
    setLoading("#subtab-ufed", false);
  }
}

function renderUfed(uf) {
  const host = $("#insp-ufed-body");
  if (!host) return;
  if (!uf) {
    host.innerHTML = `
      <div class="activity-block">
        <div class="pane-head">Cellebrite UFED Mobile Forensics</div>
        <div style="padding:12px;">
          <p class="muted" style="margin:0 0 10px;">Supports Cellebrite UFED reports (<code>.ufdr</code>), extraction descriptors (<code>.ufd</code>), and mobile filesystem archives (<code>.ufdx</code> / <code>.zip</code>) with embedded SQLite inspection.</p>
          <button type="button" class="btn btn-primary btn-sm" id="ufed-run-btn">Run UFED Analysis on Selected File</button>
        </div>
      </div>`;
    $("#ufed-run-btn")?.addEventListener("click", () => state.selectedSample && loadUfed(state.selectedSample));
    return;
  }

  const s = uf.summary || {};
  const dev = uf.device_info || {};
  const cs = uf.case_info || {};
  const activeTab = state.ufedSubTab || "overview";

  const panes = {
    overview: [],
    messages: [],
    calls: [],
    web: [],
    apps: [],
    sqlite: [],
    files: [],
  };

  // --- TAB 1: Device & Case Info + Unified Timeline ---
  panes.overview.push(`
    <div class="activity-block">
      <div class="pane-head">Device &amp; Extraction Snapshot — ${escapeHtml(uf.format || "Cellebrite UFED")}</div>
      <div class="entropy-stats-row">
        <div class="entropy-stat"><span class="k">Model / Device</span><span class="v">${escapeHtml(dev.DeviceInfoDetectedModel || dev.Model || dev.DeviceName || "—")}</span></div>
        <div class="entropy-stat"><span class="k">OS Version</span><span class="v">${escapeHtml(dev.OSVersion || dev.OS || "—")}</span></div>
        <div class="entropy-stat"><span class="k">IMEI / Serial</span><span class="v mono">${escapeHtml(dev.IMEI || dev.IMEI1 || dev.SerialNumber || "—")}</span></div>
        <div class="entropy-stat"><span class="k">Phone / MSISDN</span><span class="v mono">${escapeHtml(dev.MSISDN || dev.PhoneNumber || "—")}</span></div>
        <div class="entropy-stat"><span class="k">Extraction Type</span><span class="v">${escapeHtml(dev.ExtractionType || cs.ExtractionType || uf.kind || "—")}</span></div>
        <div class="entropy-stat"><span class="k">Msgs / Calls / Apps</span><span class="v">${s.message_count || 0} / ${s.call_count || 0} / ${s.app_count || 0}</span></div>
      </div>
      ${Object.keys(dev).length ? `<pre style="margin:0;padding:8px 12px;border-top:1px solid var(--border);max-height:200px;overflow:auto;">${escapeHtml(Object.entries(dev).map(([k, v]) => `${k}: ${v}`).join("\n"))}</pre>` : ""}
      ${Object.keys(cs).length ? `<pre style="margin:0;padding:8px 12px;border-top:1px solid var(--border);color:#93c5fd;">${escapeHtml(Object.entries(cs).map(([k, v]) => `[CASE] ${k}: ${v}`).join("\n"))}</pre>` : ""}
    </div>`);
  if (uf.alerts?.length) {
    panes.overview.push(`
      <div class="activity-block">
        <div class="pane-head">Mobile Forensic Alerts (${uf.alerts.length})</div>
        <pre>${escapeHtml(uf.alerts.map((a) => `[${String(a.severity || "info").toUpperCase()}] ${a.type}: ${a.detail}`).join("\n"))}</pre>
      </div>`);
  }
  if (uf.timeline?.length) {
    panes.overview.push(`
      <div class="activity-block">
        <div class="pane-head">Unified Mobile Timeline (${uf.timeline.length} events)</div>
        <table class="data-table">
          <thead><tr><th>Timestamp</th><th>Type</th><th>Activity</th></tr></thead>
          <tbody>
            ${uf.timeline.map((ev) => `<tr><td class="mono muted">${escapeHtml(ev.timestamp)}</td><td class="mono">${escapeHtml(ev.type)}</td><td>${escapeHtml(ev.detail)}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }

  // --- TAB 2: Messages & Chats ---
  if (uf.messages?.length) {
    panes.messages.push(`
      <div class="activity-block">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
          <span>SMS / Instant Messages / Chats (${uf.messages.length})</span>
          <input type="text" id="ufed-msg-filter" placeholder="Filter sender, app, message..." style="width:200px;height:22px;font-size:11px;padding:1px 6px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:2px;font-family:var(--mono);" />
        </div>
        <table class="data-table">
          <thead><tr><th>App</th><th>Dir</th><th>From</th><th>To</th><th>Timestamp</th><th>Message</th></tr></thead>
          <tbody>
            ${uf.messages.map((m) => `
              <tr class="ufed-msg-row" data-search="${escapeHtml(`${m.app} ${m.from} ${m.to} ${m.body}`.toLowerCase())}">
                <td class="mono">${escapeHtml(m.app)}${m.deleted ? ' <span class="status-tag">DELETED</span>' : ""}</td>
                <td class="muted">${escapeHtml(m.direction)}</td>
                <td class="mono">${escapeHtml(m.from)}</td>
                <td class="mono">${escapeHtml(m.to)}</td>
                <td class="muted">${escapeHtml(m.timestamp || "—")}</td>
                <td style="white-space:pre-wrap;max-width:360px;">${escapeHtml(m.body)}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  } else {
    panes.messages.push(`<div class="activity-block"><div class="pane-head">Messages &amp; Chats</div><pre>No SMS or chat messages found in report.xml (check SQLite Databases tab for raw sms.db / msgstore.db).</pre></div>`);
  }

  // --- TAB 3: Calls & Contacts ---
  if (uf.calls?.length) {
    panes.calls.push(`
      <div class="activity-block">
        <div class="pane-head">Call Logs (${uf.calls.length})</div>
        <table class="data-table">
          <thead><tr><th>Direction</th><th>Party / Number</th><th>Duration</th><th>Status</th><th>Timestamp</th></tr></thead>
          <tbody>
            ${uf.calls.map((c) => `<tr><td>${escapeHtml(c.direction)}${c.deleted ? ' <span class="status-tag">DELETED</span>' : ""}</td><td class="mono">${escapeHtml(c.party)}</td><td class="mono muted">${escapeHtml(c.duration)}</td><td class="muted">${escapeHtml(c.status)}</td><td class="muted">${escapeHtml(c.timestamp || "—")}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }
  if (uf.contacts?.length) {
    panes.calls.push(`
      <div class="activity-block">
        <div class="pane-head">Contacts (${uf.contacts.length})</div>
        <table class="data-table">
          <thead><tr><th>Name</th><th>Phone / Email Entries</th><th>Source</th></tr></thead>
          <tbody>
            ${uf.contacts.map((ct) => `<tr><td class="mono">${escapeHtml(ct.name)}${ct.deleted ? ' <span class="status-tag">DELETED</span>' : ""}</td><td class="mono">${escapeHtml(ct.entries)}</td><td class="muted">${escapeHtml(ct.source)}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }
  if (!panes.calls.length) {
    panes.calls.push(`<div class="activity-block"><div class="pane-head">Calls &amp; Contacts</div><pre>No call logs or contacts found in report.xml.</pre></div>`);
  }

  // --- TAB 4: Web History & Locations ---
  if (uf.web_history?.length) {
    panes.web.push(`
      <div class="activity-block">
        <div class="pane-head">Web History &amp; Searches (${uf.web_history.length})</div>
        <table class="data-table">
          <thead><tr><th>Browser</th><th>URL / Query</th><th>Title</th><th>Visits</th><th>Last Visited</th></tr></thead>
          <tbody>
            ${uf.web_history.map((w) => `<tr><td class="muted">${escapeHtml(w.browser)}</td><td class="mono" style="max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(w.url)}">${escapeHtml(w.url)}</td><td>${escapeHtml(w.title)}</td><td class="mono muted">${escapeHtml(w.visits)}</td><td class="muted">${escapeHtml(w.timestamp || "—")}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }
  if (uf.locations?.length) {
    panes.web.push(`
      <div class="activity-block">
        <div class="pane-head">GPS Locations &amp; Cell Towers (${uf.locations.length})</div>
        <table class="data-table">
          <thead><tr><th>Latitude</th><th>Longitude</th><th>Description</th><th>Source</th><th>Timestamp</th></tr></thead>
          <tbody>
            ${uf.locations.map((l) => `<tr><td class="mono">${escapeHtml(l.lat)}</td><td class="mono">${escapeHtml(l.lon)}</td><td>${escapeHtml(l.description)}</td><td class="muted">${escapeHtml(l.source)}</td><td class="muted">${escapeHtml(l.timestamp || "—")}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }
  if (!panes.web.length) {
    panes.web.push(`<div class="activity-block"><div class="pane-head">Web &amp; Locations</div><pre>No web history or GPS locations found.</pre></div>`);
  }

  // --- TAB 5: Apps, Accounts & Wi-Fi ---
  if (uf.installed_apps?.length) {
    panes.apps.push(`
      <div class="activity-block">
        <div class="pane-head">Installed Applications (${uf.installed_apps.length})</div>
        <table class="data-table">
          <thead><tr><th>App Name</th><th>Bundle / Package ID</th><th>Version</th><th>Install Date</th></tr></thead>
          <tbody>
            ${uf.installed_apps.map((a) => `<tr><td class="mono">${escapeHtml(a.name)}</td><td class="mono muted">${escapeHtml(a.identifier)}</td><td class="muted">${escapeHtml(a.version)}</td><td class="muted">${escapeHtml(a.install_date || "—")}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }
  if (uf.accounts?.length) {
    panes.apps.push(`
      <div class="activity-block">
        <div class="pane-head">User Accounts (${uf.accounts.length})</div>
        <table class="data-table">
          <thead><tr><th>Service</th><th>Username / Email</th><th>Source</th></tr></thead>
          <tbody>
            ${uf.accounts.map((ac) => `<tr><td>${escapeHtml(ac.service)}</td><td class="mono">${escapeHtml(ac.username)}</td><td class="muted">${escapeHtml(ac.source)}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }
  if (uf.wifi_networks?.length) {
    panes.apps.push(`
      <div class="activity-block">
        <div class="pane-head">Wi-Fi Networks (${uf.wifi_networks.length})</div>
        <table class="data-table">
          <thead><tr><th>SSID</th><th>BSSID</th><th>Security</th><th>Last Connected</th></tr></thead>
          <tbody>
            ${uf.wifi_networks.map((w) => `<tr><td class="mono">${escapeHtml(w.ssid)}</td><td class="mono muted">${escapeHtml(w.bssid)}</td><td class="muted">${escapeHtml(w.security)}</td><td class="muted">${escapeHtml(w.last_connected || "—")}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }
  if (!panes.apps.length) {
    panes.apps.push(`<div class="activity-block"><div class="pane-head">Apps, Accounts &amp; Wi-Fi</div><pre>No installed apps, accounts, or Wi-Fi records found.</pre></div>`);
  }

  // --- TAB 6: Embedded SQLite Databases ---
  if (uf.sqlite_dbs?.length) {
    panes.sqlite.push(`
      <div class="activity-block">
        <div class="pane-head">Embedded SQLite Databases (${uf.sqlite_dbs.length} · click any table to inspect rows)</div>
        <table class="data-table">
          <thead><tr><th>Database Path</th><th>Size</th><th>Tables (click to query)</th></tr></thead>
          <tbody>
            ${uf.sqlite_dbs.map((db) => `
              <tr>
                <td class="mono">${escapeHtml(db.path)}</td>
                <td class="mono muted">${formatBytes(db.size || 0)}</td>
                <td>${(db.tables || []).map((tb) => `<button type="button" class="btn-xs ufed-sql-btn" data-member="${escapeHtml(db.path)}" data-table="${escapeHtml(tb.name)}" style="margin:2px;">${escapeHtml(tb.name)} (${tb.rows})</button>`).join("") || `<span class="muted">${escapeHtml(db.error || "No tables")}</span>`}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  } else {
    panes.sqlite.push(`<div class="activity-block"><div class="pane-head">SQLite Databases</div><pre>No embedded SQLite databases detected in this UFED package.</pre></div>`);
  }

  // --- TAB 7: Extraction Files (Extract & Load into Inspector) ---
  if (uf.archive_files?.length) {
    panes.files.push(`
      <div class="activity-block">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
          <span>UFED Extraction Files (${uf.archive_files.length})</span>
          <input type="text" id="ufed-file-filter" placeholder="Filter archive files..." style="width:200px;height:22px;font-size:11px;padding:1px 6px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:2px;font-family:var(--mono);" />
        </div>
        <table class="data-table">
          <thead><tr><th>Archive Member Path</th><th>Action</th></tr></thead>
          <tbody>
            ${uf.archive_files.map((fp) => `
              <tr class="ufed-file-row" data-path="${escapeHtml(fp.toLowerCase())}">
                <td class="mono">${escapeHtml(fp)}</td>
                <td><button type="button" class="btn-xs ufed-extract-btn" data-member="${escapeHtml(fp)}">Extract &amp; Load</button></td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  } else {
    panes.files.push(`<div class="activity-block"><div class="pane-head">Extraction Files</div><pre>No archive files (descriptor-only .ufd).</pre></div>`);
  }

  const tabDefs = [
    { id: "overview", label: "Device & Case", cnt: uf.timeline?.length || 0 },
    { id: "messages", label: "Messages", cnt: s.message_count || 0 },
    { id: "calls", label: "Calls & Contacts", cnt: (s.call_count || 0) + (s.contact_count || 0) },
    { id: "web", label: "Web & Locations", cnt: (s.web_count || 0) + (s.location_count || 0) },
    { id: "apps", label: "Apps & Wi-Fi", cnt: (s.app_count || 0) + (s.wifi_count || 0) },
    { id: "sqlite", label: "SQLite DBs", cnt: s.sqlite_count || 0 },
    { id: "files", label: "Files", cnt: s.file_count || 0 },
  ];

  host.innerHTML = `
    <div class="mf-subtabs" role="tablist">
      ${tabDefs.map((tb) => `
        <button type="button" class="mf-subtab-btn${tb.id === activeTab ? " active" : ""}" data-ufedtab="${tb.id}" role="tab">
          ${escapeHtml(tb.label)}<span class="mf-subtab-cnt">${escapeHtml(String(tb.cnt))}</span>
        </button>`).join("")}
    </div>
    <div style="padding:8px;">
      ${tabDefs.map((tb) => `<div class="mf-subtab-pane${tb.id === activeTab ? "" : " hidden"}" data-ufedtab-pane="${tb.id}">${panes[tb.id].join("")}</div>`).join("")}
    </div>`;

  $$("#insp-ufed-body .mf-subtab-btn").forEach((btn) =>
    btn.addEventListener("click", () => switchUfedTab(btn.dataset.ufedtab))
  );
  $("#ufed-msg-filter")?.addEventListener("input", (e) => {
    const q = (e.target.value || "").trim().toLowerCase();
    $$(".ufed-msg-row").forEach((r) => r.classList.toggle("hidden", q && !(r.dataset.search || "").includes(q)));
  });
  $("#ufed-file-filter")?.addEventListener("input", (e) => {
    const q = (e.target.value || "").trim().toLowerCase();
    $$(".ufed-file-row").forEach((r) => r.classList.toggle("hidden", q && !(r.dataset.path || "").includes(q)));
  });
  $$(".ufed-sql-btn").forEach((btn) =>
    btn.addEventListener("click", () => openUfedSqliteModal(btn.dataset.member, btn.dataset.table))
  );
  $$(".ufed-extract-btn").forEach((btn) =>
    btn.addEventListener("click", async () => {
      if (!state.selectedSample) return;
      try {
        const res = await api(`/api/ufed/${encodeURIComponent(state.selectedSample)}/extract`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ member: btn.dataset.member }),
        });
        showToast(res.message || `Extracted ${res.filename}`);
        await loadSamples();
        if (res.filename) selectSample(res.filename);
      } catch (err) {
        showToast(`UFED extract failed: ${err.message}`);
      }
    })
  );
}

async function openUfedSqliteModal(member, tableName) {
  if (!state.selectedSample) return;
  document.querySelectorAll(".mf-proc-modal-backdrop").forEach((el) => el.remove());

  const backdrop = document.createElement("div");
  backdrop.className = "ui-modal-backdrop mf-proc-modal-backdrop";
  backdrop.innerHTML = `
    <div class="ui-modal" style="width:min(920px,94vw);max-height:86vh;">
      <div class="win-titlebar" style="cursor:default;">
        <span class="win-title">UFED SQLite Browser — ${escapeHtml(member)}</span>
        <div class="win-controls" style="display:flex;gap:6px;align-items:center;">
          <select id="ufed-sql-tbl-sel" style="height:22px;font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:2px;"></select>
          <button type="button" class="win-btn" id="ufed-sql-close-btn">x</button>
        </div>
      </div>
      <div id="ufed-sql-body" style="padding:10px;overflow:auto;flex:1 1 auto;font-size:11.5px;">
        <div class="muted mono">Loading SQLite table...</div>
      </div>
    </div>`;
  document.body.appendChild(backdrop);

  const closeModal = () => {
    document.removeEventListener("keydown", onEsc);
    backdrop.remove();
  };
  const onEsc = (e) => { if (e.key === "Escape") closeModal(); };
  document.addEventListener("keydown", onEsc);
  backdrop.addEventListener("click", (e) => { if (e.target === backdrop) closeModal(); });
  backdrop.querySelector("#ufed-sql-close-btn")?.addEventListener("click", closeModal);

  const loadTable = async (tbl) => {
    const body = backdrop.querySelector("#ufed-sql-body");
    try {
      const qs = new URLSearchParams({ member });
      if (tbl) qs.set("table", tbl);
      const d = await api(`/api/ufed/${encodeURIComponent(state.selectedSample)}/sqlite?${qs.toString()}`);
      const sel = backdrop.querySelector("#ufed-sql-tbl-sel");
      if (sel && !sel.options.length && d.tables?.length) {
        sel.innerHTML = d.tables.map((t) => `<option value="${escapeHtml(t)}"${t === d.active_table ? " selected" : ""}>${escapeHtml(t)}</option>`).join("");
        sel.addEventListener("change", () => loadTable(sel.value));
      }
      if (body) {
        const cols = d.columns || [];
        const rows = d.rows || [];
        body.innerHTML = cols.length
          ? `<div class="muted mono" style="margin-bottom:6px;">Table: <strong>${escapeHtml(d.active_table)}</strong> (${rows.length} rows shown)</div>
             <table class="data-table">
               <thead><tr>${cols.map((c) => `<th>${escapeHtml(c)}</th>`).join("")}</tr></thead>
               <tbody>${rows.map((r) => `<tr>${r.map((cell) => `<td class="mono" style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="${escapeHtml(cell)}">${escapeHtml(cell)}</td>`).join("")}</tr>`).join("")}</tbody>
             </table>`
          : `<div class="muted mono">Table is empty.</div>`;
      }
    } catch (err) {
      if (body) body.innerHTML = `<div style="color:#f87171;" class="mono">SQLite load failed: ${escapeHtml(err.message)}</div>`;
    }
  };
  loadTable(tableName);
}

async function loadPcap(filename) {
  const host = $("#insp-pcap-body");
  if (!host || !filename) return;
  setLoading("#subtab-pcap", true, `Analyzing PCAP / PCAPNG capture (${filename})...`);
  try {
    const data = await api(`/api/pcap/${encodeURIComponent(filename)}`);
    renderPcap(data);
  } catch (err) {
    host.innerHTML = `<div class="activity-block"><div class="pane-head">PCAP Analysis Error</div><pre>${escapeHtml(err.message)}</pre></div>`;
  } finally {
    setLoading("#subtab-pcap", false);
  }
}

function renderPcap(pc) {
  const host = $("#insp-pcap-body");
  if (!host) return;
  if (!pc) {
    host.innerHTML = `
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head">PCAP / PCAPNG Network Forensics</div>
        <div style="padding:12px;">
          <p class="muted" style="margin:0 0 10px;">Supports classic <code>.pcap</code> and <code>.pcapng</code> captures: bidirectional flows, Follow Stream (ASCII + Hex), DNS (with mathematical DGA/tunneling scoring), HTTP, TLS SNI &amp; JA3, carved transferred files, and pattern-free behavioral anomalies (beaconing jitter, port-scans, exfiltration asymmetry).</p>
          <button type="button" class="btn btn-primary btn-sm" id="pcap-run-btn">Run PCAP Analysis on Selected File</button>
        </div>
      </div>`;
    $("#pcap-run-btn")?.addEventListener("click", () => state.selectedSample && loadPcap(state.selectedSample));
    return;
  }

  const s = pc.summary || {};
  const activeTab = state.pcapSubTab || "overview";
  const panes = { overview: [], flows: [], dns: [], httptls: [], objects: [], packets: [] };
  const sevCls = (r) => {
    const k = String(r || "info").toLowerCase();
    return k === "high" ? "sev-high" : k === "medium" ? "sev-medium" : "sev-info";
  };

  // --- TAB 1: Capture Snapshot & Pattern-Free Behavioral Anomalies ---
  const protoEntries = Object.entries(pc.protocols || s.protocols || {});
  panes.overview.push(`
    <div class="activity-block kbn-table-card">
      <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <span style="display:inline-flex;align-items:center;gap:8px;">
          <span>Capture Snapshot — ${escapeHtml(pc.format || "PCAP")}</span>
          <span class="kbn-cat-badge">${s.packet_count || 0} pkts · ${formatBytes(s.total_bytes || 0)}</span>
        </span>
        <span class="rh-status-pill ${(s.anomaly_count || 0) ? "tampered" : "valid"}">${(s.anomaly_count || 0) ? `${s.anomaly_count} ANOMALIES` : "NO ANOMALIES"}</span>
      </div>
      <div class="rh-meta-grid">
        <div class="rh-meta-cell"><span class="rh-meta-k">Packets / Volume</span><span class="rh-meta-v">${s.packet_count || 0} · ${formatBytes(s.total_bytes || 0)}</span></div>
        <div class="rh-meta-cell"><span class="rh-meta-k">Bidirectional Flows</span><span class="rh-meta-v">${s.flow_count || 0}</span></div>
        <div class="rh-meta-cell"><span class="rh-meta-k">Capture Duration</span><span class="rh-meta-v">${pc.duration_s ?? s.duration_sec ?? 0}s</span></div>
        <div class="rh-meta-cell"><span class="rh-meta-k">DNS / HTTP / TLS</span><span class="rh-meta-v">${s.dns_count || 0} / ${s.http_count || 0} / ${s.tls_count || 0}</span></div>
        <div class="rh-meta-cell"><span class="rh-meta-k">SMB / Auth / Decrypted</span><span class="rh-meta-v">${s.smb_count || 0} / ${s.auth_count || 0} / ${s.tls_decrypted_count || 0}</span></div>
        <div class="rh-meta-cell"><span class="rh-meta-k">Carved Objects</span><span class="rh-meta-v">${s.carved_count || 0}</span></div>
        <div class="rh-meta-cell"><span class="rh-meta-k">Behavioral Anomalies</span><span class="rh-meta-v ${(s.anomaly_count || 0) ? "bad" : "ok"}">${s.anomaly_count || 0}</span></div>
      </div>
      <div class="upd-meta-bar" style="border:none;border-radius:0;border-top:1px solid var(--border);">
        <span class="mono muted" style="font-size:11px;">Window: <strong style="color:var(--text);">${escapeHtml(pc.capture_start || "—")}</strong> &rarr; <strong style="color:var(--text);">${escapeHtml(pc.capture_end || "—")}</strong></span>
        <span style="display:inline-flex;gap:5px;flex-wrap:wrap;">
          ${protoEntries.map(([k, v]) => `<span class="kbn-src-badge">${escapeHtml(k)}: ${v}</span>`).join("") || `<span class="muted mono">—</span>`}
        </span>
      </div>
    </div>`);

  if (pc.anomalies?.length) {
    panes.overview.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <span>Pattern-Free Behavioral &amp; Statistical Network Anomalies (${pc.anomalies.length})</span>
          <div class="kbn-seg-group" id="pcap-anom-sev-group">
            <button type="button" class="kbn-sev-btn active" data-sev="all">All</button>
            <button type="button" class="kbn-sev-btn sev-high" data-sev="high">High</button>
            <button type="button" class="kbn-sev-btn sev-med" data-sev="medium">Medium</button>
            <button type="button" class="kbn-sev-btn" data-sev="info">Info</button>
          </div>
        </div>
        <div class="kbn-table-scroll" style="max-height:360px;">
          <table class="kbn-table">
            <thead>
              <tr>
                <th style="width:84px;">Severity</th>
                <th style="width:140px;">Category</th>
                <th style="width:230px;">Finding</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              ${pc.anomalies.map((a) => {
                const sv = String(a.severity || "info").toLowerCase();
                return `
                  <tr class="kbn-row ${sevCls(sv)} pcap-anom-row" data-sev="${escapeHtml(sv)}">
                    <td><span class="fa-badge ${sevCls(sv)}">${escapeHtml(sv.toUpperCase())}</span></td>
                    <td><span class="kbn-cat-badge">${escapeHtml(a.category || "Network")}</span></td>
                    <td style="font-weight:600;color:var(--text);">${escapeHtml(a.title)}</td>
                    <td class="mono kbn-msg">${escapeHtml(a.detail)}</td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>
      </div>`);
  } else {
    panes.overview.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head">Pattern-Free Behavioral &amp; Statistical Network Anomalies (0)</div>
        <div style="padding:10px 12px;" class="muted mono">No beaconing, port-scan, exfiltration, or statistical DNS anomalies detected.</div>
      </div>`);
  }

  if (pc.smb?.length || pc.auth?.length || pc.tls_decrypted?.length) {
    if (pc.auth?.length) {
      panes.overview.push(`
        <div class="activity-block kbn-table-card">
          <div class="pane-head kbn-table-head">Kerberos v5 &amp; NTLMSSP Authentication Summary (${pc.auth.length})</div>
          <div class="kbn-table-scroll" style="max-height:260px;">
            <table class="kbn-table">
              <thead><tr><th>Pkt</th><th>Protocol / Stage</th><th>Domain / User</th><th>Endpoints</th><th>Detail</th></tr></thead>
              <tbody>
                ${pc.auth.map((a) => `
                  <tr class="kbn-row sev-info">
                    <td class="mono muted">#${a.pkt}</td>
                    <td><span class="kbn-cat-badge">${escapeHtml(a.protocol)}</span> <span class="mono">${escapeHtml(a.stage)}</span></td>
                    <td class="mono">${escapeHtml([a.domain, a.username].filter(Boolean).join("\\") || "—")}</td>
                    <td class="mono muted">${escapeHtml(a.src_ip)} &rarr; ${escapeHtml(a.dst_ip)}</td>
                    <td class="mono">${escapeHtml(a.detail || "—")}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>
        </div>`);
    }
    if (pc.smb?.length) {
      panes.overview.push(`
        <div class="activity-block kbn-table-card">
          <div class="pane-head kbn-table-head">SMB2 / SMB3 Activity (${pc.smb.length} ops · ${(pc.smb_files || []).length} transferred file(s))</div>
          <div class="kbn-table-scroll" style="max-height:260px;">
            <table class="kbn-table">
              <thead><tr><th>Pkt</th><th>Command</th><th>Endpoints</th><th>Share / Filename</th><th>Status</th></tr></thead>
              <tbody>
                ${pc.smb.slice(0, 80).map((m) => `
                  <tr class="kbn-row sev-info">
                    <td class="mono muted">#${m.pkt}</td>
                    <td><span class="kbn-cat-badge">${escapeHtml(m.command)}${m.is_response ? " RESP" : ""}</span></td>
                    <td class="mono muted">${escapeHtml(m.src_ip)} &rarr; ${escapeHtml(m.dst_ip)}</td>
                    <td class="mono">${escapeHtml(m.share_path || m.filename || m.file_id || "—")}</td>
                    <td class="mono muted">${escapeHtml(m.status || "—")}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>
        </div>`);
    }
    if (pc.tls_decrypted?.length) {
      panes.overview.push(`
        <div class="activity-block kbn-table-card">
          <div class="pane-head kbn-table-head">SSLKEYLOGFILE TLS Decryption (${pc.tls_decrypted.length} matched flow(s))</div>
          <div style="padding:8px 10px;display:flex;flex-direction:column;gap:8px;">
            ${pc.tls_decrypted.map((d) => `
              <div style="border:1px solid var(--border);border-radius:3px;padding:6px 8px;background:var(--bg);">
                <div class="mono" style="font-size:11.5px;margin-bottom:4px;"><strong>${escapeHtml(d.sni || d.flow_id)}</strong> (${escapeHtml(d.tls_version)}) · Keys: ${escapeHtml((d.matched_labels || []).join(", "))}</div>
                ${(d.decrypted_records || []).map((r) => `<pre style="margin:4px 0 0;max-height:120px;overflow:auto;">[${escapeHtml(r.direction)}] ${escapeHtml(r.preview)}</pre>`).join("") || `<div class="muted mono" style="font-size:11px;">Key matched; no TLS 1.3 application records decrypted.</div>`}
              </div>`).join("")}
          </div>
        </div>`);
    }
  }

  // --- TAB 2: TCP / UDP Conversations (single-click -> Follow Stream Modal) ---
  if (pc.flows?.length) {
    const maxFlowBytes = Math.max(1, ...pc.flows.map((f) => (f.bytes_fwd || 0) + (f.bytes_rev || 0)));
    panes.flows.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <span>TCP / UDP Conversations (${pc.flows.length} · click any flow to Follow Stream)</span>
          <div style="display:flex;align-items:center;gap:8px;">
            <span class="kbn-hits-badge" id="pcap-flow-cnt">${pc.flows.length} flows</span>
            <input type="text" id="pcap-flow-filter" class="kbn-search-input" placeholder="Filter IP, port, proto, flags..." style="width:220px;height:24px;padding:2px 8px;background:var(--bg);border:1px solid var(--border);border-radius:3px;" />
          </div>
        </div>
        <div class="kbn-table-scroll" style="max-height:520px;">
          <table class="kbn-table">
            <thead>
              <tr>
                <th style="width:78px;">Proto</th>
                <th>Source</th>
                <th>Destination</th>
                <th style="width:62px;">Pkts</th>
                <th style="width:185px;">Volume (Out / In)</th>
                <th style="width:74px;">Entropy</th>
                <th style="width:82px;">Jitter CV</th>
                <th style="width:86px;">Flags</th>
              </tr>
            </thead>
            <tbody>
              ${pc.flows.map((f) => {
                const sb = `${f.app_proto} ${f.src_ip}:${f.src_port} ${f.dst_ip}:${f.dst_port} ${f.flags}`.toLowerCase();
                const totB = (f.bytes_fwd || 0) + (f.bytes_rev || 0);
                const pct = Math.max(4, Math.round((totB / maxFlowBytes) * 100));
                const isBeacon = f.jitter_cv !== null && f.jitter_cv !== undefined && f.jitter_cv < 0.2;
                const rowSev = isBeacon ? "sev-high" : (f.entropy >= 7.5 ? "sev-medium" : "sev-info");
                return `
                  <tr class="kbn-row ${rowSev} mf-net-row pcap-flow-row" data-fid="${escapeHtml(f.id)}" data-search="${escapeHtml(sb)}" style="cursor:pointer;" title="Click to follow reassembled stream">
                    <td><span class="kbn-src-badge">${escapeHtml(f.app_proto || f.proto)}</span></td>
                    <td class="mono mf-net-link">${escapeHtml(f.src_ip)}:${f.src_port}</td>
                    <td class="mono">${escapeHtml(f.dst_ip)}:${f.dst_port}</td>
                    <td class="mono muted">${f.packets}</td>
                    <td>
                      <div style="display:flex;flex-direction:column;gap:3px;">
                        <span class="mono muted" style="font-size:10.5px;">${formatBytes(f.bytes_fwd || 0)} / ${formatBytes(f.bytes_rev || 0)}</span>
                        <div class="rh-bar-track"><div class="rh-bar-fill" style="width:${pct}%;background:${isBeacon ? "#ef4444" : "#3b82f6"};"></div></div>
                      </div>
                    </td>
                    <td class="mono" style="color:${f.entropy >= 7.5 ? "#fbbf24" : "inherit"};">${f.entropy ?? "—"}</td>
                    <td class="mono" style="color:${isBeacon ? "#f87171" : "var(--muted)"};font-weight:${isBeacon ? "700" : "400"};">${f.jitter_cv !== null && f.jitter_cv !== undefined ? f.jitter_cv : "—"}</td>
                    <td><span class="kbn-cat-badge">${escapeHtml(f.flags || "—")}</span></td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>
      </div>`);
  } else {
    panes.flows.push(`<div class="activity-block kbn-table-card"><div class="pane-head kbn-table-head">TCP / UDP Conversations (0)</div><div style="padding:10px 12px;" class="muted mono">No IP flows decoded.</div></div>`);
  }

  // --- TAB 3: DNS Queries & Answers ---
  if (pc.dns?.length) {
    panes.dns.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <span>DNS Queries &amp; Answers (${pc.dns.length})</span>
          <input type="text" id="pcap-dns-filter" class="kbn-search-input" placeholder="Filter domain, answer, type..." style="width:220px;height:24px;padding:2px 8px;background:var(--bg);border:1px solid var(--border);border-radius:3px;" />
        </div>
        <div class="kbn-table-scroll" style="max-height:520px;">
          <table class="kbn-table">
            <thead>
              <tr>
                <th style="width:58px;">Pkt</th>
                <th style="width:62px;">Dir</th>
                <th style="width:66px;">Type</th>
                <th>Query Name (QNAME)</th>
                <th>Answers</th>
                <th style="width:120px;">Entropy</th>
                <th style="width:170px;">Statistical Note</th>
              </tr>
            </thead>
            <tbody>
              ${pc.dns.map((d) => {
                const sb = `${d.qname} ${d.qtype} ${(d.answers || []).join(" ")} ${d.anomaly || ""}`.toLowerCase();
                const ent = Number(d.entropy || 0);
                const entPct = Math.min(100, Math.round((ent / 6.0) * 100));
                const isAnom = Boolean(d.anomaly) || ent >= 3.85;
                return `
                  <tr class="kbn-row ${isAnom ? "sev-high" : "sev-info"} pcap-dns-row" data-search="${escapeHtml(sb)}">
                    <td class="mono muted">${d.pkt}</td>
                    <td><span class="kbn-cat-badge">${d.is_response ? "RESP" : "QRY"}</span></td>
                    <td><span class="kbn-src-badge">${escapeHtml(d.qtype)}</span></td>
                    <td class="mono kbn-msg">${escapeHtml(d.qname)}</td>
                    <td class="mono muted" style="font-size:11px;">${escapeHtml((d.answers || []).join(", ") || "—")}</td>
                    <td>
                      <div class="rh-count-cell">
                        <span class="rh-count-num" style="color:${isAnom ? "#f87171" : "var(--text)"};">${ent}</span>
                        <div class="rh-bar-track"><div class="rh-bar-fill" style="width:${entPct}%;background:${isAnom ? "#ef4444" : "#3b82f6"};"></div></div>
                      </div>
                    </td>
                    <td>${d.anomaly ? `<span class="fa-badge sev-high">${escapeHtml(d.anomaly)}</span>` : `<span class="muted">—</span>`}</td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>
      </div>`);
  } else {
    panes.dns.push(`<div class="activity-block kbn-table-card"><div class="pane-head kbn-table-head">DNS Queries &amp; Answers (0)</div><div style="padding:10px 12px;" class="muted mono">No DNS traffic captured.</div></div>`);
  }

  // --- TAB 4: HTTP & TLS (Spacious Dedicated Sub-Views + KPI Summary) ---
  const tlsList = pc.tls || [];
  const httpList = pc.http || [];
  if (tlsList.length || httpList.length) {
    const uniqSnis = new Set(tlsList.map((t) => t.sni).filter(Boolean)).size;
    const uniqJa3 = new Set(tlsList.map((t) => t.ja3).filter(Boolean)).size;
    const uniqHosts = new Set(httpList.map((h) => h.host || `${h.dst_ip}:${h.dst_port}`).filter(Boolean)).size;
    const defaultHtView = tlsList.length ? "tls" : "http";

    panes.httptls.push(`
      <div class="activity-block kbn-table-card" style="margin-bottom:10px;">
        <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
          <div class="kbn-seg-group" id="pcap-ht-seg">
            <button type="button" class="kbn-seg-btn${defaultHtView === "tls" ? " active" : ""}" data-ht="tls">TLS / JA3 (${tlsList.length})</button>
            <button type="button" class="kbn-seg-btn${defaultHtView === "http" ? " active" : ""}" data-ht="http">HTTP/1.x (${httpList.length})</button>
          </div>
          <div style="display:flex;align-items:center;gap:8px;flex:1;justify-content:flex-end;min-width:220px;">
            <span class="kbn-hits-badge" id="pcap-ht-cnt">${defaultHtView === "tls" ? tlsList.length : httpList.length} hits</span>
            <input type="text" id="pcap-ht-filter" class="kbn-search-input" placeholder="Search SNI, JA3, Host, URI, User-Agent, IP..." style="width:min(320px,100%);height:25px;padding:2px 9px;background:var(--bg);border:1px solid var(--border);border-radius:3px;" />
          </div>
        </div>
        <div class="rh-meta-grid" style="border-bottom:none;">
          <div class="rh-meta-cell"><span class="rh-meta-k">TLS Handshakes</span><span class="rh-meta-v">${tlsList.length}</span></div>
          <div class="rh-meta-cell"><span class="rh-meta-k">Unique SNIs</span><span class="rh-meta-v">${uniqSnis}</span></div>
          <div class="rh-meta-cell"><span class="rh-meta-k">Unique JA3 Hashes</span><span class="rh-meta-v">${uniqJa3}</span></div>
          <div class="rh-meta-cell"><span class="rh-meta-k">HTTP Transactions / Hosts</span><span class="rh-meta-v">${httpList.length} / ${uniqHosts}</span></div>
        </div>
      </div>

      <div id="pcap-ht-pane-tls" class="${defaultHtView === "tls" ? "" : "hidden"}">
        <div class="activity-block kbn-table-card" style="margin:0 0 10px;">
          <div class="pane-head kbn-table-head">SSLKEYLOGFILE TLS 1.3 Decryption</div>
          <div style="padding:8px 10px;display:flex;gap:8px;align-items:flex-start;">
            <textarea id="pcap-keylog-input" rows="2" placeholder="Paste NSS SSLKEYLOGFILE lines (CLIENT_TRAFFIC_SECRET_0 / SERVER_TRAFFIC_SECRET_0)..." style="flex:1;font-family:var(--mono);font-size:11px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:3px;padding:5px 7px;"></textarea>
            <button type="button" class="btn btn-primary btn-sm" id="pcap-decrypt-btn">Decrypt TLS</button>
          </div>
        </div>
        ${tlsList.length ? `
          <div class="activity-block kbn-table-card" style="margin:0;">
            <div class="pane-head kbn-table-head">TLS ClientHello Handshakes — SNI &amp; JA3 Fingerprints (click JA3 to copy)</div>
            <div class="kbn-table-scroll" style="max-height:520px;">
              <table class="kbn-table">
                <thead>
                  <tr>
                    <th style="width:104px;">Packet / Ver</th>
                    <th>SNI Hostname &amp; Endpoint</th>
                    <th style="width:360px;">JA3 / JA4 / JA4S Fingerprints</th>
                  </tr>
                </thead>
                <tbody>
                  ${tlsList.map((t) => {
                    const sb = `${t.pkt} ${t.src_ip} ${t.dst_ip}:${t.dst_port} ${t.sni} ${t.ja3} ${t.ja4 || ""} ${t.ja4s || ""} ${t.tls_version}`.toLowerCase();
                    return `
                      <tr class="kbn-row sev-info pcap-tls-row" data-search="${escapeHtml(sb)}">
                        <td style="padding:8px 10px;">
                          <div class="mono muted" style="font-size:11px;">#${t.pkt}</div>
                          <div style="margin-top:3px;"><span class="kbn-cat-badge">${escapeHtml(t.tls_version)}</span></div>
                        </td>
                        <td style="padding:8px 10px;">
                          <div style="margin-bottom:4px;"><span class="kbn-src-badge" style="font-size:11.5px;padding:2px 7px;">${escapeHtml(t.sni || "(no SNI)")}</span>${t.alpn ? ` <span class="kbn-cat-badge">${escapeHtml(t.alpn)}</span>` : ""}</div>
                          <div class="mono muted" style="font-size:11px;">${escapeHtml(t.src_ip)} &rarr; ${escapeHtml(t.dst_ip)}:${t.dst_port}</div>
                        </td>
                        <td style="padding:8px 10px;">
                          <div class="mono pcap-copy-ja3" data-copy="${escapeHtml(t.ja3 || "")}" style="cursor:pointer;font-size:11px;color:#93c5fd;" title="Click to copy JA3 MD5">JA3: ${escapeHtml(t.ja3)}</div>
                          ${t.ja4 ? `<div class="mono pcap-copy-ja3" data-copy="${escapeHtml(t.ja4)}" style="cursor:pointer;font-size:11px;color:#34d399;margin-top:2px;" title="Click to copy JA4">JA4: ${escapeHtml(t.ja4)}</div>` : ""}
                          ${t.ja4s ? `<div class="mono pcap-copy-ja3" data-copy="${escapeHtml(t.ja4s)}" style="cursor:pointer;font-size:11px;color:#fbbf24;margin-top:2px;" title="Click to copy JA4S">JA4S: ${escapeHtml(t.ja4s)}</div>` : ""}
                          <div class="mono muted" style="font-size:10.5px;margin-top:2px;">${t.cipher_count} cipher suites${t.selected_cipher ? ` · selected ${escapeHtml(t.selected_cipher)}` : ""}</div>
                        </td>
                      </tr>`;
                  }).join("")}
                </tbody>
              </table>
            </div>
          </div>` : `<div class="activity-block kbn-table-card"><div style="padding:12px;" class="muted mono">No TLS ClientHello handshakes captured.</div></div>`}
      </div>

      <div id="pcap-ht-pane-http" class="${defaultHtView === "http" ? "" : "hidden"}">
        ${httpList.length ? `
          <div class="activity-block kbn-table-card" style="margin:0;">
            <div class="pane-head kbn-table-head">HTTP/1.x Transactions (click any row to Follow Stream)</div>
            <div class="kbn-table-scroll" style="max-height:520px;">
              <table class="kbn-table">
                <thead>
                  <tr>
                    <th style="width:92px;">Packet</th>
                    <th>Host &amp; Request / Response</th>
                    <th style="width:270px;">Content-Type &amp; User-Agent</th>
                  </tr>
                </thead>
                <tbody>
                  ${httpList.map((h) => {
                    const line = String(h.first_line || "");
                    const firstTok = line.split(" ")[0] || "HTTP";
                    const isResp = firstTok.startsWith("HTTP/");
                    const sb = `${h.pkt} ${h.host || ""} ${h.dst_ip}:${h.dst_port} ${line} ${h.user_agent || ""} ${h.content_type || ""}`.toLowerCase();
                    return `
                      <tr class="kbn-row sev-info mf-net-row pcap-flow-row pcap-http-row" data-fid="${escapeHtml(h.flow_id)}" data-search="${escapeHtml(sb)}" style="cursor:pointer;">
                        <td style="padding:8px 10px;">
                          <div class="mono muted" style="font-size:11px;">#${h.pkt}</div>
                          <div style="margin-top:3px;"><span class="${isResp ? "rh-status-pill valid" : "kbn-src-badge"}" style="font-size:9.5px;padding:1px 6px;">${escapeHtml(firstTok)}</span></div>
                        </td>
                        <td style="padding:8px 10px;">
                          <div style="margin-bottom:4px;"><span class="kbn-cat-badge" style="color:#fbbf24;border-color:rgba(245,158,11,0.35);">${escapeHtml(h.host || `${h.dst_ip}:${h.dst_port}`)}</span></div>
                          <div class="mono kbn-msg" style="font-size:11.5px;line-height:1.45;">${escapeHtml(line)}</div>
                        </td>
                        <td style="padding:8px 10px;">
                          <div style="margin-bottom:3px;">${h.content_type ? `<span class="kbn-cat-badge">${escapeHtml(h.content_type)}</span>` : `<span class="muted mono" style="font-size:10.5px;">—</span>`}</div>
                          <div class="muted" style="font-size:11px;line-height:1.35;word-break:break-word;">${escapeHtml(h.user_agent || "—")}</div>
                        </td>
                      </tr>`;
                  }).join("")}
                </tbody>
              </table>
            </div>
          </div>` : `<div class="activity-block kbn-table-card"><div style="padding:12px;" class="muted mono">No HTTP/1.x transactions captured.</div></div>`}
      </div>`);
  } else {
    panes.httptls.push(`<div class="activity-block kbn-table-card"><div class="pane-head kbn-table-head">HTTP &amp; TLS</div><div style="padding:10px 12px;" class="muted mono">No HTTP/1.x or TLS ClientHello handshakes captured.</div></div>`);
  }

  // --- TAB 5: Carved Transferred Objects ---
  if (pc.carved_objects?.length) {
    panes.objects.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;">
          <span>Carved Transferred Objects (${pc.carved_objects.length} · PE / ELF / ZIP / PDF from TCP streams)</span>
          <span class="rh-status-pill tampered">${pc.carved_objects.length} PAYLOAD(S)</span>
        </div>
        <div class="kbn-table-scroll" style="max-height:360px;">
          <table class="kbn-table">
            <thead>
              <tr>
                <th style="width:56px;">#</th>
                <th style="width:165px;">Object Type</th>
                <th>Source TCP Flow</th>
                <th style="width:105px;">Size</th>
                <th style="width:135px;">Action</th>
              </tr>
            </thead>
            <tbody>
              ${pc.carved_objects.map((o) => `
                <tr class="kbn-row sev-high">
                  <td class="mono muted">${o.index}</td>
                  <td><span class="fa-badge sev-high">${escapeHtml(o.kind)}</span></td>
                  <td class="mono mf-net-link pcap-flow-row" data-fid="${escapeHtml(o.flow_id)}" style="cursor:pointer;" title="Click to Follow Stream">${escapeHtml(o.flow_id)}</td>
                  <td class="mono">${formatBytes(o.size || 0)}</td>
                  <td><button type="button" class="btn-xs btn-primary pcap-extract-btn" data-idx="${o.index}">Extract &amp; Load</button></td>
                </tr>`).join("")}
            </tbody>
          </table>
        </div>
      </div>`);
  } else {
    panes.objects.push(`<div class="activity-block kbn-table-card"><div class="pane-head kbn-table-head">Carved Transferred Objects (0)</div><div style="padding:10px 12px;" class="muted mono">No PE, ELF, ZIP, or PDF objects carved from streams.</div></div>`);
  }

  // --- TAB 6: Packet List ---
  if (pc.packets?.length) {
    panes.packets.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <span>Packet List (first ${pc.packets.length} of ${s.packet_count || pc.packets.length} packets · click to Follow Stream)</span>
          <input type="text" id="pcap-pkt-filter" class="kbn-search-input" placeholder="Filter src, dst, proto, info..." style="width:220px;height:24px;padding:2px 8px;background:var(--bg);border:1px solid var(--border);border-radius:3px;" />
        </div>
        <div class="kbn-table-scroll" style="max-height:520px;">
          <table class="kbn-table">
            <thead>
              <tr>
                <th style="width:58px;">No.</th>
                <th style="width:155px;">Timestamp</th>
                <th style="width:130px;">Source</th>
                <th style="width:130px;">Destination</th>
                <th style="width:74px;">Proto</th>
                <th style="width:66px;">Len</th>
                <th>Info</th>
              </tr>
            </thead>
            <tbody>
              ${pc.packets.map((p) => {
                const sb = `${p.no} ${p.src} ${p.dst} ${p.proto} ${p.info}`.toLowerCase();
                return `
                  <tr class="kbn-row sev-info mf-net-row pcap-flow-row pcap-pkt-row" data-fid="${escapeHtml(p.flow_id)}" data-search="${escapeHtml(sb)}" style="cursor:pointer;">
                    <td class="mono muted">${p.no}</td>
                    <td class="mono kbn-ts">${escapeHtml(p.timestamp)}</td>
                    <td class="mono mf-net-link">${escapeHtml(p.src)}</td>
                    <td class="mono">${escapeHtml(p.dst)}</td>
                    <td><span class="kbn-src-badge">${escapeHtml(p.proto)}</span></td>
                    <td class="mono muted">${p.length}</td>
                    <td class="mono kbn-msg" style="font-size:11px;">${escapeHtml(p.info)}</td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>
      </div>`);
  } else {
    panes.packets.push(`<div class="activity-block kbn-table-card"><div class="pane-head kbn-table-head">Packet List (0)</div><div style="padding:10px 12px;" class="muted mono">No packets decoded.</div></div>`);
  }

  const tabDefs = [
    { id: "overview", label: "Overview", cnt: s.anomaly_count || 0 },
    { id: "flows", label: "Flows", cnt: s.flow_count || 0 },
    { id: "dns", label: "DNS", cnt: s.dns_count || 0 },
    { id: "httptls", label: "HTTP & TLS", cnt: (s.http_count || 0) + (s.tls_count || 0) },
    { id: "objects", label: "Carved Files", cnt: s.carved_count || 0 },
    { id: "packets", label: "Packets", cnt: s.packet_count || 0 },
  ];

  host.innerHTML = `
    <div class="mf-subtabs" role="tablist">
      ${tabDefs.map((tb) => `
        <button type="button" class="mf-subtab-btn${tb.id === activeTab ? " active" : ""}" data-pcaptab="${tb.id}" role="tab">
          ${escapeHtml(tb.label)}<span class="mf-subtab-cnt">${escapeHtml(String(tb.cnt))}</span>
        </button>`).join("")}
    </div>
    <div style="padding:8px;">
      ${tabDefs.map((tb) => `<div class="mf-subtab-pane${tb.id === activeTab ? "" : " hidden"}" data-pcaptab-pane="${tb.id}">${panes[tb.id].join("")}</div>`).join("")}
    </div>`;

  $$("#insp-pcap-body .mf-subtab-btn").forEach((btn) =>
    btn.addEventListener("click", () => switchPcapTab(btn.dataset.pcaptab))
  );
  $$("#pcap-anom-sev-group .kbn-sev-btn").forEach((btn) =>
    btn.addEventListener("click", () => {
      $$("#pcap-anom-sev-group .kbn-sev-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const sev = btn.dataset.sev;
      $$("#insp-pcap-body .pcap-anom-row").forEach((r) => {
        r.classList.toggle("hidden", sev !== "all" && r.dataset.sev !== sev);
      });
    })
  );
  $("#pcap-flow-filter")?.addEventListener("input", (e) => {
    const q = (e.target.value || "").trim().toLowerCase();
    let vis = 0;
    $$("#insp-pcap-body .pcap-flow-row").forEach((r) => {
      if (r.dataset.search !== undefined && !r.classList.contains("pcap-pkt-row")) {
        const hide = Boolean(q && !r.dataset.search.includes(q));
        r.classList.toggle("hidden", hide);
        if (!hide) vis++;
      }
    });
    const cntEl = $("#pcap-flow-cnt");
    if (cntEl) cntEl.textContent = `${vis} flows`;
  });
  $("#pcap-dns-filter")?.addEventListener("input", (e) => {
    const q = (e.target.value || "").trim().toLowerCase();
    $$("#insp-pcap-body .pcap-dns-row").forEach((r) => r.classList.toggle("hidden", Boolean(q && !r.dataset.search.includes(q))));
  });
  const applyHtFilter = () => {
    const q = ($("#pcap-ht-filter")?.value || "").trim().toLowerCase();
    const activeBtn = $("#pcap-ht-seg .kbn-seg-btn.active");
    const mode = activeBtn ? activeBtn.dataset.ht : "tls";
    const sel = mode === "http" ? "#insp-pcap-body .pcap-http-row" : "#insp-pcap-body .pcap-tls-row";
    let vis = 0;
    $$(sel).forEach((r) => {
      const hide = Boolean(q && !(r.dataset.search || "").includes(q));
      r.classList.toggle("hidden", hide);
      if (!hide) vis++;
    });
    const cnt = $("#pcap-ht-cnt");
    if (cnt) cnt.textContent = `${vis} hits`;
  };
  $$("#pcap-ht-seg .kbn-seg-btn").forEach((b) =>
    b.addEventListener("click", () => {
      $$("#pcap-ht-seg .kbn-seg-btn").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      const m = b.dataset.ht;
      $("#pcap-ht-pane-tls")?.classList.toggle("hidden", m !== "tls");
      $("#pcap-ht-pane-http")?.classList.toggle("hidden", m !== "http");
      applyHtFilter();
    })
  );
  $("#pcap-ht-filter")?.addEventListener("input", applyHtFilter);
  $("#pcap-decrypt-btn")?.addEventListener("click", async () => {
    const kl = ($("#pcap-keylog-input")?.value || "").trim();
    if (!kl || !state.selectedSample) return;
    try {
      setLoading("#subtab-pcap", true, "Decrypting TLS traffic with SSLKEYLOGFILE...");
      const dec = await api(`/api/pcap/${encodeURIComponent(state.selectedSample)}/decrypt`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ keylog: kl }),
      });
      state.pcapSubTab = "overview";
      renderPcap(dec);
    } catch (err) {
      await showAlert("TLS Decryption Error", err.message);
    } finally {
      setLoading("#subtab-pcap", false);
    }
  });
  $("#pcap-pkt-filter")?.addEventListener("input", (e) => {
    const q = (e.target.value || "").trim().toLowerCase();
    $$("#insp-pcap-body .pcap-pkt-row").forEach((r) => r.classList.toggle("hidden", Boolean(q && !r.dataset.search.includes(q))));
  });
  $$("#insp-pcap-body .pcap-copy-ja3").forEach((td) =>
    td.addEventListener("click", () => {
      const val = td.dataset.copy || "";
      if (!val) return;
      navigator.clipboard?.writeText(val).catch(() => {});
      showToast(`Copied JA3 MD5: ${val}`);
    })
  );
  $$("#insp-pcap-body .pcap-flow-row").forEach((row) =>
    row.addEventListener("click", () => {
      if (!state.selectedSample || !row.dataset.fid) return;
      openPcapFlowModal(row.dataset.fid);
    })
  );
  $$("#insp-pcap-body .pcap-extract-btn").forEach((btn) =>
    btn.addEventListener("click", async (e) => {
      e.stopPropagation();
      if (!state.selectedSample) return;
      try {
        const res = await api(`/api/pcap/${encodeURIComponent(state.selectedSample)}/extract`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ index: Number(btn.dataset.idx) }),
        });
        showToast(res.message || `Extracted ${res.filename}`);
        await loadSamples();
        if (res.filename) selectSample(res.filename);
      } catch (err) {
        showToast(`PCAP extract failed: ${err.message}`);
      }
    })
  );
}

async function openPcapFlowModal(flowId) {
  if (!state.selectedSample) return;
  document.querySelectorAll(".mf-proc-modal-backdrop").forEach((el) => el.remove());

  const backdrop = document.createElement("div");
  backdrop.className = "ui-modal-backdrop mf-proc-modal-backdrop";
  backdrop.innerHTML = `
    <div class="ui-modal" style="width:min(900px,94vw);max-height:86vh;">
      <div class="win-titlebar" style="cursor:default;">
        <span class="win-title">Follow Stream — ${escapeHtml(flowId)}</span>
        <div class="win-controls"><button type="button" class="win-btn" id="pcap-flow-close-btn">x</button></div>
      </div>
      <div id="pcap-flow-body" style="padding:12px;overflow-y:auto;flex:1 1 auto;font-size:12px;">
        <div class="muted mono">Reassembling stream...</div>
      </div>
    </div>`;
  document.body.appendChild(backdrop);

  const closeModal = () => {
    document.removeEventListener("keydown", onEsc);
    backdrop.remove();
  };
  const onEsc = (e) => { if (e.key === "Escape") closeModal(); };
  document.addEventListener("keydown", onEsc);
  backdrop.addEventListener("click", (e) => { if (e.target === backdrop) closeModal(); });
  backdrop.querySelector("#pcap-flow-close-btn")?.addEventListener("click", closeModal);

  const colorizeAsciiStream = (rawText, searchQuery = "") => {
    const raw = rawText || "(no payload)";
    const hlSearch = (html) => {
      if (!searchQuery) return html;
      const safeQ = escapeHtml(searchQuery).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const re = new RegExp(safeQ, "gi");
      return html.replace(/(<[^>]+>)|([^<]+)/g, (m, tag, txt) =>
        tag ? tag : txt.replace(re, (hit) => `<mark class="pcap-hl">${hit}</mark>`)
      );
    };
    const lines = raw.split("\n").map((ln) => {
      // HTTP request line: GET /foo HTTP/1.1
      const reqM = ln.match(/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)(\s+)(\S+)(\s+)(HTTP\/\d\.\d)(.*)$/);
      if (reqM) {
        return `<span class="ps-method">${escapeHtml(reqM[1])}</span>${reqM[2]}<span class="ps-uri">${escapeHtml(reqM[3])}</span>${reqM[4]}<span class="ps-ver">${escapeHtml(reqM[5])}</span>${escapeHtml(reqM[6])}`;
      }
      // HTTP response line: HTTP/1.1 200 OK
      const respM = ln.match(/^(HTTP\/\d\.\d)(\s+)(\d{3})(\s*.*)$/);
      if (respM) {
        const code = Number(respM[3]);
        const cls = code >= 400 ? "ps-err" : "ps-ok";
        return `<span class="ps-ver">${escapeHtml(respM[1])}</span>${respM[2]}<span class="${cls}">${escapeHtml(respM[3])}${escapeHtml(respM[4])}</span>`;
      }
      // Header line: Key: Value
      const hdrM = ln.match(/^([A-Za-z][A-Za-z0-9-]{1,36})(:)(\s*)(.*)$/);
      if (hdrM) {
        return `<span class="ps-hdr-k">${escapeHtml(hdrM[1])}:</span>${hdrM[3]}${escapeHtml(hdrM[4])}`;
      }
      // General payload line: dim binary dot runs, highlight URLs & IPv4s
      let esc = escapeHtml(ln);
      esc = esc.replace(/(https?:\/\/[^\s&lt;&gt;"']+)/g, `<span class="ps-url">$1</span>`);
      esc = esc.replace(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/g, `<span class="ps-ip">$1</span>`);
      esc = esc.replace(/(\.{3,})/g, `<span class="ps-dots">$1</span>`);
      return esc;
    });
    return hlSearch(lines.join("\n"));
  };

  const renderHexGrid = (hexStr) => {
    if (!hexStr) return `<div class="muted mono" style="padding:10px 12px;">(no payload bytes)</div>`;
    const leftRows = [];
    const asciiTokens = [];
    for (let i = 0; i < hexStr.length; i += 32) {
      const slice = hexStr.slice(i, i + 32);
      const left = [];
      const right = [];
      for (let j = 0; j < 32; j += 2) {
        if (j < slice.length) {
          const hx = slice.slice(j, j + 2);
          const b = parseInt(hx, 16);
          const cls = b === 0 ? "hb-zero" : (b >= 0x20 && b <= 0x7e ? "hb-print" : "hb-hi");
          const span = `<span class="${cls}">${hx}</span>`;
          if (j < 16) left.push(span); else right.push(span);
          asciiTokens.push(b >= 0x20 && b <= 0x7e ? `<span class="ha-chr">${escapeHtml(String.fromCharCode(b))}</span>` : `<span class="ha-dot">.</span>`);
        } else {
          if (j < 16) left.push("  "); else right.push("  ");
        }
      }
      leftRows.push(`<div class="pcap-hex-line"><span class="pcap-hex-off">0x${(i / 2).toString(16).padStart(6, "0")}</span><span class="pcap-hex-bytes"><span>${left.join(" ")}</span><span>${right.join(" ")}</span></span></div>`);
    }
    return `
      <div class="pcap-hex-split" id="pcap-hex-split">
        <div class="pcap-hex-left">${leftRows.join("")}</div>
        <div class="pcap-hex-resizer" id="pcap-hex-resizer" title="Drag left/right to resize &amp; reflow ASCII pane"></div>
        <div class="pcap-hex-right" id="pcap-hex-right"><div class="pcap-hex-ascii-flow">${asciiTokens.join("")}</div></div>
      </div>`;
  };

  try {
    const d = await api(`/api/pcap/${encodeURIComponent(state.selectedSample)}/flow?id=${encodeURIComponent(flowId)}`);
    const body = backdrop.querySelector("#pcap-flow-body");
    if (body) {
      const pkts = d.packets || [];
      const clientSrc = pkts.length ? pkts[0].src : "";
      const maxPktLen = Math.max(1, ...pkts.map((p) => Number(p.len) || 0));
      const ent = Number(d.entropy || 0);
      const asciiRaw = d.ascii_preview || "";
      const asciiLines = asciiRaw ? asciiRaw.split("\n").length : 0;
      const hexByteCount = Math.floor((d.hex_head || "").length / 2);
      body.innerHTML = `
        <div class="activity-block kbn-table-card" style="margin-bottom:10px;">
          <div class="rh-meta-grid" style="border-bottom:none;">
            <div class="rh-meta-cell"><span class="rh-meta-k">Flow ID</span><span class="rh-meta-v" title="${escapeHtml(d.flow_id)}">${escapeHtml(d.flow_id)}</span></div>
            <div class="rh-meta-cell"><span class="rh-meta-k">Packets</span><span class="rh-meta-v">${d.packet_count}</span></div>
            <div class="rh-meta-cell"><span class="rh-meta-k">Payload Size</span><span class="rh-meta-v">${formatBytes(d.payload_bytes || 0)}</span></div>
            <div class="rh-meta-cell"><span class="rh-meta-k">Shannon Entropy</span><span class="rh-meta-v ${ent >= 7.5 ? "bad" : "ok"}">${d.entropy} / 8.0</span></div>
          </div>
        </div>
        <div class="activity-block kbn-table-card" style="margin-bottom:10px;">
          <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <span style="display:inline-flex;align-items:center;gap:8px;">
              <span>Reassembled Stream (ASCII Preview)</span>
              <span class="kbn-cat-badge">${asciiRaw.length} chars · ${asciiLines} lines</span>
            </span>
            <div style="display:flex;align-items:center;gap:6px;">
              <input type="text" id="pcap-ascii-find" class="kbn-search-input" placeholder="Highlight text..." style="width:140px;height:22px;padding:1px 6px;background:var(--bg);border:1px solid var(--border);border-radius:3px;" />
              <button type="button" class="btn-xs" id="pcap-ascii-wrap-btn">Wrap: ON</button>
              <button type="button" class="btn-xs" id="pcap-flow-copy-ascii">Copy ASCII</button>
            </div>
          </div>
          <pre class="pcap-ascii-pre" id="pcap-ascii-pre">${colorizeAsciiStream(asciiRaw)}</pre>
        </div>
        <div class="activity-block kbn-table-card" style="margin-bottom:10px;">
          <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
            <span style="display:inline-flex;align-items:center;gap:8px;">
              <span>Raw Payload Hex Dump</span>
              <span class="kbn-cat-badge">${hexByteCount} B shown</span>
              <span class="muted mono" style="font-size:10px;"><span class="hb-zero">00</span> null · <span class="hb-print">41</span> ascii · <span class="hb-hi">FF</span> binary</span>
            </span>
            <button type="button" class="btn-xs" id="pcap-flow-copy-hex">Copy Hex</button>
          </div>
          <div class="pcap-hex-wrap">${renderHexGrid(d.hex_head)}</div>
        </div>
        <div class="activity-block kbn-table-card" style="margin:0;">
          <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <span style="display:inline-flex;align-items:center;gap:8px;">
              <span>Packet Timeline (${pkts.length})</span>
              <span class="kbn-hits-badge" id="pcap-ftml-cnt">${pkts.length} pkts</span>
            </span>
            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
              <div class="kbn-seg-group" id="pcap-ftml-dir-grp">
                <button type="button" class="kbn-seg-btn active" data-dir="all">All</button>
                <button type="button" class="kbn-seg-btn" data-dir="c2s">C &rarr; S</button>
                <button type="button" class="kbn-seg-btn" data-dir="s2c">S &rarr; C</button>
                <button type="button" class="kbn-seg-btn" data-dir="data">Payload &gt; 0</button>
              </div>
              <input type="text" id="pcap-ftml-filter" class="kbn-search-input" placeholder="Filter flags, IP, #..." style="width:150px;height:23px;padding:1px 7px;background:var(--bg);border:1px solid var(--border);border-radius:3px;" />
            </div>
          </div>
          <div class="kbn-table-scroll" style="max-height:300px;">
            <table class="kbn-table">
              <thead>
                <tr>
                  <th style="width:54px;">No.</th>
                  <th style="width:68px;">Dir</th>
                  <th style="width:148px;">Timestamp</th>
                  <th>Source &rarr; Destination</th>
                  <th style="width:145px;">Payload</th>
                  <th style="width:92px;">Flags</th>
                </tr>
              </thead>
              <tbody>
                ${pkts.map((p) => {
                  const isC2S = !clientSrc || p.src === clientSrc;
                  const dir = isC2S ? "c2s" : "s2c";
                  const plen = Number(p.len) || 0;
                  const pct = plen > 0 ? Math.max(5, Math.round((plen / maxPktLen) * 100)) : 0;
                  const fl = String(p.flags || "—");
                  const isRst = fl.includes("RST") || fl.includes("FIN");
                  const sb = `${p.no} ${p.timestamp} ${p.src} ${p.dst} ${fl}`.toLowerCase();
                  return `
                    <tr class="kbn-row ${isRst ? "sev-high" : (plen > 0 ? "sev-info" : "")} pcap-ftml-row" data-dir="${dir}" data-len="${plen}" data-search="${escapeHtml(sb)}">
                      <td class="mono muted">${p.no}</td>
                      <td><span class="${isC2S ? "kbn-src-badge" : "rh-status-pill valid"}" style="font-size:9.5px;padding:1px 5px;">${isC2S ? "C&rarr;S" : "S&rarr;C"}</span></td>
                      <td class="mono kbn-ts">${escapeHtml(p.timestamp)}</td>
                      <td class="mono" style="font-size:11px;">${escapeHtml(p.src)} <span class="muted">&rarr;</span> ${escapeHtml(p.dst)}</td>
                      <td>
                        <div class="rh-count-cell">
                          <span class="rh-count-num" style="min-width:46px;">${plen} B</span>
                          <div class="rh-bar-track"><div class="rh-bar-fill" style="width:${pct}%;background:${isC2S ? "#3b82f6" : "#10b981"};"></div></div>
                        </div>
                      </td>
                      <td><span class="${isRst ? "fa-badge sev-high" : "kbn-cat-badge"}">${escapeHtml(fl)}</span></td>
                    </tr>`;
                }).join("")}
              </tbody>
            </table>
          </div>
        </div>`;

      body.querySelector("#pcap-flow-copy-ascii")?.addEventListener("click", () => {
        navigator.clipboard?.writeText(d.ascii_preview || "").catch(() => {});
        showToast("Copied reassembled stream ASCII preview");
      });
      body.querySelector("#pcap-flow-copy-hex")?.addEventListener("click", () => {
        navigator.clipboard?.writeText(d.hex_head || "").catch(() => {});
        showToast("Copied raw payload hex bytes");
      });
      const resizer = body.querySelector("#pcap-hex-resizer");
      const rightPane = body.querySelector("#pcap-hex-right");
      const splitBox = body.querySelector("#pcap-hex-split");
      if (resizer && rightPane && splitBox) {
        resizer.addEventListener("mousedown", (ev) => {
          ev.preventDefault();
          resizer.classList.add("dragging");
          const startX = ev.clientX;
          const startW = rightPane.getBoundingClientRect().width;
          const maxW = Math.max(220, splitBox.getBoundingClientRect().width - 180);
          const onMove = (me) => {
            const nextW = Math.max(110, Math.min(maxW, startW + (startX - me.clientX)));
            rightPane.style.flex = `0 0 ${Math.round(nextW)}px`;
          };
          const onUp = () => {
            resizer.classList.remove("dragging");
            document.removeEventListener("mousemove", onMove);
            document.removeEventListener("mouseup", onUp);
          };
          document.addEventListener("mousemove", onMove);
          document.addEventListener("mouseup", onUp);
        });
      }
      body.querySelector("#pcap-ascii-wrap-btn")?.addEventListener("click", (ev) => {
        const pre = body.querySelector("#pcap-ascii-pre");
        if (!pre) return;
        const off = pre.classList.toggle("nowrap");
        ev.currentTarget.textContent = off ? "Wrap: OFF" : "Wrap: ON";
      });
      body.querySelector("#pcap-ascii-find")?.addEventListener("input", (ev) => {
        const pre = body.querySelector("#pcap-ascii-pre");
        if (!pre) return;
        const q = (ev.target.value || "").trim();
        pre.innerHTML = colorizeAsciiStream(asciiRaw, q);
      });

      let activeDir = "all";
      const applyFtmlFilter = () => {
        const q = (body.querySelector("#pcap-ftml-filter")?.value || "").trim().toLowerCase();
        let vis = 0;
        body.querySelectorAll(".pcap-ftml-row").forEach((r) => {
          const okDir = activeDir === "all"
            || (activeDir === "data" && Number(r.dataset.len) > 0)
            || r.dataset.dir === activeDir;
          const okTxt = !q || (r.dataset.search || "").includes(q);
          const show = okDir && okTxt;
          r.classList.toggle("hidden", !show);
          if (show) vis++;
        });
        const cntEl = body.querySelector("#pcap-ftml-cnt");
        if (cntEl) cntEl.textContent = `${vis} / ${pkts.length} pkts`;
      };
      body.querySelectorAll("#pcap-ftml-dir-grp .kbn-seg-btn").forEach((b) =>
        b.addEventListener("click", () => {
          body.querySelectorAll("#pcap-ftml-dir-grp .kbn-seg-btn").forEach((x) => x.classList.remove("active"));
          b.classList.add("active");
          activeDir = b.dataset.dir;
          applyFtmlFilter();
        })
      );
      body.querySelector("#pcap-ftml-filter")?.addEventListener("input", applyFtmlFilter);
    }
  } catch (err) {
    const body = backdrop.querySelector("#pcap-flow-body");
    if (body) body.innerHTML = `<div style="color:#f87171;" class="mono">Follow stream failed: ${escapeHtml(err.message)}</div>`;
  }
}

async function loadDocker(filename) {
  const host = $("#insp-docker-body");
  if (!host || !filename) return;
  setLoading("#subtab-docker", true, `Analyzing Docker / OCI container image (${filename})...`);
  try {
    const data = await api(`/api/docker/${encodeURIComponent(filename)}`);
    renderDocker(data);
  } catch (err) {
    host.innerHTML = `<div class="activity-block"><div class="pane-head">Docker / OCI Analysis Error</div><pre>${escapeHtml(err.message)}</pre></div>`;
  } finally {
    setLoading("#subtab-docker", false);
  }
}

function renderDocker(dk) {
  const host = $("#insp-docker-body");
  if (!host) return;
  if (!dk) {
    host.innerHTML = `
      <div class="activity-block">
        <div class="pane-head">Docker / OCI Container Image Forensics</div>
        <div style="padding:12px;">
          <p class="muted" style="margin:0 0 10px;">Supports <code>docker save</code> archives (<code>.tar</code> / <code>.tar.gz</code>) and OCI image layouts: Dockerfile history reconstruction, layer-by-layer filesystem diff, deleted/whiteout file recovery, SUID/SGID audit, ELF/PE/script discovery, and high-entropy ENV/history secret detection.</p>
          <button type="button" class="btn btn-primary btn-sm" id="docker-run-btn">Run Docker Analysis on Selected File</button>
        </div>
      </div>`;
    $("#docker-run-btn")?.addEventListener("click", () => state.selectedSample && loadDocker(state.selectedSample));
    return;
  }

  const s = dk.summary || {};
  const m = dk.meta || {};
  const activeTab = state.dockerSubTab || "overview";
  const panes = { overview: [], history: [], layers: [], binaries: [], files: [] };
  const sevBadge = (r) => {
    const k = String(r || "info").toLowerCase();
    const c = k === "high" ? "#f87171" : k === "medium" ? "#fbbf24" : "#34d399";
    return `<span class="mono" style="color:${c};font-weight:600;">${escapeHtml(k.toUpperCase())}</span>`;
  };

  // --- TAB 1: Config, Env & Structural Anomalies ---
  panes.overview.push(`
    <div class="activity-block">
      <div class="pane-head">Image Snapshot — ${escapeHtml(dk.format || "Docker / OCI")}</div>
      <div class="entropy-stats-row">
        <div class="entropy-stat"><span class="k">Repo Tags</span><span class="v mono">${escapeHtml((dk.repo_tags || []).join(", ") || "—")}</span></div>
        <div class="entropy-stat"><span class="k">OS / Arch</span><span class="v">${escapeHtml(`${m.os || "linux"} / ${m.arch || "amd64"}`)}</span></div>
        <div class="entropy-stat"><span class="k">Runtime User</span><span class="v mono">${escapeHtml(m.user || "root")}</span></div>
        <div class="entropy-stat"><span class="k">Exposed Ports</span><span class="v mono">${escapeHtml((m.exposed_ports || []).join(", ") || "—")}</span></div>
        <div class="entropy-stat"><span class="k">Layers / Files</span><span class="v">${s.layer_count || 0} / ${s.file_count || 0}</span></div>
        <div class="entropy-stat"><span class="k">Deleted Recoverable</span><span class="v" style="color:${(s.recoverable_deleted_count || 0) ? "#f87171" : "inherit"};">${s.recoverable_deleted_count || 0}</span></div>
      </div>
      <pre style="margin:0;padding:8px 12px;border-top:1px solid var(--border);">${escapeHtml(JSON.stringify({ created: m.created, working_dir: m.working_dir, entrypoint: m.entrypoint, cmd: m.cmd, volumes: m.volumes, labels: m.labels }, null, 2))}</pre>
    </div>`);

  if (dk.anomalies?.length) {
    panes.overview.push(`
      <div class="activity-block">
        <div class="pane-head">Structural &amp; Statistical Container Anomalies (${dk.anomalies.length})</div>
        <table class="data-table">
          <thead><tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th></tr></thead>
          <tbody>
            ${dk.anomalies.map((a) => `<tr><td>${sevBadge(a.severity)}</td><td class="mono muted">${escapeHtml(a.category)}</td><td><strong>${escapeHtml(a.title)}</strong></td><td>${escapeHtml(a.detail)}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }

  if (dk.env?.length) {
    panes.overview.push(`
      <div class="activity-block">
        <div class="pane-head">Environment Variables (${dk.env.length})</div>
        <table class="data-table">
          <thead><tr><th>Key</th><th>Value</th><th>Entropy</th></tr></thead>
          <tbody>
            ${dk.env.map((e) => `<tr><td class="mono">${escapeHtml(e.key)}${e.high_entropy ? ' <span class="status-tag">HIGH-ENT</span>' : ""}</td><td class="mono muted" style="word-break:break-all;">${escapeHtml(e.value)}</td><td class="mono">${e.entropy || "—"}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }

  // --- TAB 2: Dockerfile Build History ---
  if (dk.history?.length) {
    panes.history.push(`
      <div class="activity-block">
        <div class="pane-head">Reconstructed Dockerfile Build History (${dk.history.length} instructions)</div>
        <table class="data-table">
          <thead><tr><th>#</th><th>Timestamp</th><th>Layer</th><th>Instruction (created_by)</th></tr></thead>
          <tbody>
            ${dk.history.map((h) => `<tr><td class="mono muted">${h.index}</td><td class="mono muted">${escapeHtml(h.created || "—")}</td><td class="muted">${h.empty_layer ? "meta" : "fs"}</td><td class="mono" style="white-space:pre-wrap;word-break:break-word;">${escapeHtml(h.created_by)}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  } else {
    panes.history.push(`<div class="activity-block"><div class="pane-head">Build History</div><pre>No build history recorded in image config.</pre></div>`);
  }

  // --- TAB 3: Layers & Whiteouts (Deleted Files Recoverable from Earlier Layers!) ---
  if (dk.whiteouts?.length) {
    panes.layers.push(`
      <div class="activity-block">
        <div class="pane-head">Whiteout Forensics — Deleted Files Hidden in Later Layers (${dk.whiteouts.length})</div>
        <table class="data-table">
          <thead><tr><th>Deleted Target Path</th><th>Deleted In</th><th>Recoverable?</th><th>Earlier Size</th><th>Action</th></tr></thead>
          <tbody>
            ${dk.whiteouts.map((w) => `
              <tr>
                <td class="mono">${escapeHtml(w.target_path)}</td>
                <td class="mono muted">Layer #${w.deleted_in_layer}</td>
                <td>${w.recoverable ? `<span style="color:#f87171;font-weight:600;">YES (Layer #${w.earlier_layer})</span>` : `<span class="muted">No prior layer</span>`}</td>
                <td class="mono muted">${w.earlier_size ? formatBytes(w.earlier_size) : "—"}</td>
                <td>${w.recoverable ? `<button type="button" class="btn-xs dk-extract-btn" data-layer="${escapeHtml(w.earlier_layer_path)}" data-member="${escapeHtml(w.earlier_member)}">Recover &amp; Load</button>` : "—"}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }
  if (dk.layers?.length) {
    panes.layers.push(`
      <div class="activity-block">
        <div class="pane-head">Image Layers (${dk.layers.length})</div>
        <table class="data-table">
          <thead><tr><th>Layer</th><th>Archive Path</th><th>Size</th><th>Files</th><th>Executables</th><th>Whiteouts</th></tr></thead>
          <tbody>
            ${dk.layers.map((l) => `<tr><td class="mono">#${l.index}</td><td class="mono muted">${escapeHtml(l.path)}</td><td class="mono">${formatBytes(l.size)}</td><td class="mono">${l.file_count}</td><td class="mono">${l.exec_count}</td><td class="mono">${l.whiteout_count}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }

  // --- TAB 4: SUID & Executables ---
  if (dk.suid_files?.length) {
    panes.binaries.push(`
      <div class="activity-block">
        <div class="pane-head">SUID / SGID Files (${dk.suid_files.length})</div>
        <table class="data-table">
          <thead><tr><th>Path</th><th>Mode</th><th>Layer</th><th>Size</th><th>Action</th></tr></thead>
          <tbody>
            ${dk.suid_files.map((f) => `<tr><td class="mono">${escapeHtml(f.path)}</td><td class="mono" style="color:#fbbf24;">${escapeHtml(f.mode)}</td><td class="mono muted">#${f.layer_index}</td><td class="mono muted">${formatBytes(f.size)}</td><td><button type="button" class="btn-xs dk-extract-btn" data-layer="${escapeHtml(f.layer_path)}" data-member="${escapeHtml(f.member)}">Extract &amp; Load</button></td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }
  if (dk.executables?.length) {
    panes.binaries.push(`
      <div class="activity-block">
        <div class="pane-head">Discovered ELF / PE / Mach-O / Scripts (${dk.executables.length})</div>
        <table class="data-table">
          <thead><tr><th>Path</th><th>Type</th><th>Mode</th><th>Layer</th><th>Size</th><th>Action</th></tr></thead>
          <tbody>
            ${dk.executables.map((f) => `<tr><td class="mono">${escapeHtml(f.path)}</td><td>${escapeHtml(f.kind)}</td><td class="mono muted">${escapeHtml(f.mode)}</td><td class="mono muted">#${f.layer_index}</td><td class="mono muted">${formatBytes(f.size)}</td><td><button type="button" class="btn-xs dk-extract-btn" data-layer="${escapeHtml(f.layer_path)}" data-member="${escapeHtml(f.member)}">Extract &amp; Load</button></td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }
  if (!panes.binaries.length) {
    panes.binaries.push(`<div class="activity-block"><div class="pane-head">SUID &amp; Executables</div><pre>No SUID binaries or ELF/PE/script executables found.</pre></div>`);
  }

  // --- TAB 5: Layer Filesystem ---
  if (dk.files?.length) {
    panes.files.push(`
      <div class="activity-block">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
          <span>Layer Filesystem (${dk.files.length} files)</span>
          <input type="text" id="dk-file-filter" placeholder="Filter path, mode, layer..." style="width:200px;height:22px;font-size:11px;padding:1px 6px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:2px;font-family:var(--mono);" />
        </div>
        <table class="data-table">
          <thead><tr><th>Layer</th><th>Mode</th><th>Type</th><th>Path</th><th>Size</th><th>Action</th></tr></thead>
          <tbody>
            ${dk.files.map((f) => `
              <tr class="dk-file-row" data-search="${escapeHtml(`${f.path} ${f.kind} ${f.mode} layer#${f.layer_index}`.toLowerCase())}">
                <td class="mono muted">#${f.layer_index}</td>
                <td class="mono muted">${escapeHtml(f.mode)}</td>
                <td class="muted">${escapeHtml(f.kind)}</td>
                <td class="mono">${escapeHtml(f.path)}</td>
                <td class="mono muted">${formatBytes(f.size)}</td>
                <td><button type="button" class="btn-xs dk-extract-btn" data-layer="${escapeHtml(f.layer_path)}" data-member="${escapeHtml(f.member)}">Extract &amp; Load</button></td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  } else {
    panes.files.push(`<div class="activity-block"><div class="pane-head">Layer Filesystem</div><pre>No files extracted from layers.</pre></div>`);
  }

  const tabDefs = [
    { id: "overview", label: "Config & Anomalies", cnt: s.anomaly_count || 0 },
    { id: "history", label: "Build History", cnt: s.history_count || 0 },
    { id: "layers", label: "Layers & Whiteouts", cnt: s.layer_count || 0 },
    { id: "binaries", label: "SUID & Executables", cnt: (s.exec_count || 0) + (s.suid_count || 0) },
    { id: "files", label: "Filesystem", cnt: s.file_count || 0 },
  ];

  host.innerHTML = `
    <div class="mf-subtabs" role="tablist">
      ${tabDefs.map((tb) => `
        <button type="button" class="mf-subtab-btn${tb.id === activeTab ? " active" : ""}" data-dockertab="${tb.id}" role="tab">
          ${escapeHtml(tb.label)}<span class="mf-subtab-cnt">${escapeHtml(String(tb.cnt))}</span>
        </button>`).join("")}
    </div>
    <div style="padding:8px;">
      ${tabDefs.map((tb) => `<div class="mf-subtab-pane${tb.id === activeTab ? "" : " hidden"}" data-dockertab-pane="${tb.id}">${panes[tb.id].join("")}</div>`).join("")}
    </div>`;

  $$("#insp-docker-body .mf-subtab-btn").forEach((btn) =>
    btn.addEventListener("click", () => switchDockerTab(btn.dataset.dockertab))
  );
  $("#dk-file-filter")?.addEventListener("input", (e) => {
    const q = (e.target.value || "").trim().toLowerCase();
    $$("#insp-docker-body .dk-file-row").forEach((r) => r.classList.toggle("hidden", q && !(r.dataset.search || "").includes(q)));
  });
  $$("#insp-docker-body .dk-extract-btn").forEach((btn) =>
    btn.addEventListener("click", async () => {
      if (!state.selectedSample) return;
      try {
        const res = await api(`/api/docker/${encodeURIComponent(state.selectedSample)}/extract`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ layer_path: btn.dataset.layer, member: btn.dataset.member }),
        });
        showToast(res.message || `Extracted ${res.filename}`);
        await loadSamples();
        if (res.filename) selectSample(res.filename);
      } catch (err) {
        showToast(`Docker extract failed: ${err.message}`);
      }
    })
  );
}

async function loadMbr(filename) {
  const host = $("#insp-mbr-body");
  if (!host || !filename) return;
  setLoading("#subtab-mbr", true, `Parsing MBR / GPT Disk Sector (${filename})...`);
  try {
    const data = await api(`/api/mbr/${encodeURIComponent(filename)}`);
    renderMbr(data);
  } catch (err) {
    host.innerHTML = `<div class="activity-block"><div class="pane-head">MBR / Disk Parse Error</div><pre>${escapeHtml(err.message)}</pre></div>`;
  } finally {
    setLoading("#subtab-mbr", false);
  }
}

function renderMbr(mb) {
  const host = $("#insp-mbr-body");
  if (!host) return;
  if (!mb) {
    host.innerHTML = `
      <div class="activity-block">
        <div class="pane-head">Master Boot Record (MBR) &amp; GPT Disk Forensics</div>
        <div style="padding:12px;">
          <p class="muted" style="margin:0 0 10px;">Parses 512-byte Master Boot Records (<code>.mbr</code>) and raw MBR/GPT disk images: disk signature, 4 primary partition entries (Boot flag, CHS C/H/S, Type, LBA start/end, sectors, VBR filesystem), Protective MBR &rarr; full EFI GPT table, 16-bit x86 real-mode boot code disassembly @ <code>0x7C00</code>, and structural bootkit anomalies.</p>
          <button type="button" class="btn btn-primary btn-sm" id="mbr-run-btn">Parse MBR / GPT on Selected File</button>
        </div>
      </div>`;
    $("#mbr-run-btn")?.addEventListener("click", () => state.selectedSample && loadMbr(state.selectedSample));
    return;
  }

  const s = mb.summary || {};
  const activeTab = state.mbrSubTab || "overview";
  const panes = { overview: [], bootcode: [], gpt: [] };

  const formatBootHex = (hexStr) => {
    if (!hexStr) return "—";
    const rows = [];
    for (let i = 0; i < hexStr.length; i += 32) {
      const slice = hexStr.slice(i, i + 32);
      const bytes = [];
      let ascii = "";
      for (let j = 0; j < slice.length; j += 2) {
        const b = parseInt(slice.slice(j, j + 2), 16);
        bytes.push(slice.slice(j, j + 2).toUpperCase());
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
      }
      rows.push(`${String(i / 2).padStart(3, "0")}: ${bytes.join(" ").padEnd(47)}  ${ascii}`);
    }
    return rows.join("\n");
  };

  if (mb.container && mb.container.container && mb.container.container !== "raw") {
    panes.overview.push(`
      <div class="activity-block">
        <div class="pane-head">Forensic / Virtual Disk Container — ${escapeHtml(mb.container.format || mb.container.container.toUpperCase())}</div>
        <div class="env-grid">
          ${Object.entries(mb.container).filter(([k, v]) => v !== "" && v !== null && k !== "descriptor_preview").map(([k, v]) => `
            <div class="env-item"><span class="env-key">${escapeHtml(k)}</span><span class="env-val mono">${escapeHtml(String(v))}</span></div>`).join("")}
        </div>
      </div>`);
  }

  // --- TAB 1: MBR Header, Anomalies & 4 Partition Entries ---
  panes.overview.push(`
    <div class="activity-block">
      <div class="pane-head">Master Boot Record Snapshot — ${escapeHtml(mb.format || "MBR")}</div>
      <div class="entropy-stats-row">
        <div class="entropy-stat"><span class="k">Boot Signature (510-511)</span><span class="v mono" style="color:${mb.signature_valid ? "#34d399" : "#f87171"};">${escapeHtml(mb.signature_hex)} [${mb.signature_valid ? "VALID" : "INVALID"}]</span></div>
        <div class="entropy-stat"><span class="k">Disk Signature (440-443)</span><span class="v mono">${escapeHtml(mb.disk_signature)}</span></div>
        <div class="entropy-stat"><span class="k">Unused (444-445)</span><span class="v mono">${escapeHtml(mb.unused_bytes)}</span></div>
        <div class="entropy-stat"><span class="k">Boot Code Entropy</span><span class="v mono">${mb.boot_code_entropy}</span></div>
        <div class="entropy-stat"><span class="k">Active / Used Parts</span><span class="v">${s.active_partitions || 0} / ${s.used_partitions || 0} (of 4)</span></div>
        <div class="entropy-stat"><span class="k">Bootkit Anomalies</span><span class="v" style="color:${(s.anomaly_count || 0) ? "#f87171" : "#34d399"};">${s.anomaly_count || 0}</span></div>
      </div>
    </div>`);

  if (mb.anomalies?.length) {
    panes.overview.push(`
      <div class="activity-block">
        <div class="pane-head">Structural Bootkit &amp; Partition Anomalies (${mb.anomalies.length})</div>
        <div class="fa-list">
          ${mb.anomalies.map((a) => {
            const sev = a.severity === "high" ? "high" : (a.severity === "medium" ? "medium" : "info");
            return `<div class="fa-card sev-${sev}"><div class="fa-head"><span class="fa-badge sev-${sev}">${sev.toUpperCase()}</span><span class="fa-type">${escapeHtml(a.title)}</span></div><div class="fa-detail">${escapeHtml(a.detail)}</div></div>`;
          }).join("")}
        </div>
      </div>`);
  }

  panes.overview.push(`
    <div class="activity-block">
      <div class="pane-head">MBR Primary Partition Table (Bytes 446–509 · 4 × 16-byte Entries)</div>
      <table class="data-table">
        <thead><tr><th>#</th><th>Boot Flag</th><th>Type</th><th>Start CHS (C/H/S)</th><th>End CHS (C/H/S)</th><th>Start LBA</th><th>Sectors / Size</th><th>VBR FS</th><th>Browse</th></tr></thead>
        <tbody>
          ${(mb.partitions || []).map((p) => {
            const sc = p.start_chs || {};
            const ec = p.end_chs || {};
            const byteOff = (p.start_lba || 0) * 512;
            const canBrowse = (p.sectors || 0) > 0 && p.type_hex !== "0x00" && p.type_hex !== "0xEE";
            return `
              <tr>
                <td class="mono muted">#${p.index} (${escapeHtml(p.offset)})</td>
                <td class="mono" style="color:${p.active ? "#34d399" : "var(--muted)"};">${escapeHtml(p.boot_flag)} [${escapeHtml(p.boot_flag_label)}]</td>
                <td><span class="mono">${escapeHtml(p.type_hex)}</span> · ${escapeHtml(p.type_name)}</td>
                <td class="mono muted">${sc.cylinder ?? 0} / ${sc.head ?? 0} / ${sc.sector ?? 0}</td>
                <td class="mono muted">${ec.cylinder ?? 0} / ${ec.head ?? 0} / ${ec.sector ?? 0}</td>
                <td class="mono">${(p.start_lba || 0).toLocaleString()}</td>
                <td class="mono">${(p.sectors || 0).toLocaleString()} <span class="muted">(${formatBytes(p.size_bytes || 0)})</span></td>
                <td class="mono">${escapeHtml(p.vbr_fs || "—")}</td>
                <td>${canBrowse ? `<button type="button" class="btn-xs mbr-browse-fs" data-off="${byteOff}">Browse FS</button>` : `<span class="muted">—</span>`}</td>
              </tr>`;
          }).join("")}
        </tbody>
      </table>
      <div id="mbr-fs-explorer" style="padding:8px 0 0;"></div>
    </div>`);

  // --- TAB 2: 16-bit Real-Mode Boot Code (0x7C00) ---
  const dis = mb.boot_code_disasm || [];
  panes.bootcode.push(`
    <div class="activity-block">
      <div class="pane-head">16-bit Real-Mode x86 Boot Code Disassembly @ 0x7C00 (${dis.length} instructions · INT 13h=${mb.boot_code_traits?.int13_disk_io ? "YES" : "NO"}, BDA 0x413=${mb.boot_code_traits?.bda_413_mem_tamper ? "YES" : "NO"})</div>
      ${dis.length ? `
        <table class="data-table">
          <thead><tr><th>Address</th><th>Bytes</th><th>Mnemonic</th><th>Operands</th></tr></thead>
          <tbody>
            ${dis.map((i) => `<tr><td class="asm-addr">${escapeHtml(i.address)}</td><td class="asm-bytes">${escapeHtml(i.bytes)}</td><td class="asm-mnem">${highlightAsmMnemonic(i.mnemonic)}</td><td class="asm-op">${highlightAsmOperands(i.op_str)}</td></tr>`).join("")}
          </tbody>
        </table>` : `<pre style="margin:0;padding:8px 12px;">Boot code region (bytes 0-439) is empty or non-executable.</pre>`}
    </div>`);
  panes.bootcode.push(`
    <div class="activity-block">
      <div class="pane-head">Boot Code Raw Hex &amp; ASCII (Bytes 0–439)</div>
      <pre style="margin:0;padding:8px 12px;">${escapeHtml(formatBootHex(mb.boot_code_hex))}</pre>
    </div>`);

  // --- TAB 3: GPT / EFI Table ---
  if (mb.gpt) {
    const g = mb.gpt;
    panes.gpt.push(`
      <div class="activity-block">
        <div class="pane-head">EFI GPT Header (Sector 1 · ${escapeHtml(g.signature)})</div>
        <div class="entropy-stats-row">
          <div class="entropy-stat"><span class="k">Disk GUID</span><span class="v mono">${escapeHtml(g.disk_guid)}</span></div>
          <div class="entropy-stat"><span class="k">Revision</span><span class="v mono">${escapeHtml(g.revision)}</span></div>
          <div class="entropy-stat"><span class="k">Usable LBA Range</span><span class="v mono">${g.first_usable_lba} .. ${g.last_usable_lba}</span></div>
          <div class="entropy-stat"><span class="k">Backup LBA</span><span class="v mono">${g.backup_lba}</span></div>
        </div>
      </div>`);
    panes.gpt.push(`
      <div class="activity-block">
        <div class="pane-head">GPT Partitions (${(g.partitions || []).length})</div>
        <table class="data-table">
          <thead><tr><th>#</th><th>Name</th><th>Type</th><th>Start LBA</th><th>End LBA</th><th>Size</th><th>VBR FS</th></tr></thead>
          <tbody>
            ${(g.partitions || []).map((gp) => `<tr><td class="mono muted">#${gp.index}</td><td class="mono">${escapeHtml(gp.name)}</td><td>${escapeHtml(gp.type_name)}<div class="muted mono" style="font-size:10px;">${escapeHtml(gp.type_guid)}</div></td><td class="mono">${gp.start_lba}</td><td class="mono">${gp.end_lba}</td><td class="mono">${formatBytes(gp.size_bytes)}</td><td class="mono">${escapeHtml(gp.vbr_fs || "—")}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  } else {
    panes.gpt.push(`<div class="activity-block"><div class="pane-head">GPT / EFI Table</div><pre>No EFI PART GPT header present at Sector 1 (classic MBR or 512-byte sector-only capture).</pre></div>`);
  }

  const tabDefs = [
    { id: "overview", label: "MBR & Partitions", cnt: s.used_partitions || 0 },
    { id: "bootcode", label: "Boot Code (0x7C00)", cnt: s.boot_insns || 0 },
    { id: "gpt", label: "GPT / EFI", cnt: s.gpt_partitions || 0 },
  ];

  host.innerHTML = `
    <div class="mf-subtabs" role="tablist">
      ${tabDefs.map((tb) => `
        <button type="button" class="mf-subtab-btn${tb.id === activeTab ? " active" : ""}" data-mbrtab="${tb.id}" role="tab">
          ${escapeHtml(tb.label)}<span class="mf-subtab-cnt">${escapeHtml(String(tb.cnt))}</span>
        </button>`).join("")}
    </div>
    <div style="padding:8px;">
      ${tabDefs.map((tb) => `<div class="mf-subtab-pane${tb.id === activeTab ? "" : " hidden"}" data-mbrtab-pane="${tb.id}">${panes[tb.id].join("")}</div>`).join("")}
    </div>`;

  $$("#insp-mbr-body .mf-subtab-btn").forEach((btn) =>
    btn.addEventListener("click", () => switchMbrTab(btn.dataset.mbrtab))
  );
  $$("#insp-mbr-body .mbr-browse-fs").forEach((btn) =>
    btn.addEventListener("click", () => browseDiskPartitionFs(Number(btn.dataset.off || 0)))
  );
}

async function browseDiskPartitionFs(partOffset) {
  const box = $("#mbr-fs-explorer");
  if (!box || !state.selectedSample) return;
  box.innerHTML = `<div class="muted mono" style="padding:8px;">Parsing partition filesystem @ 0x${partOffset.toString(16)}...</div>`;
  try {
    const fs = await api(`/api/disk/${encodeURIComponent(state.selectedSample)}/fs?offset=${partOffset}`);
    const ents = fs.entries || [];
    box.innerHTML = `
      <div class="activity-block" style="margin-top:8px;">
        <div class="pane-head">Live Partition Filesystem Explorer — ${escapeHtml(fs.filesystem)} @ ${escapeHtml(fs.partition_offset)} (${ents.length} entries · ${fs.deleted_count || 0} deleted)</div>
        ${ents.length ? `
          <table class="data-table">
            <thead><tr><th>Name</th><th>Status</th><th>Size</th><th>Modified (UTC)</th><th>Offset</th><th>Action</th></tr></thead>
            <tbody>
              ${ents.map((e) => `
                <tr class="${e.extractable ? "disk-file-row" : ""}" data-off="${partOffset}" data-fid="${escapeHtml(e.id)}" data-name="${escapeHtml(e.name)}" style="${e.extractable ? "cursor:pointer;" : ""}" title="${e.extractable ? "Click to read (text) or download (binary)" : ""}">
                  <td class="mono">${e.is_dir ? "[DIR] " : ""}${escapeHtml(e.name)}</td>
                  <td>${e.deleted ? `<span class="fa-badge sev-high">DELETED</span>` : `<span class="fa-badge sev-info">ACTIVE</span>`}</td>
                  <td class="mono muted">${formatBytes(e.size || 0)}</td>
                  <td class="mono muted">${escapeHtml(e.modified || "—")}</td>
                  <td class="mono muted">${escapeHtml(e.data_offset || "—")}</td>
                  <td>${e.extractable ? `<button type="button" class="btn-xs disk-view-btn" data-off="${partOffset}" data-fid="${escapeHtml(e.id)}" data-name="${escapeHtml(e.name)}">Open</button> <button type="button" class="btn-xs disk-extract-btn" data-off="${partOffset}" data-fid="${escapeHtml(e.id)}">To Case</button>` : `<span class="muted">—</span>`}</td>
                </tr>`).join("")}
            </tbody>
          </table>` : `<pre style="margin:0;padding:8px 12px;">No FAT16/FAT32, NTFS, or EXT2/3/4 entries found at offset ${escapeHtml(fs.partition_offset)}.</pre>`}
      </div>`;
    const openDiskItem = (off, fid, name) => {
      const q = `offset=${encodeURIComponent(off)}&file_id=${encodeURIComponent(fid)}`;
      openForensicFileOrDownload(
        `/api/disk/${encodeURIComponent(state.selectedSample)}/view?${q}`,
        `/api/disk/${encodeURIComponent(state.selectedSample)}/view?${q}&download=1`,
        name || "file.bin"
      );
    };
    box.querySelectorAll(".disk-file-row").forEach((tr) =>
      tr.addEventListener("click", (ev) => {
        if (ev.target.closest("button")) return;
        openDiskItem(tr.dataset.off, tr.dataset.fid, tr.dataset.name);
      })
    );
    box.querySelectorAll(".disk-view-btn").forEach((b) =>
      b.addEventListener("click", () => openDiskItem(b.dataset.off, b.dataset.fid, b.dataset.name))
    );
    box.querySelectorAll(".disk-extract-btn").forEach((b) =>
      b.addEventListener("click", async () => {
        try {
          const res = await api(`/api/disk/${encodeURIComponent(state.selectedSample)}/extract`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ offset: Number(b.dataset.off), file_id: b.dataset.fid }),
          });
          showToast(res.message || `Extracted ${res.filename}`);
          await loadSamples();
          if (res.filename) selectSample(res.filename);
        } catch (err) {
          showToast(`Disk extract failed: ${err.message}`);
        }
      })
    );
  } catch (err) {
    box.innerHTML = `<div style="color:#f87171;padding:8px;" class="mono">Filesystem parse failed: ${escapeHtml(err.message)}</div>`;
  }
}

async function loadWinArtifact(filename) {
  const host = $("#insp-winartifact-body");
  if (!host || !filename) return;
  setLoading("#subtab-winartifact", true, `Parsing Windows DFIR artifact (${filename})...`);
  try {
    const data = await api(`/api/winartifact/${encodeURIComponent(filename)}`);
    renderWinArtifact(data);
  } catch (err) {
    host.innerHTML = `<div class="activity-block"><div class="pane-head">Windows Artifact Parse Error</div><pre>${escapeHtml(err.message)}</pre></div>`;
  } finally {
    setLoading("#subtab-winartifact", false);
  }
}

function renderWinArtifact(wa) {
  const host = $("#insp-winartifact-body");
  if (!host) return;
  if (!wa) {
    host.innerHTML = `
      <div class="activity-block">
        <div class="pane-head">Windows DFIR Artifacts &amp; Standalone Registry Hive</div>
        <div style="padding:12px;">
          <p class="muted" style="margin:0 0 10px;">Supports standalone <strong>Windows Registry Hives (<code>regf</code>)</strong> with full <code>nk</code>/<code>vk</code> key-value browsing, <strong>NTFS <code>$MFT</code></strong> (deleted files, ADS, mathematical timestomping), <strong>Prefetch (<code>.pf</code>)</strong>, <strong>Shortcuts (<code>.lnk</code>)</strong>, and <strong>Event Logs (<code>.evtx</code>)</strong>.</p>
          <button type="button" class="btn btn-primary btn-sm" id="wa-run-btn">Parse Selected File as Windows Artifact</button>
        </div>
      </div>`;
    $("#wa-run-btn")?.addEventListener("click", () => state.selectedSample && loadWinArtifact(state.selectedSample));
    return;
  }

  const meta = wa.meta || {};
  const blocks = [];
  blocks.push(`
    <div class="activity-block">
      <div class="pane-head">${escapeHtml(wa.format || "Windows Artifact")} — ${escapeHtml(wa.filename || "")}</div>
      <div class="env-grid">
        ${Object.entries(meta).map(([k, v]) => `
          <div class="env-item">
            <span class="env-key">${escapeHtml(k)}</span>
            <span class="env-val">${escapeHtml(Array.isArray(v) ? v.join(", ") : String(v ?? "—"))}</span>
          </div>`).join("")}
      </div>
    </div>`);

  if (wa.anomalies?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Structural Forensic Anomalies (${wa.anomalies.length})</div>
        <div class="fa-list">
          ${wa.anomalies.map((a) => {
            const sev = a.severity === "high" ? "high" : (a.severity === "medium" ? "medium" : "info");
            return `<div class="fa-card sev-${sev}"><div class="fa-head"><span class="fa-badge sev-${sev}">${sev.toUpperCase()}</span><span class="fa-type">${escapeHtml(a.title)}</span></div><div class="fa-detail">${escapeHtml(a.detail)}</div></div>`;
          }).join("")}
        </div>
      </div>`);
  }

  if (wa.kind === "regf" && wa.keys?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
          <span>Registry Key &amp; Value Tree (${wa.keys.length} keys · ${wa.summary?.value_count || 0} values)</span>
          <input type="text" id="wa-reg-filter" placeholder="Filter key path or value..." style="width:210px;height:22px;font-size:11px;padding:1px 6px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:2px;font-family:var(--mono);" />
        </div>
        <div style="padding:8px 10px;display:flex;flex-direction:column;gap:6px;">
          ${wa.keys.map((k) => {
            const valsStr = (k.values || []).map((v) => `${v.name}=${v.value}`).join(" ");
            return `
              <details class="wa-reg-node" data-search="${escapeHtml(`${k.path} ${valsStr}`.toLowerCase())}" ${k.depth <= 1 ? "open" : ""} style="border:1px solid var(--border);border-radius:3px;padding:4px 8px;background:var(--bg);">
                <summary style="cursor:pointer;font-family:var(--mono);font-size:11.5px;color:#93c5fd;">
                  ${escapeHtml(k.path)} <span class="muted">(${(k.values || []).length} vals · ${escapeHtml(k.last_write_utc || "—")} @ ${escapeHtml(k.offset)})</span>
                </summary>
                ${(k.values || []).length ? `
                  <table class="data-table" style="margin-top:6px;">
                    <thead><tr><th>Value Name</th><th>Type</th><th>Data</th></tr></thead>
                    <tbody>
                      ${k.values.map((v) => `<tr><td class="mono">${escapeHtml(v.name)}</td><td class="mono muted">${escapeHtml(v.type)}</td><td class="mono" style="word-break:break-all;">${escapeHtml(v.value)}</td></tr>`).join("")}
                    </tbody>
                  </table>` : `<div class="muted mono" style="padding:4px 0;font-size:11px;">(no values)</div>`}
              </details>`;
          }).join("")}
        </div>
      </div>`);
  } else if (wa.kind === "mft" && wa.records?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
          <span>NTFS $MFT Records (${wa.records.length})</span>
          <input type="text" id="wa-mft-filter" placeholder="Filter filename, ADS, timestomp..." style="width:210px;height:22px;font-size:11px;padding:1px 6px;background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:2px;font-family:var(--mono);" />
        </div>
        <table class="data-table">
          <thead><tr><th>#</th><th>Name</th><th>Size</th><th>$SI Created</th><th>$FN Created</th><th>ADS / Flags</th></tr></thead>
          <tbody>
            ${wa.records.map((r) => `
              <tr class="wa-mft-row" data-search="${escapeHtml(`${r.name} ${(r.ads || []).join(" ")} ${r.timestomp || ""} ${r.deleted ? "deleted" : ""}`.toLowerCase())}">
                <td class="mono muted">${r.entry}</td>
                <td class="mono">${escapeHtml(r.name)}${r.deleted ? ' <span class="status-tag">DELETED</span>' : ""}</td>
                <td class="mono muted">${formatBytes(r.size || 0)}</td>
                <td class="mono muted">${escapeHtml(r.si_created || "—")}</td>
                <td class="mono muted">${escapeHtml(r.fn_created || "—")}</td>
                <td style="color:${r.timestomp ? "#f87171" : "var(--muted)"};">${escapeHtml([r.timestomp, ...(r.ads || []).map((a) => `ADS:${a}`)].filter(Boolean).join(" | ") || "—")}</td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  } else if (wa.kind === "prefetch" && wa.file_refs?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Prefetch Referenced Files &amp; DLLs (${wa.file_refs.length})</div>
        <pre>${escapeHtml(wa.file_refs.join("\n"))}</pre>
      </div>`);
  } else if (wa.kind === "evtx" && wa.events?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">EVTX Event Records (${wa.events.length})</div>
        <table class="data-table">
          <thead><tr><th>Record ID</th><th>Timestamp (UTC)</th><th>Decoded Fields Preview</th></tr></thead>
          <tbody>
            ${wa.events.map((ev) => `<tr><td class="mono muted">${ev.record_id}</td><td class="mono muted">${escapeHtml(ev.timestamp_utc || "—")}</td><td class="mono">${escapeHtml(ev.preview || "—")}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  } else if (wa.kind === "usnjrnl" && wa.records?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">NTFS USN Change Journal Records (${wa.records.length})</div>
        <table class="data-table">
          <thead><tr><th>USN</th><th>Timestamp (UTC)</th><th>Filename</th><th>MFT#</th><th>Reasons</th></tr></thead>
          <tbody>
            ${wa.records.map((r) => `<tr><td class="mono muted">${r.usn}</td><td class="mono muted">${escapeHtml(r.timestamp_utc || "—")}</td><td class="mono">${escapeHtml(r.filename)}</td><td class="mono muted">${r.mft_entry}</td><td class="mono">${escapeHtml((r.reasons || []).join(", "))}</td></tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  } else if (wa.kind === "jumplist") {
    if (wa.destlist?.length) {
      blocks.push(`
        <div class="activity-block">
          <div class="pane-head">JumpList DestList Entries (${wa.destlist.length})</div>
          <table class="data-table">
            <thead><tr><th>Entry</th><th>Path</th><th>Hostname</th><th>Last Access (UTC)</th></tr></thead>
            <tbody>${wa.destlist.map((d) => `<tr><td class="mono muted">${escapeHtml(d.entry_id)}</td><td class="mono">${escapeHtml(d.path)}</td><td class="mono muted">${escapeHtml(d.hostname || "—")}</td><td class="mono muted">${escapeHtml(d.last_access_utc || "—")}</td></tr>`).join("")}</tbody>
          </table>
        </div>`);
    }
    if (wa.entries?.length) {
      blocks.push(`
        <div class="activity-block">
          <div class="pane-head">JumpList Embedded Shortcuts (${wa.entries.length})</div>
          <table class="data-table">
            <thead><tr><th>Stream</th><th>Target Path</th><th>Arguments</th><th>Written (UTC)</th></tr></thead>
            <tbody>${wa.entries.map((e) => `<tr><td class="mono muted">${escapeHtml(e.stream)}</td><td class="mono">${escapeHtml(e.target_path)}</td><td class="mono">${escapeHtml(e.arguments || "—")}</td><td class="mono muted">${escapeHtml(e.written_utc || e.created_utc || "—")}</td></tr>`).join("")}</tbody>
          </table>
        </div>`);
    }
  } else if (wa.kind === "srum") {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">SRUM Provider Tables (${(wa.providers || []).length}) &amp; Tracked Apps (${(wa.applications || []).length})</div>
        <table class="data-table">
          <thead><tr><th>GUID</th><th>Provider Name</th></tr></thead>
          <tbody>${(wa.providers || []).map((p) => `<tr><td class="mono muted">${escapeHtml(p.guid)}</td><td>${escapeHtml(p.provider)}</td></tr>`).join("")}</tbody>
        </table>
        ${(wa.applications || []).length ? `<pre style="margin-top:8px;">${escapeHtml(wa.applications.join("\n"))}</pre>` : ""}
      </div>`);
  }

  // Enriched Registry sub-artifacts (Shimcache / Amcache / Shellbags)
  if (wa.shimcache?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Shimcache / AppCompatCache Entries (${wa.shimcache.length})</div>
        <table class="data-table">
          <thead><tr><th>#</th><th>Executable Path</th><th>Last Modified (UTC)</th><th>Format</th></tr></thead>
          <tbody>${wa.shimcache.map((e) => `<tr><td class="mono muted">${e.index}</td><td class="mono">${escapeHtml(e.path)}</td><td class="mono muted">${escapeHtml(e.last_modified_utc || "—")}</td><td class="mono muted">${escapeHtml(e.format || "")}</td></tr>`).join("")}</tbody>
        </table>
      </div>`);
  }
  if (wa.amcache?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Amcache Inventory Entries (${wa.amcache.length})</div>
        <table class="data-table">
          <thead><tr><th>Path</th><th>SHA-1 / FileId</th><th>Publisher</th><th>LastWrite (UTC)</th></tr></thead>
          <tbody>${wa.amcache.map((e) => `<tr><td class="mono">${escapeHtml(e.path)}</td><td class="mono muted">${escapeHtml(e.sha1 || "—")}</td><td>${escapeHtml(e.publisher || "—")}</td><td class="mono muted">${escapeHtml(e.last_write_utc || "—")}</td></tr>`).join("")}</tbody>
        </table>
      </div>`);
  }
  if (wa.shellbags?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Shellbags (BagMRU) Folder Access (${wa.shellbags.length})</div>
        <table class="data-table">
          <thead><tr><th>Type</th><th>Name</th><th>BagMRU Key</th><th>Timestamp (UTC)</th></tr></thead>
          <tbody>${wa.shellbags.map((e) => `<tr><td class="mono muted">${escapeHtml(e.type)}</td><td class="mono">${escapeHtml(e.name)}</td><td class="mono muted">${escapeHtml(e.key_path || "")}</td><td class="mono muted">${escapeHtml(e.modified_utc || e.key_last_write_utc || "—")}</td></tr>`).join("")}</tbody>
        </table>
      </div>`);
  }

  // Browser Forensics (Chrome/Edge, Firefox, Safari)
  if (wa.urls?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Browser History URLs (${wa.urls.length})</div>
        <table class="data-table">
          <thead><tr><th>Last Visit (UTC)</th><th>Visits</th><th>Title</th><th>URL</th></tr></thead>
          <tbody>${wa.urls.map((u) => `<tr><td class="mono muted">${escapeHtml(u.last_visit_utc || "—")}</td><td class="mono">${u.visit_count || 0}</td><td>${escapeHtml(u.title || "—")}</td><td class="mono" style="word-break:break-all;">${escapeHtml(u.url)}</td></tr>`).join("")}</tbody>
        </table>
      </div>`);
  }
  if (wa.downloads?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Browser Downloads (${wa.downloads.length})</div>
        <table class="data-table">
          <thead><tr><th>Start (UTC)</th><th>Target Path</th><th>Source URL</th><th>Size</th></tr></thead>
          <tbody>${wa.downloads.map((d) => `<tr><td class="mono muted">${escapeHtml(d.start_utc || "—")}</td><td class="mono">${escapeHtml(d.target_path)}</td><td class="mono" style="word-break:break-all;">${escapeHtml(d.url)}</td><td class="mono muted">${formatBytes(d.total_bytes || 0)}</td></tr>`).join("")}</tbody>
        </table>
      </div>`);
  }
  if (wa.cookies?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Browser Cookies (${wa.cookies.length})</div>
        <table class="data-table">
          <thead><tr><th>Host</th><th>Name</th><th>Scheme</th><th>Last Access (UTC)</th></tr></thead>
          <tbody>${wa.cookies.map((c) => `<tr><td class="mono">${escapeHtml(c.host)}</td><td class="mono">${escapeHtml(c.name)}</td><td class="mono muted">${escapeHtml(c.encryption || "")}</td><td class="mono muted">${escapeHtml(c.last_access_utc || "—")}</td></tr>`).join("")}</tbody>
        </table>
      </div>`);
  }
  if (wa.logins?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Saved Browser Credentials (${wa.logins.length})</div>
        <table class="data-table">
          <thead><tr><th>Origin URL</th><th>Username</th><th>Protection</th><th>Created (UTC)</th></tr></thead>
          <tbody>${wa.logins.map((l) => `<tr><td class="mono">${escapeHtml(l.origin_url)}</td><td class="mono">${escapeHtml(l.username)}</td><td class="mono muted">${escapeHtml(l.password_scheme || "")}</td><td class="mono muted">${escapeHtml(l.created_utc || "—")}</td></tr>`).join("")}</tbody>
        </table>
      </div>`);
  }
  if (wa.extensions?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Browser Extension Audit (${wa.extensions.length})</div>
        <table class="data-table">
          <thead><tr><th>Name</th><th>Version</th><th>MV</th><th>High-Risk Permissions</th></tr></thead>
          <tbody>${wa.extensions.map((x) => `<tr><td>${escapeHtml(x.name)}</td><td class="mono">${escapeHtml(x.version)}</td><td class="mono">${escapeHtml(String(x.manifest_version || ""))}</td><td class="mono" style="color:#f87171;">${escapeHtml((x.high_risk_permissions || []).join(", ") || "None")}</td></tr>`).join("")}</tbody>
        </table>
      </div>`);
  }

  host.innerHTML = `<div style="padding:8px;">${blocks.join("")}</div>`;
  $("#wa-reg-filter")?.addEventListener("input", (e) => {
    const q = (e.target.value || "").trim().toLowerCase();
    $$(".wa-reg-node").forEach((el) => el.classList.toggle("hidden", q && !(el.dataset.search || "").includes(q)));
  });
  $("#wa-mft-filter")?.addEventListener("input", (e) => {
    const q = (e.target.value || "").trim().toLowerCase();
    $$(".wa-mft-row").forEach((el) => el.classList.toggle("hidden", q && !(el.dataset.search || "").includes(q)));
  });
}

// Super Timeline moved to static/js/timeline.js

async function loadDoc(filename) {
  const host = $("#insp-doc-body");
  if (!host || !filename) return;
  setLoading("#subtab-doc", true, `Analyzing Document / Email (${filename})...`);
  try {
    renderDoc(await api(`/api/doc/${encodeURIComponent(filename)}`));
  } catch (err) {
    host.innerHTML = `<div class="activity-block"><div class="pane-head">Document Analysis Error</div><pre>${escapeHtml(err.message)}</pre></div>`;
  } finally {
    setLoading("#subtab-doc", false);
  }
}

function renderDoc(dc) {
  const host = $("#insp-doc-body");
  if (!host) return;
  if (!dc) {
    host.innerHTML = `
      <div class="activity-block">
        <div class="pane-head">Document &amp; Email Forensics (PDF, Office OOXML/OLE2, EML)</div>
        <div style="padding:12px;">
          <p class="muted" style="margin:0 0 10px;">Inspects PDF object/stream graphs (FlateDecode, <code>/JavaScript</code>, <code>/OpenAction</code>, embedded files), Office OOXML/OLE2 (<code>vbaProject.bin</code> macros, external template injection, embedded OLE objects), and RFC 5322 <code>.eml</code> (Received hops, SPF/DKIM/DMARC, attachments).</p>
          <button type="button" class="btn btn-primary btn-sm" id="doc-run-btn">Analyze Selected File as Document / Email</button>
        </div>
      </div>`;
    $("#doc-run-btn")?.addEventListener("click", () => state.selectedSample && loadDoc(state.selectedSample));
    return;
  }

  const blocks = [];
  blocks.push(`
    <div class="activity-block">
      <div class="pane-head">${escapeHtml(dc.format || "Document")} — ${escapeHtml(dc.filename || "")}</div>
      <div class="env-grid">
        ${Object.entries(dc.meta || {}).map(([k, v]) => `
          <div class="env-item"><span class="env-key">${escapeHtml(k)}</span><span class="env-val">${escapeHtml(typeof v === "object" ? JSON.stringify(v) : String(v))}</span></div>`).join("")}
      </div>
    </div>`);

  if (dc.anomalies?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Structural Document &amp; Email Anomalies (${dc.anomalies.length})</div>
        <div class="fa-list">
          ${dc.anomalies.map((a) => {
            const sev = a.severity === "high" ? "high" : (a.severity === "medium" ? "medium" : "info");
            return `<div class="fa-card sev-${sev}"><div class="fa-head"><span class="fa-badge sev-${sev}">${sev.toUpperCase()}</span><span class="fa-type">${escapeHtml(a.title)}</span></div><div class="fa-detail">${escapeHtml(a.detail)}</div></div>`;
          }).join("")}
        </div>
      </div>`);
  }

  if (dc.extractables?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Embedded Files / Macros / Attachments (${dc.extractables.length})</div>
        <table class="data-table">
          <thead><tr><th>#</th><th>Name</th><th>Size</th><th>SHA-256</th><th>Action</th></tr></thead>
          <tbody>
            ${dc.extractables.map((ex) => `
              <tr>
                <td class="mono muted">${ex.index}</td>
                <td class="mono">${escapeHtml(ex.name)}</td>
                <td class="mono muted">${formatBytes(ex.size || 0)}</td>
                <td class="mono muted" style="font-size:10.5px;">${escapeHtml((ex.sha256 || "").slice(0, 24))}...</td>
                <td><button type="button" class="btn-xs doc-extract-btn" data-idx="${ex.index}">Extract &amp; Load</button></td>
              </tr>`).join("")}
          </tbody>
        </table>
      </div>`);
  }

  if (dc.external_rels?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">OOXML External Relationships (${dc.external_rels.length})</div>
        <table class="data-table">
          <thead><tr><th>Source</th><th>Type</th><th>External Target</th></tr></thead>
          <tbody>${dc.external_rels.map((r) => `<tr><td class="mono muted">${escapeHtml(r.source)}</td><td>${escapeHtml(r.type)}</td><td class="mono" style="color:#f87171;">${escapeHtml(r.target)}</td></tr>`).join("")}</tbody>
        </table>
      </div>`);
  }
  if (dc.objects?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">PDF Objects &amp; Streams (${dc.objects.length})</div>
        <table class="data-table">
          <thead><tr><th>Obj</th><th>Tags</th><th>Stream</th><th>Preview</th></tr></thead>
          <tbody>${dc.objects.map((o) => `<tr><td class="mono muted">#${o.obj_id}</td><td class="mono">${escapeHtml((o.tags || []).join(" ") || "—")}</td><td class="mono muted">${o.stream_size ? formatBytes(o.stream_size) : "—"}</td><td class="mono muted" style="max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(o.preview || "—")}</td></tr>`).join("")}</tbody>
        </table>
      </div>`);
  }
  if (dc.received_hops?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">Email Received Hop Chain (${dc.received_hops.length})</div>
        <div class="fa-list">${dc.received_hops.map((h, i) => `<div class="fa-card sev-info"><div class="fa-head"><span class="fa-badge sev-info">HOP ${i + 1}</span></div><div class="fa-detail">${escapeHtml(h)}</div></div>`).join("")}</div>
      </div>`);
  }
  if (dc.uris?.length || dc.urls?.length) {
    const ulist = dc.uris || dc.urls || [];
    blocks.push(`<div class="activity-block"><div class="pane-head">Extracted URIs (${ulist.length})</div><pre style="margin:0;padding:8px 10px;">${escapeHtml(ulist.join("\n"))}</pre></div>`);
  }
  if (dc.streams?.length) {
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">OLE2 Directory Streams (${dc.streams.length})</div>
        <table class="data-table">
          <thead><tr><th>Name</th><th>Type</th><th>Size</th></tr></thead>
          <tbody>${dc.streams.map((st) => `<tr><td class="mono">${escapeHtml(st.name)}</td><td class="muted">${escapeHtml(st.type)}</td><td class="mono muted">${formatBytes(st.size || 0)}</td></tr>`).join("")}</tbody>
        </table>
      </div>`);
  }

  host.innerHTML = `<div style="padding:8px;">${blocks.join("")}</div>`;
  host.querySelectorAll(".doc-extract-btn").forEach((btn) =>
    btn.addEventListener("click", async () => {
      if (!state.selectedSample) return;
      try {
        const res = await api(`/api/doc/${encodeURIComponent(state.selectedSample)}/extract`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ index: Number(btn.dataset.idx) }),
        });
        showToast(res.message || `Extracted ${res.filename}`);
        await loadSamples();
        if (res.filename) selectSample(res.filename);
      } catch (err) {
        showToast(`Document extract failed: ${err.message}`);
      }
    })
  );
}

async function loadFirmware(filename) {
  const host = $("#insp-firmware-body");
  if (!host || !filename) return;
  setLoading("#subtab-firmware", true, `Scanning Firmware / IoT image (${filename})...`);
  try {
    renderFirmware(await api(`/api/firmware/${encodeURIComponent(filename)}`));
  } catch (err) {
    host.innerHTML = `<div class="activity-block"><div class="pane-head">Firmware Scan Error</div><pre>${escapeHtml(err.message)}</pre></div>`;
  } finally {
    setLoading("#subtab-firmware", false);
  }
}

function renderFirmware(fw) {
  const host = $("#insp-firmware-body");
  if (!host) return;
  if (!fw) {
    host.innerHTML = `
      <div class="activity-block">
        <div class="pane-head">Firmware / IoT Binary Image Scanner (Binwalk-Style)</div>
        <div style="padding:12px;">
          <p class="muted" style="margin:0 0 10px;">Scans raw firmware blobs for embedded <strong>SquashFS</strong>, <strong>U-Boot uImage</strong>, <strong>DTB</strong>, <strong>CPIO</strong>, <strong>Gzip/XZ/Zstd/Bzip2</strong>, and <strong>ELF</strong> binaries with 1-click carving into <code>uploads/</code> for Qiling ARM/MIPS emulation.</p>
          <button type="button" class="btn btn-primary btn-sm" id="fw-run-btn">Scan Selected File as Firmware / IoT Image</button>
        </div>
      </div>`;
    $("#fw-run-btn")?.addEventListener("click", () => state.selectedSample && loadFirmware(state.selectedSample));
    return;
  }

  const s = fw.summary || {};
  host.innerHTML = `
    <div style="padding:8px;">
      <div class="activity-block">
        <div class="pane-head">Firmware Scan Snapshot — ${escapeHtml(fw.filename || "")}</div>
        <div class="entropy-stats-row">
          <div class="entropy-stat"><span class="k">Image Size</span><span class="v mono">${formatBytes(fw.file_size || 0)}</span></div>
          <div class="entropy-stat"><span class="k">Overall Entropy</span><span class="v mono">${fw.overall_entropy}</span></div>
          <div class="entropy-stat"><span class="k">Sections Found</span><span class="v">${s.section_count || 0}</span></div>
          <div class="entropy-stat"><span class="k">SquashFS / U-Boot</span><span class="v">${s.has_squashfs ? "YES" : "NO"} / ${s.has_uboot ? "YES" : "NO"}</span></div>
          <div class="entropy-stat"><span class="k">Embedded ELFs</span><span class="v">${s.elf_count || 0}</span></div>
        </div>
      </div>
      <div class="activity-block">
        <div class="pane-head">Discovered Firmware Sections (${(fw.sections || []).length})</div>
        ${fw.sections?.length ? `
          <table class="data-table">
            <thead><tr><th>Offset</th><th>Type</th><th>Span</th><th>Details</th><th>Action</th></tr></thead>
            <tbody>
              ${fw.sections.map((sec) => `
                <tr>
                  <td class="asm-addr">${escapeHtml(sec.offset)}</td>
                  <td><strong>${escapeHtml(sec.kind)}</strong></td>
                  <td class="mono muted">${formatBytes(sec.span_bytes || 0)}</td>
                  <td class="mono muted">${escapeHtml(sec.detail || "—")}</td>
                  <td><button type="button" class="btn-xs fw-extract-btn" data-idx="${sec.index}">Carve &amp; Load</button></td>
                </tr>`).join("")}
            </tbody>
          </table>` : `<pre style="margin:0;padding:10px 12px;">No embedded filesystems, bootloaders, or compressed streams found.</pre>`}
      </div>
    </div>`;

  host.querySelectorAll(".fw-extract-btn").forEach((btn) =>
    btn.addEventListener("click", async () => {
      if (!state.selectedSample) return;
      try {
        const res = await api(`/api/firmware/${encodeURIComponent(state.selectedSample)}/extract`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ index: Number(btn.dataset.idx) }),
        });
        showToast(res.message || `Extracted ${res.filename}`);
        await loadSamples();
        if (res.filename) selectSample(res.filename);
      } catch (err) {
        showToast(`Firmware carve failed: ${err.message}`);
      }
    })
  );
}

async function loadUnixArtifact(filename) {
  const host = $("#insp-unixart-body");
  if (!host || !filename) return;
  setLoading("#subtab-unixart", true, `Parsing Linux / macOS forensic artifact (${filename})...`);
  try {
    renderUnixArtifact(await api(`/api/unix-artifact/${encodeURIComponent(filename)}`));
  } catch (err) {
    host.innerHTML = `<div class="activity-block"><div class="pane-head">Linux / macOS Artifact Error</div><pre>${escapeHtml(err.message)}</pre></div>`;
  } finally {
    setLoading("#subtab-unixart", false);
  }
}

function renderUnixArtifact(ua) {
  const host = $("#insp-unixart-body");
  if (!host) return;
  if (!ua) {
    host.innerHTML = `
      <div class="activity-block">
        <div class="pane-head">Linux &amp; macOS Binary Forensic Artifact Parser</div>
        <div style="padding:12px;">
          <p class="muted" style="margin:0 0 10px;">Pure-Python parser for <strong>macOS</strong> (<code>bplist00</code> LaunchAgents/Daemons, <code>.DS_Store</code>, Mach-O <code>LC_CODE_SIGNATURE</code> &amp; Entitlements, <code>TCC.db</code>, <code>QuarantineEventsV2</code>) and <strong>Linux</strong> (<code>utmp/wtmp/btmp</code> binary logins, <code>systemd .journal</code>).</p>
          <button type="button" class="btn btn-primary btn-sm" id="unixart-run-btn">Parse Selected File as Linux / macOS Artifact</button>
        </div>
      </div>`;
    $("#unixart-run-btn")?.addEventListener("click", () => state.selectedSample && loadUnixArtifact(state.selectedSample));
    return;
  }

  const s = ua.summary || {};
  const meta = ua.meta || {};
  const ents = ua.entries || [];
  const cols = ents.length ? Object.keys(ents[0]).slice(0, 6) : [];

  host.innerHTML = `
    <div style="padding:8px;">
      <div class="activity-block">
        <div class="pane-head">${escapeHtml(ua.os || "Unix")} Artifact Snapshot — ${escapeHtml(ua.format || ua.kind || "")}</div>
        <div class="entropy-stats-row">
          <div class="entropy-stat"><span class="k">OS</span><span class="v">${escapeHtml(ua.os || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Type</span><span class="v mono">${escapeHtml(ua.kind || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Records</span><span class="v">${s.entry_count || 0}</span></div>
          <div class="entropy-stat"><span class="k">Anomalies</span><span class="v" style="color:${(s.anomaly_count || 0) ? "#f87171" : "#34d399"};">${s.anomaly_count || 0}</span></div>
        </div>
      </div>
      ${ua.anomalies?.length ? `
        <div class="activity-block">
          <div class="pane-head">Structural Forensic Anomalies (${ua.anomalies.length})</div>
          <div class="fa-list" style="padding:8px;">
            ${ua.anomalies.map((a) => `<div class="fa-card sev-${a.severity === "high" ? "high" : "medium"}"><div class="fa-head"><span class="fa-badge sev-${a.severity === "high" ? "high" : "medium"}">${escapeHtml((a.severity || "INFO").toUpperCase())}</span><span class="fa-type">${escapeHtml(a.title)}</span></div><div class="fa-detail">${escapeHtml(a.detail)}</div></div>`).join("")}
          </div>
        </div>` : ""}
      ${meta.entitlements_xml ? `
        <div class="activity-block">
          <div class="pane-head">Mach-O Embedded Entitlements XML (${escapeHtml(meta.identifier || "")})</div>
          <pre style="margin:0;padding:8px 10px;max-height:200px;overflow:auto;">${escapeHtml(meta.entitlements_xml)}</pre>
        </div>` : ""}
      <div class="activity-block">
        <div class="pane-head">Parsed Artifact Records (${ents.length})</div>
        ${ents.length ? `
          <table class="data-table">
            <thead><tr>${cols.map((c) => `<th>${escapeHtml(c)}</th>`).join("")}</tr></thead>
            <tbody>
              ${ents.slice(0, 150).map((row) => `<tr>${cols.map((c) => `<td class="mono">${escapeHtml(String(row[c] ?? "—"))}</td>`).join("")}</tr>`).join("")}
            </tbody>
          </table>` : `<pre style="margin:0;padding:10px 12px;">No records decoded for this file.</pre>`}
      </div>
    </div>`;
}

function renderSummary(r) {
  const hashes = r.hashes || {};
  const entVal = Number(r.entropy || 0);
  const entColor = entVal >= 7.2 ? "#f87171" : entVal >= 6.5 ? "#fbbf24" : "#34d399";
  const fp = r.fingerprint || {};
  const hashRows = [
    ["CRC32", hashes.crc32 || "—"],
    ["MD5", hashes.md5 || "—"],
    ["SHA1", hashes.sha1 || "—"],
    ["SHA256", hashes.sha256 || "—"],
    ["SHA512", hashes.sha512 || "—"],
    ["Imphash", r.imphash || "—"],
    ["CTPH Fuzzy", fp.fuzzy_hash || "—"],
    ...(fp.rich_header?.rich_md5 ? [["Rich MD5", fp.rich_header.rich_md5]] : []),
  ];

  const encFn = encodeURIComponent(r.filename || "");
  const blocks = [
    `<div class="activity-block">
      <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
        <span>${escapeHtml(t("dyn.summary_hashes", "File Summary & Cryptographic Hashes"))}</span>
        <div style="display:flex;gap:6px;">
          <button type="button" class="btn-xs" id="sum-gen-yara-btn">Generate YARA</button>
          <a class="btn-xs" href="/api/export/${encFn}?format=html" download style="text-decoration:none;">Export HTML Report</a>
          <a class="btn-xs" href="/api/export/${encFn}?format=stix" download style="text-decoration:none;">Export STIX 2.1</a>
        </div>
      </div>
      <div class="entropy-stats-row">
        <div class="entropy-stat"><span class="k">${escapeHtml(t("sum.filename", "Filename"))}</span><span class="v mono">${escapeHtml(r.filename || "—")}</span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("sum.size", "Size"))}</span><span class="v mono">${formatBytes(r.size)} <span class="muted">(${(r.size || 0).toLocaleString()} B)</span></span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("sum.format", "Format"))}</span><span class="v">${escapeHtml(r.format || "—")} (${escapeHtml(r.arch || "?")}${r.bits ? ` ${r.bits}-bit` : ""})</span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("sum.entry_point", "Entry Point"))} / Base</span><span class="v mono">${escapeHtml(r.entry_point || "—")} / ${escapeHtml(r.image_base || "—")}</span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("sum.compile_time", "Compile Time"))}</span><span class="v">${escapeHtml(r.compile_time || "—")}</span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("sum.subsystem", "Subsystem"))}</span><span class="v">${escapeHtml(r.subsystem || "—")}</span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("sum.entropy", "Entropy"))}</span><span class="v mono" style="color:${entColor};">${escapeHtml(String(r.entropy ?? "—"))} <span class="muted">(${escapeHtml(translateEntropyStatus(r.entropy_profile?.status))})</span></span></div>
      </div>
      <table class="data-table" style="border-top:1px solid var(--border);">
        <thead><tr><th style="width:110px;">Hash</th><th>Digest (click any row to copy)</th></tr></thead>
        <tbody>
          ${hashRows.map(([k, v]) => `
            <tr class="hash-copy-row" data-copy="${escapeHtml(v)}" data-label="${escapeHtml(k)}" title="Click to copy ${escapeHtml(k)}">
              <td class="mono muted">${escapeHtml(k)}</td>
              <td class="mono hash-val">${escapeHtml(v)}</td>
            </tr>`).join("")}
        </tbody>
      </table>
    </div>`,
  ];

  if (r.mitigations && Object.keys(r.mitigations).length) {
    const entries = Object.entries(r.mitigations);
    const enabledCnt = entries.filter(([, v]) => Boolean(v)).length;
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
          <span>${escapeHtml(t("dyn.mitigations", "Security Mitigations (DllCharacteristics)"))}</span>
          <span class="fa-badge ${enabledCnt >= Math.ceil(entries.length / 2) ? "sev-info" : "sev-medium"}">${enabledCnt} / ${entries.length} ${escapeHtml(t("sum.enabled", "ENABLED"))}</span>
        </div>
        <div class="mit-grid">
          ${entries.map(([k, v]) => `
            <div class="mit-card ${v ? "mit-on" : "mit-off"}">
              <span class="mono">${escapeHtml(k)}</span>
              <span class="mit-pill ${v ? "on" : "off"}">${escapeHtml(v ? t("sum.enabled", "ENABLED") : t("sum.disabled", "DISABLED"))}</span>
            </div>`).join("")}
        </div>
      </div>`);
  }

  if (r.version_info && Object.keys(r.version_info).length) {
    const vEntries = Object.entries(r.version_info);
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head">${escapeHtml(t("dyn.version_info", "Version Info (VS_VERSIONINFO)"))} (${vEntries.length})</div>
        <div class="env-grid">
          ${vEntries.map(([k, v]) => `
            <div class="env-item">
              <span class="env-key">${escapeHtml(k)}</span>
              <span class="env-val">${escapeHtml(typeof v === "object" ? JSON.stringify(v) : String(v))}</span>
            </div>`).join("")}
        </div>
      </div>`);
  }

  // PE Rich Header (DanS), Pure-Python ASN.1 Authenticode & Fuzzy Similarity
  if (fp.rich_header) {
    const rh = fp.rich_header;
    const entries = rh.entries || [];
    const totalObjs = entries.reduce((acc, e) => acc + (Number(e.count) || 0), 0);
    const maxCnt = Math.max(1, ...entries.map((e) => Number(e.count) || 0));
    blocks.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <span style="display:inline-flex;align-items:center;gap:8px;">
            <span>PE Rich Header — DanS Toolchain Fingerprint</span>
            <span class="kbn-cat-badge">${rh.entry_count || entries.length} entries · ${totalObjs} objs</span>
          </span>
          <span style="display:inline-flex;align-items:center;gap:6px;">
            <span class="rh-status-pill ${rh.checksum_valid ? "valid" : "tampered"}">${rh.checksum_valid ? "CHECKSUM VALID" : "TAMPERED / MISMATCH"}</span>
            ${rh.rich_md5 ? `<button type="button" class="btn-xs hash-copy-row" data-copy="${escapeHtml(rh.rich_md5)}" data-label="Rich MD5">Copy MD5</button>` : ""}
          </span>
        </div>
        <div class="rh-meta-grid">
          <div class="rh-meta-cell copyable hash-copy-row" data-copy="${escapeHtml(rh.xor_key || "")}" data-label="Rich XOR Key" title="Click to copy XOR Key">
            <span class="rh-meta-k">XOR Key</span>
            <span class="rh-meta-v">${escapeHtml(rh.xor_key || "—")}</span>
          </div>
          <div class="rh-meta-cell copyable hash-copy-row" data-copy="${escapeHtml(rh.computed_checksum || "")}" data-label="Computed ROL32" title="Click to copy ROL32 Checksum">
            <span class="rh-meta-k">Computed ROL32</span>
            <span class="rh-meta-v ${rh.checksum_valid ? "ok" : "bad"}">${escapeHtml(rh.computed_checksum || "—")}</span>
          </div>
          <div class="rh-meta-cell">
            <span class="rh-meta-k">DanS Offset</span>
            <span class="rh-meta-v">${escapeHtml(rh.offset || "—")}</span>
          </div>
          <div class="rh-meta-cell copyable hash-copy-row" data-copy="${escapeHtml(rh.rich_md5 || "")}" data-label="Rich MD5" title="Click to copy Rich MD5${rh.rich_sha256 ? ` · SHA-256: ${rh.rich_sha256}` : ""}">
            <span class="rh-meta-k">Rich MD5 (click to copy)</span>
            <span class="rh-meta-v">${escapeHtml(rh.rich_md5 || "—")}</span>
          </div>
        </div>
        ${rh.anomalies?.length ? `
          <div class="fa-list" style="padding:8px 10px;border-bottom:1px solid var(--border);">
            ${rh.anomalies.map((a) => `
              <div class="fa-card sev-high">
                <div class="fa-head"><span class="fa-badge sev-high">TAMPERED</span><span class="fa-type">${escapeHtml(a.title)}</span></div>
                <div class="fa-detail">${escapeHtml(a.detail)}</div>
              </div>`).join("")}
          </div>` : ""}
        ${entries.length ? `
          <div class="kbn-table-scroll" style="max-height:290px;">
            <table class="kbn-table">
              <thead>
                <tr>
                  <th style="width:92px;">Prod ID</th>
                  <th style="width:108px;">Comp ID</th>
                  <th>Toolchain / Compiler</th>
                  <th style="width:82px;">Build</th>
                  <th style="width:165px;">Obj Count</th>
                </tr>
              </thead>
              <tbody>
                ${entries.slice(0, 40).map((e) => {
                  const cnt = Number(e.count) || 0;
                  const pct = Math.max(4, Math.round((cnt / maxCnt) * 100));
                  return `
                    <tr class="kbn-row ${rh.checksum_valid ? "sev-info" : "sev-high"}">
                      <td><span class="kbn-cat-badge">${escapeHtml(e.prod_id)}</span></td>
                      <td class="mono muted" style="font-size:11px;">${escapeHtml(e.comp_id || "—")}</td>
                      <td><span class="kbn-src-badge">${escapeHtml(e.tool)}</span></td>
                      <td class="mono">${escapeHtml(String(e.build_id))}</td>
                      <td>
                        <div class="rh-count-cell">
                          <span class="rh-count-num">${cnt}</span>
                          <div class="rh-bar-track"><div class="rh-bar-fill" style="width:${pct}%;"></div></div>
                        </div>
                      </td>
                    </tr>`;
                }).join("")}
              </tbody>
            </table>
          </div>` : ""}
      </div>`);
  }

  if (fp.authenticode) {
    const au = fp.authenticode;
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
          <span>Authenticode Digital Signature (Pure-Python ASN.1 DER / X.509)</span>
          <span class="fa-badge ${au.signed ? "sev-info" : "sev-medium"}">${au.signed ? `SIGNED (${au.certificate_count || 0} certs)` : "UNSIGNED"}</span>
        </div>
        ${au.anomalies?.length ? `<div class="fa-list" style="padding:8px;">${au.anomalies.map((a) => `<div class="fa-card sev-${a.severity === "high" ? "high" : "medium"}"><div class="fa-head"><span class="fa-badge sev-${a.severity === "high" ? "high" : "medium"}">${escapeHtml(a.severity.toUpperCase())}</span><span class="fa-type">${escapeHtml(a.title)}</span></div><div class="fa-detail">${escapeHtml(a.detail)}</div></div>`).join("")}</div>` : ""}
        ${au.certificates?.length ? `
          <table class="data-table">
            <thead><tr><th>Subject</th><th>Issuer</th><th>Valid Until</th><th>Flags</th><th>SHA-256</th></tr></thead>
            <tbody>
              ${au.certificates.map((c) => `
                <tr>
                  <td class="mono">${escapeHtml(c.subject)}</td>
                  <td class="mono muted">${escapeHtml(c.issuer)}</td>
                  <td class="mono muted">${escapeHtml(c.not_after || "—")}</td>
                  <td>${c.self_signed ? `<span class="fa-badge sev-high">SELF-SIGNED</span>` : ""}${c.expired ? ` <span class="fa-badge sev-medium">EXPIRED</span>` : ""}${!c.self_signed && !c.expired ? `<span class="fa-badge sev-info">OK</span>` : ""}</td>
                  <td class="mono muted" style="font-size:10px;">${escapeHtml((c.sha256 || "").slice(0, 16))}…</td>
                </tr>`).join("")}
            </tbody>
          </table>` : `<div class="muted" style="padding:8px 12px;font-size:12px;">${au.signed ? "WIN_CERTIFICATE present (no X.509 leaf decoded)." : "No IMAGE_DIRECTORY_ENTRY_SECURITY Authenticode signature."}</div>`}
      </div>`);
  }

  if (fp.fuzzy_hash) {
    blocks.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;">
          <span>Fuzzy Hash (CTPH) &amp; Workspace Variant Similarity</span>
          <button type="button" class="btn-xs" id="fp-similar-btn">Compare Against All Samples</button>
        </div>
        <div id="fp-similar-box" style="padding:10px 12px;" class="muted mono">Click "Compare Against All Samples" to match CTPH fuzzy hash &amp; Rich Header across uploads/ and exefiles/.</div>
      </div>`);
  }

  const host = $("#insp-summary-body");
  host.innerHTML = blocks.join("");
  host.querySelector("#sum-gen-yara-btn")?.addEventListener("click", () => {
    if (r.filename && typeof window.openStructuralYaraModal === "function") {
      window.openStructuralYaraModal(r.filename);
    }
  });
  host.querySelectorAll(".hash-copy-row").forEach((row) =>
    row.addEventListener("click", () => {
      const val = row.dataset.copy || "";
      if (!val || val === "—") return;
      if (navigator.clipboard) navigator.clipboard.writeText(val).catch(() => {});
      showToast(`Copied ${row.dataset.label}: ${val.slice(0, 32)}${val.length > 32 ? "..." : ""}`);
    })
  );
  host.querySelector("#fp-similar-btn")?.addEventListener("click", async (ev) => {
    const b = ev.currentTarget;
    const box = host.querySelector("#fp-similar-box");
    if (!state.selectedSample || !box) return;
    const origBtnText = b.textContent;
    b.disabled = true;
    b.textContent = "Scanning...";
    box.style.padding = "10px 12px";
    box.innerHTML = `
      <div class="ui-loading-box" style="max-width:none;width:100%;box-shadow:none;">
        <div class="ui-loading-top">
          <span class="ui-spinner"></span>
          <span class="ui-loading-label">Computing CTPH &amp; Rich Header similarity across workspace...</span>
        </div>
        <div class="ui-loading-bar-row">
          <div class="ui-loading-bar-track"><div class="ui-loading-bar-fill" style="width:8%;"></div></div>
          <span class="ui-loading-pct">8%</span>
        </div>
      </div>`;
    let cur = 8;
    const fill = box.querySelector(".ui-loading-bar-fill");
    const pctEl = box.querySelector(".ui-loading-pct");
    const timer = setInterval(() => {
      cur = Math.min(95, cur + Math.max(2, Math.round((96 - cur) * 0.18)));
      if (fill) fill.style.width = `${cur}%`;
      if (pctEl) pctEl.textContent = `${cur}%`;
    }, 180);
    try {
      const res = await api(`/api/fingerprint/${encodeURIComponent(state.selectedSample)}`);
      clearInterval(timer);
      if (fill) fill.style.width = "100%";
      if (pctEl) pctEl.textContent = "100%";
      const sims = res.similar_samples || [];
      if (!sims.length) {
        box.style.padding = "10px 12px";
        box.textContent = "No similar variants (>=25% CTPH or matching Rich Hash) found in workspace.";
      } else {
        box.style.padding = "0";
        box.innerHTML = `
          <div class="kbn-table-scroll" style="max-height:260px;">
            <table class="kbn-table">
              <thead><tr><th>Sample</th><th style="width:165px;">CTPH Similarity</th><th style="width:100px;">Rich Match</th><th style="width:90px;">Size</th></tr></thead>
              <tbody>
                ${sims.map((s) => `
                  <tr class="kbn-row ${s.similarity >= 70 || s.rich_match ? "sev-high" : "sev-medium"}">
                    <td class="mono kbn-msg">${escapeHtml(s.filename)}</td>
                    <td>
                      <div class="rh-count-cell">
                        <span class="rh-count-num" style="color:${s.similarity >= 70 ? "#f87171" : "#fbbf24"};">${s.similarity}%</span>
                        <div class="rh-bar-track"><div class="rh-bar-fill" style="width:${Math.max(4, Math.min(100, s.similarity))}%;background:${s.similarity >= 70 ? "#ef4444" : "#f59e0b"};"></div></div>
                      </div>
                    </td>
                    <td>${s.rich_match ? `<span class="fa-badge sev-high">MATCH</span>` : `<span class="muted">—</span>`}</td>
                    <td class="mono muted">${formatBytes(s.size)}</td>
                  </tr>`).join("")}
              </tbody>
            </table>
          </div>`;
      }
    } catch (err) {
      clearInterval(timer);
      box.style.padding = "10px 12px";
      box.textContent = `Similarity scan failed: ${err.message}`;
    } finally {
      clearInterval(timer);
      b.disabled = false;
      b.textContent = origBtnText;
    }
  });
}

// Raw File Carver, Decoder Workbench & Pivot Graph moved to static/js/workbench_dfir.js

function renderSignatures(r) {
  const blocks = [];
  const h = r.heuristics || {};
  if (h && (h.findings?.length || h.metrics || h.xor_discoveries?.length)) {
    const score = h.risk_score ?? 0;
    const verdict = h.verdict || "LOW_ANOMALY";
    const sevCls = score >= 55 ? "sev-high" : score >= 25 ? "sev-medium" : "sev-info";
    const m = h.metrics || {};
    const cs = h.code_semantics || {};
    blocks.push(`
      <div class="activity-block">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
          <span>Pattern-Free Structural &amp; Behavioral Heuristics</span>
          <span class="fa-badge ${sevCls}">${escapeHtml(verdict)} (${score}/100)</span>
        </div>
        ${m.overall_entropy != null ? `
          <div class="entropy-stats-row">
            <div class="entropy-stat"><span class="k">Entropy / Peak</span><span class="v mono">${m.overall_entropy} / ${m.max_block_entropy}</span></div>
            <div class="entropy-stat"><span class="k">zlib Ratio</span><span class="v mono">${m.compression_ratio}</span></div>
            <div class="entropy-stat"><span class="k">Encrypted Blocks</span><span class="v mono">${m.encrypted_blocks || 0}</span></div>
            <div class="entropy-stat"><span class="k">Decode / CF Ratio</span><span class="v mono">${Math.round((cs.valid_decode_ratio || 0) * 100)}% / ${Math.round((cs.cf_ratio || 0) * 100)}%</span></div>
          </div>` : ""}
        <div class="fa-list">
          ${(h.findings || []).length
            ? h.findings.map((f) => {
                const sv = f.severity === "high" ? "high" : (f.severity === "medium" ? "medium" : "info");
                return `<div class="fa-card sev-${sv}"><div class="fa-head"><span class="fa-badge sev-${sv}">${sv.toUpperCase()}</span><span class="fa-type">${escapeHtml(f.title)}</span><span class="muted mono" style="font-size:10px;">${escapeHtml(f.category)}</span></div><div class="fa-detail">${escapeHtml(f.detail)}</div></div>`;
              }).join("")
            : `<div class="fa-card sev-info"><div class="fa-detail">No structural, statistical, or behavioral anomalies detected.</div></div>`}
        </div>
      </div>`);
  }

  const sigs = r.signatures || [];
  blocks.push(`
    <div class="activity-block">
      <div class="pane-head">${escapeHtml(t("dyn.detected_sigs", "Detected Compilers / Packers / Formats"))} (${sigs.length})</div>
      ${sigs.length ? `
        <table class="data-table">
          <thead><tr><th>Category</th><th>Name</th><th>Detail</th></tr></thead>
          <tbody>
            ${sigs.map((s) => `<tr><td class="muted">${escapeHtml(s.category)}</td><td class="mono"><strong>${escapeHtml(s.name)}</strong></td><td class="mono muted">${escapeHtml(s.detail)}</td></tr>`).join("")}
          </tbody>
        </table>` : `<div class="fa-list"><div class="fa-card sev-info"><div class="fa-detail">${escapeHtml(t("sig.none_matched", "No known packer or compiler signature matched."))}</div></div></div>`}
    </div>`);

  if (r.rich_header && r.rich_header.length) {
    const sigMaxCnt = Math.max(1, ...r.rich_header.map((e) => Number(e.count) || 0));
    const sigTotalObjs = r.rich_header.reduce((acc, e) => acc + (Number(e.count) || 0), 0);
    blocks.push(`
      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;">
          <span>${escapeHtml(t("dyn.rich_header", "Rich Header Entries"))}</span>
          <span class="kbn-cat-badge">${r.rich_header.length} entries · ${sigTotalObjs} objs</span>
        </div>
        <div class="kbn-table-scroll" style="max-height:290px;">
          <table class="kbn-table">
            <thead>
              <tr>
                <th style="width:92px;">Prod ID</th>
                <th>Toolchain / Compiler</th>
                <th style="width:84px;">Build</th>
                <th style="width:165px;">Obj Count</th>
              </tr>
            </thead>
            <tbody>
              ${r.rich_header.map((e) => {
                const cnt = Number(e.count) || 0;
                const pct = Math.max(4, Math.round((cnt / sigMaxCnt) * 100));
                return `
                  <tr class="kbn-row sev-info">
                    <td><span class="kbn-cat-badge">${escapeHtml(e.prod_id)}</span></td>
                    <td><span class="kbn-src-badge">${escapeHtml(e.tool)}</span></td>
                    <td class="mono">${escapeHtml(String(e.build))}</td>
                    <td>
                      <div class="rh-count-cell">
                        <span class="rh-count-num">${cnt}</span>
                        <div class="rh-bar-track"><div class="rh-bar-fill" style="width:${pct}%;"></div></div>
                      </div>
                    </td>
                  </tr>`;
              }).join("")}
            </tbody>
          </table>
        </div>
      </div>`);
  }

  const sig = r.signature || { signed: false, certificates: [] };
  blocks.push(`
    <div class="activity-block">
      <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
        <span>${escapeHtml(t("dyn.digital_sig", "Digital Signature (Authenticode)"))}</span>
        <span class="mit-pill ${sig.signed ? "on" : "off"}">${escapeHtml(sig.signed ? t("sig.signed", "SIGNED") : t("sig.unsigned", "UNSIGNED"))}</span>
      </div>
      ${sig.signed ? `
        <div class="entropy-stats-row">
          <div class="entropy-stat"><span class="k">Type</span><span class="v">${escapeHtml(sig.cert_type || "Authenticode")}</span></div>
          <div class="entropy-stat"><span class="k">Offset</span><span class="v mono">${escapeHtml(sig.offset || "—")}</span></div>
          <div class="entropy-stat"><span class="k">Size</span><span class="v mono">${formatBytes(sig.size || 0)}</span></div>
          <div class="entropy-stat"><span class="k">Certificates</span><span class="v">${(sig.certificates || []).length}</span></div>
        </div>
        ${(sig.certificates || []).length ? `
          <div class="fa-list">
            ${sig.certificates.map((c) => `
              <div class="fa-card sev-info">
                <div class="fa-head"><span class="fa-badge sev-info">X.509</span><span class="fa-type">${escapeHtml(c.subject || "Certificate")}</span></div>
                <div class="fa-detail">Issuer: ${escapeHtml(c.issuer || "—")}\nValid: ${escapeHtml(c.not_before || "—")} .. ${escapeHtml(c.not_after || "—")}\nSHA-256: ${escapeHtml(c.sha256 || "—")}</div>
              </div>`).join("")}
          </div>` : ""}` : `<div class="fa-list"><div class="fa-card sev-info"><div class="fa-detail">${escapeHtml(t("sig.unsigned", "UNSIGNED (no Authenticode certificate directory present)"))}</div></div></div>`}
    </div>`);

  $("#insp-signatures-body").innerHTML = blocks.join("");
}

function renderEntropy(r) {
  const prof = r.entropy_profile || { overall: r.entropy || 0, min: 0, max: 0, status: "—", blocks: [], byte_histogram: [], byte_classes: {} };
  const pts = prof.blocks || [];
  const fileSize = Math.max(1, r.size || 1);
  const sections = r.sections || [];
  const secColors = ["#71717a", "#a1a1aa", "#52525b", "#9ca3af", "#64748b", "#d4d4d8"];

  // 1. High-resolution DIE-style Entropy Curve with Axes, Gridlines, Section Bands & Hover Crosshair
  let curveSvg = "";
  let legendHtml = "";
  if (pts.length > 1) {
    const w = 720;
    const h = 210;
    const padL = 38;
    const padR = 14;
    const padT = 14;
    const padB = 26;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const yFor = (val) => padT + plotH - (Math.max(0, Math.min(8, val)) / 8) * plotH;

    // Section background bands (subtle matte monochrome tones)
    let secBands = "";
    const legendItems = [];
    sections.forEach((s, idx) => {
      const rawOff = parseInt(s.raw_offset || "0", 16) || 0;
      const rawSz = s.raw_size || 0;
      if (rawSz <= 0) return;
      const x1 = padL + (rawOff / fileSize) * plotW;
      const bw = Math.max(1.5, (rawSz / fileSize) * plotW);
      const col = secColors[idx % secColors.length];
      secBands += `<rect x="${x1.toFixed(1)}" y="${padT}" width="${bw.toFixed(1)}" height="${plotH}" fill="${col}" fill-opacity="0.09" stroke="${col}" stroke-opacity="0.22" stroke-width="0.6"/>`;
      legendItems.push(`<span class="entropy-legend-item"><span class="entropy-swatch" style="background:${col}"></span>${escapeHtml(s.name)} (${s.entropy.toFixed(2)})</span>`);
    });
    if (legendItems.length) {
      legendHtml = `<div class="entropy-legend">${legendItems.join("")}</div>`;
    }

    // Horizontal Y-axis gridlines (0, 2, 4, 6, 8)
    let gridLines = "";
    [0, 2, 4, 6, 8].forEach((v) => {
      const y = yFor(v).toFixed(1);
      gridLines += `<line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="#1f1f25" stroke-width="1"/>`;
      gridLines += `<text x="${padL - 6}" y="${(Number(y) + 3).toFixed(1)}" text-anchor="end" fill="#6e6e78" font-size="9.5" font-family="monospace">${v.toFixed(1)}</text>`;
    });

    // Vertical X-axis ticks (0%, 25%, 50%, 75%, 100%)
    [0, 0.25, 0.5, 0.75, 1].forEach((frac) => {
      const x = (padL + frac * plotW).toFixed(1);
      const off = Math.floor(frac * fileSize);
      gridLines += `<line x1="${x}" y1="${padT}" x2="${x}" y2="${padT + plotH}" stroke="#18181e" stroke-width="1"/>`;
      gridLines += `<text x="${x}" y="${h - 8}" text-anchor="${frac === 0 ? "start" : frac === 1 ? "end" : "middle"}" fill="#6e6e78" font-size="9" font-family="monospace">0x${off.toString(16)}</text>`;
    });

    // Curve coordinates
    const stepX = plotW / (pts.length - 1);
    const coords = pts.map((p, i) => `${(padL + i * stepX).toFixed(1)},${yFor(p.entropy).toFixed(1)}`);
    const polyPoints = coords.join(" ");
    const areaPoints = `${padL},${(padT + plotH).toFixed(1)} ${polyPoints} ${(padL + plotW).toFixed(1)},${(padT + plotH).toFixed(1)}`;
    const y7 = yFor(7.0).toFixed(1);

    curveSvg = `
      <svg class="entropy-svg" id="entropy-curve-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
        ${secBands}
        ${gridLines}
        <line x1="${padL}" y1="${y7}" x2="${w - padR}" y2="${y7}" stroke="#f87171" stroke-opacity="0.55" stroke-dasharray="4 3" stroke-width="1"/>
        <text x="${padL + 6}" y="${(Number(y7) - 4).toFixed(1)}" fill="#f87171" fill-opacity="0.85" font-size="9" font-family="monospace">${escapeHtml(t("ent.threshold", "7.0 packed threshold"))}</text>
        <polygon points="${areaPoints}" fill="rgba(228,228,231,0.08)"/>
        <polyline points="${polyPoints}" fill="none" stroke="#d4d4d8" stroke-width="1.6"/>
        <line id="ent-cross-x" x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + plotH}" stroke="#e4e4e7" stroke-opacity="0.4" stroke-width="1" style="display:none"/>
        <circle id="ent-cross-dot" cx="${padL}" cy="${padT}" r="3.2" fill="#e4e4e7" stroke="#0c0c0e" stroke-width="1.2" style="display:none"/>
      </svg>
      <div class="entropy-tooltip">
        <span id="ent-hover-info">${escapeHtml(t("ent.hover_hint", "Hover over the graph to inspect block offset & entropy. Click to jump to Hex."))}</span>
        <span>${escapeHtml(t("ent.block_size", "Block size"))}: ${formatBytes(prof.block_size || 0)} (${pts.length} ${escapeHtml(t("ent.samples", "samples"))})</span>
      </div>
      ${legendHtml}`;
  }

  // 2. 256-Byte Frequency Distribution Histogram (matte zinc tonal palette)
  const hist = prof.byte_histogram || [];
  let histSvg = "";
  if (hist.length === 256) {
    const w = 720;
    const h = 150;
    const padL = 38;
    const padR = 14;
    const padT = 12;
    const padB = 24;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const maxVal = Math.max(1, ...hist);
    const barW = plotW / 256;
    let bars = "";
    for (let b = 0; b < 256; b++) {
      const val = hist[b] || 0;
      const bh = (Math.log1p(val) / Math.log1p(maxVal)) * plotH;
      const x = (padL + b * barW).toFixed(2);
      const y = (padT + plotH - bh).toFixed(1);
      const col = b === 0 ? "#52525b" : b >= 32 && b <= 126 ? "#a1a1aa" : b >= 128 ? "#d4d4d8" : "#71717a";
      bars += `<rect x="${x}" y="${y}" width="${Math.max(1, barW - 0.3).toFixed(2)}" height="${bh.toFixed(1)}" fill="${col}" fill-opacity="0.82"/>`;
    }
    let ticks = "";
    [0, 32, 64, 96, 128, 160, 192, 224, 255].forEach((b) => {
      const x = (padL + (b / 255) * plotW).toFixed(1);
      ticks += `<text x="${x}" y="${h - 7}" text-anchor="middle" fill="#6e6e78" font-size="9" font-family="monospace">0x${b.toString(16).padStart(2, "0")}</text>`;
    });
    const bc = prof.byte_classes || {};
    histSvg = `
      <svg class="entropy-hist-svg" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
        <line x1="${padL}" y1="${padT + plotH}" x2="${w - padR}" y2="${padT + plotH}" stroke="#25252b" stroke-width="1"/>
        ${bars}
        ${ticks}
        <text x="${padL - 5}" y="${padT + 8}" text-anchor="end" fill="#6e6e78" font-size="8.5" font-family="monospace">log</text>
      </svg>
      <div class="entropy-legend">
        <span class="entropy-legend-item"><span class="entropy-swatch" style="background:#52525b"></span>NULL (0x00): ${bc.null ?? 0}%</span>
        <span class="entropy-legend-item"><span class="entropy-swatch" style="background:#71717a"></span>Control: ${bc.control ?? 0}%</span>
        <span class="entropy-legend-item"><span class="entropy-swatch" style="background:#a1a1aa"></span>ASCII (0x20-0x7E): ${bc.ascii ?? 0}%</span>
        <span class="entropy-legend-item"><span class="entropy-swatch" style="background:#d4d4d8"></span>High (0x80-0xFF): ${bc.high ?? 0}%</span>
      </div>`;
  }

  // 3. Per-Section Entropy Bars
  const secBars = sections.length
    ? sections
        .map((s) => {
          const pct = Math.min(100, Math.round((s.entropy / 8) * 100));
          const cls = s.entropy >= 7.0 ? "high" : s.entropy >= 6.2 ? "med" : "";
          const tag = s.entropy >= 7.0 ? "Packed" : s.entropy >= 6.2 ? "Compressed" : "Normal";
          return `
            <div class="entropy-bar-row">
              <span title="${escapeHtml(s.name)}">${escapeHtml(s.name)}</span>
              <div class="entropy-bar-track"><div class="entropy-bar-fill ${cls}" style="width:${pct}%"></div></div>
              <span>${s.entropy.toFixed(4)}</span>
              <span class="muted">${tag}</span>
            </div>`;
        })
        .join("")
    : `<div class="empty-line">${escapeHtml(t("dyn.no_section_entropy", "No sections for per-section entropy."))}</div>`;

  $("#insp-entropy-body").innerHTML = `
    <div class="activity-block">
      <div class="pane-head">${escapeHtml(t("dyn.entropy_overview", "Entropy Overview"))} — ${escapeHtml(translateEntropyStatus(prof.status))}</div>
      <div class="entropy-stats-row">
        <div class="entropy-stat"><span class="k">${escapeHtml(t("dyn.k_overall", "Overall"))}</span><span class="v">${Number(prof.overall || 0).toFixed(4)} / 8.0</span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("dyn.k_min_block", "Min Block"))}</span><span class="v">${Number(prof.min || 0).toFixed(4)}</span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("dyn.k_max_block", "Max Block"))}</span><span class="v">${Number(prof.max || 0).toFixed(4)}</span></div>
        <div class="entropy-stat"><span class="k">${escapeHtml(t("dyn.k_file_size", "File Size"))}</span><span class="v">${formatBytes(r.size || 0)}</span></div>
      </div>
      <div class="entropy-chart-wrap">${curveSvg || `<div class="empty-line">${escapeHtml(t("dyn.not_enough_entropy", "Not enough data for entropy graph."))}</div>`}</div>
    </div>
    <div class="activity-block">
      <div class="pane-head">${escapeHtml(t("dyn.byte_histogram", "Byte Frequency Distribution (0x00 – 0xFF, Log Scale)"))}</div>
      <div class="entropy-chart-wrap">${histSvg || `<div class="empty-line">${escapeHtml(t("dyn.no_histogram", "No byte histogram available."))}</div>`}</div>
    </div>
    <div class="activity-block">
      <div class="pane-head">${escapeHtml(t("dyn.per_section_entropy", "Per-Section Entropy (0.0 – 8.0)"))}</div>
      <div>${secBars}</div>
    </div>`;

  // Interactive hover & click-to-Hex binding on the entropy curve SVG
  const svgEl = $("#entropy-curve-svg");
  if (svgEl && pts.length > 1) {
    const padL = 38;
    const padR = 14;
    const padT = 14;
    const padB = 26;
    const w = 720;
    const h = 210;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const crossX = $("#ent-cross-x");
    const crossDot = $("#ent-cross-dot");
    const hoverInfo = $("#ent-hover-info");
    let hoveredBlock = null;

    svgEl.addEventListener("mousemove", (ev) => {
      const rect = svgEl.getBoundingClientRect();
      const svgX = ((ev.clientX - rect.left) / rect.width) * w;
      const frac = Math.max(0, Math.min(1, (svgX - padL) / plotW));
      const idx = Math.round(frac * (pts.length - 1));
      const p = pts[idx];
      if (!p) return;
      hoveredBlock = p;
      const cx = padL + (idx / (pts.length - 1)) * plotW;
      const cy = padT + plotH - (Math.max(0, Math.min(8, p.entropy)) / 8) * plotH;
      crossX.setAttribute("x1", cx.toFixed(1));
      crossX.setAttribute("x2", cx.toFixed(1));
      crossX.style.display = "";
      crossDot.setAttribute("cx", cx.toFixed(1));
      crossDot.setAttribute("cy", cy.toFixed(1));
      crossDot.style.display = "";

      let secName = "Headers / Overlay";
      const offDec = p.offset_dec ?? parseInt(p.offset, 16);
      for (const s of sections) {
        const ro = parseInt(s.raw_offset || "0", 16) || 0;
        if (offDec >= ro && offDec < ro + (s.raw_size || 0)) {
          secName = s.name;
          break;
        }
      }
      hoverInfo.textContent = `Offset: ${p.offset}  |  Section: ${secName}  |  Entropy: ${p.entropy.toFixed(4)} / 8.0`;
    });

    svgEl.addEventListener("mouseleave", () => {
      crossX.style.display = "none";
      crossDot.style.display = "none";
      hoveredBlock = null;
    });

    svgEl.addEventListener("click", () => {
      if (hoveredBlock) {
        switchInspectorView("hexdump");
        loadHexAt(hoveredBlock.offset);
      }
    });
  }
}

function renderExtractor(r) {
  const items = r.extractables || [];
  const tbody = $("#insp-extractor-body");
  if (!items.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="muted">${escapeHtml(t("dyn.no_resources", "No embedded PE resources or overlay data detected."))}</td></tr>`;
    return;
  }
  tbody.innerHTML = items
    .map(
      (it) => `
      <tr>
        <td class="mono"><strong>${escapeHtml(it.name)}</strong></td>
        <td class="muted">${escapeHtml(it.kind)}</td>
        <td>${escapeHtml(it.magic)}</td>
        <td class="mono">${escapeHtml(it.offset)}</td>
        <td>${formatBytes(it.size)}</td>
        <td class="mono">${it.entropy}</td>
        <td>
          <a class="btn btn-sm" href="/api/inspect/${encodeURIComponent(r.filename)}/extract?kind=${encodeURIComponent(it.kind)}&index=${it.index}">Download</a>
          <button class="btn btn-sm btn-primary ext-load-btn" data-kind="${escapeHtml(it.kind)}" data-index="${it.index}">Load Sample</button>
        </td>
      </tr>`
    )
    .join("");

  $$(".ext-load-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const res = await api(`/api/inspect/${encodeURIComponent(r.filename)}/extract`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ kind: btn.dataset.kind, index: Number(btn.dataset.index) }),
        });
        showToast(res.message);
        await loadSamples();
      } catch (err) {
        showToast(`Extract failed: ${err.message}`);
      }
    });
  });
}

function renderImports() {
  const imports = state.inspection?.imports || [];
  const q = ($("#imports-filter").value || "").toLowerCase();
  let shown = 0;
  const groups = [];
  imports.forEach((imp) => {
    const dllMatch = imp.dll.toLowerCase().includes(q);
    const funcs = q && !dllMatch ? imp.functions.filter((fn) => fn.toLowerCase().includes(q)) : imp.functions;
    if (funcs.length || (dllMatch && !q)) {
      shown += funcs.length;
      groups.push(`
        <div class="import-group">
          <strong>${escapeHtml(imp.dll)} (${funcs.length})</strong>
          <ul>${funcs.map((fn) => `<li>${escapeHtml(fn)}</li>`).join("")}</ul>
        </div>`);
    }
  });
  $("#imports-count").textContent = `${shown} APIs`;
  $("#insp-imports-body").innerHTML = groups.length ? groups.join("") : `<div class="empty-line">${escapeHtml(t("dyn.no_matching_imports", "No matching imports."))}</div>`;
}

$("#imports-filter").addEventListener("input", renderImports);

/* Interactive Hex Navigation */
async function loadHexAt(offsetVal) {
  if (!state.selectedSample) return;
  const len = Number($("#hex-length-select").value) || 1024;
  try {
    const res = await api(`/api/inspect/${encodeURIComponent(state.selectedSample)}/hex?offset=${encodeURIComponent(offsetVal)}&length=${len}`);
    $("#hex-offset-input").value = res.offset_hex;
    $("#insp-hexdump-box").textContent = (res.rows || []).map((row) => `${row.offset}  ${row.hex}  |${row.ascii}|`).join("\n");
    $("#hex-range-info").textContent = `${res.offset_hex} – 0x${(res.offset + res.length).toString(16)} / ${formatBytes(res.file_size)}`;
  } catch (err) {
    showToast(`Hex read failed: ${err.message}`);
  }
}

$("#hex-go-btn").addEventListener("click", () => loadHexAt($("#hex-offset-input").value.trim() || "0"));
$("#hex-offset-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    loadHexAt($("#hex-offset-input").value.trim() || "0");
  }
});
$("#hex-prev-btn").addEventListener("click", () => {
  const cur = parseInt($("#hex-offset-input").value, 16) || 0;
  const step = Number($("#hex-length-select").value) || 1024;
  loadHexAt(`0x${Math.max(0, cur - step).toString(16)}`);
});
$("#hex-next-btn").addEventListener("click", () => {
  const cur = parseInt($("#hex-offset-input").value, 16) || 0;
  const step = Number($("#hex-length-select").value) || 1024;
  loadHexAt(`0x${(cur + step).toString(16)}`);
});

/* Binary Search */
$("#insp-search-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!state.selectedSample) return;
  const query = $("#insp-search-input").value.trim();
  const mode = $("#insp-search-mode").value;
  if (!query) return;
  try {
    const res = await api(`/api/inspect/${encodeURIComponent(state.selectedSample)}/search`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query, mode }),
    });
    $("#insp-search-count").textContent = `${res.count} hit${res.count === 1 ? "" : "s"}${res.truncated ? " (truncated)" : ""}`;
    const tbody = $("#insp-search-body");
    tbody.innerHTML = res.hits.length
      ? res.hits
          .map(
            (h) => `
            <tr>
              <td>${escapeHtml(h.offset)}</td>
              <td class="asm-bytes">${escapeHtml(h.hex)}</td>
              <td>${escapeHtml(h.ascii)}</td>
              <td><button class="btn btn-sm search-jump-btn" data-offset="${escapeHtml(h.offset)}">Hex</button></td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="muted">${escapeHtml(t("dyn.no_matches", "No matches found."))}</td></tr>`;
    $$(".search-jump-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        switchInspectorView("hexdump");
        loadHexAt(btn.dataset.offset);
      });
    });
  } catch (err) {
    showToast(`Search failed: ${err.message}`);
  }
});

/* Tools: PE Address Converter & Data Decoder */
$("#tool-addr-btn").addEventListener("click", () => {
  const r = state.inspection;
  const out = $("#tool-addr-out");
  if (!r || !r.sections || !r.sections.length) {
    out.textContent = "No PE section table available for address conversion.";
    return;
  }
  const rawStr = $("#tool-addr-input").value.trim();
  const val = Number(rawStr.startsWith("0x") || rawStr.startsWith("0X") ? rawStr : `0x${rawStr}`);
  if (!Number.isFinite(val) || Number.isNaN(val)) {
    out.textContent = "Invalid address value (use hex like 0x1000).";
    return;
  }
  const imgBase = BigInt(r.image_base || "0x400000");
  const kind = $("#tool-addr-kind").value;
  let rva = null;
  let offset = null;
  let secName = "PE Headers / Unmapped";

  if (kind === "va") {
    rva = Number(BigInt(val) - imgBase);
  } else if (kind === "rva") {
    rva = val;
  }

  if (rva !== null) {
    for (const s of r.sections) {
      const sva = parseInt(s.virtual_address, 16);
      const sraw = parseInt(s.raw_offset || "0", 16);
      const span = Math.max(s.virtual_size || 0, s.raw_size || 0);
      if (rva >= sva && rva < sva + span) {
        offset = sraw + (rva - sva);
        secName = s.name;
        break;
      }
    }
    if (offset === null && rva < 0x1000) offset = rva;
  } else {
    offset = val;
    for (const s of r.sections) {
      const sva = parseInt(s.virtual_address, 16);
      const sraw = parseInt(s.raw_offset || "0", 16);
      if (offset >= sraw && offset < sraw + (s.raw_size || 0)) {
        rva = sva + (offset - sraw);
        secName = s.name;
        break;
      }
    }
    if (rva === null && offset < 0x1000) rva = offset;
  }

  const vaOut = rva !== null && rva >= 0 ? `0x${(imgBase + BigInt(rva)).toString(16)}` : "N/A";
  const rvaOut = rva !== null && rva >= 0 ? `0x${rva.toString(16)}` : "N/A";
  const offOut = offset !== null && offset >= 0 ? `0x${offset.toString(16)}` : "N/A";
  out.textContent = `Section     : ${secName}\nVA          : ${vaOut}\nRVA         : ${rvaOut}\nFile Offset : ${offOut}`;
});

$("#tool-dec-btn").addEventListener("click", () => {
  const mode = $("#tool-dec-mode").value;
  const inp = $("#tool-dec-input").value;
  const out = $("#tool-dec-out");
  try {
    if (mode === "b64dec") {
      out.textContent = atob(inp.trim());
    } else if (mode === "b64enc") {
      out.textContent = btoa(inp);
    } else if (mode === "hex2str") {
      const clean = inp.replace(/[^0-9a-fA-F]/g, "");
      let res = "";
      for (let i = 0; i < clean.length - 1; i += 2) {
        const b = parseInt(clean.slice(i, i + 2), 16);
        res += b >= 32 && b <= 126 ? String.fromCharCode(b) : ".";
      }
      out.textContent = res;
    } else if (mode === "str2hex") {
      out.textContent = Array.from(inp).map((c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join(" ");
    } else if (mode === "xor") {
      const dataClean = inp.replace(/[^0-9a-fA-F]/g, "");
      const keyClean = ($("#tool-dec-key").value || "").replace(/[^0-9a-fA-F]/g, "");
      if (!dataClean || !keyClean || dataClean.length % 2 !== 0 || keyClean.length % 2 !== 0) {
        out.textContent = "Provide valid hex bytes for both input and XOR key.";
        return;
      }
      const keyBytes = [];
      for (let i = 0; i < keyClean.length; i += 2) keyBytes.push(parseInt(keyClean.slice(i, i + 2), 16));
      const hexRes = [];
      let asciiRes = "";
      for (let i = 0, k = 0; i < dataClean.length; i += 2, k++) {
        const b = parseInt(dataClean.slice(i, i + 2), 16) ^ keyBytes[k % keyBytes.length];
        hexRes.push(b.toString(16).padStart(2, "0"));
        asciiRes += b >= 32 && b <= 126 ? String.fromCharCode(b) : ".";
      }
      out.textContent = `HEX   : ${hexRes.join(" ")}\nASCII : ${asciiRes}`;
    }
  } catch (err) {
    out.textContent = `Error: ${err.message}`;
  }
});

function renderStrings() {
  const all = state.inspection?.strings || [];
  const q = ($("#strings-filter").value || "").toLowerCase();
  const filtered = q ? all.filter((s) => s.toLowerCase().includes(q)) : all;
  $("#strings-count").textContent = `${filtered.length} / ${all.length}`;
  $("#insp-strings-box").textContent = filtered.join("\n");
}

$("#strings-filter").addEventListener("input", renderStrings);

$("#send-to-sandbox-btn").addEventListener("click", () => {
  if (!state.selectedSample) return;
  updateSelectedTargetUI();
  switchTab("sandbox");
});

$("#delete-sample-btn").addEventListener("click", async () => {
  if (!state.selectedSample) return;
  if (!(await uiConfirm(`Delete binary "${state.selectedSample}" from uploads?`, { title: t("modal.delete_binary", "Delete Binary"), confirmText: t("btn.delete", "Delete"), danger: true }))) return;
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

/* Upload with live percentage progress bar (XMLHttpRequest) */
function uploadFile(file) {
  return new Promise((resolve) => {
    const fd = new FormData();
    fd.append("file", file);
    const labelBase = t("loading.upload", "Uploading file...");
    setLoading("#upload-dropzone", true, `${labelBase} (${file.name})`, { manualProgress: true });
    setLoadingProgress("#upload-dropzone", 0);

    const updateOverlayPct = (pct, loaded, total) => {
      const sizeInfo = total ? ` — ${formatBytes(loaded)} / ${formatBytes(total)}` : "";
      setLoadingProgress("#upload-dropzone", pct, `${labelBase}${sizeInfo}`);
    };

    const xhr = new XMLHttpRequest();
    xhr.open("POST", "/api/samples/upload", true);
    xhr.upload.onprogress = (ev) => {
      if (ev.lengthComputable && ev.total > 0) {
        const pct = Math.min(99, Math.round((ev.loaded / ev.total) * 100));
        updateOverlayPct(pct, ev.loaded, ev.total);
      }
    };
    xhr.onload = async () => {
      try {
        let res = {};
        try { res = JSON.parse(xhr.responseText || "{}"); } catch {}
        if (xhr.status === 401) {
          showLoginGate();
          throw new Error("Session expired — sign in again");
        }
        if (xhr.status < 200 || xhr.status >= 300) {
          throw new Error(res.error || `HTTP ${xhr.status}`);
        }
        updateOverlayPct(100, file.size, file.size);
        showToast(`Uploaded ${res.filename}`);
        await loadSamples();
        if (typeof window.refreshCasesBar === "function") window.refreshCasesBar();
        await selectSample(res.filename);
      } catch (err) {
        showToast(`Upload failed: ${err.message}`);
      } finally {
        setLoading("#upload-dropzone", false);
        resolve();
      }
    };
    xhr.onerror = () => {
      showToast("Upload failed: Network error");
      setLoading("#upload-dropzone", false);
      resolve();
    };
    xhr.send(fd);
  });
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

/* Jobs & Structured Reports */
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
    clearReportViews();
    startPollingJob(job.id);
    loadJobList();
  } catch (err) {
    showToast(`Job failed: ${err.message}`);
  }
}

$("#sandbox-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const sample = state.selectedSample;
  if (!sample) {
    showToast(t("toast.select_binary", "Select a binary from the left sidebar first."));
    return;
  }
  startJob({
    filename: sample,
    mode: $("#sb-mode").value,
    arch: $("#sb-arch").value,
    debugger: $("#sb-debugger").value,
    verbose: $("#sb-verbose").value,
    timeout: Number($("#sb-timeout").value) || 0,
    anti_analysis_bypass: $("#sb-re-antibypass").checked,
    api_hammering: $("#sb-re-hammering").checked,
    max_api_count: Number($("#sb-re-maxapi").value) || 0,
    capture_telemetry: $("#sb-telemetry").checked,
    argv: $("#sb-argv").value.trim(),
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

function clearReportViews() {
  $("#export-report-btn").classList.add("hidden");
  $("#job-apis-body").innerHTML = `<tr><td colspan="4" class="muted">${escapeHtml(t("msg.no_apis", "No API calls captured."))}</td></tr>`;
  $("#job-registry-body").innerHTML = `<tr><td colspan="4" class="muted">${escapeHtml(t("msg.no_registry", "No registry activity recorded."))}</td></tr>`;
  $("#job-filesnet-body").innerHTML = `<div class="empty-line">${escapeHtml(t("msg.no_filesnet", "No file, resource, or network events recorded."))}</div>`;
  $("#job-procs-body").innerHTML = `<tr><td colspan="4" class="muted">${escapeHtml(t("msg.no_procs", "No process, service, or dynamic API events recorded."))}</td></tr>`;
  $("#job-activity-body").innerHTML = `<div class="empty-line">${escapeHtml(t("msg.no_activity", "No alerts, IOCs, or dynamic strings recorded."))}</div>`;
  $("#job-maps-body").innerHTML = `<tr><td colspan="5" class="muted">${escapeHtml(t("msg.no_memmaps", "No memory map snapshot captured."))}</td></tr>`;
  $("#job-attack-body").innerHTML = `<div class="empty-line">${escapeHtml(t("msg.no_apis", "No API calls captured."))}</div>`;
  $("#job-json-view").textContent = "";
}

async function loadJobReport(jobId) {
  loadJobCapabilities(jobId);
  try {
    const rep = await api(`/api/jobs/${jobId}/report`);
    const exp = $("#export-report-btn");
    exp.href = `/api/jobs/${jobId}/report/download`;
    exp.classList.remove("hidden");

    const apis = rep.apis || [];
    $("#job-apis-body").innerHTML = apis.length
      ? apis
          .map(
            (a) => `
            <tr>
              <td class="asm-mnem">${escapeHtml(a.api)}</td>
              <td>${escapeHtml(typeof a.args === "object" ? JSON.stringify(a.args) : String(a.args ?? ""))}</td>
              <td class="muted">${escapeHtml(a.ret_val ?? "—")}</td>
              <td class="asm-addr">${escapeHtml(a.pc ?? "—")}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="muted">${escapeHtml(t("msg.no_apis", "No API calls captured."))}</td></tr>`;

    // Registry Table
    const regs = rep.registry_access || [];
    $("#job-registry-body").innerHTML = regs.length
      ? regs
          .map(
            (r) => `
            <tr>
              <td class="asm-mnem">${escapeHtml(r.op || r.api || "Registry")}</td>
              <td>${escapeHtml(r.key || JSON.stringify(r.params || {}))}</td>
              <td class="muted">${escapeHtml(r.value ?? "—")}</td>
              <td class="asm-addr">${escapeHtml(r.ret_val ?? "—")}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="muted">${escapeHtml(t("msg.no_registry", "No registry activity recorded."))}</td></tr>`;

    // Files & Network
    const fnSections = [
      { title: `Network Events (${(rep.network_events || []).length})`, data: rep.network_events || [] },
      { title: `File & Resource Access (${(rep.file_access || []).length})`, data: rep.file_access || [] },
    ].filter((s) => s.data.length > 0);
    $("#job-filesnet-body").innerHTML = fnSections.length
      ? fnSections
          .map((s) => `<div class="activity-block"><div class="pane-head">${escapeHtml(s.title)}</div><pre>${escapeHtml(JSON.stringify(s.data, null, 2))}</pre></div>`)
          .join("")
      : `<div class="empty-line">${escapeHtml(t("msg.no_filesnet", "No file, resource, or network events recorded."))}</div>`;

    // Process, Services & Dynamic APIs
    const procs = rep.process_events || [];
    $("#job-procs-body").innerHTML = procs.length
      ? procs
          .map(
            (p) => `
            <tr>
              <td class="asm-mnem">${escapeHtml(p.api)}</td>
              <td>${escapeHtml(typeof p.params === "object" ? JSON.stringify(p.params) : String(p.params ?? ""))}</td>
              <td class="muted">${escapeHtml(p.ret_val ?? "—")}</td>
              <td class="asm-addr">${escapeHtml(p.pc ?? "—")}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="muted">${escapeHtml(t("msg.no_procs", "No process, service, or dynamic API events recorded."))}</td></tr>`;

    // Alerts, IOCs & Dynamic Strings
    const iocObj = rep.iocs || {};
    const nonEmptyIocs = Object.fromEntries(Object.entries(iocObj).filter(([, v]) => Array.isArray(v) && v.length > 0));
    const sections = [
      { title: `Behavioral Alerts (${(rep.alerts || []).length})`, data: rep.alerts || [] },
      { title: `Extracted IOCs`, data: Object.keys(nonEmptyIocs).length ? nonEmptyIocs : [] },
      { title: `Dynamic Strings (${(rep.dynamic_strings || []).length})`, data: rep.dynamic_strings || [] },
      { title: `Errors (${(rep.errors || []).length})`, data: rep.errors || [] },
    ].filter((s) => (Array.isArray(s.data) ? s.data.length > 0 : Object.keys(s.data).length > 0));

    $("#job-activity-body").innerHTML = sections.length
      ? sections
          .map(
            (s) => `
            <div class="activity-block">
              <div class="pane-head">${escapeHtml(s.title)}</div>
              <pre>${escapeHtml(JSON.stringify(s.data, null, 2))}</pre>
            </div>`
          )
          .join("")
      : `<div class="empty-line">${escapeHtml(t("msg.no_activity", "No alerts, IOCs, or dynamic strings recorded."))}</div>`;

    const maps = rep.memory_maps || [];
    $("#job-maps-body").innerHTML = maps.length
      ? maps
          .map(
            (m) => `
            <tr>
              <td class="asm-addr">${escapeHtml(m.start)}</td>
              <td class="asm-addr">${escapeHtml(m.end)}</td>
              <td>${formatBytes(m.size)}</td>
              <td>${escapeHtml(m.perms)}</td>
              <td>${escapeHtml(m.label)}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="muted">${escapeHtml(t("msg.no_memmaps", "No memory map snapshot captured."))}</td></tr>`;

    $("#job-json-view").textContent = JSON.stringify(rep, null, 2);
  } catch {
    // Report not written yet
  }
}

function renderJob(job) {
  $("#active-job-meta").textContent = `#${job.id} [${job.engine}] ${job.mode} ${job.target}`;
  const tag = $("#active-job-status");
  tag.textContent = job.status;
  tag.className = `status-tag ${job.status}`;
  $("#stop-job-btn").classList.toggle("hidden", job.status !== "running");

  const term = $("#job-console");
  term.textContent = (job.logs || []).join("\n");
  term.scrollTop = term.scrollHeight;

  if (job.has_report) {
    loadJobReport(job.id);
  }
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
        loadJobReport(jobId);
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
      container.innerHTML = `<div class="empty-line">${escapeHtml(t("rail.no_jobs", "No jobs run yet."))}</div>`;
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
        clearReportViews();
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
    showToast(t("toast.enter_hex", "Enter hex bytes first."));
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
              <td class="asm-mnem">${highlightAsmMnemonic(i.mnemonic)}</td>
              <td class="asm-op">${highlightAsmOperands(i.op_str)}</td>
            </tr>`
          )
          .join("")
      : `<tr><td colspan="4" class="muted">${escapeHtml(t("dyn.no_insns", "No instructions decoded."))}</td></tr>`;
  } catch (err) {
    showToast(`Disassembly error: ${err.message}`);
  }
});

$("#sc-run-btn").addEventListener("click", () => {
  const hex = $("#sc-hex").value.trim();
  if (!hex) {
    showToast(t("toast.enter_hex", "Enter hex bytes first."));
    return;
  }
  const engine = $("#sc-engine").value;
  startJob({
    mode: engine === "reverseeasy" ? "reverseeasy_shellcode" : "shellcode",
    engine,
    target_os: $("#sc-os").value,
    arch: $("#sc-arch").value,
    shellcode_hex: hex,
    debugger: "nodebug",
    verbose: "disasm",
    timeout: 5000,
  });
});

/* QDB Interactive Debugger & Asciinema (.cast) / Log (.log) */
async function loadQdbSessions() {
  try {
    const data = await api("/api/qdb/sessions");
    const sessions = data.sessions || [];
    const list = $("#qdb-session-list");
    if (!sessions.length) {
      list.innerHTML = `<div class="empty-line">${escapeHtml(t("msg.no_qdb_sessions", "No recorded QDB sessions."))}</div>`;
      return;
    }
    list.innerHTML = sessions
      .map(
        (s) => `
        <div class="qdb-session-row ${state.qdbSessionId === s.id ? "active" : ""}" data-sid="${escapeHtml(s.id)}">
          <div class="qdb-session-meta">
            <span class="file-name">${escapeHtml(s.target)}</span>
            <span class="qdb-session-sub">${escapeHtml(s.mode)} · ${s.duration}s · ${s.command_count || 0} cmds</span>
          </div>
          <div class="qdb-session-actions">
            <span class="status-tag ${escapeHtml(s.status)}">${escapeHtml(s.status)}</span>
            <button class="btn-xs qdb-del-btn" data-del="${escapeHtml(s.id)}" title="Delete session">x</button>
          </div>
        </div>`
      )
      .join("");

    $$("#qdb-session-list .qdb-session-row").forEach((row) =>
      row.addEventListener("click", (e) => {
        if (e.target.closest(".qdb-del-btn")) return;
        selectQdbSession(row.dataset.sid);
      })
    );
    $$("#qdb-session-list .qdb-del-btn").forEach((btn) =>
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const sid = btn.dataset.del;
        if (!(await uiConfirm(`Delete recorded QDB session "${sid}"?`, { title: t("modal.delete_session", "Delete Session"), confirmText: t("btn.delete", "Delete"), danger: true }))) return;
        try {
          await api(`/api/qdb/sessions/${encodeURIComponent(sid)}`, { method: "DELETE" });
          if (state.qdbSessionId === sid) {
            state.qdbSessionId = null;
            clearInterval(state.qdbPollTimer);
            pauseCast();
            $("#qdb-terminal-output").textContent = "";
            $("#cast-screen").textContent = "";
            $("#qdb-log-output").textContent = "";
            $("#qdb-active-meta").textContent = "";
            $("#qdb-active-status").textContent = "idle";
            $("#qdb-dl-cast").classList.add("hidden");
            $("#qdb-dl-log").classList.add("hidden");
          }
          loadQdbSessions();
        } catch (err) {
          showToast(`Delete failed: ${err.message}`);
        }
      })
    );
  } catch {
    // ignore
  }
}

async function selectQdbSession(sid) {
  state.qdbSessionId = sid;
  pauseCast();
  $$(".qdb-session-row").forEach((el) => el.classList.toggle("active", el.dataset.sid === sid));

  try {
    const s = await api(`/api/qdb/sessions/${encodeURIComponent(sid)}`);
    renderQdbSession(s);
    loadQdbCast(sid);
    loadQdbLog(sid);
    if (s.status === "running") {
      startPollingQdb(sid);
    } else {
      clearInterval(state.qdbPollTimer);
    }
  } catch (err) {
    showToast(`Failed to load QDB session: ${err.message}`);
  }
}

function renderQdbSession(s) {
  $("#qdb-active-meta").textContent = `${s.id} · ${s.target} (${s.mode})`;
  const tag = $("#qdb-active-status");
  tag.textContent = s.status;
  tag.className = `status-tag ${s.status}`;
  $("#qdb-stop-btn").classList.toggle("hidden", s.status !== "running");
  $("#qdb-stop-head-btn").classList.toggle("hidden", s.status !== "running");

  const castLink = $("#qdb-dl-cast");
  const logLink = $("#qdb-dl-log");
  if (s.has_cast) {
    castLink.href = `/api/qdb/sessions/${encodeURIComponent(s.id)}/cast?download=1`;
    castLink.classList.remove("hidden");
  }
  if (s.has_log) {
    logLink.href = `/api/qdb/sessions/${encodeURIComponent(s.id)}/log?download=1`;
    logLink.classList.remove("hidden");
  }

  const term = $("#qdb-terminal-output");
  const nearBottom = term.scrollHeight - term.scrollTop - term.clientHeight < 40;
  term.textContent = s.output || "";
  if (nearBottom) term.scrollTop = term.scrollHeight;
}

function startPollingQdb(sid) {
  clearInterval(state.qdbPollTimer);
  state.qdbPollTimer = setInterval(async () => {
    try {
      const s = await api(`/api/qdb/sessions/${encodeURIComponent(sid)}`);
      if (state.qdbSessionId === sid) renderQdbSession(s);
      if (s.status !== "running") {
        clearInterval(state.qdbPollTimer);
        loadQdbSessions();
        loadQdbCast(sid);
        loadQdbLog(sid);
      }
    } catch {
      clearInterval(state.qdbPollTimer);
    }
  }, 500);
}

$("#qdb-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const sample = state.selectedSample;
  if (!sample) {
    showToast(t("toast.select_binary", "Select a binary from the left sidebar first."));
    return;
  }
  try {
    const sess = await api("/api/qdb/sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filename: sample,
        mode: $("#qdb-mode").value,
        arch: $("#qdb-arch").value,
        argv: $("#qdb-argv").value.trim(),
      }),
    });
    state.qdbSessionId = sess.id;
    await loadQdbSessions();
    await selectQdbSession(sess.id);
    $("#qdb-cmd-input").focus();
  } catch (err) {
    showToast(`QDB start failed: ${err.message}`);
  }
});

async function stopActiveQdb() {
  if (!state.qdbSessionId) return;
  const sid = state.qdbSessionId;
  clearInterval(state.qdbPollTimer);
  try {
    await api(`/api/qdb/sessions/${encodeURIComponent(sid)}/stop`, { method: "POST" });
    showToast(`Stopped QDB session ${sid}`);
    await selectQdbSession(sid);
    await loadQdbSessions();
  } catch (err) {
    showToast(`Stop failed: ${err.message}`);
  }
}

$("#qdb-stop-btn").addEventListener("click", stopActiveQdb);
$("#qdb-stop-head-btn").addEventListener("click", stopActiveQdb);

$("#qdb-refresh-btn").addEventListener("click", loadQdbSessions);

async function sendQdbCommand(cmd, opts = {}) {
  if (!state.qdbSessionId) {
    showToast(t("toast.no_qdb", "No active QDB session."));
    return;
  }
  try {
    await api(`/api/qdb/sessions/${encodeURIComponent(state.qdbSessionId)}/input`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ data: cmd, newline: true, ctrl_c: !!opts.ctrl_c }),
    });
    if (cmd && !opts.ctrl_c) {
      state.qdbHistory.push(cmd);
      state.qdbHistoryIdx = state.qdbHistory.length;
    }
    const sid = state.qdbSessionId;
    setTimeout(async () => {
      if (state.qdbSessionId !== sid) return;
      try {
        const s = await api(`/api/qdb/sessions/${encodeURIComponent(sid)}`);
        renderQdbSession(s);
      } catch {
        // ignore
      }
    }, 150);
  } catch (err) {
    showToast(`Input failed: ${err.message}`);
  }
}

$("#qdb-cmd-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const inp = $("#qdb-cmd-input");
  const cmd = inp.value;
  inp.value = "";
  sendQdbCommand(cmd);
});

$("#qdb-cmd-input").addEventListener("keydown", (e) => {
  if (e.key === "ArrowUp" && state.qdbHistory.length) {
    e.preventDefault();
    state.qdbHistoryIdx = Math.max(0, state.qdbHistoryIdx - 1);
    e.target.value = state.qdbHistory[state.qdbHistoryIdx] || "";
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    state.qdbHistoryIdx = Math.min(state.qdbHistory.length, state.qdbHistoryIdx + 1);
    e.target.value = state.qdbHistory[state.qdbHistoryIdx] || "";
  }
});

$$(".qdb-quick").forEach((btn) =>
  btn.addEventListener("click", () => sendQdbCommand(btn.dataset.cmd))
);
$("#qdb-ctrlc-btn").addEventListener("click", () => sendQdbCommand("", { ctrl_c: true }));

/* Built-in Asciinema v2 (.cast) Player & Log Viewer */
async function loadQdbCast(sid) {
  pauseCast();
  try {
    const data = await api(`/api/qdb/sessions/${encodeURIComponent(sid)}/cast`);
    state.castEvents = data.events || [];
    state.castDuration = state.castEvents.length ? state.castEvents[state.castEvents.length - 1][0] : 0;
    state.castIndex = state.castEvents.length;
    renderCastUpTo(state.castIndex);
  } catch {
    state.castEvents = [];
    state.castDuration = 0;
    $("#cast-screen").textContent = "";
    $("#cast-time").textContent = "0.0s / 0.0s";
  }
}

function renderCastUpTo(idx) {
  const out = [];
  for (let i = 0; i < Math.min(idx, state.castEvents.length); i++) {
    const [, type, text] = state.castEvents[i];
    if (type === "o") out.push(text);
    else if (type === "i") out.push(text);
  }
  const scr = $("#cast-screen");
  scr.textContent = out.join("");
  scr.scrollTop = scr.scrollHeight;

  const curT = idx > 0 && state.castEvents[idx - 1] ? state.castEvents[idx - 1][0] : 0;
  $("#cast-time").textContent = `${curT.toFixed(1)}s / ${state.castDuration.toFixed(1)}s`;
  $("#cast-scrubber").value = state.castEvents.length ? Math.round((idx / state.castEvents.length) * 100) : 0;
}

function pauseCast() {
  state.castPlaying = false;
  clearTimeout(state.castTimer);
}

function playCastStep() {
  if (!state.castPlaying) return;
  if (state.castIndex >= state.castEvents.length) {
    pauseCast();
    return;
  }
  const prevT = state.castIndex > 0 ? state.castEvents[state.castIndex - 1][0] : 0;
  const nextT = state.castEvents[state.castIndex][0];
  const speed = Number($("#cast-speed").value) || 1;
  const delayMs = Math.min(2000, Math.max(15, ((nextT - prevT) * 1000) / speed));

  state.castTimer = setTimeout(() => {
    state.castIndex += 1;
    renderCastUpTo(state.castIndex);
    playCastStep();
  }, delayMs);
}

$("#cast-play-btn").addEventListener("click", () => {
  if (!state.castEvents.length) return;
  if (state.castIndex >= state.castEvents.length) state.castIndex = 0;
  renderCastUpTo(state.castIndex);
  state.castPlaying = true;
  playCastStep();
});
$("#cast-pause-btn").addEventListener("click", pauseCast);
$("#cast-reset-btn").addEventListener("click", () => {
  pauseCast();
  state.castIndex = 0;
  renderCastUpTo(0);
});
$("#cast-scrubber").addEventListener("input", (e) => {
  pauseCast();
  const pct = Number(e.target.value) / 100;
  state.castIndex = Math.round(pct * state.castEvents.length);
  renderCastUpTo(state.castIndex);
});

async function loadQdbLog(sid) {
  try {
    const data = await api(`/api/qdb/sessions/${encodeURIComponent(sid)}/log`);
    $("#qdb-log-output").textContent = data.log || "";
  } catch {
    $("#qdb-log-output").textContent = "";
  }
}

/* IDA-Style Control Flow Graph (CFG) */
async function loadCfg(filename, addr = null) {
  if (!filename) return;
  setLoading("#win-graph .win-body", true, t("loading.cfg", "Building Control Flow Graph..."));
  try {
    const qs = addr ? `?addr=${encodeURIComponent(addr)}` : "";
    const data = await api(`/api/cfg/${encodeURIComponent(filename)}${qs}`);
    state.cfgData = data;
    state.cfgLoadedFor = filename;
    $("#graph-empty").classList.add("hidden");
    $("#graph-workspace").classList.remove("hidden");
    renderCfgFunctions();
    renderCfgGraph(data);
  } catch (err) {
    showToast(`CFG error: ${err.message}`);
  } finally {
    setLoading("#win-graph .win-body", false);
  }
}

function renderCfgFunctions() {
  const fns = state.cfgData?.functions || [];
  const activeAddr = state.cfgData?.active_function?.address;
  const q = ($("#graph-fn-search").value || "").trim().toLowerCase();
  const filtered = q
    ? fns.filter(
        (f) =>
          (f.full_name || f.name || "").toLowerCase().includes(q) ||
          (f.name || "").toLowerCase().includes(q) ||
          (f.address || "").toLowerCase().includes(q) ||
          (f.dex || "").toLowerCase().includes(q)
      )
    : fns;
  $("#graph-fn-count").textContent = String(filtered.length);
  const MAX_VISIBLE = 400;
  const visible = filtered.slice(0, MAX_VISIBLE);

  $("#graph-fn-list").innerHTML = visible.length
    ? visible
        .map((f) => {
          const disp = f.full_name || f.name;
          return `
          <div class="fn-row ${f.address === activeAddr ? "active" : ""}" data-addr="${escapeHtml(f.address)}" title="${escapeHtml(disp)}">
            <span>${escapeHtml(disp)}</span>
            <span class="fn-addr">${escapeHtml(f.address)}</span>
          </div>`;
        })
        .join("") +
      (filtered.length > MAX_VISIBLE
        ? `<div class="empty-line" style="font-size:11px;opacity:.75;">Showing ${MAX_VISIBLE} / ${filtered.length} — use search to filter all</div>`
        : "")
    : `<div class="empty-line">${escapeHtml(t("dyn.no_functions", "No functions found."))}</div>`;

  $$(".fn-row").forEach((row) =>
    row.addEventListener("click", () => loadCfg(state.selectedSample, row.dataset.addr))
  );
}

$("#graph-fn-search").addEventListener("input", renderCfgFunctions);

function applyCfgTransform() {
  $("#cfg-stage").style.transform = `translate(${state.cfgPanX}px, ${state.cfgPanY}px) scale(${state.cfgZoom})`;
  $("#cfg-zoom-label").textContent = `${Math.round(state.cfgZoom * 100)}%`;
}

function fitCfgToViewport() {
  const blocks = state.cfgData?.blocks || [];
  const vp = $("#cfg-viewport");
  if (!blocks.length || !vp) return;

  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const b of blocks) {
    minX = Math.min(minX, b.x);
    minY = Math.min(minY, b.y);
    maxX = Math.max(maxX, b.x + b.width);
    maxY = Math.max(maxY, b.y + b.height);
  }
  const graphW = Math.max(1, maxX - minX + 60);
  const graphH = Math.max(1, maxY - minY + 60);
  const vpW = vp.clientWidth || 900;
  const vpH = vp.clientHeight || 600;

  const scale = Math.min(1.0, Math.max(0.3, Math.min(vpW / graphW, vpH / graphH)));
  state.cfgZoom = scale;
  state.cfgPanX = Math.round((vpW - (maxX - minX) * scale) / 2 - minX * scale);
  state.cfgPanY = Math.round(24 - minY * scale);
  applyCfgTransform();
}

function renderCfgGraph(data) {
  const fn = data.active_function || {};
  $("#graph-active-fn").textContent = `${fn.name || "—"} (${fn.address || "—"})`;
  $("#graph-stats").textContent = `${data.arch || ""} · ${data.block_count || 0} blocks · ${data.edge_count || 0} edges`;

  const blocks = data.blocks || [];
  const edges = data.edges || [];
  const knownFnAddrs = new Set((data.functions || []).map((f) => f.address.toLowerCase()));
  const blockMap = new Map(blocks.map((b) => [b.id, b]));

  // Render basic block nodes
  const nodesEl = $("#cfg-nodes");
  nodesEl.innerHTML = blocks
    .map((b) => {
      const insnRows = b.instructions
        .map((ins) => {
          const isClickableCall = ins.kind === "call" && ins.target && knownFnAddrs.has(ins.target.toLowerCase());
          const opHtml = isClickableCall
            ? `<span class="cfg-call-link" data-jump="${escapeHtml(ins.target)}">${escapeHtml(ins.op_str)}</span>`
            : highlightAsmOperands(ins.op_str);
          return `<div class="cfg-insn">
            <span class="cfg-insn-addr">${escapeHtml(ins.address)}</span>
            <span class="cfg-insn-mnem">${highlightAsmMnemonic(ins.mnemonic)}</span>
            <span class="cfg-insn-op">${opHtml}</span>
          </div>`;
        })
        .join("");
      return `<div class="cfg-block ${b.is_entry ? "entry" : ""}" style="left:${b.x}px;top:${b.y}px;width:${b.width}px;">
        <div class="cfg-block-head">
          <span>loc_${escapeHtml(b.address.replace(/^0x/, ""))}:</span>
          <span>${b.is_entry ? "ENTRY" : `${b.instructions.length} insns`}</span>
        </div>
        <div class="cfg-block-body">${insnRows}</div>
      </div>`;
    })
    .join("");

  $$(".cfg-call-link").forEach((el) =>
    el.addEventListener("click", (e) => {
      e.stopPropagation();
      loadCfg(state.selectedSample, el.dataset.jump);
    })
  );

  // Render SVG edges with arrowheads (green=true, red=false, blue=unconditional)
  const svg = $("#cfg-edges");
  const colorOf = { true: "#34d399", false: "#f87171", unconditional: "#60a5fa" };
  let defs = `<defs>
    <marker id="arrow-true" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto"><polygon points="0 0, 8 3, 0 6" fill="#34d399"/></marker>
    <marker id="arrow-false" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto"><polygon points="0 0, 8 3, 0 6" fill="#f87171"/></marker>
    <marker id="arrow-unconditional" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto"><polygon points="0 0, 8 3, 0 6" fill="#60a5fa"/></marker>
  </defs>`;

  const paths = [];
  for (const e of edges) {
    const src = blockMap.get(e.from);
    const dst = blockMap.get(e.to);
    if (!src || !dst) continue;

    const xOffset = e.type === "true" ? 0.35 : e.type === "false" ? 0.65 : 0.5;
    const x1 = src.x + src.width * xOffset;
    const y1 = src.y + src.height;
    const x2 = dst.x + dst.width * 0.5;
    const y2 = dst.y;
    const color = colorOf[e.type] || "#60a5fa";
    const marker = `url(#arrow-${e.type in colorOf ? e.type : "unconditional"})`;

    let d;
    if (y2 >= y1) {
      const dy = Math.max(24, (y2 - y1) * 0.5);
      d = `M ${x1} ${y1} C ${x1} ${y1 + dy}, ${x2} ${y2 - dy}, ${x2} ${y2 - 2}`;
    } else {
      // Loop back-edge curving around the right side
      const bendX = Math.max(src.x + src.width, dst.x + dst.width) + 38;
      d = `M ${x1} ${y1} C ${x1} ${y1 + 28}, ${bendX} ${y1 + 28}, ${bendX} ${(y1 + y2) / 2} S ${x2} ${y2 - 28}, ${x2} ${y2 - 2}`;
    }
    paths.push(`<path d="${d}" fill="none" stroke="${color}" stroke-width="1.6" marker-end="${marker}" opacity="0.9"/>`);
  }
  svg.innerHTML = defs + paths.join("");

  requestAnimationFrame(fitCfgToViewport);
}

// Pan & Zoom interactions on CFG viewport
(function initCfgViewport() {
  const vp = $("#cfg-viewport");
  let dragging = false;
  let sx = 0, sy = 0, ox = 0, oy = 0;

  vp.addEventListener("mousedown", (e) => {
    if (e.button !== 0) return;
    if (e.target.closest(".cfg-call-link")) return;
    e.preventDefault();
    window.getSelection?.()?.removeAllRanges?.();
    dragging = true;
    sx = e.clientX;
    sy = e.clientY;
    ox = state.cfgPanX;
    oy = state.cfgPanY;
    vp.classList.add("panning");
  });

  window.addEventListener("mousemove", (e) => {
    if (!dragging) return;
    e.preventDefault();
    state.cfgPanX = ox + (e.clientX - sx);
    state.cfgPanY = oy + (e.clientY - sy);
    applyCfgTransform();
  });

  window.addEventListener("mouseup", () => {
    if (!dragging) return;
    dragging = false;
    vp.classList.remove("panning");
  });

  vp.addEventListener("wheel", (e) => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.1 : 0.9;
    const nextZoom = Math.min(2.2, Math.max(0.25, state.cfgZoom * factor));
    const rect = vp.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    state.cfgPanX = mx - ((mx - state.cfgPanX) * nextZoom) / state.cfgZoom;
    state.cfgPanY = my - ((my - state.cfgPanY) * nextZoom) / state.cfgZoom;
    state.cfgZoom = nextZoom;
    applyCfgTransform();
  }, { passive: false });

  $("#cfg-zoom-in").addEventListener("click", () => {
    state.cfgZoom = Math.min(2.2, state.cfgZoom * 1.15);
    applyCfgTransform();
  });
  $("#cfg-zoom-out").addEventListener("click", () => {
    state.cfgZoom = Math.max(0.25, state.cfgZoom / 1.15);
    applyCfgTransform();
  });
  $("#cfg-fit-btn").addEventListener("click", fitCfgToViewport);
  $("#cfg-callgraph-toggle").addEventListener("click", () => {
    if (!state.selectedSample) return;
    if (state.cfgMode === "cfg") {
      loadCallGraph(state.selectedSample);
    } else {
      state.cfgMode = "cfg";
      $("#cfg-callgraph-toggle").textContent = t("btn.call_graph", "Call Graph");
      if (state.cfgData) renderCfgGraph(state.cfgData);
      else loadCfg(state.selectedSample);
    }
  });
  $("#cfg-rename-btn").addEventListener("click", () => {
    const fn = state.cfgData?.active_function;
    if (fn) promptRenameFunction(fn.address, fn.name);
  });
  $("#cfg-to-decompiler-btn").addEventListener("click", () => {
    if (!state.selectedSample) return;
    const addr = state.cfgData?.active_function?.address || null;
    openWindow("decompiler");
    loadDecompiler(state.selectedSample, addr);
  });
})();

/* Global Call Graph */
async function loadCallGraph(filename) {
  if (!filename) return;
  setLoading("#win-graph .win-body", true, t("loading.callgraph", "Building Global Call Graph..."));
  try {
    const data = await api(`/api/callgraph/${encodeURIComponent(filename)}`);
    state.cgData = data;
    state.cfgMode = "callgraph";
    $("#cfg-callgraph-toggle").textContent = t("btn.function_cfg", "Function CFG");
    $("#graph-empty").classList.add("hidden");
    $("#graph-workspace").classList.remove("hidden");
    renderCallGraph(data);
  } catch (err) {
    showToast(`Call Graph error: ${err.message}`);
  } finally {
    setLoading("#win-graph .win-body", false);
  }
}

function renderCallGraph(data) {
  $("#graph-active-fn").textContent = `Global Call Graph`;
  $("#graph-stats").textContent = `${data.arch || ""} · ${data.node_count || 0} functions · ${data.edge_count || 0} call edges`;

  const nodes = data.nodes || [];
  const edges = data.edges || [];
  const nodeMap = new Map(nodes.map((n) => [n.id, n]));

  $("#cfg-nodes").innerHTML = nodes
    .map(
      (n) => `
      <div class="cg-node ${n.is_entry ? "entry" : ""}" data-addr="${escapeHtml(n.address)}" style="left:${n.x}px;top:${n.y}px;width:${n.width}px;height:${n.height}px;">
        <div class="cg-node-name">${escapeHtml(n.name)}</div>
        <div class="cg-node-meta"><span>${escapeHtml(n.address)}</span><span>in:${n.in_degree} out:${n.out_degree}</span></div>
      </div>`
    )
    .join("");

  $$(".cg-node").forEach((el) =>
    el.addEventListener("click", (e) => {
      e.stopPropagation();
      state.cfgMode = "cfg";
      $("#cfg-callgraph-toggle").textContent = t("btn.call_graph", "Call Graph");
      loadCfg(state.selectedSample, el.dataset.addr);
    })
  );

  const svg = $("#cfg-edges");
  const defs = `<defs><marker id="arrow-cg" markerWidth="8" markerHeight="6" refX="7" refY="3" orient="auto"><polygon points="0 0, 8 3, 0 6" fill="#93b4d8"/></marker></defs>`;
  const paths = [];
  for (const e of edges) {
    const src = nodeMap.get(e.from);
    const dst = nodeMap.get(e.to);
    if (!src || !dst) continue;
    const x1 = src.x + src.width / 2;
    const y1 = src.y + src.height;
    const x2 = dst.x + dst.width / 2;
    const y2 = dst.y;
    const dy = Math.max(22, Math.abs(y2 - y1) * 0.45);
    const d = y2 >= y1
      ? `M ${x1} ${y1} C ${x1} ${y1 + dy}, ${x2} ${y2 - dy}, ${x2} ${y2 - 2}`
      : `M ${x1} ${y1} C ${x1 + 60} ${y1 + 24}, ${x2 + 60} ${y2 - 24}, ${x2} ${y2 - 2}`;
    paths.push(`<path d="${d}" fill="none" stroke="#93b4d8" stroke-width="1.4" marker-end="url(#arrow-cg)" opacity="0.78"/>`);
  }
  svg.innerHTML = defs + paths.join("");

  // Fit call graph nodes to viewport
  if (nodes.length) {
    const vp = $("#cfg-viewport");
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const n of nodes) {
      minX = Math.min(minX, n.x); minY = Math.min(minY, n.y);
      maxX = Math.max(maxX, n.x + n.width); maxY = Math.max(maxY, n.y + n.height);
    }
    const vpW = vp.clientWidth || 900, vpH = vp.clientHeight || 600;
    const scale = Math.min(1.0, Math.max(0.25, Math.min(vpW / Math.max(1, maxX - minX + 60), vpH / Math.max(1, maxY - minY + 60))));
    state.cfgZoom = scale;
    state.cfgPanX = Math.round((vpW - (maxX - minX) * scale) / 2 - minX * scale);
    state.cfgPanY = Math.round(24 - minY * scale);
    applyCfgTransform();
  }
}

/* ELF & Mach-O Structure Views */
function renderElfMachoViews(r) {
  const hdrRows = (arr) =>
    arr && arr.length
      ? arr.map((f) => `<tr><td><strong>${escapeHtml(f.name)}</strong></td><td class="muted">${escapeHtml(f.type)}</td><td>${escapeHtml(f.value)}</td><td class="muted">${escapeHtml(f.desc)}</td></tr>`).join("")
      : `<tr><td colspan="4" class="muted">${escapeHtml(t("dyn.not_available", "Not available."))}</td></tr>`;

  $("#insp-elf-hdr-body").innerHTML = hdrRows(r.elf_header);
  $("#insp-elf-phdrs-body").innerHTML = (r.program_headers || []).length
    ? r.program_headers
        .map((p) => `<tr><td>${p.index}</td><td><strong>${escapeHtml(p.type)}</strong></td><td>${escapeHtml(p.perms)}</td><td>${escapeHtml(p.offset)}</td><td>${escapeHtml(p.vaddr)}</td><td>${formatBytes(p.filesz)}</td><td>${formatBytes(p.memsz)}</td><td>${escapeHtml(p.align)}</td></tr>`)
        .join("")
    : `<tr><td colspan="8" class="muted">${escapeHtml(t("dyn.no_elf_phdrs", "No ELF Program Headers."))}</td></tr>`;
  $("#insp-elf-dyn-body").innerHTML = (r.dynamic || []).length
    ? r.dynamic.map((d) => `<tr><td><strong>${escapeHtml(d.tag)}</strong></td><td>${escapeHtml(d.value)}</td></tr>`).join("")
    : `<tr><td colspan="2" class="muted">${escapeHtml(t("dyn.no_elf_dyn", "No ELF Dynamic entries."))}</td></tr>`;
  $("#insp-elf-sym-body").innerHTML = (r.symbols || []).length
    ? r.symbols.map((s) => `<tr><td>${escapeHtml(s.name)}</td><td class="muted">${escapeHtml(s.bind)}</td><td>${escapeHtml(s.type)}</td><td>${escapeHtml(s.address)}</td><td>${formatBytes(s.size)}</td><td class="muted">${escapeHtml(s.table)}</td></tr>`).join("")
    : `<tr><td colspan="6" class="muted">${escapeHtml(t("dyn.no_elf_syms", "No ELF symbols parsed."))}</td></tr>`;

  $("#insp-macho-hdr-body").innerHTML = hdrRows(r.macho_header);
  $("#insp-macho-lc-body").innerHTML = (r.load_commands_list || []).length
    ? r.load_commands_list.map((c) => `<tr><td>${c.index}</td><td><strong>${escapeHtml(c.cmd)}</strong></td><td>${formatBytes(c.size)}</td><td class="muted">${escapeHtml(c.detail)}</td></tr>`).join("")
    : `<tr><td colspan="4" class="muted">${escapeHtml(t("dyn.no_macho_lc", "No Mach-O Load Commands."))}</td></tr>`;
  $("#insp-macho-seg-body").innerHTML = (r.segments || []).length
    ? r.segments.map((s) => `<tr><td><strong>${escapeHtml(s.name)}</strong></td><td>${escapeHtml(s.vmaddr)}</td><td>${formatBytes(s.vmsize)}</td><td>${escapeHtml(s.fileoff)}</td><td>${formatBytes(s.filesize)}</td><td>${escapeHtml(s.perms)}</td><td>${s.nsects}</td></tr>`).join("")
    : `<tr><td colspan="7" class="muted">${escapeHtml(t("dyn.no_macho_seg", "No Mach-O Segments."))}</td></tr>`;
  $("#insp-macho-dyb-body").innerHTML = (r.dylibs || []).length
    ? r.dylibs.map((d) => `<tr><td class="muted">${escapeHtml(d.cmd)}</td><td>${escapeHtml(d.version)}</td><td>${escapeHtml(d.path)}</td></tr>`).join("")
    : `<tr><td colspan="3" class="muted">${escapeHtml(t("dyn.no_dylibs", "No linked dylibs."))}</td></tr>`;
}

/* Xrefs (Cross-References) */
async function loadXrefs(filename) {
  if (!filename) return;
  setLoading("#subtab-xrefs", true, t("loading.xrefs", "Scanning cross-references..."));
  try {
    const data = await api(`/api/xrefs/${encodeURIComponent(filename)}`);
    state.xrefsData = { ...data, forSample: filename };
    renderXrefs();
  } catch (err) {
    showToast(`Xrefs error: ${err.message}`);
  } finally {
    setLoading("#subtab-xrefs", false);
  }
}

function renderXrefs() {
  const all = state.xrefsData?.xrefs || [];
  const q = ($("#xrefs-filter").value || "").toLowerCase();
  const list = q
    ? all.filter((x) => `${x.type} ${x.from} ${x.from_fn} ${x.target} ${x.insn}`.toLowerCase().includes(q))
    : all;
  $("#xrefs-count").textContent = `${list.length} / ${all.length}`;
  $("#insp-xrefs-body").innerHTML = list.length
    ? list
        .map(
          (x) => `
          <tr>
            <td class="xref-type-${escapeHtml(x.type)}">${escapeHtml(x.type.toUpperCase())}</td>
            <td>${escapeHtml(x.from)}</td>
            <td>${escapeHtml(x.from_fn)}</td>
            <td><strong>${escapeHtml(x.target)}</strong></td>
            <td class="muted">${escapeHtml(x.insn)}</td>
            <td><button class="btn-xs xref-jump-btn" data-addr="${escapeHtml(x.from_fn_addr)}">Pseudo-C</button></td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="6" class="muted">${escapeHtml(t("dyn.no_xrefs", "No Xrefs found."))}</td></tr>`;

  $$(".xref-jump-btn").forEach((btn) =>
    btn.addEventListener("click", () => {
      openWindow("decompiler");
      loadDecompiler(state.selectedSample, btn.dataset.addr);
    })
  );
}

$("#xrefs-filter").addEventListener("input", renderXrefs);
$("#xrefs-reload-btn").addEventListener("click", () => state.selectedSample && loadXrefs(state.selectedSample));

function translateBackendError(msg) {
  const s = String(msg || "");
  if (/not UPX-packed/i.test(s)) return t("err.not_upx", s);
  if (/modified UPX stub/i.test(s)) return t("err.upx_nonstandard", s);
  return s;
}

/* UPX Unpack & Payload Carver */
async function runUnpackAction(action) {
  if (!state.selectedSample) return;
  const label = `${action === "upx" ? t("btn.upx_unpack", "UPX Unpack") : t("btn.carve_payloads", "Carve Embedded PEs / ZIPs")}...`;
  $("#ext-action-status").textContent = label;
  setLoading("#subtab-extractor", true, label);
  try {
    const res = await api(`/api/unpack/${encodeURIComponent(state.selectedSample)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action }),
    });
    $("#ext-action-status").textContent = res.message;
    showToast(res.message);
    if (res.extracted?.length) await loadSamples();
  } catch (err) {
    const localized = translateBackendError(err.message);
    $("#ext-action-status").textContent = localized;
    showToast(`${t("err.unpack_failed", "Unpack / Carve failed")}: ${localized}`, "error");
  } finally {
    setLoading("#subtab-extractor", false);
  }
}
$("#ext-upx-btn").addEventListener("click", () => runUnpackAction("upx"));
$("#ext-carve-btn").addEventListener("click", () => runUnpackAction("carve"));

/* Hex / NOP Patcher */
$("#patcher-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!state.selectedSample) return;
  const offset = $("#patch-offset").value.trim();
  const mode = $("#patch-mode").value;
  const val = $("#patch-value").value.trim();
  const outName = $("#patch-outname").value.trim() || undefined;
  const patch = mode === "nop" ? { offset, nop_count: Number(val) } : { offset, hex: val };
  try {
    const res = await api(`/api/patch/${encodeURIComponent(state.selectedSample)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ patches: [patch], output_name: outName }),
    });
    const summary = res.applied
      .map((p) => `${p.offset} (${p.length}B)\n  BEFORE: ${p.before}\n  AFTER : ${p.after}`)
      .join("\n");
    $("#patcher-out").textContent = `${res.message}\n\n${summary}`;
    showToast(res.message);
    await loadSamples();
  } catch (err) {
    $("#patcher-out").textContent = `Patch error: ${err.message}`;
    showToast(`Patch failed: ${err.message}`);
  }
});

/* Binary Diff */
function populateDiffSelect() {
  const sel = $("#diff-target-select");
  if (!sel) return;
  const others = (state.samples || []).filter((s) => s.name !== state.selectedSample);
  sel.innerHTML = others.length
    ? others.map((s) => `<option value="${escapeHtml(s.name)}">${escapeHtml(s.name)} (${formatBytes(s.size)})</option>`).join("")
    : `<option value="">Upload a second binary to diff</option>`;
}

$("#diff-run-btn").addEventListener("click", async () => {
  const fileA = state.selectedSample;
  const fileB = $("#diff-target-select").value;
  if (!fileA || !fileB) {
    showToast(t("toast.select_two_bins", "Select two different binaries to compare."));
    return;
  }
  setLoading("#subtab-diff", true, `${t("loading.diff", "Comparing binaries...")} (${fileA} vs ${fileB})`);
  try {
    const d = await api("/api/diff", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ a: fileA, b: fileB }),
    });
    $("#diff-meta").textContent = `Size delta: ${d.size_delta >= 0 ? "+" : ""}${d.size_delta} B · Entropy delta: ${d.entropy_delta >= 0 ? "+" : ""}${d.entropy_delta}`;
    const secRows = (d.sections || [])
      .map(
        (s) => `
        <tr>
          <td><strong>${escapeHtml(s.name)}</strong></td>
          <td class="diff-${escapeHtml(s.status)}">${escapeHtml(s.status.toUpperCase())}</td>
          <td>${s.a_size != null ? formatBytes(s.a_size) : "—"}</td>
          <td>${s.b_size != null ? formatBytes(s.b_size) : "—"}</td>
          <td>${s.a_entropy != null ? s.a_entropy : "—"}</td>
          <td>${s.b_entropy != null ? s.b_entropy : "—"}</td>
        </tr>`
      )
      .join("");
    $("#insp-diff-body").innerHTML = `
      <div class="activity-block">
        <div class="pane-head">${escapeHtml(t("dyn.summary_cmp", "Summary Comparison"))}</div>
        <pre>A: ${escapeHtml(d.a.filename)} | ${escapeHtml(d.a.format)} ${escapeHtml(d.a.arch)} | ${formatBytes(d.a.size)} | ent=${d.a.entropy} | sha256=${escapeHtml(d.a.sha256)}
B: ${escapeHtml(d.b.filename)} | ${escapeHtml(d.b.format)} ${escapeHtml(d.b.arch)} | ${formatBytes(d.b.size)} | ent=${d.b.entropy} | sha256=${escapeHtml(d.b.sha256)}</pre>
      </div>
      <div class="activity-block">
        <div class="pane-head">${escapeHtml(t("dyn.section_diff", "Section Diff"))} (${d.sections.length})</div>
        <table class="grid-table mono">
          <thead><tr><th>${escapeHtml(t("tbl.section", "Section"))}</th><th>${escapeHtml(t("dyn.th_status", "Status"))}</th><th>A Raw</th><th>B Raw</th><th>A Ent</th><th>B Ent</th></tr></thead>
          <tbody>${secRows}</tbody>
        </table>
      </div>
      <div class="activity-block">
        <div class="pane-head">${escapeHtml(t("dyn.import_diff", "Import Diff"))} (Common: ${d.imports.common_count} · Only A: ${d.imports.only_a.length} · Only B: ${d.imports.only_b.length})</div>
        <pre>--- Only in A ---\n${escapeHtml(d.imports.only_a.join("\n") || "(none)")}\n\n+++ Only in B +++\n${escapeHtml(d.imports.only_b.join("\n") || "(none)")}</pre>
      </div>
      <div class="activity-block">
        <div class="pane-head">${escapeHtml(t("dyn.string_diff", "String Diff"))} (Common: ${d.strings.common_count} · Only A: ${d.strings.only_a.length} · Only B: ${d.strings.only_b.length})</div>
        <pre>--- Only in A ---\n${escapeHtml(d.strings.only_a.slice(0, 40).join("\n") || "(none)")}\n\n+++ Only in B +++\n${escapeHtml(d.strings.only_b.slice(0, 40).join("\n") || "(none)")}</pre>
      </div>`;
  } catch (err) {
    showToast(`Diff failed: ${err.message}`);
  } finally {
    setLoading("#subtab-diff", false);
  }
});

/* Persistent Annotations, Notes, Function Renames & Bookmarks */
async function loadAnnotations(filename) {
  if (!filename) return;
  try {
    const data = await api(`/api/annotations/${encodeURIComponent(filename)}`);
    state.annotations = data;
    renderAnnotations(data);
  } catch {
    // ignore
  }
}

function renderAnnotations(a) {
  $("#notes-textarea").value = a.notes || "";
  const renEntries = Object.entries(a.renames || {});
  $("#notes-renames-body").innerHTML = renEntries.length
    ? renEntries
        .map(
          ([addr, name]) => `
          <tr>
            <td>${escapeHtml(addr)}</td>
            <td><strong>${escapeHtml(name)}</strong></td>
            <td>
              <button class="btn-xs ann-jump-btn" data-addr="${escapeHtml(addr)}">Pseudo-C</button>
              <button class="btn-xs ann-del-ren-btn" data-addr="${escapeHtml(addr)}">x</button>
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="3" class="muted">${escapeHtml(t("dyn.no_renames", "No custom function names yet."))}</td></tr>`;

  const bms = a.bookmarks || [];
  $("#notes-bookmarks-body").innerHTML = bms.length
    ? bms
        .map(
          (b, idx) => `
          <tr>
            <td>${escapeHtml(b.address)}</td>
            <td>${escapeHtml(b.label)}</td>
            <td>
              <button class="btn-xs ann-jump-btn" data-addr="${escapeHtml(b.address)}">Pseudo-C</button>
              <button class="btn-xs ann-del-bm-btn" data-idx="${idx}">x</button>
            </td>
          </tr>`
        )
        .join("")
    : `<tr><td colspan="3" class="muted">${escapeHtml(t("dyn.no_bookmarks", "No bookmarks saved."))}</td></tr>`;

  $$(".ann-jump-btn").forEach((btn) =>
    btn.addEventListener("click", () => {
      openWindow("decompiler");
      loadDecompiler(state.selectedSample, btn.dataset.addr);
    })
  );
  $$(".ann-del-ren-btn").forEach((btn) =>
    btn.addEventListener("click", () => saveRename(btn.dataset.addr, ""))
  );
  $$(".ann-del-bm-btn").forEach((btn) =>
    btn.addEventListener("click", async () => {
      const next = (state.annotations?.bookmarks || []).filter((_, i) => i !== Number(btn.dataset.idx));
      await saveAnnotations({ bookmarks: next });
    })
  );
}

async function saveAnnotations(payload) {
  if (!state.selectedSample) return;
  try {
    const res = await api(`/api/annotations/${encodeURIComponent(state.selectedSample)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    state.annotations = res;
    renderAnnotations(res);
    return res;
  } catch (err) {
    showToast(`Save failed: ${err.message}`);
  }
}

async function saveRename(address, name) {
  await saveAnnotations({ rename_one: { address, name } });
  showToast(name ? `Renamed ${address} -> ${name}` : `Reset name for ${address}`);
  if ($("#win-decompiler").classList.contains("open")) {
    loadDecompiler(state.selectedSample, state.decData?.active_function?.address || address);
  }
  if ($("#win-graph").classList.contains("open")) {
    if (state.cfgMode === "callgraph") loadCallGraph(state.selectedSample);
    else loadCfg(state.selectedSample, state.cfgData?.active_function?.address || address);
  }
}

async function promptRenameFunction(address, currentName) {
  const next = await uiPrompt(`Rename function at ${address}:`, currentName || "", {
    title: t("modal.rename_fn", "Rename Function"),
    confirmText: t("btn.rename", "Rename"),
    placeholder: "e.g. decrypt_config",
  });
  if (next === null) return;
  saveRename(address, next.trim());
}

$("#notes-save-btn").addEventListener("click", async () => {
  await saveAnnotations({ notes: $("#notes-textarea").value });
  $("#notes-status").textContent = "Saved";
  setTimeout(() => ($("#notes-status").textContent = ""), 2000);
});

$("#rename-add-btn").addEventListener("click", () => {
  const addr = $("#rename-addr-input").value.trim();
  const name = $("#rename-name-input").value.trim();
  if (!addr || !name) return;
  $("#rename-addr-input").value = "";
  $("#rename-name-input").value = "";
  saveRename(addr, name);
});

$("#bm-add-btn").addEventListener("click", async () => {
  const addr = $("#bm-addr-input").value.trim();
  const label = $("#bm-label-input").value.trim();
  if (!addr) return;
  const next = [...(state.annotations?.bookmarks || []), { address: addr, label: label || addr }];
  $("#bm-addr-input").value = "";
  $("#bm-label-input").value = "";
  await saveAnnotations({ bookmarks: next });
});

/* APK -> Java Project Decompiler Browser */
async function loadApkJavaProject(filename, file = null) {
  if (!filename) return;
  setLoading("#subtab-apk_java", true, t("loading.apk_java", "Decompiling APK to Java..."));
  try {
    const qs = file ? `?file=${encodeURIComponent(file)}` : "";
    const data = await api(`/api/apk/java/${encodeURIComponent(filename)}${qs}`);
    state.apkJavaData = { ...data, forSample: filename };
    $("#apk-java-stats").textContent = `${data.class_count} classes · ${data.method_count} methods`;
    $("#apk-java-zip-btn").href = `/api/apk/java/${encodeURIComponent(filename)}/download`;
    $("#apk-java-active-file").textContent = data.active_file || "—";
    $("#apk-java-source").innerHTML = highlightPseudoC(data.source || "");
    // Make class/constructor calls clickable inside APK Java source viewer
    const javaFilesByShort = new Map();
    for (const jf of data.files || []) {
      const mShort = jf.path.match(/\/([^/]+)\.java$/);
      if (mShort && !javaFilesByShort.has(mShort[1])) javaFilesByShort.set(mShort[1], jf.path);
    }
    $$("#apk-java-source .c-fn").forEach((el) => {
      const nm = el.textContent.trim();
      const tgtFile = javaFilesByShort.get(nm);
      if (tgtFile && tgtFile !== data.active_file) {
        el.style.cursor = "pointer";
        el.style.textDecoration = "underline";
        el.style.textDecorationStyle = "dotted";
        el.title = `Open ${tgtFile}`;
        el.addEventListener("click", () => loadApkJavaProject(filename, tgtFile));
      }
    });
    renderApkJavaFiles();
  } catch (err) {
    showToast(`APK Java decompiler error: ${err.message}`);
  } finally {
    setLoading("#subtab-apk_java", false);
  }
}

let apkJavaVisibleLimit = 400;

function renderApkJavaFiles() {
  const files = state.apkJavaData?.files || [];
  const active = state.apkJavaData?.active_file;
  const q = ($("#apk-java-filter").value || "").trim().toLowerCase();
  const list = q ? files.filter((f) => f.path.toLowerCase().includes(q)) : files;
  const visible = list.slice(0, apkJavaVisibleLimit);
  const box = $("#apk-java-files");
  box.innerHTML = visible.length
    ? visible
        .map(
          (f) =>
            `<div class="apk-java-file-row ${f.path === active ? "active" : ""}" data-path="${escapeHtml(f.path)}" title="${escapeHtml(f.path)}">${escapeHtml(f.path.replace(/^sources\//, ""))}</div>`
        )
        .join("") +
      (list.length > apkJavaVisibleLimit
        ? `<button type="button" class="btn-xs" id="apk-java-load-more" style="flex:0 0 auto;width:100%;margin:6px 0;">Load +400 more (${visible.length} / ${list.length})</button>`
        : "")
    : `<div class="empty-line">${escapeHtml(t("dyn.no_matching_files", "No matching files."))}</div>`;
  $$(".apk-java-file-row").forEach((el) =>
    el.addEventListener("click", () => loadApkJavaProject(state.selectedSample, el.dataset.path))
  );
  $("#apk-java-load-more")?.addEventListener("click", () => {
    apkJavaVisibleLimit += 400;
    renderApkJavaFiles();
  });
}

$("#apk-java-filter").addEventListener("input", renderApkJavaFiles);
$("#apk-java-copy-btn").addEventListener("click", async () => {
  const src = state.apkJavaData?.source;
  if (!src) return;
  try {
    await navigator.clipboard.writeText(src);
    showToast(t("toast.java_copied", "Java/XML source copied"));
  } catch {
    showToast(t("toast.copy_failed", "Copy failed"));
  }
});

/* IDA-Style Pseudo-Code Decompiler */
const decHistory = [];

async function loadDecompiler(filename, addr = null, all = false, isBack = false) {
  if (!filename) return;
  const prevAddr = state.decData?.active_function?.address;
  const prevSample = state.decLoadedFor;
  if (!isBack && prevSample === filename && prevAddr && prevAddr !== "all" && addr && addr !== prevAddr) {
    decHistory.push(prevAddr);
    if (decHistory.length > 50) decHistory.shift();
  } else if (prevSample !== filename) {
    decHistory.length = 0;
  }
  setLoading("#win-decompiler .win-body", true, t("loading.decompile", "Decompiling to Pseudo-Code..."));
  try {
    const qs = all ? "?all=1" : addr ? `?addr=${encodeURIComponent(addr)}` : "";
    const data = await api(`/api/decompile/${encodeURIComponent(filename)}${qs}`);
    state.decData = data;
    state.decLoadedFor = filename;
    $("#dec-empty").classList.add("hidden");
    $("#dec-workspace").classList.remove("hidden");
    const backBtn = $("#dec-back-btn");
    if (backBtn) backBtn.classList.toggle("hidden", decHistory.length === 0);
    renderDecFunctions();
    renderDecompiler(data);
  } catch (err) {
    showToast(`Decompiler error: ${err.message}`);
  } finally {
    setLoading("#win-decompiler .win-body", false);
  }
}

function scrollToDecLabel(labelName) {
  const clean = String(labelName || "").replace(/:$/, "");
  if (!clean) return;
  const targetText = `${clean}:`;
  const lines = $$("#dec-code-output .code-line");
  for (const ln of lines) {
    const lblEl = ln.querySelector(".c-lbl");
    if (lblEl && lblEl.textContent.trim() === targetText) {
      ln.scrollIntoView({ behavior: "smooth", block: "center" });
      ln.classList.add("loc-flash");
      setTimeout(() => ln.classList.remove("loc-flash"), 1400);
      return;
    }
  }
}

let decVisibleLimit = 400;

function renderDecFunctions() {
  const fns = state.decData?.functions || [];
  const labels = state.decData?.labels || [];
  const activeAddr = state.decData?.active_function?.address;
  const isAll = !!state.decData?.is_all;
  const q = ($("#dec-fn-search").value || "").trim().toLowerCase();
  const filtered = q
    ? fns.filter(
        (f) =>
          (f.full_name || f.name || "").toLowerCase().includes(q) ||
          (f.name || "").toLowerCase().includes(q) ||
          (f.address || "").toLowerCase().includes(q) ||
          (f.dex || "").toLowerCase().includes(q)
      )
    : fns;
  const filteredLocs = q ? labels.filter((l) => l.name.toLowerCase().includes(q) || l.address.toLowerCase().includes(q)) : labels;
  $("#dec-fn-count").textContent = `${filtered.length}${filteredLocs.length ? ` · ${filteredLocs.length} loc` : ""}`;

  // Virtualize large function lists (e.g. 12,000+ DEX methods) to keep sidebar instant while searching all
  const visible = filtered.slice(0, decVisibleLimit);

  const rowsHtml = [];
  if (visible.length) {
    for (const f of visible) {
      const isActive = !isAll && f.address === activeAddr;
      const dispName = f.full_name || f.name;
      rowsHtml.push(`
        <div class="fn-row dec-fn-row ${isActive ? "active" : ""}" data-addr="${escapeHtml(f.address)}" title="${escapeHtml(dispName)}">
          <span>${escapeHtml(dispName)}</span>
          <span class="fn-addr">${escapeHtml(f.address)}</span>
        </div>`);
      if (isActive && filteredLocs.length) {
        for (const l of filteredLocs) {
          rowsHtml.push(`
            <div class="fn-row dec-loc-row" data-loc="${escapeHtml(l.name)}">
              <span>↳ ${escapeHtml(l.name)}${l.is_loop ? " (loop)" : ""}</span>
              <span class="fn-addr">${escapeHtml(l.address)}</span>
            </div>`);
        }
      }
    }
    if (filtered.length > decVisibleLimit) {
      rowsHtml.push(
        `<button type="button" class="btn-xs" id="dec-load-more-btn" style="width:100%;margin:6px 0;">Load +400 more (${visible.length} / ${filtered.length})</button>`
      );
    }
    if (isAll && filteredLocs.length) {
      for (const l of filteredLocs.slice(0, 120)) {
        rowsHtml.push(`
          <div class="fn-row dec-loc-row" data-loc="${escapeHtml(l.name)}">
            <span>↳ ${escapeHtml(l.name)}${l.is_loop ? " (loop)" : ""}</span>
            <span class="fn-addr">${escapeHtml(l.address)}</span>
          </div>`);
      }
    }
  } else if (filteredLocs.length) {
    for (const l of filteredLocs) {
      rowsHtml.push(`
        <div class="fn-row dec-loc-row" data-loc="${escapeHtml(l.name)}">
          <span>↳ ${escapeHtml(l.name)}${l.is_loop ? " (loop)" : ""}</span>
          <span class="fn-addr">${escapeHtml(l.address)}</span>
        </div>`);
    }
  }

  $("#dec-fn-list").innerHTML = rowsHtml.length
    ? rowsHtml.join("")
    : `<div class="empty-line">${escapeHtml(t("dyn.no_functions", "No functions found."))}</div>`;

  $$(".dec-fn-row").forEach((row) =>
    row.addEventListener("click", () => loadDecompiler(state.selectedSample, row.dataset.addr, false))
  );
  $$(".dec-loc-row").forEach((row) =>
    row.addEventListener("click", () => scrollToDecLabel(row.dataset.loc))
  );
  $("#dec-load-more-btn")?.addEventListener("click", () => {
    decVisibleLimit += 400;
    renderDecFunctions();
  });
}

function renderDecompiler(data) {
  const fn = data.active_function || {};
  $("#dec-active-fn").textContent = `${fn.name || "—"} (${fn.address || "—"})`;
  $("#dec-stats").textContent = `${data.arch || ""} · ${data.block_count || 0} blocks · ${data.instruction_count || 0} insns`;
  $("#dec-code-output").innerHTML = highlightPseudoC(data.pseudo_code || "");

  $$("#dec-code-output .c-lbl").forEach((el) => {
    el.style.cursor = "pointer";
    el.addEventListener("click", () => scrollToDecLabel(el.textContent));
  });

  // Clickable sub_* / super() / Dalvik & native function calls inside Pseudo-C (IDA-style jump)
  const fnByName = new Map();
  const fnByBare = new Map();
  for (const f of data.functions || []) {
    if (f.name) fnByName.set(f.name, { address: f.address, name: f.full_name || f.name });
    if (f.full_name) fnByName.set(f.full_name, { address: f.address, name: f.full_name });
    if (f.short_name) fnByName.set(f.short_name, { address: f.address, name: f.full_name || f.short_name });
    const bare = (f.name || "").split(".").pop().split("::").pop();
    if (bare && !fnByBare.has(bare)) fnByBare.set(bare, { address: f.address, name: f.full_name || f.name });
  }
  const callTargets = data.call_targets || {};
  const activeAddrNorm = (fn.address || "").toLowerCase();
  $$("#dec-code-output .c-fn").forEach((el) => {
    const nm = el.textContent.trim();
    // Skip clicking the function's own signature header line
    const lineText = el.closest(".code-line")?.textContent || "";
    if (/\{\s*$/.test(lineText) && !/\b(?:if|while|for|switch)\b/.test(lineText)) return;

    // Check qualified call (`Class.method` from preceding text node like `a.` + `w`)
    const prevNode = el.previousSibling;
    const prevTxt = prevNode && prevNode.nodeType === 3 ? prevNode.textContent : "";
    const mQual = prevTxt.match(/([A-Za-z_][A-Za-z0-9_]*)\.\s*$/);
    const qualName = mQual ? `${mQual[1]}.${nm}` : null;

    const ct =
      (qualName && (callTargets[qualName] || fnByName.get(qualName))) ||
      callTargets[nm] ||
      fnByName.get(nm) ||
      fnByBare.get(nm) ||
      (/^sub_[0-9a-f]+$/i.test(nm) ? { address: `0x${nm.slice(4)}`, name: nm } : null);

    if (ct?.address && ct.address.toLowerCase() !== activeAddrNorm) {
      el.style.cursor = "pointer";
      el.style.textDecoration = "underline";
      el.style.textDecorationStyle = "dotted";
      el.title = `Jump to ${ct.name || nm} (${ct.address})`;
      el.addEventListener("click", () => loadDecompiler(state.selectedSample, ct.address, false));
    }
  });

  const asm = data.assembly || [];
  $("#dec-asm-output").innerHTML = asm
    .map(
      (ins, idx) =>
        `<span class="code-line"><span class="code-ln">${idx + 1}</span><span class="asm-addr">${escapeHtml(ins.address)}</span>  ${highlightAsmMnemonic(ins.mnemonic.padEnd(8))} ${highlightAsmOperands(ins.op_str)}</span>`
    )
    .join("");

  // Re-apply active in-code string search highlight after loading a new function
  if (($("#dec-code-search")?.value || "").trim()) {
    applyDecCodeSearch(false);
  }
}

let decSearchHits = [];
let decSearchIdx = -1;

function applyDecCodeSearch(scrollFirst = true) {
  const q = ($("#dec-code-search")?.value || "").trim().toLowerCase();
  const clearBtn = $("#dec-search-clear");
  if (clearBtn) clearBtn.classList.toggle("hidden", !q);
  const lines = $$("#dec-code-output .code-line");
  lines.forEach((ln) => ln.classList.remove("search-hit", "search-active"));
  decSearchHits = [];
  decSearchIdx = -1;

  if (!q) {
    $("#dec-search-count").textContent = "";
    return;
  }
  for (const ln of lines) {
    if (ln.textContent.toLowerCase().includes(q)) {
      ln.classList.add("search-hit");
      decSearchHits.push(ln);
    }
  }
  if (decSearchHits.length) {
    decSearchIdx = 0;
    decSearchHits[0].classList.add("search-active");
    $("#dec-search-count").textContent = `1 / ${decSearchHits.length}`;
    if (scrollFirst) decSearchHits[0].scrollIntoView({ behavior: "smooth", block: "center" });
  } else {
    $("#dec-search-count").textContent = "0 / 0";
  }
}

function stepDecCodeSearch(delta) {
  if (!decSearchHits.length) return;
  decSearchHits[decSearchIdx]?.classList.remove("search-active");
  decSearchIdx = (decSearchIdx + delta + decSearchHits.length) % decSearchHits.length;
  const el = decSearchHits[decSearchIdx];
  el.classList.add("search-active");
  $("#dec-search-count").textContent = `${decSearchIdx + 1} / ${decSearchHits.length}`;
  el.scrollIntoView({ behavior: "smooth", block: "center" });
}

async function runDecGlobalStringSearch() {
  const q = ($("#dec-code-search")?.value || "").trim();
  const box = $("#dec-search-results");
  if (!q || !state.selectedSample || !box) return;
  box.classList.remove("hidden");
  box.innerHTML = `<div class="empty-line" style="padding:6px 10px;">Searching "${escapeHtml(q)}" across all functions...</div>`;
  try {
    const res = await api(`/api/decompile/${encodeURIComponent(state.selectedSample)}/search?q=${encodeURIComponent(q)}`);
    const matches = res.matches || [];
    if (!matches.length) {
      box.innerHTML = `<div class="empty-line" style="padding:6px 10px;">No functions referencing "${escapeHtml(q)}".</div>`;
      return;
    }
    box.innerHTML = matches
      .map((m) => {
        const k = m.kind || "method";
        const badge =
          k === "binary_wide" ? "WIDE" :
          k === "binary_ascii" ? "ASCII" :
          k === "dex_string" ? "DEX" :
          k === "xref" ? "XREF" : "FUNC";
        return `
        <div class="dec-search-row" data-addr="${escapeHtml(m.address)}" data-kind="${escapeHtml(k)}" data-off="${m.file_offset ?? ""}" title="${escapeHtml(m.name)} — ${escapeHtml(m.match)}">
          <span class="ds-fn"><span class="ds-kind">${badge}</span>${escapeHtml(m.name)}</span>
          <span class="ds-match">${escapeHtml(m.match)}</span>
          <span class="ds-addr">${escapeHtml(m.address)}</span>
        </div>`;
      })
      .join("");
    $$(".dec-search-row").forEach((row) =>
      row.addEventListener("click", async () => {
        const k = row.dataset.kind;
        if (k === "binary_ascii" || k === "binary_wide") {
          const off = parseInt(row.dataset.off || "0", 10);
          openWindow("inspector");
          const hexTab = $$("#inspector-tree [data-subtab='hex']")[0];
          hexTab?.click();
          if (typeof loadHexSlice === "function") {
            loadHexSlice(state.selectedSample, Math.max(0, off - (off % 16)));
          }
          showToast(`Jumped to file offset 0x${off.toString(16)} in Hex view`);
          return;
        }
        if (k === "dex_string") {
          try {
            await navigator.clipboard.writeText(row.querySelector(".ds-match")?.textContent || "");
            showToast("DEX string copied");
          } catch {}
          return;
        }
        await loadDecompiler(state.selectedSample, row.dataset.addr, false);
        applyDecCodeSearch(true);
      })
    );
  } catch (err) {
    box.innerHTML = `<div class="empty-line" style="padding:6px 10px;">Search failed: ${escapeHtml(err.message)}</div>`;
  }
}

$("#dec-code-search")?.addEventListener("input", () => applyDecCodeSearch(true));
$("#dec-code-search")?.addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    if (e.ctrlKey || e.metaKey || !decSearchHits.length) {
      runDecGlobalStringSearch();
    } else {
      stepDecCodeSearch(e.shiftKey ? -1 : 1);
    }
  }
});
$("#dec-search-prev")?.addEventListener("click", () => stepDecCodeSearch(-1));
$("#dec-search-next")?.addEventListener("click", () => stepDecCodeSearch(1));
$("#dec-search-all-btn")?.addEventListener("click", runDecGlobalStringSearch);
$("#dec-search-clear")?.addEventListener("click", () => {
  if ($("#dec-code-search")) $("#dec-code-search").value = "";
  $("#dec-search-results")?.classList.add("hidden");
  applyDecCodeSearch(false);
});

/* Pseudo-Code Right-Click Context Menu & Auto YARA Rule Generator */
(function initDecContextMenu() {
  const menu = $("#dec-context-menu");
  const yaraBackdrop = $("#yara-gen-backdrop");
  const yaraCodeEl = $("#yara-gen-code");
  const yaraFileEl = $("#yara-gen-filename");
  if (!menu) return;

  let ctxState = { lineText: "", selectedText: "" };

  function cleanCodeLineText(lineEl) {
    if (!lineEl) return "";
    const clone = lineEl.cloneNode(true);
    clone.querySelectorAll(".code-ln").forEach((n) => n.remove());
    return clone.textContent.trim();
  }

  function hideMenu() {
    menu.classList.add("hidden");
  }

  function extractSearchToken(selected, lineText) {
    if (selected) return selected.replace(/^L?"|"$/g, "").trim();
    const mStr = lineText.match(/L?"((?:\\.|[^"\\])+)"/);
    if (mStr) return mStr[1];
    const mFn = lineText.match(/\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(/);
    if (mFn) return mFn[1];
    return lineText.slice(0, 64);
  }

  function buildYaraRuleFromContext(selected, lineText) {
    const sample = state.selectedSample || "sample.bin";
    const sha256 = state.inspection?.hashes?.sha256 || "unknown";
    const fn = state.decData?.active_function || {};
    const fnName = fn.name || "unknown_fn";
    const fnAddr = fn.address || "0x0";
    const rawTarget = (selected || lineText || "").trim();
    const safeId = `${sample}_${fnName}`.replace(/[^A-Za-z0-9_]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 48) || "sandanalyze_rule";
    const ruleName = (/^[0-9]/.test(safeId) ? `r_${safeId}` : safeId);
    const today = new Date().toISOString().slice(0, 10);

    const strLines = [];
    const seen = new Set();
    const escYara = (s) => s.replace(/\\/g, "\\\\").replace(/"/g, '\\"');

    // 1. Extract wide string literals L"..."
    let wIdx = 1;
    for (const m of rawTarget.matchAll(/L"((?:\\.|[^"\\])+)"/g)) {
      const val = m[1];
      if (val.length >= 2 && !seen.has("w:" + val)) {
        seen.add("w:" + val);
        strLines.push(`        $w${wIdx++} = "${escYara(val)}" wide`);
      }
    }
    // 2. Extract ASCII string literals "..."
    let sIdx = 1;
    for (const m of rawTarget.matchAll(/(?<!L)"((?:\\.|[^"\\])+)"/g)) {
      const val = m[1];
      if (val.length >= 2 && !seen.has("s:" + val)) {
        seen.add("s:" + val);
        strLines.push(`        $s${sIdx++} = "${escYara(val)}" ascii`);
      }
    }
    // 3. Extract API / method identifiers (skip common C/Java keywords)
    const skipKw = new Set(["if", "else", "while", "for", "do", "return", "goto", "throw", "new", "super", "sizeof", "switch", "case", "void", "int", "uint32_t", "uint64_t", "uint16_t", "uint8_t", "int32_t", "int64_t"]);
    let aIdx = 1;
    for (const m of rawTarget.matchAll(/\b([A-Za-z_][A-Za-z0-9_]{3,})\s*\(/g)) {
      const nm = m[1];
      if (!skipKw.has(nm) && !/^sub_[0-9a-f]+$/i.test(nm) && !seen.has("a:" + nm)) {
        seen.add("a:" + nm);
        strLines.push(`        $api${aIdx++} = "${escYara(nm)}" ascii`);
      }
    }
    // 4. Fallback: use the raw selected/line text itself as ascii wide string
    if (!strLines.length && rawTarget) {
      const clean = rawTarget.replace(/[\r\n]+/g, " ").slice(0, 120);
      strLines.push(`        $s1 = "${escYara(clean)}" ascii wide`);
    }

    const cond = strLines.length > 1 ? "all of them" : "any of them";
    const rule = [
      `rule ${ruleName} {`,
      `    meta:`,
      `        author = "SandAnalyze Auto-YARA"`,
      `        date = "${today}"`,
      `        sample = "${escYara(sample)}"`,
      `        sha256 = "${sha256}"`,
      `        function = "${escYara(fnName)} @ ${fnAddr}"`,
      `    strings:`,
      ...strLines,
      `    condition:`,
      `        ${cond}`,
      `}`,
    ].join("\n");

    return { filename: `${ruleName}.yar`, rule };
  }

  for (const hostId of ["#dec-code-output", "#dec-asm-output"]) {
    $(hostId)?.addEventListener("contextmenu", (e) => {
      const lineEl = e.target.closest?.(".code-line");
      if (!lineEl) return;
      e.preventDefault();
      const sel = (window.getSelection()?.toString() || "").trim();
      ctxState = { lineText: cleanCodeLineText(lineEl), selectedText: sel };
      menu.classList.remove("hidden");
      const mw = menu.offsetWidth || 220;
      const mh = menu.offsetHeight || 190;
      const x = Math.min(e.clientX, window.innerWidth - mw - 8);
      const y = Math.min(e.clientY, window.innerHeight - mh - 8);
      menu.style.left = `${Math.max(6, x)}px`;
      menu.style.top = `${Math.max(6, y)}px`;
    });
  }

  menu.addEventListener("click", async (e) => {
    const btn = e.target.closest?.(".ctx-item");
    if (!btn) return;
    const action = btn.dataset.ctx;
    hideMenu();

    if (action === "copy-line") {
      const text = ctxState.selectedText || ctxState.lineText;
      if (!text) return;
      try {
        await navigator.clipboard.writeText(text);
        showToast("Copied to clipboard");
      } catch {
        showToast("Copy failed");
      }
    } else if (action === "copy-func") {
      const code = state.decData?.pseudo_code || "";
      if (!code) return;
      try {
        await navigator.clipboard.writeText(code);
        showToast("Function pseudo-code copied");
      } catch {
        showToast("Copy failed");
      }
    } else if (action === "search-binary") {
      const q = extractSearchToken(ctxState.selectedText, ctxState.lineText);
      if (!q) return;
      if ($("#dec-code-search")) $("#dec-code-search").value = q;
      applyDecCodeSearch(false);
      runDecGlobalStringSearch();
    } else if (action === "gen-yara") {
      const { filename, rule } = buildYaraRuleFromContext(ctxState.selectedText, ctxState.lineText);
      if (yaraFileEl) yaraFileEl.value = filename;
      if (yaraCodeEl) yaraCodeEl.value = rule;
      yaraBackdrop?.classList.remove("hidden");
    } else if (action === "bookmark") {
      const fn = state.decData?.active_function;
      if (!fn?.address || typeof saveAnnotations !== "function") return;
      const label = (ctxState.selectedText || ctxState.lineText || fn.name).slice(0, 80);
      const next = [...(state.annotations?.bookmarks || []), { address: fn.address, label }];
      await saveAnnotations({ bookmarks: next });
      showToast(`Bookmarked ${fn.address}`);
    }
  });

  $("#yara-gen-close")?.addEventListener("click", () => yaraBackdrop?.classList.add("hidden"));
  yaraBackdrop?.addEventListener("click", (e) => {
    if (e.target === yaraBackdrop) yaraBackdrop.classList.add("hidden");
  });
  $("#yara-gen-copy")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(yaraCodeEl?.value || "");
      showToast("YARA rule copied");
    } catch {
      showToast("Copy failed");
    }
  });
  $("#yara-gen-save")?.addEventListener("click", async () => {
    const filename = (yaraFileEl?.value || "auto_rule.yar").trim();
    const content = (yaraCodeEl?.value || "").trim();
    if (!content) return;
    try {
      const res = await api("/api/yara/save", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename, content }),
      });
      yaraBackdrop?.classList.add("hidden");
      showToast(`Saved ${res.saved} to yara/`);
      openWindow("yara");
      if (typeof loadYaraRules === "function") await loadYaraRules();
      if (state.selectedSample) $("#yara-scan-btn")?.click();
    } catch (err) {
      showToast(`Save YARA failed: ${err.message}`);
    }
  });

  document.addEventListener("mousedown", (e) => {
    if (!e.target.closest?.("#dec-context-menu")) hideMenu();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      hideMenu();
      yaraBackdrop?.classList.add("hidden");
    }
  });
})();

$("#dec-fn-search").addEventListener("input", renderDecFunctions);

$("#dec-back-btn")?.addEventListener("click", () => {
  if (!state.selectedSample || !decHistory.length) return;
  const prevAddr = decHistory.pop();
  loadDecompiler(state.selectedSample, prevAddr, false, true);
});

$("#dec-all-btn")?.addEventListener("click", () => {
  if (state.selectedSample) loadDecompiler(state.selectedSample, null, true);
});

$("#dec-export-c-btn")?.addEventListener("click", () => {
  const code = state.decData?.pseudo_code;
  if (!code) return;
  const base = (state.selectedSample || "binary").replace(/[^a-zA-Z0-9_.-]+/g, "_");
  const fnName = (state.decData?.active_function?.name || "decompiled").replace(/[^a-zA-Z0-9_.-]+/g, "_");
  const blob = new Blob([code], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${base}_${fnName}.c`;
  a.click();
  URL.revokeObjectURL(url);
});

$("#dec-rename-btn").addEventListener("click", () => {
  const fn = state.decData?.active_function;
  if (fn) promptRenameFunction(fn.address, fn.name);
});

$("#dec-split-asm-btn").addEventListener("click", (e) => {
  const pane = $("#dec-asm-pane");
  const split = $("#dec-code-split");
  const showing = pane.classList.toggle("hidden");
  split.classList.toggle("with-asm", !showing);
  e.currentTarget.textContent = showing ? t("btn.show_asm", "Show ASM") : t("btn.hide_asm", "Hide ASM");
});

$("#dec-to-graph-btn").addEventListener("click", () => {
  if (!state.selectedSample) return;
  const addr = state.decData?.active_function?.address || null;
  openWindow("graph");
  loadCfg(state.selectedSample, addr);
});

$("#dec-copy-btn").addEventListener("click", async () => {
  const code = state.decData?.pseudo_code;
  if (!code) return;
  try {
    await navigator.clipboard.writeText(code);
    showToast(t("toast.pseudo_copied", "Pseudo-C copied to clipboard"));
  } catch {
    showToast(t("toast.copy_failed", "Copy failed"));
  }
});

/* AI Assistant (MCP-Connected, .env-only credentials, auto model list) */
const AI_CFG_KEY = "sandanalyze_ai_cfg_v3";
let aiProviders = [];
let aiSavedModels = {};

function loadAiSettings() {
  try {
    const cfg = JSON.parse(localStorage.getItem(AI_CFG_KEY) || "{}");
    aiSavedModels = cfg.models || {};
    if (cfg.provider && $("#ai-provider").querySelector(`option[value="${cfg.provider}"]`)) {
      $("#ai-provider").value = cfg.provider;
    }
  } catch {
    // ignore
  }
  fetchProviderModels();
}

function saveAiSettings() {
  const pid = $("#ai-provider").value;
  const model = $("#ai-model").value;
  if (pid && model) aiSavedModels[pid] = model;
  try {
    localStorage.setItem(
      AI_CFG_KEY,
      JSON.stringify({
        provider: pid,
        models: aiSavedModels,
      })
    );
  } catch {
    // ignore
  }
}

let aiModelsAbort = null;

async function fetchProviderModels() {
  const pid = $("#ai-provider").value;
  const p = aiProviders.find((x) => x.id === pid);
  const statusEl = $("#ai-provider-status");
  const modelSel = $("#ai-model");
  if (!pid) return;

  if (aiModelsAbort) aiModelsAbort.abort();
  const ctrl = new AbortController();
  aiModelsAbort = ctrl;
  const timer = setTimeout(() => ctrl.abort(), 8000);

  modelSel.innerHTML = `<option value="">Loading models...</option>`;
  statusEl.textContent = p ? `${p.label}: fetching models...` : "Fetching models...";

  try {
    const res = await api(`/api/ai/models/${encodeURIComponent(pid)}`, { signal: ctrl.signal });
    clearTimeout(timer);
    if (aiModelsAbort !== ctrl) return;

    const models = res.models || [];
    if (!models.length) {
      modelSel.innerHTML = `<option value="">No models available</option>`;
      statusEl.textContent = res.error ? `${p?.label || pid}: ${res.error}` : `${p?.label || pid}: no models returned`;
      return;
    }

    modelSel.innerHTML = models
      .map((m) => `<option value="${escapeHtml(m)}">${escapeHtml(m)}</option>`)
      .join("");

    const preferred = aiSavedModels[pid];
    if (preferred && models.includes(preferred)) {
      modelSel.value = preferred;
    } else if (res.default_model && models.includes(res.default_model)) {
      modelSel.value = res.default_model;
    }
    saveAiSettings();

    statusEl.textContent = res.error
      ? `${p?.label || pid}: ${res.error} (fallback)`
      : `${p?.label || pid}: ${models.length} models loaded`;
  } catch (err) {
    clearTimeout(timer);
    if (err.name === "AbortError" && aiModelsAbort !== ctrl) return;
    modelSel.innerHTML = `<option value="">${p?.default_model ? escapeHtml(p.default_model) : "Failed to load"}</option>`;
    statusEl.textContent =
      err.name === "AbortError"
        ? `${p?.label || pid}: model fetch timed out (check API URL / .env)`
        : `${p?.label || pid}: ${err.message}`;
  }
}

$("#ai-provider").addEventListener("change", () => {
  saveAiSettings();
  fetchProviderModels();
});
$("#ai-model").addEventListener("change", saveAiSettings);
$("#ai-refresh-models").addEventListener("click", fetchProviderModels);

$("#ai-settings-toggle").addEventListener("click", () => {
  $("#ai-settings-panel").classList.toggle("hidden");
});

$("#ai-tools-toggle").addEventListener("click", () => {
  $("#ai-tools-panel").classList.toggle("hidden");
});

$("#ai-clear-btn").addEventListener("click", () => {
  state.aiMessages = [];
  $("#ai-messages").innerHTML = `<div class="empty-line">${escapeHtml(t("dyn.conv_cleared", "Conversation cleared."))}</div>`;
});

async function loadMcpTools() {
  try {
    const data = await api("/api/ai/tools");
    const tools = data.tools || [];
    aiProviders = data.providers || [];
    $("#ai-mcp-count").textContent = `${tools.length} tools`;

    const sel = $("#ai-provider");
    sel.innerHTML = aiProviders
      .map(
        (p) =>
          `<option value="${escapeHtml(p.id)}">${escapeHtml(p.label)}${p.configured ? "" : " (not in .env)"}</option>`
      )
      .join("");
    loadAiSettings();

    $("#ai-tools-panel").innerHTML = tools
      .map(
        (t) => `
        <div class="mcp-tool-row">
          <strong>${escapeHtml(t.name)}</strong>
          <div>${escapeHtml(t.description)}</div>
        </div>`
      )
      .join("");
  } catch {
    $("#ai-mcp-count").textContent = "offline";
  }
}

function renderAiMarkdown(raw) {
  const src = String(raw || "").replace(/\r\n/g, "\n");
  // Extract fenced code blocks first so inner markdown is never mangled
  const codeBlocks = [];
  const withPlaceholders = src.replace(/```([a-zA-Z0-9_+-]*)\n([\s\S]*?)```/g, (_m, lang, code) => {
    const idx = codeBlocks.length;
    const cleanCode = code.replace(/\n$/, "");
    const langTag = (lang || "code").toLowerCase();
    codeBlocks.push(
      `<div class="ai-md-codewrap"><div class="ai-md-codehead"><span>${escapeHtml(langTag)}</span><button type="button" class="btn-xs ai-md-copy-btn">Copy</button></div><pre class="ai-md-pre"><code>${escapeHtml(cleanCode)}</code></pre></div>`
    );
    return `\n@@CODEBLOCK_${idx}@@\n`;
  });

  function inlineMd(s) {
    let h = escapeHtml(s);
    // Inline code
    h = h.replace(/`([^`\n]+)`/g, '<code class="ai-md-inline">$1</code>');
    // Bold & italic
    h = h.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
    h = h.replace(/(?<!\*)\*([^*\n]+)\*(?!\*)/g, "<em>$1</em>");
    // Safe http/https links
    h = h.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');
    return h;
  }

  const lines = withPlaceholders.split("\n");
  const out = [];
  let inUl = false;
  let inOl = false;

  function closeLists() {
    if (inUl) { out.push("</ul>"); inUl = false; }
    if (inOl) { out.push("</ol>"); inOl = false; }
  }

  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    // Placeholder for fenced code block
    const mCode = trimmed.match(/^@@CODEBLOCK_(\d+)@@$/);
    if (mCode) {
      closeLists();
      out.push(codeBlocks[Number(mCode[1])]);
      i++;
      continue;
    }

    if (!trimmed) {
      closeLists();
      i++;
      continue;
    }

    // Horizontal rule
    if (/^(?:---|\*\*\*|___)$/.test(trimmed)) {
      closeLists();
      out.push('<hr class="ai-md-hr" />');
      i++;
      continue;
    }

    // Headings
    const mHead = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (mHead) {
      closeLists();
      const lv = mHead[1].length;
      out.push(`<h${lv + 1} class="ai-md-h">${inlineMd(mHead[2])}</h${lv + 1}>`);
      i++;
      continue;
    }

    // Markdown table
    if (trimmed.includes("|") && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]+\s*$/.test(lines[i + 1])) {
      closeLists();
      const splitRow = (r) => r.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
      const headers = splitRow(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim().includes("|")) {
        rows.push(splitRow(lines[i]));
        i++;
      }
      const th = headers.map((c) => `<th>${inlineMd(c)}</th>`).join("");
      const tb = rows.map((r) => `<tr>${r.map((c) => `<td>${inlineMd(c)}</td>`).join("")}</tr>`).join("");
      out.push(`<table class="ai-md-table"><thead><tr>${th}</tr></thead><tbody>${tb}</tbody></table>`);
      continue;
    }

    // Blockquote
    if (trimmed.startsWith("> ")) {
      closeLists();
      out.push(`<blockquote class="ai-md-quote">${inlineMd(trimmed.slice(2))}</blockquote>`);
      i++;
      continue;
    }

    // Unordered list
    const mUl = trimmed.match(/^[-*+]\s+(.+)$/);
    if (mUl) {
      if (inOl) { out.push("</ol>"); inOl = false; }
      if (!inUl) { out.push('<ul class="ai-md-list">'); inUl = true; }
      out.push(`<li>${inlineMd(mUl[1])}</li>`);
      i++;
      continue;
    }

    // Ordered list
    const mOl = trimmed.match(/^\d+\.\s+(.+)$/);
    if (mOl) {
      if (inUl) { out.push("</ul>"); inUl = false; }
      if (!inOl) { out.push('<ol class="ai-md-list">'); inOl = true; }
      out.push(`<li>${inlineMd(mOl[1])}</li>`);
      i++;
      continue;
    }

    closeLists();
    out.push(`<p class="ai-md-p">${inlineMd(line)}</p>`);
    i++;
  }
  closeLists();
  return out.join("");
}

function appendAiMessage(role, text, toolCalls = [], thinking = []) {
  const box = $("#ai-messages");
  const empty = box.querySelector(".empty-line");
  if (empty) empty.remove();

  if (thinking && thinking.length) {
    thinking.forEach((step, idx) => {
      const det = document.createElement("details");
      det.className = "ai-thinking";
      det.open = true;
      det.innerHTML = `
        <summary>Thinking${thinking.length > 1 ? ` #${idx + 1}` : ""}</summary>
        <pre>${escapeHtml(step)}</pre>
      `;
      box.appendChild(det);
    });
  }

  if (toolCalls && toolCalls.length) {
    for (const tc of toolCalls) {
      const det = document.createElement("details");
      det.className = "ai-tool-call";
      det.innerHTML = `
        <summary>MCP -> ${escapeHtml(tc.tool)}(${escapeHtml(JSON.stringify(tc.arguments || {}))})</summary>
        <pre>${escapeHtml(tc.output || "")}</pre>
      `;
      box.appendChild(det);
    }
  }

  const div = document.createElement("div");
  div.className = `ai-msg ${role}`;
  const bodyHtml = role === "assistant" ? `<div class="ai-md">${renderAiMarkdown(text)}</div>` : `<div>${escapeHtml(text)}</div>`;
  div.innerHTML = `<div class="ai-msg-role">${escapeHtml(role)}</div>${bodyHtml}`;
  div.querySelectorAll(".ai-md-copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const code = btn.closest(".ai-md-codewrap")?.querySelector("code")?.textContent || "";
      try {
        await navigator.clipboard.writeText(code);
        btn.textContent = "Copied";
        setTimeout(() => { btn.textContent = "Copy"; }, 1200);
      } catch {}
    });
  });
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
}

let aiAbortController = null;

async function sendAiPrompt(promptText, allowEffects = false) {
  const text = promptText.trim();
  if (!text) return;
  // Only the analyst's own choice (this box, or an explicit action button) lets the model change state.
  allowEffects = Boolean(allowEffects || $("#ai-allow-effects")?.checked);
  saveAiSettings();

  if (aiAbortController) {
    aiAbortController.abort();
    aiAbortController = null;
  }
  aiAbortController = new AbortController();

  state.aiMessages.push({ role: "user", content: text });
  appendAiMessage("user", text);

  const sendBtn = $("#ai-send-btn");
  const stopBtn = $("#ai-stop-btn");
  sendBtn.disabled = true;
  sendBtn.classList.add("hidden");
  stopBtn?.classList.remove("hidden");

  const box = $("#ai-messages");
  const empty = box.querySelector(".empty-line");
  if (empty) empty.remove();

  // Chronological live turn container: appends Thinking, Assistant text, and MCP tool calls in exact order
  const liveWrap = document.createElement("div");
  liveWrap.className = "ai-live-turn";
  const statusDet = document.createElement("details");
  statusDet.className = "ai-thinking";
  statusDet.open = true;
  statusDet.innerHTML = `<summary>Thinking...</summary><pre></pre>`;
  liveWrap.appendChild(statusDet);
  box.appendChild(liveWrap);
  box.scrollTop = box.scrollHeight;

  let currentThinkDet = statusDet;
  let currentThinkUsed = false;
  let currentMsgDiv = null;
  let currentMsgBody = null;
  let currentMsgBuf = "";
  let fullReply = "";
  const usedTools = [];
  const toolCards = new Map();

  function finalizeCurrentThink(label = "Thinking") {
    if (!currentThinkDet) return;
    if (currentThinkUsed) {
      currentThinkDet.querySelector("summary").textContent = label;
    } else {
      currentThinkDet.remove();
    }
    currentThinkDet = null;
    currentThinkUsed = false;
  }

  function ensureThinkBox(summaryText = "Thinking (live)...") {
    if (!currentThinkDet) {
      currentThinkDet = document.createElement("details");
      currentThinkDet.className = "ai-thinking";
      currentThinkDet.open = true;
      currentThinkDet.innerHTML = `<summary>${escapeHtml(summaryText)}</summary><pre></pre>`;
      liveWrap.appendChild(currentThinkDet);
      currentThinkUsed = false;
    }
    return currentThinkDet;
  }

  function ensureMsgBox() {
    if (!currentMsgDiv) {
      currentMsgDiv = document.createElement("div");
      currentMsgDiv.className = "ai-msg assistant";
      currentMsgDiv.innerHTML = `<div class="ai-msg-role">assistant</div><div class="ai-md"></div>`;
      currentMsgBody = currentMsgDiv.querySelector(".ai-md");
      currentMsgBuf = "";
      liveWrap.appendChild(currentMsgDiv);
    }
    return currentMsgBody;
  }

  function wireCopyBtns(root) {
    root.querySelectorAll(".ai-md-copy-btn").forEach((btn) => {
      if (btn.dataset.wired) return;
      btn.dataset.wired = "1";
      btn.addEventListener("click", async () => {
        const code = btn.closest(".ai-md-codewrap")?.querySelector("code")?.textContent || "";
        try {
          await navigator.clipboard.writeText(code);
          btn.textContent = "Copied";
          setTimeout(() => { btn.textContent = "Copy"; }, 1200);
        } catch {}
      });
    });
  }

  try {
    const resp = await fetch("/api/ai/chat/stream", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      signal: aiAbortController.signal,
      body: JSON.stringify({
        provider: $("#ai-provider").value,
        model: $("#ai-model").value.trim(),
        selected_binary: state.selectedSample,
        active_qdb_session: state.qdbSessionId,
        messages: state.aiMessages,
        allow_effects: allowEffects,
      }),
    });
    if (resp.status === 401) showLoginGate();
    if (!resp.ok || !resp.body) {
      throw new Error(`HTTP ${resp.status}`);
    }

    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    let streamDone = false;

    while (!streamDone) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      const parts = buf.split("\n\n");
      buf = parts.pop() || "";

      for (const chunk of parts) {
        const line = chunk.trim();
        if (!line.startsWith("data:")) continue;
        let evt;
        try {
          evt = JSON.parse(line.slice(5).trim());
        } catch {
          continue;
        }
        if (evt.type === "status") {
          const tb = ensureThinkBox(evt.text || "Thinking...");
          if (!currentThinkUsed) tb.querySelector("summary").textContent = evt.text || "Thinking...";
        } else if (evt.type === "thinking") {
          currentMsgDiv = null;
          currentMsgBody = null;
          const tb = ensureThinkBox("Thinking (live)...");
          currentThinkUsed = true;
          tb.querySelector("summary").textContent = "Thinking (live)...";
          tb.querySelector("pre").textContent += evt.delta || "";
          box.scrollTop = box.scrollHeight;
        } else if (evt.type === "tool_start") {
          finalizeCurrentThink("Thinking");
          currentMsgDiv = null;
          currentMsgBody = null;
          const det = document.createElement("details");
          det.className = "ai-tool-call";
          det.innerHTML = `<summary>MCP -> ${escapeHtml(evt.tool)}(${escapeHtml(JSON.stringify(evt.arguments || {}))}) [running...]</summary><pre>Executing...</pre>`;
          liveWrap.appendChild(det);
          toolCards.set(`${evt.tool}:${toolCards.size}`, det);
          usedTools.push(evt.tool);
          box.scrollTop = box.scrollHeight;
        } else if (evt.type === "tool_result") {
          const keys = [...toolCards.keys()].filter((k) => k.startsWith(`${evt.tool}:`));
          let det = keys.length ? toolCards.get(keys[keys.length - 1]) : null;
          if (!det) {
            finalizeCurrentThink("Thinking");
            currentMsgDiv = null;
            currentMsgBody = null;
            det = document.createElement("details");
            det.className = "ai-tool-call";
            liveWrap.appendChild(det);
            usedTools.push(evt.tool);
          }
          det.innerHTML = `<summary>MCP -> ${escapeHtml(evt.tool)}(${escapeHtml(JSON.stringify(evt.arguments || {}))})</summary><pre>${escapeHtml(evt.output || "")}</pre>`;
          box.scrollTop = box.scrollHeight;
        } else if (evt.type === "content") {
          finalizeCurrentThink("Thinking");
          const bodyEl = ensureMsgBox();
          currentMsgBuf += evt.delta || "";
          fullReply += evt.delta || "";
          bodyEl.innerHTML = renderAiMarkdown(currentMsgBuf);
          wireCopyBtns(bodyEl);
          box.scrollTop = box.scrollHeight;
        } else if (evt.type === "error") {
          streamDone = true;
          try { await reader.cancel(); } catch {}
          throw new Error(evt.error || "Unknown AI error");
        } else if (evt.type === "done") {
          finalizeCurrentThink("Thinking");
          if (!fullReply && evt.reply) {
            fullReply = evt.reply;
            const bodyEl = ensureMsgBox();
            bodyEl.innerHTML = renderAiMarkdown(fullReply);
            wireCopyBtns(bodyEl);
          }
          streamDone = true;
          try { await reader.cancel(); } catch {}
          break;
        }
      }
    }

    if (fullReply) {
      state.aiMessages.push({ role: "assistant", content: fullReply });
      saveSessionState();
    }
    if (usedTools.some((t) => t.startsWith("qdb_"))) {
      loadQdbSessions();
      if (state.qdbSessionId) selectQdbSession(state.qdbSessionId);
    }
    if (usedTools.includes("run_sandbox")) {
      loadJobList();
    }
  } catch (err) {
    if (err.name === "AbortError") {
      finalizeCurrentThink("Thinking (stopped)");
      const bodyEl = ensureMsgBox();
      currentMsgBuf = (currentMsgBuf ? currentMsgBuf + "\n\n" : "") + "*Generation stopped by user.*";
      bodyEl.innerHTML = renderAiMarkdown(currentMsgBuf);
    } else {
      finalizeCurrentThink("Thinking");
      const bodyEl = ensureMsgBox();
      bodyEl.innerHTML = renderAiMarkdown(`**Error:** ${err.message}`);
    }
  } finally {
    aiAbortController = null;
    sendBtn.disabled = false;
    sendBtn.classList.remove("hidden");
    sendBtn.textContent = t("btn.send", "Send");
    stopBtn?.classList.add("hidden");
    box.scrollTop = box.scrollHeight;
  }
}

$("#ai-stop-btn")?.addEventListener("click", () => {
  if (aiAbortController) {
    aiAbortController.abort();
  }
});

$("#ai-chat-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const inp = $("#ai-chat-input");
  const val = inp.value;
  inp.value = "";
  sendAiPrompt(val);
});

$$(".ai-prompt-btn").forEach((btn) =>
  btn.addEventListener("click", () => sendAiPrompt(btn.dataset.prompt, btn.dataset.effects === "1"))
);

/* YARA Rule Manager & Scanner */
async function loadYaraRules() {
  try {
    const data = await api("/api/yara/rules");
    const rules = data.rules || [];
    $("#yara-rule-count").textContent = String(rules.length);
    $("#yara-engine-tag").textContent = data.engine || "ready";

    const list = $("#yara-rule-list");
    if (!rules.length) {
      list.innerHTML = `<div class="empty-line">${escapeHtml(t("msg.yara_empty", "No YARA rules in yara/ folder."))}</div>`;
      return;
    }
    list.innerHTML = rules
      .slice(0, 200)
      .map(
        (r) => `
        <div class="qdb-session-row">
          <div class="qdb-session-meta">
            <span class="file-name" title="${escapeHtml(r.name)}">${escapeHtml(r.name)}</span>
            <span class="qdb-session-sub">${formatBytes(r.size)}</span>
          </div>
          <button class="btn-xs yara-del-btn" data-rule="${escapeHtml(r.name)}" title="Delete rule">x</button>
        </div>`
      )
      .join("");

    $$(".yara-del-btn").forEach((btn) =>
      btn.addEventListener("click", async () => {
        const name = btn.dataset.rule;
        if (!(await uiConfirm(`Delete YARA rule "${name}" from yara/?`, { title: t("modal.delete_yara", "Delete YARA Rule"), confirmText: t("btn.delete", "Delete"), danger: true }))) return;
        try {
          await api(`/api/yara/rules/${encodeURIComponent(name)}`, { method: "DELETE" });
          showToast(`Deleted ${name}`);
          loadYaraRules();
        } catch (err) {
          showToast(`Delete failed: ${err.message}`);
        }
      })
    );
  } catch {
    // ignore
  }
}

$("#yara-refresh-btn").addEventListener("click", loadYaraRules);

$("#yara-upload-input").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  e.target.value = "";
  if (!file) return;
  const fd = new FormData();
  fd.append("file", file);
  showToast(`Importing ${file.name}...`);
  try {
    const res = await api("/api/yara/upload", { method: "POST", body: fd });
    showToast(`Imported ${res.imported} YARA rule(s) into yara/${res.target}`);
    loadYaraRules();
  } catch (err) {
    showToast(`YARA import failed: ${err.message}`);
  }
});

$("#yara-fetch-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = $("#yara-url-input").value.trim();
  if (!url) return;
  const btn = $("#yara-fetch-btn");
  btn.disabled = true;
  btn.textContent = "Fetching...";
  try {
    const res = await api("/api/yara/fetch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    $("#yara-url-input").value = "";
    showToast(`Extracted ${res.imported} YARA rule(s) into yara/${res.target}`);
    loadYaraRules();
  } catch (err) {
    showToast(`Fetch failed: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Fetch & Extract to yara/";
  }
});

$("#yara-scan-btn").addEventListener("click", async () => {
  if (!state.selectedSample) {
    showToast(t("toast.select_binary", "Select a binary from the left sidebar first."));
    return;
  }
  const btn = $("#yara-scan-btn");
  btn.disabled = true;
  btn.textContent = "Scanning...";
  try {
    const res = await api(`/api/yara/scan/${encodeURIComponent(state.selectedSample)}`, { method: "POST" });
    $("#yara-scan-meta").textContent = `${res.filename} · ${res.match_count} matches · ${res.scanned_files} files · ${res.elapsed_ms}ms`;
    $("#yara-engine-tag").textContent = res.engine;

    const matches = res.matches || [];
    $("#yara-matches-body").innerHTML = matches.length
      ? matches
          .map((m) => {
            const detail = [];
            if (m.meta && Object.keys(m.meta).length) detail.push(`meta: ${JSON.stringify(m.meta)}`);
            if (m.strings && m.strings.length) {
              detail.push(m.strings.map((s) => `${s.id}@${s.offset} (${s.preview})`).join(", "));
            }
            return `<tr>
              <td class="asm-mnem">${escapeHtml(m.rule)}</td>
              <td class="muted">${escapeHtml(m.file)}</td>
              <td>${escapeHtml((m.tags || []).join(", ") || "—")}</td>
              <td style="white-space: normal;">${escapeHtml(detail.join(" | ") || "—")}</td>
            </tr>`;
          })
          .join("")
      : `<tr><td colspan="4" class="muted">No YARA matches found across ${res.scanned_files} rule file(s).</td></tr>`;
  } catch (err) {
    showToast(`YARA scan failed: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Scan Selected Binary";
  }
});

/* Reusable Bash-style Tab Autocomplete */
function attachTabComplete(inputEl, getCandidates, { tokenMode = true } = {}) {
  if (!inputEl) return;
  let hintEl = null;
  let matches = [];
  let cycleIdx = -1;

  const hideHints = () => {
    if (hintEl) {
      hintEl.remove();
      hintEl = null;
    }
    matches = [];
    cycleIdx = -1;
  };

  const applyChoice = (choice, prefixBeforeToken) => {
    inputEl.value = tokenMode ? prefixBeforeToken + choice : choice;
    inputEl.focus();
  };

  const showHints = (list, activeIdx, prefixBeforeToken) => {
    if (!hintEl) {
      hintEl = document.createElement("div");
      hintEl.className = "tab-hint-bar";
      const parent = inputEl.parentElement;
      if (parent && getComputedStyle(parent).position === "static") {
        parent.style.position = "relative";
      }
      parent?.appendChild(hintEl);
    }
    hintEl.innerHTML = list
      .slice(0, 12)
      .map(
        (item, i) =>
          `<span class="tab-hint-item ${i === activeIdx ? "active" : ""}" data-idx="${i}">${escapeHtml(item)}</span>`
      )
      .join("");
    hintEl.querySelectorAll(".tab-hint-item").forEach((el) => {
      el.addEventListener("mousedown", (ev) => {
        ev.preventDefault();
        applyChoice(list[Number(el.dataset.idx)], prefixBeforeToken);
        hideHints();
      });
    });
  };

  inputEl.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      hideHints();
      return;
    }
    if (e.key !== "Tab") {
      hideHints();
      return;
    }
    e.preventDefault();

    const val = inputEl.value;
    let prefixBefore = "";
    let token = val;
    if (tokenMode) {
      const lastSpace = val.lastIndexOf(" ");
      if (lastSpace >= 0) {
        prefixBefore = val.slice(0, lastSpace + 1);
        token = val.slice(lastSpace + 1);
      }
    }

    if (matches.length > 1 && hintEl) {
      cycleIdx = (cycleIdx + 1) % Math.min(matches.length, 12);
      applyChoice(matches[cycleIdx], prefixBefore);
      showHints(matches, cycleIdx, prefixBefore);
      return;
    }

    const candidates = Array.from(new Set(getCandidates(val, token, prefixBefore).filter(Boolean)));
    const low = token.toLowerCase();
    matches = candidates.filter((c) => c.toLowerCase().startsWith(low));
    if (!matches.length && low) {
      matches = candidates.filter((c) => c.toLowerCase().includes(low));
    }
    if (!matches.length) {
      hideHints();
      return;
    }

    if (matches.length === 1) {
      applyChoice(matches[0], prefixBefore);
      hideHints();
      return;
    }

    // Complete longest common prefix first, then show clickable/cyclable hints
    let lcp = matches[0];
    for (const m of matches.slice(1)) {
      let i = 0;
      while (i < lcp.length && i < m.length && lcp[i].toLowerCase() === m[i].toLowerCase()) i++;
      lcp = lcp.slice(0, i);
    }
    if (lcp.length > token.length) {
      applyChoice(lcp, prefixBefore);
    }
    cycleIdx = 0;
    showHints(matches, cycleIdx, prefixBefore);
  });

  inputEl.addEventListener("blur", () => setTimeout(hideHints, 120));
}

function initTabCompletions() {
  const QDB_CMDS = [
    "help", "context", "disassemble", "dis", "d", "examine", "x/16wx ", "x/8gx ", "x/s ",
    "breakpoint", "b ", "continue", "c", "step_in", "s", "step_over", "n",
    "run", "r", "start", "show", "show_args", "set ", "jump ", "j ",
    "mark ", "backward", "m", "p ", "script ", "shell ", "quit", "q",
  ];

  attachTabComplete($("#qdb-cmd-input"), (fullVal, _token, prefixBefore) => {
    if (!prefixBefore) return QDB_CMDS;
    const addrs = [];
    if (state.inspection?.entry_point) addrs.push(state.inspection.entry_point);
    for (const fn of state.cfgData?.functions || []) addrs.push(fn.address);
    for (const blk of state.cfgData?.blocks || []) addrs.push(blk.address);
    return addrs.length ? addrs : QDB_CMDS;
  });

  attachTabComplete($("#ai-chat-input"), () => {
    const items = [];
    if (state.selectedSample) items.push(state.selectedSample);
    if (state.qdbSessionId) items.push(state.qdbSessionId);
    for (const el of $$("#ai-tools-panel .mcp-tool-row strong")) items.push(el.textContent);
    for (const fn of state.cfgData?.functions || []) {
      items.push(fn.name, fn.address);
    }
    return items;
  });

  attachTabComplete(
    $("#graph-fn-search"),
    () => (state.cfgData?.functions || []).flatMap((f) => [f.name, f.address]),
    { tokenMode: false }
  );

  attachTabComplete(
    $("#dec-fn-search"),
    () => (state.decData?.functions || []).flatMap((f) => [f.name, f.address]),
    { tokenMode: false }
  );

  attachTabComplete(
    $("#strings-filter"),
    () => (state.inspection?.strings || []).slice(0, 150),
    { tokenMode: false }
  );
}

/* Code Reference Popover (1.5s hover OR double-click, simple C examples, i18n-translated) */
(function initCodeHoverTooltips() {
  // [category, simple beginner-friendly C code example] — descriptions come from t("ref.<key>")
  const DB = {
    // x86 / x86_64 instructions
    mov: ["x86 / Data", "int x = 10;\nint y = x;"],
    movzx: ["x86 / Data", "unsigned char c = 65;\nint n = c; /* 65 */"],
    movsx: ["x86 / Data", "signed char c = -5;\nint n = c; /* -5 */"],
    movsxd: ["x86_64 / Data", "int small = -10;\nlong big = small;"],
    lea: ["x86 / Address", "int x = 42;\nint *ptr = &x;"],
    push: ["x86 / Stack", "void demo() {\n    int temp = 5;\n}"],
    pop: ["x86 / Stack", "int last = get_saved_value();"],
    call: ["x86 / Control", 'void hello() { printf("hi"); }\nint main() {\n    hello();\n}'],
    ret: ["x86 / Control", "int add(int a, int b) {\n    return a + b;\n}"],
    jmp: ["x86 / Branch", 'goto done;\ndone:\n    printf("end");'],
    je: ["x86 / Branch", 'if (a == b) {\n    printf("equal");\n}'],
    jz: ["x86 / Branch", 'if (x == 0) {\n    printf("zero");\n}'],
    jne: ["x86 / Branch", 'if (a != b) {\n    printf("different");\n}'],
    jnz: ["x86 / Branch", 'if (x != 0) {\n    printf("not zero");\n}'],
    jl: ["x86 / Branch", "if (i < 10) {\n    i++;\n}"],
    jle: ["x86 / Branch", "if (i <= 10) {\n    i++;\n}"],
    jg: ["x86 / Branch", 'if (score > 0) {\n    printf("ok");\n}'],
    jge: ["x86 / Branch", 'if (age >= 18) {\n    printf("allow");\n}'],
    jb: ["x86 / Branch", "unsigned int a = 3, b = 9;\nif (a < b) { /* ok */ }"],
    ja: ["x86 / Branch", "unsigned int a = 9, b = 3;\nif (a > b) { /* ok */ }"],
    cmp: ["x86 / Compare", 'if (x == 5) { /* next branch */\n    printf("match");\n}'],
    test: ["x86 / Compare", 'if (flag == 0) { /* next branch */\n    return 0;\n}'],
    xor: ["x86 / Bitwise", "int x = 0;\nchar enc = 'A' ^ 0x5A;"],
    add: ["x86 / Arith", "int sum = a + b;\ncount = count + 1;"],
    sub: ["x86 / Arith", "int diff = a - b;\ncount = count - 1;"],
    imul: ["x86 / Arith", "int total = price * count;"],
    and: ["x86 / Bitwise", "int low = value & 0xFF;"],
    or: ["x86 / Bitwise", "int flags = flags | 1;"],
    shl: ["x86 / Shift", "int x = 3 << 2; /* 12 */"],
    shr: ["x86 / Shift", "unsigned int x = 8 >> 1; /* 4 */"],
    sar: ["x86 / Shift", "int x = -8 >> 1; /* -4 */"],
    nop: ["CPU / No-Op", "/* no operation (empty statement) */\n;"],
    leave: ["x86 / Stack", "int work() {\n    int x = 1;\n    return x; /* release local frame */\n}"],
    syscall: ["x86_64 / OS", 'int main() {\n    printf("hello\\n");\n}'],
    int: ["x86 / Interrupt", 'int main() {\n    printf("hello\\n");\n}'],

    // Registers
    rax: ["x86_64 / Reg", "int main() {\n    return 0;\n}"],
    eax: ["x86 / Reg", "int get_code() {\n    return 200;\n}"],
    rcx: ["x86_64 / Reg", 'void show(char *msg) { /* arg1 */\n    printf("%s", msg);\n}'],
    rdx: ["x86_64 / Reg", "int add(int a, int b) { /* arg2 */\n    return a + b;\n}"],
    rdi: ["x86_64 / Reg", 'void greet(char *name) { /* arg1 */\n    printf("hi %s", name);\n}'],
    rsi: ["x86_64 / Reg", 'strcpy(dst, src); /* src */'],
    rsp: ["x86_64 / Stack", "void fn() {\n    int local[8];\n}"],
    esp: ["x86 / Stack", "void fn(int a) {\n    int b = a;\n}"],
    rbp: ["x86_64 / Frame", "void fn() {\n    int x = 1;\n    int y = 2;\n}"],
    ebp: ["x86 / Frame", "int fn(int a) {\n    int x = a + 1;\n    return x;\n}"],
    rip: ["x86_64 / PC", 'char *msg = "hello";\nprintf("%s", msg);'],

    // ARM / ARM64 / MIPS / RISC-V
    b: ["ARM / Branch", "goto target;"],
    ldr: ["ARM / Memory", "int x = arr[0];"],
    str: ["ARM / Memory", "arr[0] = x;"],
    ldm: ["ARM / Stack", "/* pop multiple registers from memory */"],
    stm: ["ARM / Stack", "/* push multiple registers to memory */"],
    orr: ["ARM / Bitwise", "int flags = a | b;"],
    eor: ["ARM / Bitwise", "int x = a ^ b;"],
    bic: ["ARM / Bitwise", "int x = a & ~b;"],
    mvn: ["ARM / Bitwise", "int x = ~a;"],
    rsb: ["ARM / Arith", "int x = b - a; /* Reverse Subtract */"],
    rsc: ["ARM / Arith", "int x = b - a - !carry; /* Reverse Subtract w/ Carry */"],
    adc: ["ARM / Arith", "int x = a + b + carry;"],
    sbc: ["ARM / Arith", "int x = a - b - !carry;"],
    cmn: ["ARM / Compare", "if ((a + b) == 0) { /* next branch */ }"],
    mul: ["ARM / Arith", "int p = a * b;"],
    mla: ["ARM / Arith", "int p = a * b + acc;"],
    umull: ["ARM / Arith", "uint64_t p = (uint64_t)a * b;"],
    smull: ["ARM / Arith", "int64_t p = (int64_t)a * b;"],
    clz: ["ARM / Bitwise", "int n = __builtin_clz(x);"],
    rev: ["ARM / Bitwise", "uint32_t x = __builtin_bswap32(v);"],
    lsl: ["ARM / Shift", "uint32_t x = a << n;"],
    lsr: ["ARM / Shift", "uint32_t x = a >> n;"],
    asr: ["ARM / Shift", "int32_t x = a >> n;"],
    ror: ["ARM / Shift", "uint32_t x = (a >> n) | (a << (32 - n));"],
    uxtb: ["ARM / Cast", "uint32_t x = (uint8_t)v;"],
    uxth: ["ARM / Cast", "uint32_t x = (uint16_t)v;"],
    sxtb: ["ARM / Cast", "int32_t x = (int8_t)v;"],
    sxth: ["ARM / Cast", "int32_t x = (int16_t)v;"],
    bfi: ["ARM / Bitfield", "/* insert bitfield into dst */"],
    ubfx: ["ARM / Bitfield", "uint32_t x = (v >> lsb) & ((1u << w) - 1);"],
    sbfx: ["ARM / Bitfield", "int32_t x = sign_extend((v >> lsb) & mask);"],
    tst: ["ARM / Bitwise", "if ((a & b) != 0) { /* next branch */ }"],
    teq: ["ARM / Bitwise", "if ((a ^ b) == 0) { /* next branch */ }"],
    svc: ["ARM / Syscall", "syscall(nr, arg0, arg1);"],
    swi: ["ARM / Syscall", "syscall(nr); /* Software Interrupt (legacy SVC) */"],
    swp: ["ARM / Atomic", "int old = *ptr; *ptr = val;"],
    mrc: ["ARM / Coproc", "uint32_t v = read_coprocessor(cp, crn, crm);"],
    mcr: ["ARM / Coproc", "write_coprocessor(cp, crn, crm, val);"],
    cdp: ["ARM / Coproc", "coprocessor_op(cp, opc);"],
    ldc: ["ARM / Coproc", "load_coprocessor(cp, ptr);"],
    stc: ["ARM / Coproc", "store_coprocessor(cp, ptr);"],
    mrs: ["ARM / System", "uint32_t flags = read_cpsr();"],
    msr: ["ARM / System", "write_cpsr(flags);"],
    pld: ["ARM / Cache", "__builtin_prefetch(ptr);"],
    dmb: ["ARM / Barrier", "__sync_synchronize(); /* Data Memory Barrier */"],
    dsb: ["ARM / Barrier", "__sync_synchronize(); /* Data Sync Barrier */"],
    isb: ["ARM / Barrier", "/* Instruction Synchronization Barrier */"],
    bkpt: ["ARM / Debug", "__builtin_trap(); /* Software Breakpoint */"],
    wfi: ["ARM / System", "/* Wait For Interrupt (low-power sleep) */"],
    wfe: ["ARM / System", "/* Wait For Event */"],
    sev: ["ARM / System", "/* Send Event to all cores */"],
    movw: ["ARM / Data", "uint32_t x = 0x1234;"],
    movt: ["ARM / Data", "x |= (0x5678 << 16);"],
    stp: ["ARM64 / Stack", "void fn() { /* function prologue */\n    int x = 1;\n}"],
    ldp: ["ARM64 / Stack", "int fn() {\n    return 0; /* epilogue */\n}"],
    bl: ["ARM / Control", 'int main() {\n    printf("hello");\n}'],
    blx: ["ARM / Control", 'fn_ptr(); /* branch with link & exchange ARM/Thumb */'],
    bx: ["ARM / Control", "int fn() {\n    return 0;\n}"],
    cbz: ["ARM64 / Branch", 'if (x == 0) {\n    printf("zero");\n}'],
    cbnz: ["ARM64 / Branch", 'if (x != 0) {\n    printf("ok");\n}'],
    adrp: ["ARM64 / Address", 'char *msg = "hello";'],
    jal: ["MIPS / RISC-V", "int main() {\n    hello();\n}"],
    jr: ["MIPS / Control", "int fn() {\n    return 0;\n}"],
    lui: ["MIPS / RISC-V", "int big = 0x400000;"],
    lw: ["MIPS / RISC-V", "int x = arr[0];"],
    sw: ["MIPS / RISC-V", "arr[0] = x;"],
    beq: ["MIPS / RISC-V", 'if (a == b) {\n    printf("equal");\n}'],
    bne: ["MIPS / RISC-V", 'if (a != b) {\n    printf("diff");\n}'],

    // Dalvik / Smali (simple C equivalents)
    "const-string": ["Dalvik / Smali", 'char *msg = "hello";'],
    "const/4": ["Dalvik / Smali", "int x = 1;"],
    "const/16": ["Dalvik / Smali", "int port = 8080;"],
    "new-instance": ["Dalvik / Smali", "struct User u = {0};"],
    "invoke-virtual": ["Dalvik / Smali", 'printf("hello");'],
    "invoke-direct": ["Dalvik / Smali", "init_object(&obj);"],
    "invoke-static": ["Dalvik / Smali", "int n = atoi(text);"],
    "move-result": ["Dalvik / Smali", "int res = check();"],
    "move-result-object": ["Dalvik / Smali", "char *s = get_name();"],
    "sput-boolean": ["Dalvik / Smali", "int debug = 1;"],
    "sput-object": ["Dalvik / Smali", "global_cfg = cfg;"],
    "sget-object": ["Dalvik / Smali", "cfg = global_cfg;"],
    "iget-object": ["Dalvik / Smali", "char *name = user.name;"],
    "iput-object": ["Dalvik / Smali", 'user.name = "alice";'],
    "if-eqz": ["Dalvik / Smali", 'if (x == 0) {\n    printf("empty");\n}'],
    "if-nez": ["Dalvik / Smali", 'if (x != 0) {\n    printf("ok");\n}'],
    "return-void": ["Dalvik / Smali", 'void say_hi() {\n    printf("hi");\n    return;\n}'],
    "return-object": ["Dalvik / Smali", 'char *get_hi() {\n    return "hi";\n}'],
    ".method": ["Dalvik / Smali", 'void main() {\n    /* method body */\n    printf("hello");\n}'],
    "cmpl-float": ["Dalvik / Float", "float a = 1.5f, b = 2.0f;\nint cmp = (a < b) ? -1 : (a > b);"],
    "cmpg-float": ["Dalvik / Float", "float a = 2.5f, b = 2.0f;\nint cmp = (a > b) ? 1 : (a < b ? -1 : 0);"],
    "invoke-interface": ["Dalvik / Call", 'list_add(items, "hello");'],
    "check-cast": ["Dalvik / Type", "User *u = (User *)obj;"],
    "aget": ["Dalvik / Array", "int x = arr[i];"],
    "aget-object": ["Dalvik / Array", "char *s = names[i];"],
    "aput": ["Dalvik / Array", "arr[i] = 42;"],
    "aput-object": ["Dalvik / Array", 'names[i] = "alice";'],
    "array-length": ["Dalvik / Array", "int len = sizeof(arr) / sizeof(arr[0]);"],
    "add-int/lit8": ["Dalvik / Arith", "int y = x + 1;"],
    "add-int": ["Dalvik / Arith", "int sum = a + b;"],
    "sub-int/lit8": ["Dalvik / Arith", "int y = x - 1;"],
    "instance-of": ["Dalvik / Type", "int is_user = (obj->type == TYPE_USER);"],
    "new-array": ["Dalvik / Array", "int arr[10];"],

    // Pseudo-C keywords & calling conventions
    __fastcall: ["ABI / x64", "int add(int a, int b) {\n    return a + b;\n}"],
    __cdecl: ["ABI / x86", "int add(int a, int b) {\n    return a + b;\n}"],
    __sysv_abi: ["ABI / Linux", 'int main(int argc, char **argv) {\n    printf("hello");\n}'],
    __aapcs64: ["ABI / ARM64", "int add(int a, int b) {\n    return a + b;\n}"],
    __mips_o32: ["ABI / MIPS", "int add(int a, int b) {\n    return a + b;\n}"],
    goto: ["C / Control", 'if (err) goto end;\nend:\n    return 0;'],
    return: ["C / Control", "int main() {\n    return 0;\n}"],
    int32_t: ["C / Type", "int count = -1;"],
    int64_t: ["C / Type", "long size = 4096;"],
    uint32_t: ["C / Type", "unsigned int port = 80;"],
    uint64_t: ["C / Type", "unsigned long addr = 0x401000;"],
    uintptr_t: ["C / Type", "void *ptr = &x;"],
  };

  const card = $("#code-hover-card");
  let timer = null;
  let activeEl = null;
  let pinned = false;

  function localizeCExample(ex) {
    return String(ex || "")
      .replaceAll("/* next branch */", `/* ${t("ref.cmt_next_branch", "next branch decides")} */`)
      .replaceAll("/* no operation (empty statement) */", `/* ${t("ref.cmt_noop", "no operation (empty statement)")} */`)
      .replaceAll("/* release local frame */", `/* ${t("ref.cmt_release_frame", "release local stack frame")} */`)
      .replaceAll("/* function prologue */", `/* ${t("ref.cmt_prologue", "function prologue")} */`)
      .replaceAll("/* epilogue */", `/* ${t("ref.cmt_epilogue", "function epilogue")} */`)
      .replaceAll("/* method body */", `/* ${t("ref.cmt_method_body", "method body")} */`)
      .replaceAll("/* arg1 */", `/* ${t("ref.cmt_arg1", "arg1")} */`)
      .replaceAll("/* arg2 */", `/* ${t("ref.cmt_arg2", "arg2")} */`)
      .replaceAll("/* dst */", `/* ${t("ref.cmt_dst", "dst")} */`)
      .replaceAll("/* src */", `/* ${t("ref.cmt_src", "src")} */`);
  }

  function lookupToken(rawText) {
    const tok = (rawText || "").trim();
    if (!tok) return null;
    const low = tok.toLowerCase();
    if (Object.hasOwn(DB, low)) {
      return {
        tok,
        cat: DB[low][0],
        desc: t(`ref.${low}`, DB[low][0]),
        ex: localizeCExample(DB[low][1]),
      };
    }
    // ARM / ARM64 conditional, set-flags (S), and width-suffixed mnemonics (e.g. andeq, movne, ldreq, adds, b.eq, ldrb)
    const ARM_COND = {
      eq: ["Z == 1 (equal)", "if (a == b)"],
      ne: ["Z == 0 (not equal)", "if (a != b)"],
      cs: ["C == 1 (unsigned >=)", "if ((unsigned)a >= (unsigned)b)"],
      hs: ["C == 1 (unsigned >=)", "if ((unsigned)a >= (unsigned)b)"],
      cc: ["C == 0 (unsigned <)", "if ((unsigned)a < (unsigned)b)"],
      lo: ["C == 0 (unsigned <)", "if ((unsigned)a < (unsigned)b)"],
      mi: ["N == 1 (negative)", "if (a < 0)"],
      pl: ["N == 0 (positive/zero)", "if (a >= 0)"],
      vs: ["V == 1 (overflow)", "if (overflow)"],
      vc: ["V == 0 (no overflow)", "if (!overflow)"],
      hi: ["C == 1 && Z == 0 (unsigned >)", "if ((unsigned)a > (unsigned)b)"],
      ls: ["C == 0 || Z == 1 (unsigned <=)", "if ((unsigned)a <= (unsigned)b)"],
      ge: ["N == V (signed >=)", "if (a >= b)"],
      lt: ["N != V (signed <)", "if (a < b)"],
      gt: ["Z == 0 && N == V (signed >)", "if (a > b)"],
      le: ["Z == 1 || N != V (signed <=)", "if (a <= b)"],
      al: ["always", ""],
    };
    const armClean = low.replace(/\.(w|n)$/, "");
    const dotBranch = armClean.match(/^b\.([a-z]{2})$/);
    if (dotBranch && ARM_COND[dotBranch[1]]) {
      const [cDesc, cExpr] = ARM_COND[dotBranch[1]];
      return {
        tok,
        cat: "ARM64 / Cond Branch",
        desc: `Conditional branch when ${cDesc}.`,
        ex: `${cExpr || "if (cond)"} {\n    goto target;\n}`,
      };
    }
    const suffixRe = /^(s?)(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?(s?)(sb|sh|bt|ht|t|b|h|d|ia|ib|da|db|fd|fa|ed|ea)?$/;
    for (let cut = Math.min(armClean.length - 1, 6); cut >= 1; cut--) {
      const base = armClean.slice(0, cut);
      if (!DB[base]) continue;
      const sm = armClean.slice(cut).match(suffixRe);
      if (!sm) continue;
      const [, s1, cond, s2, width] = sm;
      if (!(s1 || cond || s2 || width)) continue;
      const setsFlags = Boolean(s1 || s2);
      const parts = [t(`ref.${base}`, DB[base][0])];
      if (cond && ARM_COND[cond]) parts.push(`Condition ${cond.toUpperCase()}: executes only if ${ARM_COND[cond][0]}.`);
      if (setsFlags) parts.push("Updates CPSR status flags (N, Z, C, V).");
      if (width) parts.push(`Access/mode suffix: .${width.toUpperCase()}.`);
      if (armClean === "andeq") parts.push("Note: 0x00000000 in 32-bit ARM disassembles to `andeq r0, r0, r0` (often zero-padding / null bytes).");
      const baseEx = localizeCExample(DB[base][1]);
      const ex = (cond && ARM_COND[cond] && ARM_COND[cond][1])
        ? `${ARM_COND[cond][1]} {\n    ${baseEx.replaceAll("\n", "\n    ")}\n}`
        : baseEx;
      return {
        tok,
        cat: `ARM / ${cond ? cond.toUpperCase() : (setsFlags ? "Flags" : "Variant")}`,
        desc: parts.join(" "),
        ex,
      };
    }

    // Multi-architecture x86/x64, SIMD, RISC-V, MIPS, PowerPC & Register decoder (static/js/mnemonics.js)
    if (typeof window.SandAnalyzeDecodeMultiArchToken === "function") {
      const extHit = window.SandAnalyzeDecodeMultiArchToken(tok, low, lookupToken);
      if (extHit) return extHit;
    }
    if (/^var_[0-9a-f]+$/i.test(tok)) {
      return {
        tok,
        cat: t("ref.cat_var_local", "Stack Local"),
        desc: t("ref.var_local", "Local variable stored in the function stack frame."),
        ex: `int64_t ${tok} = 0;\n${tok} = 1;`,
      };
    }
    if (/^arg_[0-9a-f]+$/i.test(tok)) {
      return {
        tok,
        cat: t("ref.cat_arg_stack", "Stack Arg"),
        desc: t("ref.arg_stack", "Function parameter passed via the stack by the caller."),
        ex: `int32_t fn(int32_t ${tok}) {\n    return ${tok} + 1;\n}`,
      };
    }
    if (/^stack_[0-9a-f]+$/i.test(tok)) {
      return {
        tok,
        cat: t("ref.cat_stack_slot", "Stack Slot"),
        desc: t("ref.stack_slot", "Temporary stack slot relative to the stack pointer."),
        ex: `uintptr_t ${tok} = saved_reg;`,
      };
    }
    if (/^(?:loc_|L_|:cond_|:goto_)[0-9a-f]+:?$/i.test(tok)) {
      const clean = tok.replace(/:$/, "");
      return {
        tok,
        cat: t("ref.cat_branch_label", "Branch Label"),
        desc: t("ref.branch_label", "Target label for a conditional or unconditional jump."),
        ex: `if (x == 0) goto ${clean};\n${clean}:\n    printf("here");`,
      };
    }
    if (/^sub_[0-9a-f]+$|^entry_point$/i.test(tok)) {
      return {
        tok,
        cat: "Function",
        desc: t("ref.call", "Saves the return address on the stack and jumps into a function."),
        ex: `int ${tok}() {\n    return 0;\n}\nint main() { ${tok}(); }`,
      };
    }
    if (/^#?-?0x[0-9a-f]+L?$/i.test(tok)) {
      const n = parseInt(tok.replace(/^#/, "").replace(/L$/i, ""), 16);
      if (Number.isFinite(n)) {
        const ch = n >= 32 && n <= 126 ? ` '${String.fromCharCode(n)}'` : "";
        return {
          tok,
          cat: t("ref.cat_hex_imm", "Hex Immediate"),
          desc: t("ref.hex_imm", "Hexadecimal constant value."),
          ex: `int val = ${tok.replace(/^#/, "")}; /* ${t("ref.cmt_decimal", "decimal")}: ${n}${ch} */`,
        };
      }
    }
    if (/^v\d+$|^p\d+$/i.test(tok)) {
      return {
        tok,
        cat: t("ref.cat_dalvik_reg", "Dalvik Reg"),
        desc: t("ref.dalvik_reg", "Dalvik virtual machine register."),
        ex: `int ${tok} = 1;\nreturn ${tok};`,
      };
    }
    if (/^L[A-Za-z0-9_/$]+;/.test(tok)) {
      const cName = tok.split("->")[0].replace(/^L|;$/g, "").split("/").pop() || "Object";
      return {
        tok,
        cat: t("ref.cat_dalvik_desc", "Dalvik Descriptor"),
        desc: t("ref.dalvik_desc", "Smali class/method/field descriptor."),
        ex: `struct ${cName} *obj;\n/* ${tok} */`,
      };
    }
    return null;
  }

  function hideCard() {
    clearTimeout(timer);
    timer = null;
    activeEl = null;
    pinned = false;
    card.classList.add("hidden");
  }

  function showCard(el, info) {
    card.innerHTML = `
      <div class="code-hover-head">
        <span class="code-hover-tok">${escapeHtml(info.tok)}</span>
        <span class="code-hover-cat">${escapeHtml(info.cat)}</span>
      </div>
      <div class="code-hover-desc">${escapeHtml(info.desc)}</div>
      <div class="code-hover-ex-label">${escapeHtml(t("ref.c_example", "C Equivalent"))}</div>
      <pre class="code-hover-ex">${escapeHtml(info.ex)}</pre>`;
    card.classList.remove("hidden");
    const r = el.getBoundingClientRect();
    const cw = card.offsetWidth || 340;
    const ch = card.offsetHeight || 140;
    let left = Math.min(window.innerWidth - cw - 12, Math.max(12, r.left));
    let top = r.bottom + 8;
    if (top + ch > window.innerHeight - 12) {
      top = Math.max(12, r.top - ch - 8);
    }
    card.style.left = `${left}px`;
    card.style.top = `${top}px`;
  }

  const TOKEN_SEL = "[class*='asm-mnem-'], .asm-reg, .asm-reg-sp, .asm-reg-simd, .asm-imm, .c-kw, .c-cc, .c-type, .c-lbl, .c-var, .c-num, .c-fn";

  document.addEventListener("mouseover", (e) => {
    const el = e.target.closest?.(TOKEN_SEL);
    if (!el || el === activeEl || pinned) return;
    hideCard();
    const info = lookupToken(el.textContent);
    if (!info) return;
    activeEl = el;
    timer = setTimeout(() => {
      if (activeEl === el && !pinned) showCard(el, info);
    }, 1500);
  });

  document.addEventListener("mouseout", (e) => {
    if (pinned) return;
    if (activeEl && !activeEl.contains(e.relatedTarget) && !card.contains(e.relatedTarget)) {
      hideCard();
    }
  });

  document.addEventListener("dblclick", (e) => {
    const el = e.target.closest?.(TOKEN_SEL);
    if (!el) return;
    const info = lookupToken(el.textContent);
    if (!info) return;
    clearTimeout(timer);
    timer = null;
    activeEl = el;
    pinned = true;
    showCard(el, info);
  });

  document.addEventListener("mousedown", (e) => {
    if (e.target.closest?.("#code-hover-card")) return;
    hideCard();
  });
  document.addEventListener("scroll", hideCard, true);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") hideCard(); });
})();

function initPaneSplitters() {
  const specs = [
    { splitSel: ".workbench", leftSel: ".rail", defW: 248, minW: 190, maxW: 640, storageKey: "sandanalyze_rail_width" },
    { splitSel: ".graph-split", leftSel: ".graph-funcs-pane", defW: 240, minW: 150 },
    { splitSel: ".apk-java-split", leftSel: ".apk-java-files", defW: 240, minW: 150 },
    { splitSel: ".die-split", leftSel: ".die-tree", defW: 176, minW: 130 },
    { splitSel: ".sandbox-split", leftSel: ".config-pane", defW: 280, minW: 180 },
  ];
  for (const spec of specs) {
    $$(spec.splitSel).forEach((splitEl) => {
      const leftEl = splitEl.querySelector(`:scope > ${spec.leftSel}`);
      if (!leftEl || leftEl.querySelector(":scope > .pane-splitter")) return;
      if (getComputedStyle(leftEl).position === "static") leftEl.style.position = "relative";

      if (spec.storageKey) {
        try {
          const saved = parseInt(localStorage.getItem(spec.storageKey) || "", 10);
          if (Number.isFinite(saved) && saved >= spec.minW && saved <= (spec.maxW || 720)) {
            splitEl.style.gridTemplateColumns = `${saved}px minmax(0, 1fr)`;
          }
        } catch {}
      }

      const handle = document.createElement("div");
      handle.className = "pane-splitter";
      handle.title = "Drag to resize panel (double-click to reset)";
      leftEl.appendChild(handle);

      handle.addEventListener("dblclick", () => {
        splitEl.style.gridTemplateColumns = `${spec.defW}px minmax(0, 1fr)`;
        if (spec.storageKey) {
          try { localStorage.removeItem(spec.storageKey); } catch {}
        }
        if (spec.splitSel === ".workbench" && state.cfgData) requestAnimationFrame(fitCfgToViewport);
      });

      handle.addEventListener("mousedown", (e) => {
        e.preventDefault();
        const startX = e.clientX;
        const startW = leftEl.getBoundingClientRect().width;
        const maxCap = spec.maxW || 720;
        const maxW = Math.max(spec.minW + 80, Math.min(maxCap, splitEl.getBoundingClientRect().width - 200));
        let lastW = Math.round(startW);
        handle.classList.add("dragging");
        document.body.style.cursor = "col-resize";
        document.body.style.userSelect = "none";

        const onMove = (ev) => {
          lastW = Math.max(spec.minW, Math.min(maxW, Math.round(startW + (ev.clientX - startX))));
          splitEl.style.gridTemplateColumns = `${lastW}px minmax(0, 1fr)`;
        };
        const onUp = () => {
          handle.classList.remove("dragging");
          document.body.style.cursor = "";
          document.body.style.userSelect = "";
          window.removeEventListener("mousemove", onMove);
          window.removeEventListener("mouseup", onUp);
          if (spec.storageKey) {
            try { localStorage.setItem(spec.storageKey, String(lastW)); } catch {}
          }
          if (spec.splitSel === ".workbench" && state.cfgData) requestAnimationFrame(fitCfgToViewport);
        };
        window.addEventListener("mousemove", onMove);
        window.addEventListener("mouseup", onUp);
      });
    });
  }
}

initPaneSplitters();

/* Init */
$("#lang-select")?.addEventListener("change", (e) => {
  loadLanguage(e.target.value, true);
});

$("#level-select")?.addEventListener("change", (e) => {
  setUserLevel(e.target.value, true, e.target.value === "beginner");
});

$$(".beginner-tip-close[data-dismiss-tip]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const winId = btn.dataset.dismissTip;
    if (winId) {
      state.dismissedTips.add(winId);
      applyLevelVisibility();
    }
  });
});

$("#inspector-subtip-close")?.addEventListener("click", () => {
  const key = $("#inspector-subtip")?.dataset.subtipKey;
  if (key) {
    state.dismissedSubtips.add(key);
    updateInspectorSubtip(state.activeInspectorSubtab);
  }
});

const SESSION_KEY = "sandanalyze_session_v1";

function saveSessionState() {
  try {
    const snap = {
      selectedSample: state.selectedSample || null,
      activeInspectorSubtab: state.activeInspectorSubtab || "summary",
      decAddr: state.decData?.is_all ? null : (state.decData?.active_function?.address || null),
      decIsAll: !!state.decData?.is_all,
      decSearch: $("#dec-code-search")?.value || "",
      cfgAddr: state.cfgData?.active_function?.address || null,
      apkJavaFile: state.apkJavaData?.active_file || null,
      selectedJobId: state.selectedJobId || null,
      qdbSessionId: state.qdbSessionId || null,
      aiMessages: (state.aiMessages || []).slice(-40),
      savedAt: Date.now(),
    };
    localStorage.setItem(SESSION_KEY, JSON.stringify(snap));
  } catch {
    // ignore quota errors
  }
}

async function restoreSessionState() {
  let snap = null;
  try {
    const raw = localStorage.getItem(SESSION_KEY);
    if (raw) snap = JSON.parse(raw);
  } catch {
    return;
  }
  if (!snap || typeof snap !== "object") return;

  const hasSample = !!(snap.selectedSample && state.samples.some((s) => s.name === snap.selectedSample));
  const hasAi = Array.isArray(snap.aiMessages) && snap.aiMessages.length > 0;
  if (!hasSample && !hasAi && !snap.selectedJobId && !snap.qdbSessionId) return;

  const summaryParts = [];
  if (hasSample) summaryParts.push(snap.selectedSample);
  if (hasAi) summaryParts.push(`${snap.aiMessages.length} AI msg`);
  if (snap.savedAt) {
    summaryParts.push(new Date(snap.savedAt).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }));
  }

  const ok = await uiConfirm(
    `Previous session found (${summaryParts.join(" · ")}). Would you like to restore your binary, open tabs, and AI chat history?`,
    { title: "Restore Previous Session?", confirmText: "Restore Session", danger: false }
  );
  if (!ok) {
    try { localStorage.removeItem(SESSION_KEY); } catch {}
    return;
  }

  // 1. Restore minimized dock state from saved layout
  try {
    const lay = JSON.parse(localStorage.getItem(LAYOUT_KEY) || "{}");
    for (const [wid, info] of Object.entries(lay)) {
      if (info && info.open && info.minimized) {
        $(`#win-${wid}`)?.classList.add("minimized");
      }
    }
    renderMinimizedDock();
  } catch {}

  // 2. Restore AI Assistant chat history
  if (hasAi) {
    state.aiMessages = snap.aiMessages.slice(-40);
    for (const m of state.aiMessages) {
      if (m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string") {
        appendAiMessage(m.role, m.content);
      }
    }
  }

  // 3. Restore active Sandbox job & QDB session if still available on server
  if (snap.selectedJobId && typeof selectJob === "function") {
    selectJob(snap.selectedJobId).catch(() => {});
  }
  if (snap.qdbSessionId && typeof selectQdbSession === "function") {
    selectQdbSession(snap.qdbSessionId).catch(() => {});
  }

  // 4. Restore selected binary, Inspector subtab, Pseudo-Code function, CFG function, and APK Java file
  if (hasSample) {
    await selectSample(snap.selectedSample);
    if (snap.activeInspectorSubtab) {
      const tabBtn = $(`#inspector-tree [data-subtab="${CSS.escape(snap.activeInspectorSubtab)}"]`);
      if (tabBtn && !tabBtn.closest(".hidden")) {
        tabBtn.click();
      }
      if (snap.activeInspectorSubtab === "apk_java" && snap.apkJavaFile) {
        loadApkJavaProject(snap.selectedSample, snap.apkJavaFile).catch(() => {});
      }
    }
    if ($("#win-decompiler")?.classList.contains("open") && (snap.decAddr || snap.decIsAll)) {
      await loadDecompiler(snap.selectedSample, snap.decAddr, !!snap.decIsAll);
      if (snap.decSearch && $("#dec-code-search")) {
        $("#dec-code-search").value = snap.decSearch;
        applyDecCodeSearch(false);
      }
    }
    if ($("#win-graph")?.classList.contains("open") && snap.cfgAddr) {
      loadCfg(snap.selectedSample, snap.cfgAddr).catch(() => {});
    }
    showToast(`Session restored: ${snap.selectedSample}`);
  }
}

window.addEventListener("beforeunload", () => {
  saveWindowLayout();
  if (!sessionSaveSuppressed) saveSessionState();
});

(async function init() {
  const cookieLang = getCookie(LANG_COOKIE);
  const legacyLang = (() => { try { return localStorage.getItem(LANG_KEY); } catch (_) { return null; } })();
  const initialLang = SUPPORTED_LANGS.includes(cookieLang)
    ? cookieLang
    : (SUPPORTED_LANGS.includes(legacyLang) ? legacyLang : "en");

  const cookieLevel = getCookie(LEVEL_COOKIE);
  const initialLevel = SUPPORTED_LEVELS.includes(cookieLevel) ? cookieLevel : "expert";

  await loadLanguage(initialLang, !cookieLang && initialLang !== "en");
  setUserLevel(initialLevel, false);
  initWindowManager();
  initTabCompletions();

  // Sign-in gate: nothing loads until the server confirms a valid session cookie.
  let me = null;
  try {
    const res = await fetch("/api/auth/me", { cache: "no-store" });
    if (res.ok) me = await res.json();
  } catch (_) {}
  if (!me || !me.authenticated) {
    showLoginGate();
    return;
  }
  const userBtn = $("#auth-user-btn");
  if (userBtn) {
    const nameEl = document.createElement("span");
    nameEl.className = "mono";
    nameEl.textContent = me.username;
    userBtn.textContent = "";
    userBtn.title = t("login.signout", "Sign out");
    userBtn.append(nameEl, document.createTextNode(` · ${userBtn.title}`));
    userBtn.classList.remove("hidden");
  }

  try {
    await Promise.all([loadEnvironment(), loadSamples(), loadJobList(), loadQdbSessions(), loadMcpTools(), loadYaraRules()]);
  } finally {
    const splash = $("#boot-splash");
    if (splash) {
      splash.classList.add("fade-out");
      setTimeout(() => splash.remove(), 220);
    }
  }
  await restoreSessionState();
  initUpdateChecker();
})();

// ===========================================================================
// Background GitHub Auto-Update Checker & One-Click Upgrader
// ===========================================================================
// GitHub Update Manager UI & PCAP Forensics Renderer moved to static/js/updater_ui.js
