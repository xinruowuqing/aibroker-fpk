const $ = (id) => document.getElementById(id);

const THEME_KEY = "aibroker-theme";
document.documentElement.dataset.theme = localStorage.getItem(THEME_KEY) || "light";

let term = null;
let termVisible = false;
const state = {
  tokenPage: 1, tokenQuery: "", tokenStatus: "",
  auditPage: 1, auditQuery: "", auditResult: "",
};

const STATUS_TEXT = {
  400: "请求参数有误",
  401: "口令错误或登录已过期",
  403: "请求被拒绝（来源校验未通过）",
  404: "接口不存在",
  429: "尝试过于频繁，请稍后再试",
  500: "服务器内部错误",
  502: "网关转发失败",
  503: "服务暂不可用",
};

async function api(url, options) {
  const res = await fetch(url, options);
  if (!res.ok) {
    // 注意：body 只能读一次。先 text() 再 JSON.parse，
    // 否则 json() 失败后 body 已被消费，text() 会抛错，只剩英文 statusText。
    let msg = "";
    try {
      const text = (await res.text()).trim();
      if (text) {
        try { msg = JSON.parse(text).message || text; } catch (_) { msg = text; }
      }
    } catch (_) {}
    if (!msg) msg = STATUS_TEXT[res.status] || res.statusText || "请求失败";
    throw new Error(msg);
  }
  return res.json();
}

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function fmtTime(s) { return String(s || "").replace("T", " ").slice(0, 19); }

async function copyText(text, btn) {
  let ok = false;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text); ok = true;
    }
  } catch (_) {}
  if (!ok) {
    try {
      const ta = document.createElement("textarea");
      ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select(); ok = document.execCommand("copy");
      document.body.removeChild(ta);
    } catch (_) {}
  }
  if (btn) btn.textContent = ok ? "已复制" : "请手动复制";
  return ok;
}

function pageHTML(page, pages) {
  let out = `<button data-page="${Math.max(1, page - 1)}" ${page <= 1 ? "disabled" : ""}>‹</button>`;
  const list = [];
  for (let i = 1; i <= pages; i++) {
    if (i === 1 || i === pages || Math.abs(i - page) <= 1) list.push(i);
    else if (list[list.length - 1] !== "…") list.push("…");
  }
  for (const i of list) {
    out += i === "…"
      ? "<button disabled>…</button>"
      : `<button data-page="${i}" class="${i === page ? "on" : ""}">${i}</button>`;
  }
  out += `<button data-page="${Math.min(pages, page + 1)}" ${page >= pages ? "disabled" : ""}>›</button>`;
  return out;
}

function bindPager(el, cb) {
  el.querySelectorAll("button[data-page]").forEach((b) => {
    if (b.disabled) return;
    b.onclick = () => cb(parseInt(b.dataset.page, 10));
  });
}

function tokenRows(items, withCreated) {
  if (!items.length) return `<tr><td colspan="6" class="muted">暂无授权码</td></tr>`;
  return items.map((t) => {
    const status = t.active
      ? '<span class="tag">有效</span>'
      : t.revoked ? '<span class="tag bad">已吊销</span>' : '<span class="tag off">已过期</span>';
    return `<tr><td>${esc(t.label || "-")}</td><td>${fmtTime(t.created_at)}</td><td>${fmtTime(t.expires_at)}</td>` +
      `<td>${t.used}${t.max_uses ? " / " + t.max_uses : " / 不限"}</td><td>${status}</td><td>` +
      (t.active ? `<button class="linkbtn" data-revoke="${esc(t.id)}">吊销</button>` : "") +
      `</td></tr>`;
  }).join("");
}

function auditRows(items) {
  if (!items.length) return `<tr><td colspan="7" class="muted">暂无执行记录</td></tr>`;
  return items.map((e) => {
    const result = e.ok ? '<span class="tag">成功</span>' : '<span class="tag bad">失败</span>';
    const source = e.source === "auto"
      ? '<span class="tag auto">自动下发</span>' : '<span class="tag off">手动</span>';
    return `<tr><td>${fmtTime(e.time)}</td><td class="mono">${esc(e.token_id)}</td><td>${source}</td>` +
      `<td class="mono">${esc(e.command)}</td><td>${e.exit_code}</td><td>${e.duration_ms} ms</td><td>${result}</td></tr>`;
  }).join("");
}

function bindRevoke(tbody, reload) {
  tbody.querySelectorAll("button[data-revoke]").forEach((b) => {
    b.onclick = async () => {
      if (!confirm("确定吊销该授权码？")) return;
      try {
        await api("/admin/revoke", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ id: b.dataset.revoke }),
        });
        await Promise.all([reload(), loadStats()]);
      } catch (e) { alert("吊销失败：" + e.message); }
    };
  });
}

async function loadStats() {
  const st = await api("/admin/stats");
  $("st-active").innerHTML = esc(st.tokens_active) + `<small>共 ${st.tokens_total} 个</small>`;
  $("st-exec").innerHTML = esc(st.exec_today) + `<small>成功 ${st.success_today}</small>`;
  $("st-status").textContent = "● 运行中";
  $("tk-active").textContent = st.tokens_active;
  $("tk-today").textContent = st.tokens_today;
  $("tk-ended").textContent = st.tokens_ended;
  $("side-ver").textContent = "v" + st.version;
  renderBars(st.hourly_exec || []);
}

// 柱状图：hourly_exec = 24 个 [hour, total, fail]，最旧在前。
// max=0 时全部按基线画，避免除零。
function renderBars(hourly) {
  const wrap = $("ov-bars");
  if (!wrap || !hourly.length) return;
  const max = Math.max(...hourly.map((b) => b[1]));
  const now = new Date();
  // 第一个桶是 23 小时前，对应日期可能已跨天
  const start = new Date(now.getTime() - 23 * 3600 * 1000);
  start.setMinutes(0, 0, 0);
  const fmt = (b, i) => {
    const t = new Date(start.getTime() + i * 3600 * 1000);
    const f = b[2] ? `（失败 ${b[2]}）` : "";
    return `${t.getMonth() + 1}日 ${b[0]}时 · ${b[1]} 次${f}`;
  };
  let peak = null;
  const cols = hourly.map((b, i) => {
    if (b[1] === 0) return `<div class="col empty" title="${esc(fmt(b, i))}"></div>`;
    if (!peak || b[1] > peak[1]) peak = b;
    const h = (v) => Math.max(2, Math.round((v / max) * 100)) + "%";
    const okCount = b[1] - b[2];
    // 蓝段=成功数，红段=失败数；全失败时不渲染蓝段
    const failSeg = b[2] ? `<span class="seg fail" style="height:${h(b[2])}"></span>` : "";
    const okSeg = okCount > 0
      ? `<span class="seg ok${b[2] ? "" : " only"}" style="height:${h(b[2] ? okCount : b[1])}"></span>`
      : "";
    return `<div class="col" title="${esc(fmt(b, i))}">${failSeg}${okSeg}</div>`;
  });
  wrap.innerHTML = cols.join("");
  $("ov-bars-peak").textContent = peak ? `峰值 ${peak[0]} 时 · ${peak[1]} 次` : "24 小时内暂无执行";
}

async function loadOverviewAudit() {
  await loadOverviewAuditPage(1);
}

async function loadOverviewAuditPage(n) {
  const p = await api(`/admin/audit?page=${n}&page_size=5`);
  $("ov-audit-body").innerHTML = auditRows(p.items);
  $("ov-audit-pager").innerHTML = `<span>共 ${p.total} 条 · 每页 ${p.page_size} 条 · 第 ${p.page}/${p.pages} 页</span>` +
    `<div class="pages">${pageHTML(p.page, p.pages)}</div>`;
  bindPager($("ov-audit-pager"), (m) => loadOverviewAuditPage(m));
}

async function loadTokens() {
  const q = `?page=${state.tokenPage}&page_size=20&q=${encodeURIComponent(state.tokenQuery)}&status=${encodeURIComponent(state.tokenStatus)}`;
  const p = await api("/admin/tokens" + q);
  $("tok-total").textContent = "共 " + p.total + " 个";
  $("tok-body").innerHTML = tokenRows(p.items);
  bindRevoke($("tok-body"), loadTokens);
  $("tok-pager").innerHTML = `<span>共 ${p.total} 条 · 每页 ${p.page_size} 条 · 第 ${p.page}/${p.pages} 页</span>` +
    `<div class="pages">${pageHTML(p.page, p.pages)}</div>`;
  bindPager($("tok-pager"), (n) => { state.tokenPage = n; loadTokens(); });
}

async function loadAudit() {
  const q = `?page=${state.auditPage}&page_size=20&q=${encodeURIComponent(state.auditQuery)}&result=${encodeURIComponent(state.auditResult)}`;
  const p = await api("/admin/audit" + q);
  $("aud-body").innerHTML = auditRows(p.items);
  $("aud-pager").innerHTML = `<span>共 ${p.total} 条 · 每页 ${p.page_size} 条 · 第 ${p.page}/${p.pages} 页</span>` +
    `<div class="pages">${pageHTML(p.page, p.pages)}</div>`;
  bindPager($("aud-pager"), (n) => { state.auditPage = n; loadAudit(); });
}

function renderMCPKey(k) {
  $("mcp-key-value").value = k.key;
  $("mcp-key-created").textContent = k.created_at || "-";
  const cfg = {
    mcpServers: {
      "fnos-root": {
        url: k.endpoint,
        headers: { Authorization: "Bearer " + k.key },
      },
    },
  };
  $("mcp-config-code").textContent = JSON.stringify(cfg, null, 2);
}

async function loadMCPKey() {
  try {
    renderMCPKey(await api("/admin/mcp-key"));
  } catch (e) { alert("读取 MCP 身份密钥失败：" + e.message); }
}

async function loadSettings() {
  const st = await api("/admin/settings");
  $("auto-issue").checked = !!st.auto_issue;
  $("auto-warn").classList.toggle("quiet", !st.auto_issue);
  renderTrustedOrigins(st.trusted_origins || []);
}

function renderTrustedOrigins(list) {
  const tbody = $("wl-body");
  $("wl-empty").hidden = list.length > 0;
  tbody.innerHTML = list.length ? list.map((item) => {
    const status = item.disabled
      ? '<span class="tag off">已禁用</span>'
      : '<span class="tag">已启用</span>';
    const toggle = item.disabled
      ? `<button class="linkbtn" data-wl-enable="${esc(item.host)}">启用</button>`
      : `<button class="linkbtn" data-wl-disable="${esc(item.host)}">禁用</button>`;
    return `<tr><td class="mono">${esc(item.host)}</td><td>${status}</td>` +
      `<td>${toggle} <button class="linkbtn wl-del" data-wl-remove="${esc(item.host)}">删除</button></td></tr>`;
  }).join("") : "";
  tbody.querySelectorAll("[data-wl-enable]").forEach((b) => {
    b.onclick = () => wlAction({ trusted_origin_enable: b.dataset.wlEnable });
  });
  tbody.querySelectorAll("[data-wl-disable]").forEach((b) => {
    b.onclick = () => wlAction({ trusted_origin_disable: b.dataset.wlDisable });
  });
  tbody.querySelectorAll("[data-wl-remove]").forEach((b) => {
    b.onclick = async () => {
      if (!confirm("删除白名单条目 " + b.dataset.wlRemove + "？")) return;
      wlAction({ trusted_origin_remove: b.dataset.wlRemove });
    };
  });
}

async function wlAction(payload) {
  try {
    const st = await api("/admin/settings", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    renderTrustedOrigins(st.trusted_origins || []);
  } catch (e) { alert("操作失败：" + e.message); }
}

async function loadOverview() {
  await Promise.all([loadStats(), loadOverviewAudit()]);
}

async function boot() {
  try {
    const st = await api("/admin/status");
    if (!st.logged_in) {
      $("auth").classList.remove("hidden");
      $("auth-btn").textContent = st.configured ? "登录" : "设置管理员口令";
      $("password").placeholder = st.configured ? "管理员口令" : "设置管理员口令（至少 8 位）";
      $("auth-form").onsubmit = async (ev) => {
        ev.preventDefault();
        $("auth-err").textContent = "";
        try {
          await api(st.configured ? "/admin/login" : "/admin/setup", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password: $("password").value }),
          });
          await showWorkspace();
        } catch (e) { $("auth-err").textContent = e.message; }
      };
      return;
    }
    await showWorkspace();
  } catch (e) { alert("加载失败：" + e.message); }
}

async function showWorkspace() {
  $("auth").classList.add("hidden");
  $("app").classList.remove("hidden");
  wireUI();
  await loadOverview();
}

function switchView(name) {
  document.querySelectorAll(".nav a").forEach((a) => a.classList.toggle("active", a.dataset.view === name));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + name));
  $("page-title").textContent = { overview: "概览", tokens: "授权码", terminal: "终端", audit: "审计", settings: "设置", guide: "使用说明" }[name];
  if (name === "tokens") { loadTokens(); loadSettings(); }
  if (name === "settings") loadSettings();
  if (name === "audit") loadAudit();
  if (name === "guide") loadMCPKey();
  if (name === "terminal") ensureTerminal();
}

function makeDraggable(win, handle) {
  let dragging = false, sx = 0, sy = 0, ox = 0, oy = 0;
  handle.addEventListener("pointerdown", (e) => {
    if (e.target.closest(".wbtns") || win.classList.contains("max") || win.classList.contains("min")) return;
    const r = win.getBoundingClientRect();
    ox = r.left; oy = r.top; sx = e.clientX; sy = e.clientY; dragging = true;
    win.style.position = "fixed"; win.style.left = r.left + "px"; win.style.top = r.top + "px";
    win.style.right = "auto"; win.style.bottom = "auto"; win.style.width = r.width + "px";
    win.style.height = r.height + "px"; win.style.zIndex = 60;
    handle.setPointerCapture(e.pointerId);
  });
  handle.addEventListener("pointermove", (e) => {
    if (!dragging) return;
    win.style.left = ox + e.clientX - sx + "px";
    win.style.top = oy + e.clientY - sy + "px";
  });
  handle.addEventListener("pointerup", (e) => {
    dragging = false;
    try { handle.releasePointerCapture(e.pointerId); } catch (_) {}
  });
}

function ensureTerminal() {
  const win = $("termwin");
  win.classList.remove("min");
  win.style.display = "";
  if (!term) {
    term = window.AIBrokerTerminal({ mount: $("term-mount"), status: $("term-status") });
    makeDraggable(win, win.querySelector(".termbar"));
  } else {
    term.fit();
  }
  termVisible = true;
}

function wireUI() {
  document.querySelectorAll(".nav a").forEach((a) => { a.onclick = () => switchView(a.dataset.view); });

  $("theme-btn").onclick = () => {
    const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    document.documentElement.dataset.theme = next;
    localStorage.setItem(THEME_KEY, next);
    if (term) term.applyTheme();
  };
  $("logout").onclick = async () => {
    await api("/admin/logout", { method: "POST" });
    location.reload();
  };

  $("auto-issue").onchange = async (e) => {
    const enabled = e.target.checked;
    if (enabled && !confirm("开启后持有 MCP 身份密钥的客户端可直接以 root 执行命令，身份密钥等同于 root 权限。确定开启？")) {
      e.target.checked = false;
      return;
    }
    try {
      await api("/admin/settings", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ auto_issue: enabled }),
      });
      $("auto-warn").classList.toggle("quiet", !enabled);
    } catch (err) {
      e.target.checked = !enabled;
      alert("设置失败：" + err.message);
    }
  };

  $("wl-add").onclick = async () => {
    const host = $("wl-input").value.trim();
    if (!host) return;
    try {
      const st = await api("/admin/settings", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ trusted_origin_add: host }),
      });
      $("wl-input").value = "";
      renderTrustedOrigins(st.trusted_origins || []);
    } catch (err) { alert("添加失败：" + err.message); }
  };
  $("wl-input").onkeydown = (e) => { if (e.key === "Enter") $("wl-add").click(); };

  $("pwd-form").onsubmit = async (ev) => {
    ev.preventDefault();
    const errEl = $("pwd-err");
    errEl.hidden = true;
    const oldPwd = $("pwd-old").value, newPwd = $("pwd-new").value, confirmPwd = $("pwd-confirm").value;
    if (newPwd.length < 8) { errEl.textContent = "新口令至少 8 个字符"; errEl.hidden = false; return; }
    if (newPwd !== confirmPwd) { errEl.textContent = "两次输入的新口令不一致"; errEl.hidden = false; return; }
    try {
      await api("/admin/password", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ old_password: oldPwd, new_password: newPwd }),
      });
      alert("口令已修改，所有登录会话已失效，请用新口令重新登录。");
      location.reload();
    } catch (e) { errEl.textContent = e.message; errEl.hidden = false; }
  };

  $("tok-search").oninput = (e) => { state.tokenQuery = e.target.value; state.tokenPage = 1; loadTokens(); };
  $("tok-status").onchange = (e) => { state.tokenStatus = e.target.value; state.tokenPage = 1; loadTokens(); };
  $("aud-search").oninput = (e) => { state.auditQuery = e.target.value; state.auditPage = 1; loadAudit(); };
  $("aud-result").onchange = (e) => { state.auditResult = e.target.value; state.auditPage = 1; loadAudit(); };

  $("create").onclick = async () => {
    const raw = $("maxuses").value.trim();
    const maxUses = raw === "" ? 0 : parseInt(raw, 10);
    if (raw !== "" && (!Number.isInteger(maxUses) || maxUses < 1)) {
      alert("使用次数留空表示不限；填写时至少为 1。");
      return;
    }
    try {
      const data = await api("/admin/token", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          label: $("label").value,
          ttl: parseInt($("ttl").value, 10),
          max_uses: maxUses,
        }),
      });
      $("token-value").value = data.token;
      $("copy").textContent = "复制";
      $("created").hidden = false;
      await Promise.all([loadTokens(), loadStats()]);
    } catch (e) { alert("生成失败：" + e.message); }
  };
  $("copy").onclick = async () => { await copyText($("token-value").value, $("copy")); };

  $("mcp-key-regen").onclick = async () => {
    if (!confirm("重新生成后旧密钥立即失效，需要更新 AI 客户端配置。确定继续？")) return;
    try {
      const k = await api("/admin/mcp-key/regenerate", { method: "POST" });
      renderMCPKey(k);
    } catch (e) { alert("重新生成失败：" + e.message); }
  };

  document.querySelectorAll(".copycode").forEach((b) => {
    b.onclick = async () => {
      const code = b.parentElement.querySelector("code");
      if (code) await copyText(code.textContent, b);
    };
  });

  $("export-audit").onclick = async () => {
    try {
      const p = await api("/admin/audit?page=1&page_size=200");
      const rows = [["time", "token_id", "command", "exit_code", "duration_ms", "ok"]];
      p.items.forEach((e) => rows.push([e.time, e.token_id, e.command, e.exit_code, e.duration_ms, e.ok]));
      const csv = rows.map((r) => r.map((v) => '"' + String(v).replace(/"/g, '""') + '"').join(",")).join("\n");
      const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
      const a = document.createElement("a");
      a.href = url; a.download = "aibroker-audit.csv"; a.click();
      URL.revokeObjectURL(url);
    } catch (e) { alert("导出失败：" + e.message); }
  };

}

$("auth-theme").onclick = () => {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  localStorage.setItem(THEME_KEY, next);
};

boot();
