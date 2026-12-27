// FRP tunnel — the plugin's own page and dashboard.
// Talks only to its own /api/frptunnel/* endpoints and /api/plugins/builtin.
magpie.plugin("frptunnel", (ctx) => {
  let current = null, dash = null, range = "24h", timer = 0, es = null;
  let allCalls = [], callQ = "", callStatus = "", callSort = "new", lastLogs = "";
  let heatDay = "", heatHour = -1, warTimer = 0, warIndex = 0, probeTimer = 0, settingsCfg = {};
  let switchBusy = false;
  const notifySeen = new Set();

  const $id = (id) => document.getElementById(id);
  const j = (u, opt) => fetch(u, opt).then((r) => r.json());
  const post = (u, body) => j(u, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });

  function paintHeader() {
    const st = $id("frtStatusPill");
    if (st && current) {
      const ok = current.status === "running";
      st.textContent = ok ? "● 运行中" : current.status === "failed" ? "✕ 异常" : "○ 已停止";
      st.className = "frt-status-pill " + (ok ? "frt-ok" : current.status === "failed" ? "frt-bad" : "");
    }
    const sub = $id("frtSub");
    if (sub && current) {
      const ports = (current.listenPorts || []).join(", ") || "—";
      sub.textContent = "listen 127.0.0.1:" + ports + " · frpc v" + (current.frpcVersion || "?") +
        (current.since ? " · since " + current.since.slice(11, 19) : "") + (current.lastErr ? " · " + current.lastErr : "");
    }
    const sw = $id("frtSwitch"), swText = $id("frtSwitchText"), swWrap = $id("frtSwitchWrap");
    if (sw && current) {
      sw.checked = !!current.enabled;
      sw.disabled = switchBusy;
      if (swText) swText.textContent = current.enabled ? (current.status === "running" ? "隧道已开启" : "隧道已开启（异常）") : "隧道已关闭";
      if (swWrap) swWrap.classList.toggle("on", !!current.enabled);
    }
  }

  async function loadState() {
    try { current = await j("/api/frptunnel/state"); paintHeader(); if (current.lastCheck) window.frptunnelDashboard.renderCheck(current.lastCheck); } catch {}
  }

  function drawChart() {
    const box = $id("frtChart");
    if (!box || !dash) return;
    box.textContent = "";
    const lg = $id("frtChartLegend");
    if (lg) {
      const sum = (k) => (dash.series || []).reduce((a, p) => a + (+p[k] || 0), 0);
      const sc = dash.statusCounts || {};
      lg.textContent = "请求 " + sum("requests").toLocaleString() + " · Token " + sum("tokens").toLocaleString() +
        " · 2xx " + (sc["2xx"] || 0) + " / 4xx " + (sc["4xx"] || 0) + " / 5xx " + (sc["5xx"] || 0);
    }
    if (window.frptunnelChart) box.append(window.frptunnelChart.area(dash.series, { width: 880, height: 180 }));
    const mc = $id("frtModelChart");
    if (mc && window.frptunnelChart && window.frptunnelChart.stacked) {
      mc.textContent = "";
      mc.append(window.frptunnelChart.stacked(dash.series, (dash.byModel || []).slice(0, 4).map((x) => x.model)));
    }
  }

  function paintDash() {
    if (!dash) return;
    const D = window.frptunnelDashboard;
    D.renderKpis(dash.kpi, dash.series, dash.prev);
    D.renderTunnels(dash);
    D.renderModels(dash.byModel);
    D.renderErrors(dash.errorTop || []);
    let alerts = dash.alerts || [];
    const th5 = +(settingsCfg.alert5xx || 3), n5 = (dash.statusCounts || {})["5xx"] || 0;
    if (n5 >= th5) alerts = [{ level: "error", message: "近 1 小时 5xx=" + n5 }].concat(alerts);
    notifyAlerts(alerts);
    if (dash.invalidAuth) alerts = [{ level: "warn", message: "已拦截无效 Key 请求 " + dash.invalidAuth + " 次" }].concat(alerts);
    D.renderAlerts(alerts);
    drawChart();
    paintForecast();
    paintAudit();
    const up = $id("frtUpdated");
    if (up) up.textContent = "更新于 " + new Date(dash.updatedAt || Date.now()).toLocaleTimeString() + " · SSE 实时（2s）";
    paintConnect();
  }

  function paintConnect() {
    const box = $id("frtConnect");
    if (!box || !dash) return;
    const t = (dash.tunnels || [])[0] || {};
    const base = "http://" + (dash.serverAddr || "SERVER") + ":" + (t.remotePort || "REMOTE_PORT") + "/v1";
    box.textContent = "export OPENAI_BASE_URL=" + base + "\nexport OPENAI_API_KEY=sk-frp-...\n\n" +
      "curl " + base + "/chat/completions \\\n  -H \"Authorization: Bearer sk-frp-...\" \\\n  -H \"Content-Type: application/json\" \\\n  -d '{\"model\":\"auto/deepseek-v4.1-flash\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}'";
  }

  async function loadDashboard() {
    try { dash = await j("/api/frptunnel/dashboard?range=" + encodeURIComponent(range)); paintDash(); } catch {}
  }

  async function loadKeys() {
    try { const r = await j("/api/frptunnel/keys"); window.frptunnelDashboard.renderKeys(r.keys || []); } catch {}
  }

  const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = String(text); return n; };
  const dateKey = (ts) => { const d = new Date(ts); return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0"); };
  const hourOf = (ts) => new Date(ts).getHours();

  function paintForecast() {
    const box = $id("frtForecast"); if (!box || !dash) return;
    const h = { "1h": 1, "24h": 24, "7d": 168 }[range] || 24;
    const avg = (+(dash.kpi && dash.kpi.costUSD) || 0) / h;
    const day = avg * 24, month = day * 30;
    const budget = +(($id("frtBudget") || {}).value || 0);
    box.textContent = "按当前速率：≈ $" + day.toFixed(4) + " / 日 · $" + month.toFixed(4) + " / 30日" +
      (budget > 0 ? " · 预算 $" + budget.toFixed(2) + " 已用 " + Math.min(999, Math.round(month / budget * 100)) + "%" : " · 未设预算");
  }

  function paintAudit() {
    const box = $id("frtAudit"); if (!box || !dash) return;
    box.textContent = "";
    const sc = dash.statusCounts || {};
    const blocked = allCalls.filter((c) => c.status >= 400);
    box.append(el("div", "frt-chip", "无效 Key " + (dash.invalidAuth || 0) + " 次"),
      el("div", "frt-chip", "4xx " + (sc["4xx"] || 0)), el("div", "frt-chip", "5xx " + (sc["5xx"] || 0)),
      el("div", "frt-chip", "受阻请求(近 " + allCalls.length + " 条) " + blocked.length));
    if (allCalls.length && window.frptunnelChart) {
      const s = allCalls.slice(0, 80).reverse().map((c) => (c.status >= 400 ? 1 : 0));
      box.append(window.frptunnelChart.sparkline(s, 160, 20));
    }
    const byKey = {};
    for (const c of allCalls) { const k = c.keyName || c.keyId || "-"; if (!byKey[k]) byKey[k] = c; }
    for (const [k, c] of Object.entries(byKey).slice(0, 5)) {
      box.append(el("div", "frt-check-item", "key " + k + " · " + (c.agent || "?") + " @ " + (c.clientIp || "?") + " · " + (c.model || c.path || "") + " · " + c.status + " · " + new Date(c.time).toLocaleString()));
    }
    const anomalies = allCalls.filter((c) => c.status === 403 || c.errorCode === "model_not_allowed");
    if (anomalies.length) box.append(el("div", "frt-check-item frt-red", "异常模型调用: " + anomalies.length + " 次（最近 " + (anomalies[0].model || anomalies[0].path) + "）"));
    for (const x of (dash.invalidRecent || []).slice(-4)) box.append(el("div", "frt-check-item frt-red", "无效 Key 尝试: " + (x.time || "").slice(11, 19) + " " + x.method + " " + x.path + " · " + (x.agent || "?")));
  }

  function notifyAlerts(alerts) {
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    for (const a of alerts || []) {
      if (!a || !a.message || notifySeen.has(a.message)) continue;
      notifySeen.add(a.message);
      try { new Notification("FRP Tunnel", { body: a.message, tag: "frptunnel-" + a.message }); } catch {}
    }
  }

  function paintHeatmap() {
    const box = $id("frtHeatmap"); if (!box) return;
    box.textContent = "";
    const now = new Date();
    const days = [];
    const counts = {};
    for (let i = 6; i >= 0; i--) {
      const d = new Date(now.getFullYear(), now.getMonth(), now.getDate() - i);
      const k = dateKey(d); days.push(k); counts[k] = Array(24).fill(0);
    }
    for (const c of allCalls) {
      const k = dateKey(c.time);
      if (counts[k]) counts[k][hourOf(c.time)]++;
    }
    let max = 1;
    for (const k of days) for (const v of counts[k]) if (v > max) max = v;
    const grid = el("div", "frt-hm");
    grid.append(el("span", "frt-hm-label", ""));
    for (let h = 0; h < 24; h++) grid.append(el("span", "frt-hm-hour", h % 2 === 0 ? String(h) : ""));
    for (const k of days) {
      grid.append(el("span", "frt-hm-label", k.slice(5)));
      for (let h = 0; h < 24; h++) {
        const n = counts[k][h];
        const lv = n === 0 ? 0 : Math.min(4, 1 + Math.floor((n / max) * 3.99));
        const b = el("button", "frt-hm-cell frt-hm-l" + lv);
        b.type = "button"; b.title = k + " " + h + ":00 · " + n + " 次";
        if (heatDay === k && heatHour === h) b.classList.add("on");
        b.onclick = () => { heatDay = k; heatHour = h; paintCalls(); paintHeatmap(); };
        grid.append(b);
      }
    }
    box.append(grid);
  }

  function paintProbe(data) {
    const box = $id("frtProbe"); if (!box) return;
    box.textContent = "";
    const samples = (data && data.samples) || [];
    const info = $id("frtProbeInfo");
    if (info) {
      const good = samples.filter((s) => s.ok).length;
      info.textContent = (samples.length ? "up " + Math.round(good / samples.length * 100) + "% · " + samples.length + " 样本 · " : "") + (data && data.target ? data.target : "等待探测…");
    }
    const row = el("div", "frt-probe-row");
    for (const s of samples.slice(-80)) {
      const i = el("i", "frt-probe-bar " + (s.ok ? "ok" : "bad"));
      i.title = s.time + " · " + (s.ok ? "OK " + s.code : "FAIL " + (s.code || s.err || "")) + " · " + s.ms + "ms";
      row.append(i);
    }
    box.append(row);
  }

  async function loadProbe() { try { paintProbe(await j("/api/frptunnel/probe")); } catch {} }

  function openCallDrawer(c) {
    const drawer = $id("frtDrawer"); if (!drawer) return;
    $id("frtDrawerTitle").textContent = "调用详情 #" + c.id;
    const lines = [
      "时间      " + new Date(c.time).toLocaleString(),
      "请求      " + (c.method || "") + " " + (c.path || ""),
      "模型      " + (c.model || "—"),
      "Key       " + (c.keyName || c.keyId || "—"),
      "Agent     " + (c.agent || "—"),
      "客户端 IP " + (c.clientIp || "—"),
      "状态      " + c.status + (c.errorCode ? " · " + c.errorCode : ""),
      "TTFT      " + (c.ttftMs == null ? "—" : c.ttftMs + " ms"),
      "总耗时    " + (c.latencyMs || 0) + " ms",
      "Token     " + ((c.promptTokens || 0) + (c.completionTokens || 0)) + "（入 " + (c.promptTokens || 0) + " / 出 " + (c.completionTokens || 0) + "）",
      "费用      $" + (c.costUSD || 0).toFixed(6),
      "流式      " + (c.stream ? "是" : "否"),
      "",
      "上游重试链：" + (c.attempts || c.tries ? JSON.stringify(c.attempts || c.tries) : "当前 CallStat 未采集上游 attempt 链，只记录最终结果"),
      "",
      JSON.stringify(c, null, 2),
    ];
    $id("frtDrawerBody").textContent = lines.join("\n");
    drawer.hidden = false;
  }

  function paintCalls() {
    let rows = allCalls.slice();
    if (heatDay) rows = rows.filter((c) => dateKey(c.time) === heatDay && (heatHour < 0 || hourOf(c.time) === heatHour));
    const hf = $id("frtHeatFilter");
    if (hf) hf.textContent = heatDay ? "热力筛选: " + heatDay + " " + (heatHour >= 0 ? heatHour + ":00" : "") : "";
    if (callQ) { const q = callQ.toLowerCase(); rows = rows.filter((c) => JSON.stringify([c.model, c.path, c.keyName, c.keyId]).toLowerCase().includes(q)); }
    if (callStatus === "ok") rows = rows.filter((c) => c.status < 400);
    else if (callStatus === "4xx") rows = rows.filter((c) => c.status >= 400 && c.status < 500);
    else if (callStatus === "5xx") rows = rows.filter((c) => c.status >= 500);
    if (callSort === "slow") rows.sort((a, b) => (b.latencyMs || 0) - (a.latencyMs || 0));
    if (callSort === "cost") rows.sort((a, b) => (b.costUSD || 0) - (a.costUSD || 0));
    window.frptunnelDashboard.renderCalls(rows);
  }

  async function loadCalls() {
    try {
      let acc = [], before = 0;
      for (let p = 0; p < 3; p++) {
        const r = await j("/api/frptunnel/calls?limit=200" + (before ? "&before=" + before : ""));
        acc = acc.concat(r.calls || []);
        if (!r.nextBefore) break;
        before = r.nextBefore;
      }
      allCalls = acc; paintCalls(); paintHeatmap(); paintAudit();
    } catch {}
  }

  async function loadSettings() {
    const box = $id("frtSettings");
    if (!box) return;
    let list;
    try { list = await j("/api/plugins/builtin"); } catch { return; }
    const me = Array.isArray(list) ? list.find((x) => x.id === "frptunnel") : null;
    if (!me || !me.schema) return;
    settingsCfg = me.config || {};
    box.textContent = "";
    box.append(...magpie.ui.form(me.schema, me.config || {}, async (change) => {
      const r = await fetch("/api/plugins/builtin", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ id: "frptunnel", config: change }) });
      if (r.ok) { await post("/api/frptunnel/reload-settings"); await loadSettings(); }
    }));
  }

  async function loadMainGateway() {
    try { const s = await j("/api/state"); const el = $id("frtMainPill"); if (el && s && s.gateway) el.textContent = "主网关 " + s.gateway + " ●"; } catch {}
  }

  async function loadHistory() {
    try {
      const h = await j("/api/frptunnel/history");
      const box = $id("frtHistory"); if (!box) return;
      box.textContent = "";
      for (const x of (h || []).slice(-20).reverse()) box.append(Object.assign(document.createElement("div"), { className: "frt-check-item", textContent: x.time + "  " + x.event }));
    } catch {}
  }

  function applyTheme() {
    const page = $id("frtPage"); if (!page) return;
    const dark = localStorage.getItem("frt-theme") === "dark";
    page.classList.toggle("frt-dark", dark);
    const b = $id("frtThemeBtn"); if (b) b.textContent = dark ? "☀ 浅色" : "🌙 深色";
    let accent = localStorage.getItem("frt-accent") || "#2563eb";
    if (["#38f2ff", "#9d7bff"].includes(accent.toLowerCase())) accent = "#2563eb";
    const c = $id("frtAccent"); if (c) c.value = accent;
    page.style.setProperty("--frt-cy", accent);
  }

  function stopWar() {
    const page = $id("frtPage"); if (page) page.classList.remove("frt-war");
    if (warTimer) { clearInterval(warTimer); warTimer = 0; }
    if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
  }

  function toggleWar() {
    const page = $id("frtPage"); if (!page) return;
    if (page.classList.contains("frt-war")) { stopWar(); return; }
    page.classList.add("frt-war");
    if (page.requestFullscreen) page.requestFullscreen().catch(() => {});
    const cards = () => [...page.querySelectorAll(".frt-card")];
    const step = () => { const list = cards(); if (!list.length) return; list.forEach((x) => x.classList.remove("frt-focus")); const x = list[warIndex++ % list.length]; x.classList.add("frt-focus"); x.scrollIntoView({ behavior: "smooth", block: "center" }); };
    step(); warTimer = setInterval(step, 8000);
  }

  function paintLogs() {
    const q = ($id("frtLogQ") || {}).value || "";
    const l = $id("frtLogs"); if (l) l.textContent = q ? lastLogs.split("\n").filter((x) => x.toLowerCase().includes(q.toLowerCase())).join("\n") : lastLogs;
  }

  function exportCSV() {
    const head = ["time", "key", "agent", "clientIp", "model", "status", "latencyMs", "promptTokens", "completionTokens", "costUSD", "path"];
    const q = (v) => '"' + String(v == null ? "" : v).replace(/"/g, '""') + '"';
    const lines = [head.join(",")].concat(allCalls.map((c) => [c.time, c.keyName, c.agent, c.clientIp, c.model, c.status, c.latencyMs, c.promptTokens, c.completionTokens, c.costUSD, c.path].map(q).join(",")));
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob(["\ufeff" + lines.join("\n")], { type: "text/csv" }));
    a.download = "frptunnel-calls.csv"; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }

  async function refreshAll() {
    await Promise.all([loadState(), loadDashboard(), loadKeys(), loadCalls(), loadMainGateway()]);
  }

  async function preview(text, name) {
    const r = await post("/api/frptunnel/preview", { name: name || "frpc.toml", text });
    current = current || {}; current._text = text;
    $id("frtPreview").textContent = JSON.stringify(r, null, 2);
    if (r.ok) $id("frtApply").disabled = false;
  }

  function connectES() {
    if (!window.EventSource) return false;
    if (es) es.close();
    es = new EventSource("/api/frptunnel/events?range=" + encodeURIComponent(range));
    es.onmessage = (e) => { try { dash = JSON.parse(e.data); paintDash(); } catch {} };
    es.onerror = () => { if (es) { es.close(); es = null; } if (!timer) timer = setInterval(refreshAll, 5000); };
    return true;
  }

  ctx.slots.add("page", {
    key: "frptunnel",
    title: "FRP tunnel",
    html: `
<div id="frtPage" class="frt-dash">
  <header class="frt-top">
    <h1>FRP Tunnel</h1>
    <span id="frtStatusPill" class="frt-status-pill">…</span>
    <label id="frtSwitchWrap" class="frt-switch" title="隧道总开关：关闭后立即断开公网隧道并保持关闭，重启 magpie 也不会自动开启">
      <input type="checkbox" id="frtSwitch" aria-label="隧道总开关">
      <span class="frt-switch-track"><span class="frt-switch-thumb"></span></span>
      <span id="frtSwitchText" class="frt-switch-text">隧道已关闭</span>
    </label>
    <span id="frtSub" class="frt-sub"></span>
    <span id="frtMainPill" class="frt-sub"></span>
    <div class="frt-actions">
      <button class="frt-btn" id="frtWarBtn" title="全屏作战室">⛶ 大屏</button>
      <button class="frt-btn" id="frtThemeBtn" title="切换浅色/深色">🌙 深色</button>
      <input class="frt-color" id="frtAccent" type="color" title="主色" value="#2563eb">
      <button class="frt-btn" id="frtNotifyBtn" title="浏览器通知">🔔 通知</button>
      <button class="frt-btn" id="frtRefreshBtn">刷新</button>
    </div>
  </header>
  <div id="frtAlerts"></div>
  <section id="frtKpis" class="frt-kpis"></section>
  <section class="frt-card">
    <div class="frt-card-head"><h3>流量</h3><div class="frt-chart-tabs"><button data-frt-range="1h">1h</button><button data-frt-range="24h">24h</button><button data-frt-range="7d">7d</button></div></div>
    <div id="frtChartLegend" class="frt-legend"></div>
    <div id="frtChart"></div>
    <div id="frtModelChart"></div>
  </section>
  <section class="frt-card">
    <div class="frt-card-head"><h3>延迟热力图 · 7d × 24h</h3><span id="frtHeatFilter" class="frt-legend"></span><button id="frtHeatClear" class="frt-btn">清除筛选</button></div>
    <div id="frtHeatmap"></div>
  </section>
  <section class="frt-card"><div class="frt-card-head"><h3>错误 · Errors</h3></div><div id="frtErrors"></div></section>
  <section class="frt-card"><div class="frt-card-head"><h3>安全审计 · Security</h3></div><div id="frtAudit"></div></section>
  <div class="frt-grid2">
    <section class="frt-card"><div class="frt-card-head"><h3>隧道 · Tunnels</h3></div><div id="frtTunnels"></div><div id="frtModels"></div></section>
    <section class="frt-card"><div class="frt-card-head"><h3>API Keys</h3><button id="frtNewKey" class="frt-btn">+ 新建 Key</button></div><div id="frtKeys"></div></section>
  </div>
  <section class="frt-card"><div class="frt-card-head"><h3>费用预测</h3><span class="frt-legend">月预算 <input id="frtBudget" type="number" min="0" step="1" value="0" style="width:80px"></span></div><div id="frtForecast"></div></section>
  <section class="frt-card"><div class="frt-card-head"><h3>公网隧道探测</h3><span id="frtProbeInfo" class="frt-legend"></span></div><div id="frtProbe"></div></section>
  <section class="frt-card"><div class="frt-card-head"><h3>最近请求 · Recent calls</h3><button id="frtReloadCalls" class="frt-btn">刷新</button></div>
    <div class="frt-callbar"><input id="frtCallQ" placeholder="搜索 model / key / path"><select id="frtCallStatus"><option value="">全部状态</option><option value="ok">2xx</option><option value="4xx">4xx</option><option value="5xx">5xx</option></select><select id="frtCallSort"><option value="new">最新优先</option><option value="slow">最慢优先</option><option value="cost">费用最高</option></select><button id="frtCallExport" class="frt-btn">导出 CSV</button></div>
    <div id="frtCalls"></div></section>
  <section class="frt-card"><div class="frt-card-head"><h3>自我检测</h3><button id="frtSelfCheck" class="frt-btn">重新检测</button></div><div id="frtCheck"></div></section>
  <details class="frt-details"><summary>设置</summary><div id="frtSettings"></div><button class="frt-btn" id="frtNotifyTest">测试 Webhook</button></details>
  <details class="frt-details"><summary>接入指引</summary><pre id="frtConnect"></pre><button class="frt-btn" id="frtCopyConnect">复制</button></details>
  <details class="frt-details"><summary>配置历史</summary><div id="frtHistory"></div></details>
  <details class="frt-details"><summary>导入 frpc 配置 / 回滚</summary>
    <div class="frt-file"><input type="file" id="frtFile" accept=".toml,.ini,.json,.conf"><button class="frt-btn" id="frtPreviewBtn">预览</button></div>
    <pre id="frtPreview"></pre>
    <p><button class="frt-btn" id="frtApply" disabled>应用配置</button> <button class="frt-btn" id="frtRollback">回滚上一版</button> <button class="frt-btn" id="frtStop">停用</button></p>
    <div class="frt-callbar"><input id="frtLogQ" placeholder="搜索日志"><button class="frt-btn" id="frtLogDL">下载日志</button></div>
    <pre id="frtLogs"></pre>
  </details>
  <div id="frtDrawer" class="frt-drawer" hidden><div class="frt-drawer-box"><button class="frt-btn frt-drawer-close" id="frtDrawerClose">×</button><h3 id="frtDrawerTitle">调用详情</h3><pre id="frtDrawerBody"></pre></div></div>
  <div id="frtUpdated" class="frt-updated"></div>
</div>`,
    mount() {
      const repaint = () => { document.querySelectorAll("[data-frt-range]").forEach((b) => b.classList.toggle("on", b.dataset.frtRange === range)); };
      document.querySelectorAll("[data-frt-range]").forEach((b) => { b.onclick = async () => { range = b.dataset.frtRange; repaint(); await loadDashboard(); if (es) connectES(); }; });
      repaint();
      applyTheme();
      $id("frtThemeBtn").onclick = () => { localStorage.setItem("frt-theme", $id("frtPage").classList.contains("frt-dark") ? "light" : "dark"); applyTheme(); };
      $id("frtAccent").oninput = () => { localStorage.setItem("frt-accent", $id("frtAccent").value); applyTheme(); };
      $id("frtWarBtn").onclick = toggleWar;
      document.addEventListener("fullscreenchange", () => { if (!document.fullscreenElement) { const p = $id("frtPage"); if (p) p.classList.remove("frt-war"); if (warTimer) { clearInterval(warTimer); warTimer = 0; } } });
      const budget = $id("frtBudget");
      if (budget) { budget.value = localStorage.getItem("frt-budget") || "0"; budget.oninput = () => { localStorage.setItem("frt-budget", budget.value); paintForecast(); }; }
      const notifyBtn = $id("frtNotifyBtn");
      const paintNotify = () => { if (notifyBtn) notifyBtn.textContent = ("Notification" in window && Notification.permission === "granted") ? "🔔 已开" : "🔔 通知"; };
      paintNotify();
      notifyBtn.onclick = async () => { if (!("Notification" in window)) return; if (Notification.permission === "default") await Notification.requestPermission(); paintNotify(); };
      $id("frtHeatClear").onclick = () => { heatDay = ""; heatHour = -1; paintCalls(); paintHeatmap(); };
      document.addEventListener("frtcallpick", async (ev) => { try { openCallDrawer(await j("/api/frptunnel/calls/" + ev.detail)); } catch {} });
      $id("frtDrawerClose").onclick = () => { $id("frtDrawer").hidden = true; };
      $id("frtDrawer").onclick = (ev) => { if (ev.target.id === "frtDrawer") ev.currentTarget.hidden = true; };
      $id("frtNotifyTest").onclick = async () => alert(JSON.stringify(await post("/api/frptunnel/notify-test")));
      $id("frtRefreshBtn").onclick = refreshAll;
      $id("frtReloadCalls").onclick = loadCalls;
      $id("frtCallQ").oninput = () => { callQ = $id("frtCallQ").value; paintCalls(); };
      $id("frtCallStatus").onchange = () => { callStatus = $id("frtCallStatus").value; paintCalls(); };
      $id("frtCallSort").onchange = () => { callSort = $id("frtCallSort").value; paintCalls(); };
      $id("frtCallExport").onclick = exportCSV;
      $id("frtCopyConnect").onclick = () => { navigator.clipboard && navigator.clipboard.writeText($id("frtConnect").textContent); $id("frtCopyConnect").textContent = "已复制"; setTimeout(() => ($id("frtCopyConnect").textContent = "复制"), 1000); };
      $id("frtLogQ").oninput = paintLogs;
      $id("frtLogDL").onclick = () => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([lastLogs], { type: "text/plain" })); a.download = "frptunnel-frpc.log"; a.click(); };
      document.addEventListener("frtkeyschange", loadKeys);
      $id("frtPreviewBtn").onclick = async () => { const f = $id("frtFile").files[0]; if (f) await preview(await f.text(), f.name); };
      $id("frtApply").onclick = async () => { const text = (current && current._text) || ""; if (!text) return; const r = await post("/api/frptunnel/apply", { name: "frpc.toml", text }); alert(JSON.stringify(r)); await refreshAll(); };
      $id("frtRollback").onclick = async () => { alert(JSON.stringify(await post("/api/frptunnel/rollback"))); await refreshAll(); };
      $id("frtSelfCheck").onclick = async () => window.frptunnelDashboard.renderCheck(await post("/api/frptunnel/selfcheck"));
      $id("frtStop").onclick = async () => { await post("/api/frptunnel/stop"); await loadState(); };
      const master = $id("frtSwitch");
      if (master) master.onchange = async () => {
        const want = master.checked;
        if (!want && !confirm("关闭后公网隧道会立即断开并保持关闭（重启 magpie 也不会自动开）。确定关闭？")) { master.checked = !master.checked; return; }
        switchBusy = true; master.disabled = true;
        try {
          const r = await post("/api/frptunnel/enabled", { enabled: want });
          if (r && r.ok === false) alert(r.message || "操作失败");
        } catch (e) { alert("操作失败: " + e); }
        finally { switchBusy = false; master.disabled = false; await loadState(); await loadDashboard(); }
      };
      $id("frtNewKey").onclick = async () => {
        const name = prompt("API key name") || "key";
        const models = (prompt("允许的 models（逗号分隔，* 为全部）", "*") || "*").split(",").map((x) => x.trim()).filter(Boolean);
        const maxc = Number(prompt("maxConcurrency", "4") || 4);
        const maxr = Number(prompt("每日 maxRequests", "1000") || 1000);
        const r = await post("/api/frptunnel/keys", { name, models, maxConcurrency: maxc, limit: { window: "day", maxRequests: maxr } });
        if (r.secret) alert("这个 key 只显示一次，复制保存：\n" + r.secret);
        await loadKeys();
      };
      $id("frtLogs").textContent = "";
      loadSettings(); loadHistory(); refreshAll();
      j("/api/frptunnel/logs?tail=200").then((r) => { lastLogs = r.log || ""; paintLogs(); }).catch(() => {});
    },
    open() {
      if (!connectES() && !timer) timer = setInterval(refreshAll, 5000);
      if (!probeTimer) probeTimer = setInterval(loadProbe, 30000);
      loadProbe();
      refreshAll();
    },
    leave() { if (timer) { clearInterval(timer); timer = 0; } if (probeTimer) { clearInterval(probeTimer); probeTimer = 0; } if (es) { es.close(); es = null; } },
  });
});
