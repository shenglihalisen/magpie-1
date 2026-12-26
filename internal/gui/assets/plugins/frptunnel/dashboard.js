// FRP tunnel dashboard: pure render functions for the snapshot from
// /api/frptunnel/dashboard and the rest of the frptunnel API.
// Classic script (loaded before app.js), no imports.
(function () {
  const $ = (id) => document.getElementById(id);
  const e = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  };
  const fmtInt = (n) => (Number.isFinite(+n) ? (+n).toLocaleString() : "—");
  const fmtMoney = (n) => (Number.isFinite(+n) ? "$" + (+n).toFixed(4) : "—");
  const pct = (n) => (Number.isFinite(+n) ? Math.round(+n * 1000) / 10 + "%" : "—");

  function spark(values) {
    if (window.frptunnelChart) return window.frptunnelChart.sparkline(values || [], 70, 18);
    return e("span");
  }

  const lastKpi = {};

  function renderKpis(kpi, series, prev) {
    const box = $("frtKpis");
    if (!box) return;
    box.textContent = "";
    const k = kpi || {};
    const s = series || [];
    const rateSeries = s.map((p) => (p.requests ? (p.requests - (p.errors || 0)) / p.requests : null));
    const defs = [
      ["今日请求", fmtInt(k.requests), s.map((p) => p.requests)],
      ["成功率", k.successRate == null ? "—" : pct(k.successRate), rateSeries],
      ["Token", fmtInt(k.tokens), s.map((p) => p.tokens)],
      ["费用", fmtMoney(k.costUSD), s.map((p) => p.costUSD)],
      ["并发", fmtInt(k.activeConcurrency) + " / " + (k.maxConcurrency || "∞"), null],
      ["p95 时延", fmtInt(k.p95Ms) + " ms", null],
      ["TTFT p95", fmtInt(k.p95TTFTMs) + " ms", null],
    ];
    const fields = { "今日请求": "requests", "Token": "tokens", "费用": "costUSD" };
    for (const [label, value, vals] of defs) {
      const c = e("div", "frt-kpi");
      const v = e("div", "frt-kpi-value", value);
      if (lastKpi[label] !== undefined && lastKpi[label] !== value) {
        v.classList.add("frt-roll");
        v.addEventListener("animationend", () => v.classList.remove("frt-roll"), { once: true });
      }
      lastKpi[label] = value;
      c.append(e("div", "frt-kpi-label", label), v);
      if (label === "p95 时延" && k.avgMs != null) c.append(e("div", "frt-kpi-sub", "平均 " + fmtInt(k.avgMs) + " · p50 " + fmtInt(k.p50Ms) + " · 最大 " + fmtInt(k.maxMs) + " ms"));
      if (label === "TTFT p95" && k.avgTTFTMs != null) c.append(e("div", "frt-kpi-sub", "平均 " + fmtInt(k.avgTTFTMs) + " ms"));
      const fld = fields[label];
      if (fld && prev && prev[fld]) { const dd = Math.round(((+k[fld] - +prev[fld]) / +prev[fld]) * 1000) / 10;
        c.append(e("div", "frt-kpi-sub " + (dd >= 0 ? "frt-delta-up" : "frt-delta-down"), (dd >= 0 ? "↑ " : "↓ ") + Math.abs(dd) + "% 环比")); }
      if (vals && vals.some((v) => v != null)) c.append(spark(vals.map((v) => v == null ? 0 : v)));
      box.append(c);
    }
  }

  function renderErrors(errorTop) {
    const box = $("frtErrors");
    if (!box) return;
    box.textContent = "";
    if (!errorTop || !errorTop.length) { box.append(e("div", "frt-empty", "没有错误")); return; }
    for (const x of errorTop) box.append(e("span", "frt-chip frt-red", x.code + " ×" + x.count));
  }

  function renderAlerts(alerts) {
    const box = $("frtAlerts");
    if (!box) return;
    box.textContent = "";
    for (const a of alerts || []) box.append(e("div", "frt-alert" + (a.level === "error" ? " frt-red" : ""), "⚠ " + a.message));
  }

  function renderTunnels(d) {
    const box = $("frtTunnels");
    if (!box) return;
    box.textContent = "";
    const list = (d && d.tunnels) || [];
    if (!list.length) { box.append(e("div", "frt-empty", "还没有隧道 · 先在下方导入 frpc 配置")); return; }
    const t = e("table", "frt-table");
    const hr = e("tr");
    for (const h of ["名称", "类型", "本地", "远程", "状态", ""]) hr.append(e("th", "", h));
    const hd = e("thead"); hd.append(hr); t.append(hd);
    const tb = e("tbody");
    for (const x of list) {
      const r = e("tr");
      r.append(e("td", "frt-strong", x.name || "—"), e("td", "", x.type || "tcp"),
        e("td", "frt-mono", (x.localIP || "127.0.0.1") + ":" + x.localPort),
        e("td", "frt-mono", (d.serverAddr || "") + ":" + (x.remotePort || "—")),
        e("td", "", d.status === "running" ? "● online" : "○ " + (d.status || "stopped")));
      const cp = e("button", "frt-copy", "复制地址");
      cp.type = "button";
      cp.onclick = () => { const u = "http://" + (d.serverAddr || "") + ":" + (x.remotePort || "") + "/v1";
        navigator.clipboard && navigator.clipboard.writeText(u); cp.textContent = "已复制"; setTimeout(() => (cp.textContent = "复制地址"), 1200); };
      r.append(e("td", "", "")); r.lastChild.append(cp);
      tb.append(r);
    }
    t.append(tb); box.append(t);
  }

  function renderModels(byModel) {
    const box = $("frtModels");
    if (!box) return;
    box.textContent = "";
    const list = (byModel || []).slice(0, 6);
    if (!list.length) { box.append(e("div", "frt-empty", "还没有按模型的用量")); return; }
    const total = (byModel || []).reduce((a, m) => a + (+m.requests || 0), 0) || 1;
    box.append(e("h4", "frt-subhead", "模型 · Top"));
    const t = e("table", "frt-table");
    const hr = e("tr");
    for (const h of ["模型", "请求", "占比", "Token", "费用"]) hr.append(e("th", "", h));
    const hd = e("thead"); hd.append(hr); t.append(hd);
    const tb = e("tbody");
    for (const m of list) {
      const r = e("tr");
      r.append(e("td", "frt-mono", m.model), e("td", "", fmtInt(m.requests)), e("td", "", pct((+m.requests || 0) / total)),
        e("td", "", fmtInt(m.tokens)), e("td", "", fmtMoney(m.costUSD)));
      tb.append(r);
    }
    t.append(tb); box.append(t);
  }

  function renderKeys(keys) {
    const box = $("frtKeys");
    if (!box) return;
    box.textContent = "";
    const list = keys || [];
    if (!list.length) { box.append(e("div", "frt-empty", "还没有 API Key · 点「新建 Key」")); return; }
    for (const k of list) {
      const card = e("div", "frt-key" + (k.enabled ? "" : " frt-key-off"));
      const head = e("div", "frt-key-head");
      head.append(e("b", "", k.name || k.id), e("span", "frt-badge " + (k.enabled ? "frt-ok" : "frt-off"), k.enabled ? "启用" : "停用"));
      card.append(head);
      card.append(e("div", "frt-key-meta", "models: " + ((k.models || []).join(", ") || "—") + " · 并发 " + (k.maxConcurrency || 0) + (k.expiresAt ? " · 到期 " + k.expiresAt : "")));
      const used = k.used || {}, lim = k.limit || {};
      for (const [label, u, m, fmt] of [["请求", used.requests || 0, lim.maxRequests || 0, fmtInt], ["Token", used.tokens || 0, lim.maxTokens || 0, fmtInt], ["费用", used.costUSD || 0, lim.maxCostUSD || 0, fmtMoney]]) {
        const pctv = m > 0 ? Math.min(1, u / m) : 0;
        const row = e("div", "frt-meter");
        row.append(e("span", "frt-meter-label", label), e("span", "frt-meter-num", fmt(u) + (m > 0 ? " / " + fmt(m) : "")));
        const bar = e("i", "frt-bar"); const fill = e("i", "frt-bar-fill"); fill.style.width = (m > 0 ? pctv * 100 : 0) + "%";
        fill.className += pctv >= 0.9 ? " frt-red" : pctv >= 0.7 ? " frt-amber" : ""; bar.append(fill); row.append(bar); card.append(row);
      }
      const acts = e("div", "frt-key-meta", "");
      const mk = (label, fn) => { const b = e("button", "frt-copy", label); b.type = "button"; b.onclick = fn; return b; };
      acts.append(mk(k.enabled ? "停用" : "启用", async () => { await fetch("/api/frptunnel/keys/" + encodeURIComponent(k.id), { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ enabled: !k.enabled }) }); document.dispatchEvent(new Event("frtkeyschange")); }),
        mk("重置", async () => { await fetch("/api/frptunnel/keys/" + encodeURIComponent(k.id) + "/reset-usage", { method: "POST" }); document.dispatchEvent(new Event("frtkeyschange")); }),
        mk("删除", async () => { if (confirm("删除 key " + (k.name || k.id) + "?")) { await fetch("/api/frptunnel/keys/" + encodeURIComponent(k.id), { method: "DELETE" }); document.dispatchEvent(new Event("frtkeyschange")); } }));
      card.append(acts);
      box.append(card);
    }
  }

  function renderCalls(calls) {
    const box = $("frtCalls");
    if (!box) return;
    box.textContent = "";
    const list = (calls || []).slice(0, 12);
    if (!list.length) { box.append(e("div", "frt-empty", "还没有调用")); return; }
    const t = e("table", "frt-table");
    const hd = e("thead"), hr = e("tr");
    for (const h of ["时间", "Key", "来源", "模型", "状态", "耗时", "Token", "费用"]) hr.append(e("th", "", h));
    hd.append(hr); t.append(hd);
    const tb = e("tbody");
    for (const c of list) {
      const r = e("tr");
      r.className = "frt-callrow";
      r.title = "点击查看调用详情";
      r.onclick = () => document.dispatchEvent(new CustomEvent("frtcallpick", { detail: c.id }));
      let tm = "";
      try { tm = new Date(c.time).toLocaleTimeString(); } catch { tm = c.time || ""; }
      r.append(e("td", "", tm), e("td", "", c.keyName || c.keyId || "—"),
        e("td", "frt-source", (c.agent || "—") + (c.clientIp ? " · " + c.clientIp : "")),
        e("td", "frt-mono", c.model || c.path || "—"),
        e("td", c.status >= 400 ? "frt-red" : "frt-ok", c.status), e("td", "", fmtInt(c.latencyMs) + " ms"),
        e("td", "", fmtInt((c.promptTokens || 0) + (c.completionTokens || 0))), e("td", "", fmtMoney(c.costUSD || 0)));
      tb.append(r);
    }
    t.append(tb); box.append(t);
  }

  function renderCheck(c) {
    const box = $("frtCheck");
    if (!box) return;
    box.textContent = "";
    if (!c) { box.append(e("div", "frt-empty", "还没跑过自检")); return; }
    const head = e("div", "frt-check-head");
    head.append(e("b", "", c.level === "ok" ? "● 自检通过" : (c.level === "warn" ? "▲ 自检有提醒" : "✕ 自检发现问题")),
      e("span", "", " · " + JSON.stringify(c.counts || {})));
    box.append(head);
    for (const it of c.items || []) {
      box.append(e("div", "frt-check-item " + (it.level === "error" ? "frt-red" : it.level === "warn" ? "frt-amber" : ""), "[" + it.level + "] " + it.id + " — " + it.message + (it.hint ? " → " + it.hint : "")));
    }
  }

  window.frptunnelDashboard = { renderKpis, renderTunnels, renderModels, renderKeys, renderCalls, renderCheck, renderErrors, renderAlerts };
})();
