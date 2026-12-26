// Tiny dependency-free SVG chart helpers for the FRP tunnel dashboard.
(function () {
  const NS = "http://www.w3.org/2000/svg";
  function sv(tag, attrs) {
    const n = document.createElementNS(NS, tag);
    for (const k in attrs || {}) n.setAttribute(k, attrs[k]);
    return n;
  }
  function sparkline(values, w = 70, h = 18) {
    const svg = sv("svg", { class: "frt-spark", viewBox: "0 0 70 18", width: w, height: h, "aria-hidden": "true" });
    const v = (values || []).map(Number).filter(Number.isFinite);
    if (!v.length) return svg;
    const max = Math.max(...v, 1), n = v.length;
    const pts = v.map((x, i) => (n === 1 ? 35 : (i / (n - 1)) * 68 + 1) + "," + (17 - (x / max) * 16)).join(" ");
    svg.append(sv("polyline", { points: pts, fill: "none", stroke: "currentColor", "stroke-width": "1.4", "stroke-linejoin": "round" }));
    return svg;
  }
  function area(series, opts) {
    const width = (opts && opts.width) || 880, height = (opts && opts.height) || 180, pad = 22, pb = 20;
    const svg = sv("svg", { class: "frt-chart", viewBox: "0 0 " + width + " " + height, role: "img", "aria-label": "请求数趋势" });
    const s = series || [];
    if (!s.length) return svg;
    const max = Math.max(1, ...s.map((x) => +x.requests || 0));
    const x = (i) => pad + (i / Math.max(1, s.length - 1)) * (width - pad * 2);
    const y = (v) => height - pb - (v / max) * (height - pad - pb);
    const pts = s.map((p, i) => x(i) + "," + y(+p.requests || 0));
    // area fill
    const d = "M " + pad + "," + (height - pb) + " L " + pts.join(" L ") + " L " + (width - pad) + "," + (height - pb) + " Z";
    svg.append(sv("path", { d, class: "frt-chart-area" }));
    svg.append(sv("polyline", { points: pts.join(" "), fill: "none", class: "frt-chart-line" }));
    const maxT = Math.max(1, ...s.map((x) => +x.tokens || 0));
    const ptst = s.map((p, i) => x(i) + "," + (height - pb - (+p.tokens || 0) / maxT * (height - pad - pb))).join(" ");
    svg.append(sv("polyline", { points: ptst, fill: "none", class: "frt-chart-line2" }));
    // baseline
    svg.append(sv("line", { x1: pad, y1: height - pb, x2: width - pad, y2: height - pb, class: "frt-chart-axis" }));
    // peak label
    const t = sv("text", { x: pad, y: 12, class: "frt-chart-label" });
    t.textContent = "峰值 " + max + " 次/桶";
    svg.append(t);
    return svg;
  }
  function stacked(series, names, width = 880, height = 120) {
    const svg = sv("svg", { class: "frt-chart", viewBox: "0 0 " + width + " " + height, role: "img", "aria-label": "按模型请求堆叠图" });
    const s = series || [];
    if (!s.length) return svg;
    const totals = {};
    for (const p of s) for (const [k, v] of Object.entries(p.models || {})) totals[k] = (totals[k] || 0) + v;
    const top = (names && names.length ? names : Object.keys(totals).sort((a, b) => totals[b] - totals[a]).slice(0, 4));
    const totalAt = s.map((p) => Object.values(p.models || {}).reduce((a, v) => a + v, 0));
    const maxTotal = Math.max(1, ...totalAt);
    const x = (i) => 2 + (i / Math.max(1, s.length - 1)) * (width - 4);
    const bottom = new Array(s.length).fill(0);
    top.forEach((n, idx) => {
      const tops = s.map((p, i) => bottom[i] + ((p.models || {})[n] || 0) / maxTotal * (height - 2));
      const d = tops.map((v, i) => (i ? "L" : "M") + x(i) + "," + (height - v)).join(" ") + " L" + x(s.length - 1) + "," + height + " L" + x(0) + "," + height + " Z";
      svg.append(sv("path", { d, class: "frt-stack frt-stack-" + (idx % 5), "data-model": n }));
      for (let i = 0; i < s.length; i++) bottom[i] = tops[i];
    });
    return svg;
  }
  window.frptunnelChart = { sparkline, area, stacked };
})();
