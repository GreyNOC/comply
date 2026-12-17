// Dependency-free SVG charts for the Comply console.

import { esc, fmtNumber } from "./ui.js";

function niceStep(raw) {
  const candidates = [1, 2, 4, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000];
  for (const candidate of candidates) {
    if (candidate >= raw) return candidate;
  }
  return Math.pow(10, Math.ceil(Math.log10(raw)));
}

export function renderDecisionChart(series = []) {
  const W = 760;
  const H = 286;
  const margin = { top: 16, right: 12, bottom: 54, left: 42 };
  const plotW = W - margin.left - margin.right;
  const plotH = H - margin.top - margin.bottom;
  const n = Math.max(series.length, 1);
  const maxTotal = Math.max(...series.map((d) => d.total || 0), 0);
  const rawStep = Math.max(maxTotal, 1) / 4;
  const step = niceStep(rawStep);
  const yMax = step * 4;
  const band = plotW / n;
  const barW = Math.min(38, band * 0.44);

  const y = (value) => margin.top + plotH - (value / yMax) * plotH;

  let grid = "";
  for (let i = 0; i <= 4; i += 1) {
    const value = step * i;
    const yy = y(value);
    grid += `
      <line x1="${margin.left}" y1="${yy}" x2="${W - margin.right}" y2="${yy}" stroke="${i === 0 ? "#D9D4C9" : "#ECE8DF"}" stroke-width="1" ${i === 0 ? "" : 'stroke-dasharray="3 4"'} />
      <text x="${margin.left - 10}" y="${yy + 4}" text-anchor="end" class="chart-axis-text">${fmtNumber(value)}</text>
    `;
  }

  let bars = "";
  series.forEach((d, index) => {
    const cx = margin.left + band * index + band / 2;
    const x = cx - barW / 2;
    const segments = [
      { key: "allowed", value: d.allowed || 0, fill: "url(#gradAllowed)" },
      { key: "require_approval", value: d.require_approval || 0, fill: "url(#gradWarn)" },
      { key: "denied", value: d.denied || 0, fill: "url(#gradDeny)" },
    ].filter((s) => s.value > 0);
    const title = `${d.display || d.label || d.date}: ${d.total || 0} decision${d.total === 1 ? "" : "s"} — ${d.allowed || 0} allowed, ${d.require_approval || 0} approval required, ${d.denied || 0} denied`;

    let cursorBottom = margin.top + plotH;
    let rects = "";
    segments.forEach((seg, segIndex) => {
      const h = (seg.value / yMax) * plotH;
      const topY = cursorBottom - h;
      const gap = segIndex < segments.length - 1 ? 2 : 0;
      const renderedH = Math.max(2, h - gap);
      const isTop = segIndex === segments.length - 1;
      const rx = isTop ? 5 : 3;
      rects += `<rect x="${x.toFixed(2)}" y="${topY.toFixed(2)}" width="${barW.toFixed(2)}" height="${renderedH.toFixed(2)}" rx="${rx}" fill="${seg.fill}" />`;
      cursorBottom = topY;
    });

    const label = d.label || "";
    const display = d.display || "";
    bars += `
      <g class="chart-bar">
        <title>${esc(title)}</title>
        <rect x="${(cx - barW / 2).toFixed(2)}" y="${margin.top}" width="${barW.toFixed(2)}" height="${plotH}" rx="6" fill="#F3F0E9" />
        ${rects}
        <text x="${cx.toFixed(2)}" y="${margin.top + plotH + 22}" text-anchor="middle" class="chart-day-label">${esc(label)}</text>
        <text x="${cx.toFixed(2)}" y="${margin.top + plotH + 38}" text-anchor="middle" class="chart-date-label">${esc(display)}</text>
      </g>
    `;
  });

  return `
    <svg class="decision-chart" viewBox="0 0 ${W} ${H}" role="img" aria-label="Stacked bar chart of authorization decisions over the last seven days" preserveAspectRatio="xMidYMid meet">
      <defs>
        <linearGradient id="gradAllowed" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#3AA57F"/>
          <stop offset="100%" stop-color="#1D7C5C"/>
        </linearGradient>
        <linearGradient id="gradWarn" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#F4B95D"/>
          <stop offset="100%" stop-color="#DD9523"/>
        </linearGradient>
        <linearGradient id="gradDeny" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#E98379"/>
          <stop offset="100%" stop-color="#CE4B43"/>
        </linearGradient>
      </defs>
      ${grid}
      ${bars}
    </svg>
  `;
}

export function renderSparkline(values = [], color = "#1F7A5C") {
  const nums = values.map((v) => Number(v) || 0);
  if (!nums.length) return "";
  const W = 92;
  const H = 30;
  const pad = 3;
  const max = Math.max(...nums, 1);
  const min = Math.min(...nums, 0);
  const span = Math.max(max - min, 1);
  const points = nums.map((v, i) => {
    const x = pad + (i / Math.max(nums.length - 1, 1)) * (W - pad * 2);
    const y = H - pad - ((v - min) / span) * (H - pad * 2);
    return [x, y];
  });
  const line = points.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const area = `${line} L${points[points.length - 1][0].toFixed(1)},${H} L${points[0][0].toFixed(1)},${H} Z`;
  return `
    <svg class="sparkline" viewBox="0 0 ${W} ${H}" aria-hidden="true" preserveAspectRatio="none">
      <path d="${area}" fill="${color}" opacity="0.10"/>
      <path d="${line}" fill="none" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
  `;
}
