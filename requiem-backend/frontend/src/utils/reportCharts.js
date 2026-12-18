const palette = ['#9f4050', '#2475a2', '#8b62a4', '#146e6b', '#9a5d13', '#554263'];
const tones = {
  Unknown: '#94a3b8', 'Unknown checks': '#94a3b8', 'Needs attention': '#b91c1c',
  'Migration needed': '#b91c1c', Expired: '#b91c1c', 'Partial readiness': '#b37413',
  'Meets baseline': '#047857', 'PQC observed': '#047857', 'Checks with evidence': '#047857',
  'Suitable strength observed': '#176b8e',
};
const color = (label, index) => tones[label] || palette[index % palette.length];

function ring(doc, x, y, data) {
  const total = data.reduce((sum, [, value]) => sum + value, 0);
  if (!total) return;
  let angle = -Math.PI / 2;
  data.forEach(([label, value], index) => {
    if (!value) return;
    const span = value * 2 * Math.PI / total;
    const steps = Math.max(2, Math.ceil(span / 0.065));
    const point = (radius, turn) => [x + radius * Math.cos(turn), y + radius * Math.sin(turn)];
    const points = [];
    for (let i = 0; i <= steps; i += 1) points.push(point(14, angle + span * i / steps));
    for (let i = steps; i >= 0; i -= 1) points.push(point(9, angle + span * i / steps));
    const offsets = points.slice(1).map(([px, py], i) => [px - points[i][0], py - points[i][1]]);
    doc.setFillColor(color(label, index));
    doc.lines(offsets, ...points[0], [1, 1], 'F', true);
    angle += span;
  });
  doc.setTextColor(45, 54, 65);
  doc.setFontSize(10);
  doc.text(String(total), x, y + 1.2, { align: 'center' });
}

export function chartRows(chart) {
  if (chart.kind === 'ranked') return [...chart.data].sort((a, b) => b[1] - a[1]);
  return chart.data;
}

export function drawReportChart(doc, chart, y, paragraph) {
  const rows = chartRows(chart).slice(0, 7);
  const unit = chart.unit || 'assets';
  const total = chart.assetTotal ?? chart.data.reduce((sum, [, value]) => sum + value, 0);
  y = paragraph(doc, `${chart.name} | ${total} ${unit}`, y, { size: 11 });
  if (!total) return paragraph(doc, 'No observations are recorded.', y + 2, { size: 9 }) + 3;

  if (chart.series || chart.kind === 'columns') {
    const series = chart.series || [];
    const peak = Math.max(1, ...rows.flatMap(([, value]) => Array.isArray(value) ? value : [value]));
    const baseline = y + 25;
    const width = 168 / rows.length;
    doc.setDrawColor(175, 182, 191);
    doc.line(20, baseline, 188, baseline);
    rows.forEach(([label, value], i) => {
      const values = Array.isArray(value) ? value : [value];
      const step = (width - 8) / values.length;
      values.forEach((count, j) => {
        const x = 24 + i * width + j * step;
        const height = count * 20 / peak;
        doc.setFillColor(color(series[j] || label, series.length ? j : i));
        if (count) doc.rect(x, baseline - height, Math.min(11, step - 1), height, 'F');
      });
      const shortLabel = label.length > 14 ? label.slice(0, 13) + '.' : label;
      doc.setFontSize(7);
      doc.setTextColor(45, 54, 65);
      doc.text(shortLabel.replace(/[–—]/g, '-'), 20 + i * width + width / 2, baseline + 3.5, { align: 'center' });
    });
    let next = baseline + 9;
    if (series.length) {
      const step = 174 / series.length;
      series.forEach((label, index) => {
        const x = 16 + index * step;
        doc.setFillColor(color(label, index));
        doc.rect(x, next - 2, 2.5, 2.5, 'F');
        paragraph(doc, label, next, { x: x + 4, width: step - 5, size: 7.5 });
      });
      next += 7;
    }
    for (const [label, value] of rows) {
      const values = Array.isArray(value) ? value : [value];
      const description = series.length ? values.map((n, i) => `${series[i]} ${n}`).join(' | ') : values[0];
      next = paragraph(doc, `${label}: ${description}`, next, { size: 8 });
    }
    return next + 4;
  }

  if (chart.kind === 'donut') ring(doc, 31, y + 15, chart.data);
  let line = y + 3;
  const peak = Math.max(1, ...chart.data.map(([, value]) => value));
  rows.forEach(([label, value], index) => {
    doc.setFillColor(color(label, index));
    if (chart.kind === 'donut') {
      doc.rect(53, line - 2.5, 2.5, 2.5, 'F');
      line = paragraph(doc, `${label}: ${value}`, line, { x: 58, width: 135, size: 8.5 });
    } else {
      const bottom = paragraph(doc, `${label}: ${value}`, line, { x: 16, width: 112, size: 8.5 });
      if (value) doc.rect(132, line - 2.5, 60 * value / peak, 2.5, 'F');
      line = bottom + 0.5;
    }
  });
  if (chart.data.length > rows.length) {
    line = paragraph(doc, 'Additional categories are listed in the chart data table.', line, { x: 58, width: 135, size: 8 });
  }
  return Math.max(line, y + (chart.kind === 'donut' ? 30 : 0)) + 5;
}
