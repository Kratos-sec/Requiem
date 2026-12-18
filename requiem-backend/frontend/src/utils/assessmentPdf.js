import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { certificateObservation, displayType, inventoryAssets, observedValue } from './assetInventory.js';
import { domainScoreSummary, observedTls, quantumCategory, tlsCategory } from './assessments.js';
import { collectionFindings, observedDate, readableReason } from './evidenceDisplay.js';
import { buildPriorityActions } from './priorityActions.js';
import { PQC_COMPONENTS, reportTarget, scanCharts, scanObservationLabel } from './scanCharts.js';
import { chartRows, drawReportChart } from './reportCharts.js';
import { scopedReportExtras } from './reportScope.js';

const burgundy = [114, 28, 36];
const margin = 15;
const pageBottom = 278;
const bodyStyle = { fontSize: 9, cellPadding: 2.2, overflow: 'linebreak' };
const tableStyle = { styles: bodyStyle, headStyles: { fillColor: burgundy }, margin: { top: 17, bottom: 17, left: margin, right: margin } };
const text = value => String(value ?? '').replace(/[\u0000-\u0008\u000b-\u001f]/g, ' ').replace(/[–—]/g, '-').replace(/·/g, '|');

function title(doc, value, y) {
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.setTextColor(...burgundy);
  doc.text(value, margin, y);
}

function paragraph(doc, value, y, { size = 10, x = margin, width = 180 } = {}) {
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(size);
  doc.setTextColor(43, 49, 59);
  const lines = doc.splitTextToSize(text(value), width);
  doc.text(lines, x, y);
  return y + lines.length * (size * 0.43);
}

function startReport(doc, label, scanData, start = 23) {
  title(doc, `Requiem | ${label}`, start);
  let y = paragraph(doc, reportTarget(scanData), start + 8, { size: 11 });
  y = paragraph(doc, `${scanObservationLabel(scanData)} | Assessment ${scanData.assessment_version || 'unavailable'}`, y + 3);
  y = paragraph(doc, `Exported ${observedDate(new Date())}${scanData.stopped ? ' | Scan stopped; evidence may be incomplete.' : ''}`, y + 2, { size: 9 });
  if (scanData.scan_mode === 'tls_import') {
    y = paragraph(doc, 'Scope: imported host list. TLS and PQC evidence only.', y + 2, { size: 9 });
  }
  return y + 7;
}

function drawChart(doc, chart, x, y) {
  const peak = Math.max(1, ...chart.data.map(([, value]) => value));
  doc.setTextColor(...burgundy);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text(chart.name, x, y);
  chart.data.forEach(([label, value], index) => {
    const line = y + 7 + index * 9;
    paragraph(doc, label, line, { size: 9, x, width: 40 });
    doc.setFillColor(241, 229, 232);
    doc.rect(x + 42, line - 3, 32, 3.5, 'F');
    if (value > 0) {
      const tone = /unknown/i.test(label) ? [112, 125, 142] : burgundy;
      doc.setFillColor(...tone);
      doc.rect(x + 42, line - 3, 32 * value / peak, 3.5, 'F');
    }
    doc.text(String(value), x + 84, line, { align: 'right' });
  });
}

export function createExecutivePdf(scanData) {
  const doc = new jsPDF();
  const charts = scanCharts(scanData);
  let y = startReport(doc, 'Executive briefing', scanData);
  y = writeDomainScores(doc, scanData, y);
  const coverage = charts.quantum.slice(-2);
  const coverageLabel = chart => `${chart.name}: ${chart.data[0][1]} with evidence, ${chart.data[1][1]} unknown.${chart.note ? ' ' + chart.note : ''}`;
  y = paragraph(doc, `${charts.assets.length} assets | TLS security: ${scanData.assessment_summary?.tls || 'Unknown'} | Quantum readiness: ${scanData.assessment_summary?.quantum || 'Unknown'}`, y, { size: 11 });
  for (const chart of coverage) y = paragraph(doc, coverageLabel(chart), y + 2);
  y += 10;
  drawChart(doc, charts.tls[0], margin, y);
  drawChart(doc, charts.quantum[0], 110, y);
  y += 51;
  y += 4;
  title(doc, 'Priority actions', y);
  const actions = buildPriorityActions(scanData).slice(0, 5);
  if (actions.length) {
    autoTable(doc, {
      ...tableStyle, startY: y + 4,
      head: [['Priority', 'Action or evidence gap']],
      body: actions.map(action => [action.severity === 'Unknown' ? 'Evidence gap' : action.severity, text(action.title)]),
      columnStyles: { 0: { cellWidth: 26 } }, rowPageBreak: 'avoid',
    });
  } else paragraph(doc, 'No action was recorded in the available evidence.', y + 7);
  numberPages(doc, 'Executive briefing');
  return doc;
}

function writeDomainScores(doc, scanData, y, detailed = false) {
  const scores = scanData.assessment_summary?.domain_scores;
  for (const [dimension, label] of [['tls', 'TLS security'], ['quantum', 'PQC posture']]) {
    const score = scores?.[dimension];
    y = paragraph(doc, `${label} domain score: ${domainScoreSummary(scanData, dimension)}`, y, { size: 11 });
    if (score?.hosts) {
      const hosts = score.hosts;
      y = paragraph(doc, `${hosts.assessed}/${hosts.total} hosts assessed | ${hosts.complete} complete, ${hosts.partial} partial, ${hosts.unassessed} without evidence | ${score.checks.completed}/${score.checks.total} checks with evidence`, y, { size: 9 });
      if (score.deductions.some(deduction => deduction.severity === 'Critical')) {
        y = paragraph(doc, 'Critical finding confirmed.', y, { size: 9 });
      }
      if (detailed && score.deductions.length) {
        autoTable(doc, {
          ...tableStyle, startY: y + 1, rowPageBreak: 'avoid',
          head: [['Confirmed issue', 'Severity', 'Points', 'Affected / assessed', 'Unknown']],
          body: score.deductions.map(finding => [
            text(finding.reason), finding.severity, finding.points, `${finding.affected}/${finding.assessed}`, finding.unknown,
          ]),
        });
        y = doc.lastAutoTable.finalY + 6;
      }
    }
    y += 3;
  }
  return scores?.version ? paragraph(doc, `Domain scoring policy ${scores.version}`, y, { size: 9 }) + 2 : y;
}

function numberPages(doc, label) {
  const pages = doc.getNumberOfPages();
  for (let page = 1; page <= pages; page += 1) {
    doc.setPage(page);
    doc.setDrawColor(216, 207, 203);
    doc.line(margin, 283, 195, 283);
    paragraph(doc, `Requiem | ${label}`, 289, { size: 8 });
    doc.text(`${page} / ${pages}`, 195, 289, { align: 'right' });
  }
}

function assetRows(asset, scanData, reference) {
  const certificate = certificateObservation(asset);
  const key = [certificate.algorithm, certificate.bits && `${certificate.bits}-bit`].filter(Boolean).join(' ');
  const certPart = (value, source) => (value || 'Unknown') + (source ? ` (${source})` : '');
  const rows = [
    ['Observed', '', observedDate(asset.assessments?.observed_at || scanData.observed_at)],
    ['Negotiation evidence', '', `Protocol: ${observedTls(asset)}${asset.assessments?.hybrid_tls13_observed && asset.tls_version !== 'TLSv1.3' ? ' (OpenSSL hybrid handshake)' : ''} | Recorded cipher: ${observedValue(asset.cipher) || 'unknown'}`],
    ['Certificate', '', `Key: ${key || 'Unknown'}\nIssuer: ${certPart(certificate.issuer, certificate.issuerSource)}\nExpiry: ${certPart(certificate.expiry, certificate.expirySource)}`],
    ['Services', '', [...new Set((asset.services || []).map(row => [row.product || row.service, row.version].filter(Boolean).join(' ')).filter(Boolean))].join(', ') || 'Unknown'],
  ];
  for (const [dimension, label, category] of [['tls', 'TLS security', tlsCategory(asset)], ['quantum', 'Quantum readiness', quantumCategory(asset)]]) {
    const result = asset.assessments?.[dimension];
    const coverage = result?.coverage;
    rows.push([label, category, coverage ? `${coverage.completed}/${coverage.total} checks with evidence; ${coverage.unknown} unknown.` : 'No recorded check inventory.']);
    if (dimension === 'quantum' && result?.components) {
      for (const [id, name] of PQC_COMPONENTS) rows.push([name, result.components[id]?.category || 'Unknown', '']);
    }
    for (const finding of collectionFindings(asset, dimension)) {
      const source = reference(finding.source);
      rows.push([
        finding.checks.length > 1 ? 'Shared result' : finding.id.replaceAll('_', ' '),
        finding.status,
        finding.reason + (finding.checks.length > 1 ? ` Affected checks: ${finding.checks.join(', ')}.` : '') + (source ? ` [${source}]` : ''),
      ]);
    }
  }
  return rows.map(row => row.map(text));
}

function writeTechnical(doc, scanData, { includeDomainScores = true } = {}) {
  const assets = inventoryAssets(scanData);
  let y = startReport(doc, 'Technical evidence', scanData);
  if (includeDomainScores) y = writeDomainScores(doc, scanData, y, true);
  y = paragraph(doc, `${assets.length} assets | TLS security: ${scanData.assessment_summary?.tls || 'Unknown'} | Quantum readiness: ${scanData.assessment_summary?.quantum || 'Unknown'}`, y) + 5;
  const references = new Map();
  function reference(url) {
    if (!/^https?:\/\//i.test(url || '')) return null;
    if (!references.has(url)) references.set(url, references.size + 1);
    return references.get(url);
  }
  for (const asset of assets) {
    if (y > pageBottom - 42) {
      doc.addPage();
      y = 20;
    }
    autoTable(doc, {
      ...tableStyle, startY: y, rowPageBreak: 'avoid', showHead: 'everyPage',
      head: [[{ content: text(asset.domain), colSpan: 3 }], ['Evidence / check', 'Result', 'Observation / explanation']],
      body: assetRows(asset, scanData, reference),
      columnStyles: { 0: { cellWidth: 42 }, 1: { cellWidth: 36 } },
    });
    y = doc.lastAutoTable.finalY + 6;
  }
  if (!assets.length) paragraph(doc, 'No asset evidence is available for this scan.', y);
  if (references.size) {
    if (y > pageBottom - 40) { doc.addPage(); y = 20; }
    title(doc, 'Assessment rule references', y);
    autoTable(doc, {
      ...tableStyle, startY: y + 4, rowPageBreak: 'avoid',
      head: [['Ref', 'Source URL']],
      body: [...references].map(([url, id]) => [id, url]),
      columnStyles: { 0: { cellWidth: 16 } },
    });
  }
}

export function createTechnicalPdf(scanData) {
  const doc = new jsPDF();
  writeTechnical(doc, scanData);
  numberPages(doc, 'Technical evidence');
  return doc;
}

function beginSection(doc, heading) {
  doc.addPage();
  title(doc, heading, 23);
  return 30;
}

function reportTable(doc, startY, head, body) {
  autoTable(doc, {
    ...tableStyle,
    startY,
    head: [head],
    body: body.map(row => row.map(value => text(value ?? 'Unknown') || '—')),
    showHead: 'everyPage',
    rowPageBreak: 'avoid',
  });
  return doc.lastAutoTable.finalY + 7;
}

function appendCharts(doc, charts) {
  for (const [label, cards] of [
    ['Asset discovery charts', charts.inventory],
    ['TLS and certificate charts', [...charts.tls, charts.quantum.at(-2)]],
    ['PQC posture charts', [charts.quantum[0], charts.pqcComponents, charts.quantum.at(-1)]],
  ]) {
    let y = beginSection(doc, label);
    for (const chart of cards) {
      // Space for wrapped category labels and exact-count tables.
      const chartSpace = chart.series ? 60 : chart.data.length > 7 ? 75 : 55;
      if (y + chartSpace > pageBottom) y = beginSection(doc, `${label}, continued`);
      y = drawReportChart(doc, chart, y + 3, paragraph);
      if (chart.data.length > 7) {
        y = reportTable(doc, y, ['Category', ...(chart.series || [chart.unit || 'Assets'])],
          chartRows(chart).map(([name, counts]) => [name, ...(Array.isArray(counts) ? counts : [counts])]));
      }
      if (chart.note) y = paragraph(doc, chart.note, y, { size: 9 }) + 4;
      y += 4;
    }
  }
}

function appendInventory(doc, assets) {
  const y = beginSection(doc, 'Asset discovery and network inventory');
  paragraph(doc, 'Observed services and addresses from the selected scan. Missing port or service evidence remains unknown.', y, { size: 9 });
  reportTable(doc, y + 7, ['Host', 'Type', 'Address / discovery evidence', 'Observed ports and services'], assets.map(asset => {
    const ports = Object.entries(asset.ports || {}).filter(([, open]) => open).map(([port]) => port);
    const services = (asset.services || []).map(service =>
      [service.port, service.service, service.product, service.version].filter(Boolean).join(' ')).filter(Boolean);
    const discovery = [asset.ip, asset.live_httpx ? 'HTTP probe observed' : '', asset.certificate_discovery_source].filter(Boolean);
    return [asset.domain, displayType(asset), discovery.join('\n') || 'Unknown',
      [ports.length ? `Ports: ${ports.join(', ')}` : '', ...new Set(services)].filter(Boolean).join('\n') || 'Unknown'];
  }));

  const cbomY = beginSection(doc, 'Cryptographic bill of materials');
  reportTable(doc, cbomY, ['Host', 'Observed TLS / cipher', 'Key', 'Issuer and expiry', 'PQC readiness'], assets.map(asset => {
    const cert = certificateObservation(asset);
    return [
      asset.domain, [observedTls(asset), observedValue(asset.cipher)].filter(Boolean).join('\n'),
      [cert.algorithm, cert.bits ? `${cert.bits}-bit` : ''].filter(Boolean).join(' ') || 'Unknown',
      [
        cert.issuer ? [cert.issuer, cert.issuerSource].filter(Boolean).join(' | ') : 'Issuer unknown',
        cert.expiry ? [cert.expiry, cert.expirySource].filter(Boolean).join(' | ') : 'Expiry unknown',
      ].join('\n'), quantumCategory(asset),
    ];
  }));
}

function appendSupplementalEvidence(doc, scanData, extras) {
  const { vulnerabilities, threats } = scopedReportExtras(scanData, extras);
  let y = beginSection(doc, 'Supplemental findings');
  y = paragraph(doc, 'These results come from separate collections linked to the selected scope. Their observation dates may differ from the posture scan.', y, { size: 9 }) + 7;
  y = paragraph(doc, 'Vulnerability findings', y, { size: 11 }) + 3;
  if (vulnerabilities.length) {
    y = reportTable(doc, y, ['Host', 'Finding', 'Severity', 'Rule identifier', 'Observed'], vulnerabilities.map(row =>
      [row.host, readableReason(row.name), row.severity, row.rule, observedDate(row.date)]));
  } else {
    y = paragraph(doc, 'No vulnerability findings linked to this scan scope are available for export.', y, { size: 9 }) + 7;
  }
  if (y > 230) y = beginSection(doc, 'Supplemental findings, continued');
  y = paragraph(doc, 'Lookalike domain observations', y, { size: 11 }) + 3;
  if (threats.length) {
    y = reportTable(doc, y, ['Domain', 'Type', 'Observed address', 'Mail records', 'Similarity', 'Risk'], threats.map(row =>
      [row.domain, row.type, row.ip || row.dns_a, row.has_mx === true ? 'Yes' : row.has_mx === false ? 'No' : 'Unknown', row.similarity, row.risk]));
  } else {
    y = paragraph(doc, 'No lookalike-domain evidence linked to this scan scope is available for export.', y, { size: 9 }) + 7;
  }
  const findings = scanData.compliance?.findings;
  if (!Array.isArray(findings) || !findings.length) return;
  if (y > 220) y = beginSection(doc, 'Recorded compliance indicators');
  else y = paragraph(doc, 'Recorded compliance indicators', y, { size: 11 }) + 3;
  y = paragraph(doc, 'Review these automated indicators against your requirements. This section is not a compliance determination.', y, { size: 9 }) + 4;
  reportTable(doc, y, ['Host', 'Framework tags', 'Recorded indicator'], findings.map(row =>
    [row.domain, (row.compliance_flags || []).join(', '), readableReason(row.compliance_reason)]));
}

export function createCompleteScanPdf(scanData, extras = {}) {
  const doc = new jsPDF();
  const charts = scanCharts(scanData);
  let y = startReport(doc, 'Complete scan report', scanData);
  y = writeDomainScores(doc, scanData, y, true);
  if (y > 235) y = beginSection(doc, 'Priority actions');
  else {
    title(doc, 'Priority actions', y);
    y += 6;
  }
  const actions = buildPriorityActions(scanData);
  if (actions.length) reportTable(doc, y, ['Priority', 'Action or evidence gap'], actions.map(action =>
    [action.severity === 'Unknown' ? 'Evidence gap' : action.severity, action.title]));
  else paragraph(doc, 'No priority actions recorded in the available evidence.', y);
  appendCharts(doc, charts);
  appendInventory(doc, charts.assets);
  doc.addPage();
  writeTechnical(doc, scanData, { includeDomainScores: false });
  appendSupplementalEvidence(doc, scanData, extras);
  numberPages(doc, 'Complete scan report');
  return doc;
}

export function downloadCompleteScanReport(scanData, extras) {
  const target = reportTarget(scanData).replace(/[^a-z0-9._-]+/gi, '_').slice(0, 60);
  const date = new Date().toISOString().slice(0, 10);
  createCompleteScanPdf(scanData, extras).save(`REQUIEM_Complete_${target}_${date}.pdf`);
}

export function downloadScanReport(scanData, kind) {
  const executive = kind === 'Executive';
  const doc = executive ? createExecutivePdf(scanData) : createTechnicalPdf(scanData);
  const date = new Date().toISOString().slice(0, 10);
  doc.save(`REQUIEM_${kind}_Report_${date}.pdf`);
}
