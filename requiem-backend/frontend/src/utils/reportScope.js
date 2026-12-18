import { inventoryAssets } from './assetInventory.js';

function hostname(value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  try {
    const url = new URL(raw.includes('://') ? raw : `https://${raw}`);
    return url.hostname.toLowerCase().replace(/\.$/, '');
  } catch {
    return '';
  }
}

const list = value => Array.isArray(value) ? value.filter(row => row && typeof row === 'object') : [];

export function scopedReportExtras(scanData, extras = {}) {
  const target = hostname(scanData.domain || scanData.target);
  const scope = new Set(inventoryAssets(scanData).map(asset => hostname(asset.domain)).filter(Boolean));
  if (target) scope.add(target);

  const vulnerabilities = new Map();
  for (const row of [...list(scanData.vulnerabilities), ...list(extras.nucleiResults)]) {
    const host = hostname(row.matched || row['matched-at'] || row.host || row.domain);
    if (!scope.has(host)) continue;
    const name = row.name || row.info?.name || 'Unnamed finding';
    const severity = row.severity || row.info?.severity || 'Unknown';
    const rule = row.template || row['template-id'] || '';
    const key = JSON.stringify([host, name, severity, rule]);
    vulnerabilities.set(key, { host, name, severity, rule, date: row.observed_at || row.timestamp });
  }

  const expectedThreatTarget = hostname(extras.threatSummary?.domain || extras.threatSummary?.target);
  const external = list(extras.threatResults);
  const tracked = target && (
    expectedThreatTarget
      ? expectedThreatTarget === target
      : external.some(row => row.type === '*original' && hostname(row.domain) === target)
  );
  const threats = new Map();
  for (const row of [...list(scanData.threat_surface), ...(tracked ? external : [])]) {
    const domain = hostname(row.domain);
    if (domain) threats.set(domain, { ...row, domain });
  }
  return { vulnerabilities: [...vulnerabilities.values()], threats: [...threats.values()] };
}
