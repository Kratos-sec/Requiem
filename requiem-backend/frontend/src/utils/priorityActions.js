import { inventoryAssets } from './assetInventory.js';
import { collectionFindings } from './evidenceDisplay.js';

const humanizeHeaderInsight = (text) => {
  const raw = String(text || '').trim();
  if (!raw) return raw;

  const cspMatch = raw.match(/^CSP missing on (\d+)\/(\d+) assets?$/i);
  if (cspMatch) {
    const missing = Number(cspMatch[1]);
    const total = Number(cspMatch[2]);
    return `Content Security Policy is missing on ${missing} of ${total} assets. This means browsers are not being told which scripts and resources are allowed to load.`;
  }

  const hstsMatch = raw.match(/^HSTS not enabled on (\d+)\/(\d+) assets?$/i);
  if (hstsMatch) {
    const missing = Number(hstsMatch[1]);
    const total = Number(hstsMatch[2]);
    return `HTTP Strict Transport Security is not enabled on ${missing} of ${total} assets. Without it, browsers may still try insecure HTTP connections first.`;
  }

  if (/TLS 1\.2\+ requirements/i.test(raw)) {
    return raw.replace(
      /All assets meet TLS 1\.2\+ requirements\./i,
      'All scanned assets currently meet TLS 1.2+ requirements. Browsers and clients are consistently using modern transport security.'
    );
  }

  return raw;
};

export function buildPriorityActions(scanData = {}) {
  const assets = inventoryAssets(scanData);
  const actions = assets.flatMap(asset => ['tls', 'quantum'].flatMap(dimension => {
    const assessment = asset.assessments?.[dimension];
    const confirmed = assessment?.score?.deductions ??
      collectionFindings(asset, dimension).filter(finding => finding.status === 'fail');
    return confirmed.map(finding => ({
      title: `${asset.domain} — ${finding.reason}`,
      severity: finding.severity || 'Unrated',
      points: finding.points || 0,
      icon: dimension === 'tls' ? 'security' : 'memory',
    }));
  })).sort((a, b) => b.points - a.points);
  const seen = new Set();
  const unique = actions.filter(({ title }) => {
    if (seen.has(title)) return false;
    seen.add(title);
    return true;
  });
  const coverageActions = assets.flatMap(asset => {
    const tls = asset.assessments?.tls;
    const quantum = asset.assessments?.quantum;
    if (!tls?.coverage?.unknown && !quantum?.coverage?.unknown) return [];
    const shared = collectionFindings(asset, 'tls').find(finding => finding.status === 'unknown' && finding.checks.length > 1);
    return [{
      title: `${asset.domain} — ${shared?.reason || 'Some assessment evidence is missing.'}`,
      severity: 'Unknown',
      icon: 'manage_search',
    }];
  });
  return [...unique, ...coverageActions].slice(0, 12);
}

export function humanizeInsight(text) {
  return humanizeHeaderInsight(text);
}
