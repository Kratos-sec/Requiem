const TRACE = /traceback \(most recent call last\)|site-packages[\\/]|\bFile ["'][A-Za-z]:[\\/]|\b[A-Za-z]:[\\/]|\/(?:home|Users|usr|opt|tmp|var)\//i;
const PROTOCOLS = new Set(['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3']);

export function readableReason(reason) {
  const value = String(reason || '').trim();
  if (TRACE.test(value)) return 'The scanner reported an internal or connection error. Evidence is unavailable.';
  if (/SSLyze .*no usable server JSON/i.test(value)) return 'SSLyze did not return usable server results.';
  return value || 'Evidence is unavailable.';
}

export function displayFindings(result) {
  const known = new Map();
  for (const finding of result?.findings || []) {
    const reason = readableReason(finding.reason);
    const key = JSON.stringify([finding.status, reason, finding.source]);
    const entry = known.get(key);
    if (entry) entry.checks.push(finding.id);
    else known.set(key, { ...finding, reason, checks: [finding.id] });
  }
  return [...known.values()];
}

export function collectionFindings(asset, dimension) {
  const findings = displayFindings(asset.assessments?.[dimension]);
  if (dimension === 'tls') {
    const shared = findings.find(finding => finding.status === 'unknown' &&
      finding.checks.filter(id => PROTOCOLS.has(id)).length >= 2);
    if (shared) return [shared, ...findings.filter(finding => finding !== shared)];
  }
  return findings;
}

export function observedDate(value) {
  const date = new Date(value || '');
  return Number.isNaN(date.valueOf()) ? 'Date unavailable' : new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium', timeStyle: 'short', timeZone: 'UTC',
  }).format(date) + ' UTC';
}
