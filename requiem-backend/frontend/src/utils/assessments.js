export const TLS_CATEGORIES = ['Meets baseline', 'Needs attention', 'Unknown'];
export const QUANTUM_CATEGORIES = ['Migration needed', 'Partial readiness', 'PQC observed', 'Unknown'];

export const tlsCategory = (asset) => asset?.assessments?.tls?.category || 'Unknown';
export const quantumCategory = (asset) => asset?.assessments?.quantum?.category || 'Unknown';

export function domainScoreSummary(scanData, dimension) {
  const scores = scanData?.assessment_summary?.domain_scores;
  const score = scores?.[dimension];
  if (!Number.isFinite(score?.value)) return 'Not scored';
  return `${score.value}/${scores.max} · ${score.rating}${score.status === 'provisional' ? ' · Provisional' : ''}`;
}

export function observedTls(asset) {
  const version = String(asset?.tls_version || '').trim();
  if (asset?.assessments?.hybrid_tls13_observed) return 'TLSv1.3';
  return /^(?:SSL|TLS)v?\d/i.test(version) ? version : 'Unknown';
}

export function assessmentTone(category) {
  if (['Meets baseline', 'PQC observed', 'Suitable strength observed'].includes(category)) return 'bg-emerald-50 text-emerald-800';
  if (['Needs attention', 'Migration needed'].includes(category)) return 'bg-red-50 text-red-800';
  if (category === 'Partial readiness') return 'bg-amber-50 text-amber-800';
  return 'bg-slate-100 text-slate-600';
}

export function assessmentRows(scanData) {
  const items = scanData?.cbom?.length ? scanData.cbom : scanData?.assets || [];
  return items.flatMap((asset) => ['tls', 'quantum'].map((dimension) => {
    const result = asset.assessments?.[dimension];
    const coverage = result?.coverage;
    return [
      asset.domain || 'Unknown',
      dimension === 'tls' ? 'TLS security' : 'Quantum readiness',
      result?.category || 'Unknown',
      coverage ? `${coverage.completed}/${coverage.total} checks; ${coverage.unknown} unknown` : 'Evidence unavailable',
      asset.assessments?.observed_at || scanData?.observed_at || 'Observation date unavailable',
      result?.findings?.map((finding) => `${finding.status}: ${finding.reason}`).join('\n') || 'Evidence unavailable',
    ];
  }));
}
