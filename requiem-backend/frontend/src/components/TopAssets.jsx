import { tlsCategory, assessmentTone } from '../utils/assessments';
import { certificateObservation, inventoryAssets } from '../utils/assetInventory';
import { Link } from 'react-router-dom';
const riskOrder = { 'Needs attention': 0, Unknown: 1, 'Meets baseline': 2 };

const certStatusBadges = {
  Expired: 'text-red-800 bg-red-100',
  'Expiring Soon': 'text-orange-900 bg-orange-100',
  Valid: 'text-emerald-800 bg-emerald-100'
};


const getExpiryDays = (item) => {
  const days = item?.certificate?.expiry_days;
  if (typeof days === 'number') {
    return days;
  }
  const date = item?.certificate?.expiry_date;
  if (date) {
    const delta = Math.floor((new Date(date) - new Date()) / (1000 * 60 * 60 * 24));
    return Number.isNaN(delta) ? null : delta;
  }
  return null;
};

const certStatusIcon = (status) => {
  if (status === 'Expired') return '⚠';
  if (status === 'Expiring Soon') return '⏳';
  return status === 'Valid' ? '✔' : '';
};

const formatExpiryLabel = (item) => {
  const { expiry: date, expirySource } = certificateObservation(item);
  if (!date) return 'Unknown';
  const parsed = new Date(date);
  if (Number.isNaN(parsed.getTime())) return 'Unknown';
  return parsed.toLocaleDateString() + (expirySource ? ` · ${expirySource}` : '');
};


const deriveRiskLevel = tlsCategory;

export default function TopAssets({ data }) {
  const assets = inventoryAssets(data);
  assets.sort((a, b) => {
    const riskA = riskOrder[deriveRiskLevel(a)] ?? 3;
    const riskB = riskOrder[deriveRiskLevel(b)] ?? 3;
    if (riskA !== riskB) return riskA - riskB;
    const daysA = getExpiryDays(a);
    const daysB = getExpiryDays(b);
    if (daysA !== daysB) {
      if (daysA === null) return 1;
      if (daysB === null) return -1;
      return daysA - daysB;
    }
    return 0;
  });

  const topAssets = assets.slice(0, 5);

  const renderCertStatus = (item) => {
    const days = getExpiryDays(item);
    let label = 'Unknown';
    if (typeof days === 'number') {
      if (days <= 0) {
        label = 'Expired';
      } else if (days <= 30) {
        label = 'Expiring Soon';
      } else {
        label = 'Valid';
      }
    }
    const className = certStatusBadges[label] || 'bg-slate-100 text-slate-600';
    return (
      <span className={`px-2 py-1 rounded-full text-xs font-semibold ${className}`}>
        {certStatusIcon(label)} {label}
      </span>
    );
  };

  return (
    <section className="col-span-12 mt-6 rounded-2xl border border-[#e5dfd3] shadow-lg p-4" style={{ background: 'linear-gradient(135deg, #fdfbf6 0%, #f8f4ec 100%)' }}>
      <div className="flex items-center justify-between mb-3">
        <div>
          <h3 className="text-[#721c24] text-sm font-semibold tracking-wide">Top 5 Assets Summary</h3>
          <p className="text-[11px] text-on-surface-variant">Prioritized by risk and certificate health</p>
        </div>
      </div>
      {topAssets.length ? (
        <div className="overflow-hidden rounded-xl border border-outline-variant/30">
          <table className="min-w-full text-sm divide-y divide-outline-variant/30">
            <thead className="bg-surface-container-low">
              <tr>
                <th className="px-3 py-2 text-left text-[9px] font-bold uppercase tracking-[0.2em] text-on-surface-variant">Domain</th>
                <th className="px-3 py-2 text-left text-[9px] font-bold uppercase tracking-[0.2em] text-on-surface-variant">TLS security</th>
                <th className="px-3 py-2 text-left text-[9px] font-bold uppercase tracking-[0.2em] text-on-surface-variant">Certificate</th>
                <th className="px-3 py-2 text-right text-[9px] font-bold uppercase tracking-[0.2em] text-on-surface-variant">Expiry</th>
              </tr>
            </thead>
            <tbody className="bg-surface">
              {topAssets.map((asset) => {
                const expiryLabel = formatExpiryLabel(asset);
                const displayRisk = deriveRiskLevel(asset);
                const riskBadge = assessmentTone(displayRisk);
                return (
                  <tr key={asset.domain} className="hover:bg-surface-variant/20 transition-colors">
                    <td className="px-3 py-2 text-[11px] text-on-surface font-semibold"><Link className="text-blue-800 hover:underline" to={'/assets?' + new URLSearchParams({ asset: asset.domain })}>{asset.domain}</Link></td>
                    <td className="px-3 py-2">
                      <span className={`px-2 py-1 rounded-full text-xs font-semibold ${riskBadge}`}>
                        {displayRisk}
                      </span>
                    </td>
                    <td className="px-3 py-2">{renderCertStatus(asset)}</td>
                    <td className="px-3 py-2 text-right text-[11px] text-on-surface-variant">{expiryLabel}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="text-sm text-on-surface-variant">No assets available.</p>
      )}
    </section>
  );
}
