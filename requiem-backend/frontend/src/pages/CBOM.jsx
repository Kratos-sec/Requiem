import { useState } from 'react';
import { Link } from 'react-router-dom';
import { certificateObservation, displayType, observedValue } from '../utils/assetInventory';
import { scanCharts } from '../utils/scanCharts';
import { ChartGrid } from '../components/ScanCharts';
import { observedTls } from '../utils/assessments';

export default function CBOM({ scanData, error }) {
  const [search, setSearch] = useState('');
  if (!scanData) return <p>{error || 'Run a scan to populate the CBOM.'}</p>;
  const charts = scanCharts(scanData);
  const items = charts.assets.map(asset => ({
    ...asset, certificate: certificateObservation(asset), type: displayType(asset),
  }));
  const visible = items.filter(asset => [
    asset.domain, asset.type, observedTls(asset), asset.cipher, asset.certificate.algorithm, asset.certificate.issuer,
  ].some(value => String(value || '').toLowerCase().includes(search.trim().toLowerCase())));
  return (
    <div className="space-y-4">
      <h1 className="text-xl font-bold text-[#721c24]">Cryptographic bill of materials</h1>
      <ChartGrid charts={charts.tls.slice(1)} />
      <section className="space-y-3">
        <label className="flex max-w-md flex-col gap-1 text-sm font-semibold">
          Search CBOM
          <input className="rounded-md border border-slate-300 px-3 py-2 font-normal" placeholder="Asset, issuer, protocol or cipher" value={search} onChange={event => setSearch(event.target.value)} />
        </label>
        <p className="text-xs text-slate-600">{visible.length} of {items.length} assets</p>
        <div className="overflow-x-auto rounded-xl border border-[#e5dfd3] bg-[#fdfbf6]">
          <table className="w-full min-w-[45rem] text-left text-sm">
            <thead className="border-b border-[#e5dfd3] text-xs text-[#721c24]"><tr>
              {['Asset', 'Observed TLS / cipher', 'Certificate key', 'Issuer / expiry'].map(header =>
                <th key={header} scope="col" className="p-3">{header}</th>)}
            </tr></thead>
            <tbody className="divide-y divide-[#e5dfd3]">
              {visible.map(asset => (
                <tr key={asset.domain} className="align-top">
                  <th scope="row" className="max-w-[15rem] break-words p-3">
                    <Link to={'/assets?' + new URLSearchParams({ asset: asset.domain })} className="font-semibold text-blue-800 hover:underline">{asset.domain}</Link>
                    <span className="block text-xs font-normal text-slate-600">{asset.type}</span>
                  </th>
                  <td className="max-w-[15rem] break-words p-3">{observedTls(asset)}<span className="block text-xs text-slate-600">{observedValue(asset.cipher) || 'Cipher unavailable'}</span></td>
                  <td className="p-3">{[asset.certificate.algorithm, asset.certificate.bits && `${asset.certificate.bits}-bit`].filter(Boolean).join(' · ') || 'Unknown'}</td>
                  <td className="max-w-[16rem] break-words p-3">
                    {asset.certificate.issuer || 'Unknown'}
                    {asset.certificate.issuerSource && <span className="text-xs text-slate-600"> ({asset.certificate.issuerSource})</span>}
                    {asset.certificate.expiry && <span className="block text-xs text-slate-600">{asset.certificate.expiry.slice(0, 10)}{asset.certificate.expirySource ? ` · ${asset.certificate.expirySource}` : ''}</span>}
                  </td>
                </tr>
              ))}
              {!visible.length && <tr><td colSpan="4" className="p-5 text-center">No matching assets.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
