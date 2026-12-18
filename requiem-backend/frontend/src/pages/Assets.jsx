import { Fragment, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import AssessmentDetails from '../components/AssessmentDetails';
import { assessmentTone, observedTls, quantumCategory, QUANTUM_CATEGORIES, tlsCategory, TLS_CATEGORIES } from '../utils/assessments';

import { certificateObservation, displayType, expiresSoon, inventoryAssets, observedValue } from '../utils/assetInventory';
import { PQC_COMPONENTS } from '../utils/scanCharts';

function AssetEvidence({ asset }) {
  const certificate = certificateObservation(asset);
  const key = [certificate.algorithm, certificate.bits && `${certificate.bits}-bit`].filter(Boolean).join(' · ');
  const fields = [
    ['Observed TLS', observedTls(asset) + (asset.assessments?.hybrid_tls13_observed && asset.tls_version !== 'TLSv1.3' ? ' · OpenSSL hybrid handshake' : '')],
    ['Selected cipher', observedValue(asset.cipher)],
    ['Selected cipher strength', observedValue(asset.cipher) && observedValue(asset.key_strength)],
    ['Certificate public key', key],
    ['Issuer', [certificate.issuer, certificate.issuerSource].filter(Boolean).join(' · ')],
    ['Certificate expires', [certificate.expiry, certificate.expirySource].filter(Boolean).join(' · ')],
    ['Services', [...new Set((asset.services || []).map(service => [service.product || service.service, service.version].filter(Boolean).join(' ')).filter(Boolean))].join(', ')],
  ];

  return (
    <div className="grid gap-4 p-4 lg:grid-cols-2">
      <dl className="grid content-start gap-2 text-sm">
        {fields.map(([label, value]) => (
          <div key={label} className="grid grid-cols-[minmax(8rem,1fr)_2fr] gap-3">
            <dt className="font-semibold text-slate-600">{label}</dt>
            <dd className="break-words">{value || 'Unknown'}</dd>
          </div>
        ))}
      </dl>
      <div className="grid content-start gap-3">
        <section>
          <h2 className="mb-1 text-sm font-semibold">TLS security checks</h2>
          <AssessmentDetails asset={asset} />
        </section>
        <section>
          <h2 className="mb-1 text-sm font-semibold">Quantum readiness checks</h2>
          <AssessmentDetails asset={asset} dimension="quantum" />
        </section>
      </div>
    </div>
  );
}

export default function Assets({ scanData, error }) {
  const [params, setParams] = useSearchParams();
  const search = params.get('q') || '';
  const selectedAsset = params.get('asset') || '';
  const component = PQC_COMPONENTS.find(([id]) => id === params.get('component'));
  const componentCategory = params.get('componentCategory') || '';
  const typeFilter = params.get('type') || '';
  const tlsFilter = params.get('tls') || '';
  const quantumFilter = params.get('quantum') || '';
  const expiryFilter = params.get('expiry') === 'soon';
  const issueDimension = params.get('issueDimension');
  const issueFilter = params.get('issue');

  function updateFilter(name, value) {
    setParams(current => {
      const next = new URLSearchParams(current);
      if (value) next.set(name, value);
      else next.delete(name);
      return next;
    }, { replace: true });
  }

  if (!scanData) return <p className="rounded-xl bg-white/70 p-5 text-sm">{error || 'Run a scan from the Dashboard to populate the asset inventory.'}</p>;

  const assets = inventoryAssets(scanData);
  const types = [...new Set(assets.map(displayType))].sort();
  const issue = ['tls', 'quantum'].includes(issueDimension) && issueFilter
    ? scanData.assessment_summary?.domain_scores?.[issueDimension]?.deductions.find(finding => finding.id === issueFilter) : null;
  const affected = new Set(issue?.affected_hosts || []);
  const query = search.trim().toLowerCase();
  const visible = assets.filter(asset => {
    return (!query || [asset.domain, asset.ip, displayType(asset)].some(value => String(value || '').toLowerCase().includes(query))) &&
      (!typeFilter || displayType(asset) === typeFilter) &&
      (!tlsFilter || tlsCategory(asset) === tlsFilter) &&
      (!quantumFilter || quantumCategory(asset) === quantumFilter) &&
      (!component || !componentCategory || (asset.assessments?.quantum?.components?.[component[0]]?.category || 'Unknown') === componentCategory) &&
      (!issue || affected.has(asset.domain.trim().toLowerCase().replace(/\.+$/, ''))) &&
      (!expiryFilter || expiresSoon(asset));
  });

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-xl font-bold text-[#721c24]">Asset inventory</h1>
        <Link className="text-sm font-semibold text-[#721c24] underline" to="/asset-inventory">View asset map</Link>
      </div>
      {error && <p role="alert" className="text-sm text-red-700">{error} Showing the last available results.</p>}
      {scanData.stopped && <p role="status" className="text-sm text-amber-800">Scan stopped. Some evidence may be missing.</p>}
      {component && componentCategory && (
        <p className="text-sm text-slate-700">
          {component[1]}: {componentCategory}{' '}
          <button className="font-semibold text-blue-800 underline" onClick={() => updateFilter('componentCategory', '')}>Clear filter</button>
        </p>
      )}
      {issueFilter && <p className="text-sm text-slate-700">
        {issue ? `Affected hosts · ${issue.reason}` : 'This issue is unavailable in the current scan.'}{' '}
        <button className="font-semibold text-blue-800 underline" onClick={() => updateFilter('issue', '')}>Clear finding filter</button>
      </p>}
      <div className="flex flex-wrap items-end gap-3 rounded-xl border border-[#e5dfd3] bg-white/70 p-3 text-sm">
        <label className="flex min-w-[12rem] flex-1 flex-col gap-1 font-medium">
          Search assets
          <input value={search} onChange={event => updateFilter('q', event.target.value)} placeholder="Hostname, IP or type" className="min-w-0 rounded-md border border-slate-300 bg-white px-2 py-1.5" />
        </label>
        {[
          ['type', 'Asset type', typeFilter, types],
          ['tls', 'TLS security', tlsFilter, TLS_CATEGORIES],
          ['quantum', 'Quantum readiness', quantumFilter, QUANTUM_CATEGORIES],
          ['expiry', 'Certificate expiry', expiryFilter ? 'soon' : '', ['soon']],
        ].map(([name, label, value, options]) => (
          <label key={name} className="flex flex-col gap-1 font-medium">
            {label}
            <select value={value} onChange={event => updateFilter(name, event.target.value)} className="rounded-md border border-slate-300 bg-white px-2 py-1.5">
              <option value="">All</option>
              {options.map(option => <option key={option} value={option}>{option === 'soon' ? 'Within 30 days' : option}</option>)}
            </select>
          </label>
        ))}
      </div>
      <p className="text-xs text-slate-600">{visible.length} of {assets.length} assets</p>
      <div className="overflow-x-auto rounded-xl border border-[#e5dfd3] bg-[#fdfbf6]">
        <table className="w-full table-fixed text-left text-sm">
          <thead className="border-b border-[#e5dfd3] text-xs text-[#721c24]">
            <tr>
              <th scope="col" className="w-[44%] px-3 py-2">Asset</th>
              <th scope="col" className="hidden w-[18%] px-3 py-2 md:table-cell">Type</th>
              <th scope="col" className="px-3 py-2">TLS security</th>
              <th scope="col" className="px-3 py-2">Quantum readiness</th>
            </tr>
          </thead>
          <tbody>
            {visible.map(asset => {
              const id = `evidence-${asset.domain}`;
              const open = selectedAsset === asset.domain;
              return (
                <Fragment key={id}>
                  <tr className="border-b border-[#e5dfd3] last:border-0">
                    <th scope="row" className="px-3 py-2">
                      <button type="button" aria-expanded={open} aria-controls={open ? id : undefined} onClick={() => updateFilter('asset', open ? '' : asset.domain)} className="flex w-full items-start gap-1 text-left text-blue-800 hover:underline">
                        {open && <span ref={element => element?.scrollIntoView({ block: 'nearest' })} />}
                        <span aria-hidden="true" className="shrink-0">{open ? '▾' : '▸'}</span>
                        <span className="min-w-0 break-words">
                          {asset.domain}
                          {asset.ip && <span className="block text-xs font-normal text-slate-600">{asset.ip}</span>}
                          <span className="block text-xs font-normal text-slate-600 md:hidden">{displayType(asset)}</span>
                        </span>
                      </button>
                    </th>
                    <td className="hidden px-3 py-2 text-xs text-slate-700 md:table-cell">{displayType(asset)}</td>
                    {[['tls', tlsCategory(asset)], ['quantum', quantumCategory(asset)]].map(([dimension, category]) => (
                      <td key={dimension} className="px-3 py-2">
                        <span className={`inline-block rounded-full px-2 py-0.5 text-xs font-semibold ${assessmentTone(category)}`}>{category}</span>
                      </td>
                    ))}
                  </tr>
                  {open && <tr id={id} className="border-b border-[#e5dfd3] bg-white/70"><td colSpan={4}><AssetEvidence asset={asset} /></td></tr>}
                </Fragment>
              );
            })}
            {!visible.length && <tr><td colSpan={4} className="px-3 py-8 text-center text-slate-600">No assets match these filters.</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  );
}
