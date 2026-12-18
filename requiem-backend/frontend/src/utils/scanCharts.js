import { displayType, inventoryAssets, certificateObservation, observedValue } from './assetInventory.js';
import { observedTls, quantumCategory, QUANTUM_CATEGORIES, tlsCategory, TLS_CATEGORIES } from './assessments.js';
import { observedDate } from './evidenceDisplay.js';

const unknown = 'Unknown';
export const PQC_COMPONENTS = [
  ['key_exchange', 'Key exchange'],
  ['authentication', 'Authentication'],
  ['encryption', 'Symmetric encryption'],
];

function count(items, select, order = []) {
  const counts = new Map(order.map(label => [label, 0]));
  for (const item of items) {
    const key = select(item) || unknown;
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  return [...counts];
}

const dateDays = (asset, scanDate) => {
  const certificate = certificateObservation(asset);
  const expiry = Date.parse(certificate.expiry);
  const observed = Date.parse(asset.assessments?.observed_at || scanDate.observed_at);
  const days = Number.isFinite(expiry) && Number.isFinite(observed) ? Math.ceil((expiry - observed) / 86400000) : certificate.days;
  if (!Number.isFinite(days)) return unknown;
  if (days < 0 || Number.isFinite(expiry) && expiry <= observed) return 'Expired';
  if (days <= 30) return '0–30 days';
  if (days <= 90) return '31–90 days';
  return 'Over 90 days';
};

export function scanCharts(scanData) {
  const assets = inventoryAssets(scanData);
  const scoped = (name, data, filter, kind = 'donut') => ({
    name, data, kind,
    href: filter ? label => '/assets?' + new URLSearchParams({ [filter]: label }) : undefined,
  });
  const addressFamilies = new Map();
  for (const { ip } of assets) {
    const address = String(ip || '').trim();
    if (address.includes(':')) addressFamilies.set(address.toLowerCase(), 'IPv6');
    else if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(address)) addressFamilies.set(address, 'IPv4');
  }
  const cipherFamily = asset => {
    const cipher = observedValue(asset.cipher);
    if (!cipher) return unknown;
    if (/CHACHA20/i.test(cipher)) return 'ChaCha20';
    if (/AES/i.test(cipher)) return 'AES';
    return 'Other observed';
  };
  const ip = scoped('IP versions', count(addressFamilies.values(), value => value, ['IPv4', 'IPv6']));
  ip.unit = 'distinct observed addresses';
  const expiry = scoped('Certificate expiry at scan time', count(assets, asset => dateDays(asset, scanData), ['Expired', '0–30 days', '31–90 days', 'Over 90 days', unknown]), null, 'columns');
  const components = PQC_COMPONENTS.map(([key, label]) => ({
    name: label,
    data: count(assets, asset => asset.assessments?.quantum?.components?.[key]?.category),
    href: category => '/assets?' + new URLSearchParams({ component: key, componentCategory: category }),
  }));
  const pqcSeries = ['PQC observed', 'Suitable strength observed', 'Migration needed', 'Unknown'];
  const pqcComponents = {
    name: 'PQC readiness components',
    kind: 'grouped',
    assetTotal: assets.length,
    unit: 'assets per component',
    series: pqcSeries,
    data: components.map(({ name, data }) => [name, pqcSeries.map(label => new Map(data).get(label) || 0)]),
    drilldown: (name, category) => components.find(component => component.name === name).href(category),
  };
  return {
    assets, pqcComponents,
    inventory: [scoped('Asset types', count(assets, displayType), 'type'), ip],
    tls: [
      scoped('TLS security', count(assets, tlsCategory, TLS_CATEGORIES), 'tls'),
      scoped('Observed TLS versions', count(assets, observedTls)),
      scoped('Selected cipher families', count(assets, cipherFamily)),
      scoped('Certificate key algorithms', count(assets, asset => certificateObservation(asset).algorithm)),
      scoped('Certificate issuers', count(assets, asset => certificateObservation(asset).issuer), null, 'ranked'),
      expiry,
    ],
    quantum: [
      scoped('Quantum readiness', count(assets, quantumCategory, QUANTUM_CATEGORIES), 'quantum'),
      ...components,
      ...['tls', 'quantum'].map(dimension => {
        const counts = assets.reduce((total, asset) => {
          const coverage = asset.assessments?.[dimension]?.coverage;
          return [total[0] + (coverage?.completed || 0), total[1] + (coverage?.unknown || 0), total[2] + Number(!coverage)];
        }, [0, 0, 0]);
        return {
          name: dimension === 'tls' ? 'TLS evidence coverage' : 'Quantum evidence coverage',
          data: [['Checks with evidence', counts[0]], ['Unknown checks', counts[1]]],
          unit: 'checks',
          kind: 'donut',
          note: counts[2] ? counts[2] + ' assets have no recorded check inventory.' : '',
        };
      }),
    ],
  };
}

export function reportTarget(scanData) {
  return scanData.domain || scanData.target || 'Target unavailable in this saved scan';
}

export function scanObservationLabel(scanData) {
  if (Number.isFinite(Date.parse(scanData.observed_at))) return `Observed ${observedDate(scanData.observed_at)}`;
  const times = inventoryAssets(scanData).map(asset => Date.parse(asset.assessments?.observed_at || asset.tls_evidence?.observed_at)).filter(Number.isFinite);
  if (!times.length) return 'Observation time unavailable';
  const first = observedDate(Math.min(...times));
  const last = observedDate(Math.max(...times));
  return first === last ? `Asset observations: ${first}` : `Asset observations: ${first} to ${last}`;
}
