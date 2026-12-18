export function inventoryAssets(scanData) {
  const byDomain = new Map();
  const cbom = scanData.cbom?.components || scanData.cbom?.items || scanData.cbom;
  for (const asset of [...(scanData.assets || []), ...(Array.isArray(cbom) ? cbom : [])]) {
    const domain = asset?.domain?.trim().toLowerCase().replace(/\.$/, '');
    if (domain) byDomain.set(domain, { ...byDomain.get(domain), ...asset });
  }
  return [...byDomain.values()];
}

export function observedValue(value) {
  const text = String(value ?? '').trim();
  return !text || /^(unknown|none|not supported|n\/a|--)$/i.test(text) ? '' : text;
}

export function certificateObservation(asset) {
  const live = asset.tls_evidence?.certificates?.[0];
  const certificate = asset.certificate || {};
  const hasStoredLive = certificate.source === 'Live TLS' || Boolean(live);
  const issuer = observedValue(live?.issuer || certificate.issuer_ca || asset.issuer);
  const expiry = observedValue(live?.not_after || certificate.expiry_date || asset.expiry_date || asset.cert_valid_to);
  // Older scans stored CT issuer/expiry at the asset level alongside cert_count.
  const discoverySource = asset.certificate_discovery_source || (asset.cert_count > 0 ? 'Certificate Transparency' : '');
  const issuerSource = live?.issuer || (hasStoredLive && certificate.issuer_ca) ? 'Live TLS' :
    !certificate.issuer_ca && asset.issuer ? discoverySource : '';
  const expirySource = live?.not_after || (hasStoredLive && certificate.expiry_date) ? 'Live TLS' :
    !certificate.expiry_date && (asset.expiry_date || asset.cert_valid_to) ? discoverySource : '';
  return {
    issuer, expiry, issuerSource, expirySource,
    algorithm: observedValue(live?.public_key_algorithm || asset.certificate_algo || asset.algorithm_type || asset.algorithm),
    bits: live?.public_key_size || asset.key_size,
    days: certificate.expiry_days ?? asset.days_remaining,
  };
}

export function displayType(asset) {
  const type = String(asset.type || '').trim().toLowerCase();
  const services = asset.services || [];
  const observedWeb = asset.live_httpx ||
    services.some(({ service }) => /^(https?|ssl\/http)$/i.test(service || ''));
  if (['web', 'web server', 'web application'].includes(type) || observedWeb && ['server', '', 'unknown'].includes(type)) return 'Web endpoint';
  if (type === 'api') return 'API';
  if (type === 'server') return services.length ? 'Server' : 'Unclassified';
  return ({ domain: 'Domain', cdn: 'CDN', mail: 'Mail', ssl: 'TLS endpoint' })[type] || 'Unclassified';
}

export function expiresSoon(asset) {
  const date = Date.parse(asset.certificate?.expiry_date || asset.expiry_date || asset.cert_valid_to);
  if (Number.isFinite(date)) {
    const remaining = date - Date.now();
    return remaining > 0 && remaining <= 30 * 86400000;
  }
  const days = asset.certificate?.expiry_days ?? asset.days_remaining;
  return typeof days === 'number' && days >= 0 && days <= 30;
}
