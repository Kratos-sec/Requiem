import AssessmentOverview from '../components/AssessmentOverview';
import AssessmentDetails from '../components/AssessmentDetails';

export default function CyberRating({ scanData, isLoading, error }) {
  if (isLoading) return <p className="p-6">Collecting TLS and quantum evidence…</p>;
  if (error) return <p role="alert" className="p-6 text-red-700">{error}</p>;
  if (!scanData) return <p className="p-6">Run a scan to assess your assets.</p>;
  const assets = scanData.cbom?.length ? scanData.cbom : scanData.assets || [];
  return (
    <div className="space-y-6">
      <h1 className="text-xl font-bold text-[#721c24]">TLS and quantum assessment</h1>
      <AssessmentOverview scanData={scanData} />
      <div className="overflow-x-auto rounded-xl border border-[#e5dfd3] bg-white/70">
        <table className="w-full text-left">
          <thead><tr>{['Asset', 'Observed TLS', 'Certificate public key', 'TLS security', 'Quantum readiness'].map(label => <th className="p-4 text-xs" key={label}>{label}</th>)}</tr></thead>
          <tbody>{assets.map(asset => (
            <tr className="border-t border-[#e5dfd3] align-top" key={asset.domain}>
              <td className="p-4 text-sm">{asset.domain}</td>
              <td className="p-4 text-xs">{asset.tls_version === 'Not Supported' ? 'Unknown' : asset.tls_version || 'Unknown'}<p className="mt-1 font-mono">{asset.cipher}</p></td>
              <td className="p-4 text-xs">{asset.certificate_algo || 'Unknown'} {asset.key_size ? `${asset.key_size} bits` : ''}</td>
              <td className="p-4"><AssessmentDetails asset={asset} /></td>
              <td className="p-4"><AssessmentDetails asset={asset} dimension="quantum" /></td>
            </tr>
          ))}</tbody>
        </table>
      </div>
    </div>
  );
}
