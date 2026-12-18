import { useState } from 'react';
import { downloadCompleteScanReport } from '../utils/assessmentPdf';
import { inventoryAssets } from '../utils/assetInventory';
import { reportTarget, scanObservationLabel } from '../utils/scanCharts';
import AssessmentOverview from './AssessmentOverview';

export default function OnDemandReporting({ scanData, reportExtras }) {
  const [status, setStatus] = useState('');
  const [error, setError] = useState('');

  if (!scanData) return <p className="text-sm text-slate-600">Run a scan to generate a report.</p>;
  const assets = inventoryAssets(scanData);
  const target = reportTarget(scanData);

  function exportReport() {
    setStatus('');
    setError('');
    try {
      downloadCompleteScanReport(scanData, reportExtras);
      setStatus('Complete report generated. Check your browser downloads.');
    } catch {
      setError('The report could not be generated. Please try again.');
    }
  }

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-xl font-bold text-[#721c24]">On-Demand Reporting</h2>
          <p className="text-sm text-slate-600">{target} · {scanObservationLabel(scanData)} · {assets.length} assets</p>
        </div>
        <button type="button" onClick={exportReport} className="rounded-lg bg-[#721c24] px-4 py-2 text-sm font-semibold text-white hover:bg-[#8a2c38] focus-visible:outline focus-visible:outline-offset-2">
          Download Complete PDF
        </button>
      </div>
      {status && <p role="status" className="text-sm text-emerald-800">{status}</p>}
      {error && <p role="alert" className="text-sm text-red-800">{error}</p>}
      <AssessmentOverview scanData={scanData} />
      <section className="rounded-xl border border-[#e5dfd3] bg-[#fdfbf6] p-4">
        <h3 className="font-semibold text-[#721c24]">Included in the PDF</h3>
        <ul className="mt-2 grid list-inside list-disc gap-1 text-sm text-slate-700 sm:grid-cols-2">
          <li>TLS and PQC domain ratings, coverage, and deductions</li>
          <li>Dashboard, certificate, and PQC charts</li>
          <li>Discovered hosts, observed ports, and services</li>
          <li>Cryptographic bill of materials</li>
          <li>Per-host checks, evidence, and rule references</li>
          <li>Available findings linked to the scan scope</li>
        </ul>
        <p className="mt-3 text-sm text-slate-600">Recipients can open the PDF on its own.</p>
      </section>
    </section>
  );
}
