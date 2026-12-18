import { useState } from 'react';
import { downloadScanReport } from '../utils/assessmentPdf';
import { reportTarget, scanCharts, scanObservationLabel } from '../utils/scanCharts';
import { ChartGrid } from './ScanCharts';
import AssessmentOverview from './AssessmentOverview';
import Recommendations from './Recommendations';
import { buildPriorityActions } from '../utils/priorityActions';

export default function ExecutiveReporting({ scanData }) {
  const [status, setStatus] = useState('');
  const [failure, setFailure] = useState('');
  if (!scanData) return <p>Run a scan to generate a report.</p>;

  const charts = scanCharts(scanData);
  function exportReport(kind) {
    setStatus('');
    setFailure('');
    try {
      downloadScanReport(scanData, kind);
      setStatus(`${kind} PDF generated.`);
    } catch {
      setFailure(`The ${kind.toLowerCase()} PDF could not be generated. Please retry.`);
    }
  }

  return (
    <section className="space-y-4">
      <div>
        <h2 className="text-xl font-bold text-[#721c24]">Scan reports</h2>
        <p className="text-sm text-slate-600">{reportTarget(scanData)} · {scanObservationLabel(scanData)} · {charts.assets.length} assets</p>
      </div>
      <div className="flex flex-wrap gap-3">
        <button type="button" onClick={() => exportReport('Executive')} className="rounded-lg bg-[#721c24] px-4 py-2 text-sm font-semibold text-white">Export Executive PDF</button>
        <button type="button" onClick={() => exportReport('Technical')} className="rounded-lg border border-[#721c24] bg-white px-4 py-2 text-sm font-semibold text-[#721c24]">Export Technical PDF</button>
      </div>
      {status && <p role="status" className="text-sm text-emerald-800">{status}</p>}
      {failure && <p role="alert" className="text-sm text-red-800">{failure}</p>}
      <AssessmentOverview scanData={scanData} />
      <ChartGrid charts={[charts.tls[0], charts.quantum[0], ...charts.quantum.slice(-2)]} />
      <Recommendations items={buildPriorityActions(scanData)} />
    </section>
  );
}
