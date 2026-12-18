import { Link } from 'react-router-dom';
import { ChartGrid } from '../components/ScanCharts';
import { scanCharts } from '../utils/scanCharts';
import { assessmentTone } from '../utils/assessments';
import AssessmentOverview from '../components/AssessmentOverview';

export default function Analytics({ scanData, error }) {
  if (!scanData) return <p>{error || 'Run a scan to see PQC posture.'}</p>;
  const charts = scanCharts(scanData);
  const category = scanData.assessment_summary?.quantum || 'Unknown';
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold text-[#721c24]">PQC Posture</h1>
          <p className="mt-1 text-sm text-slate-600">Quantum readiness across key exchange, authentication, and symmetric encryption.</p>
        </div>
        <span className={`rounded-full px-3 py-1 text-sm font-semibold ${assessmentTone(category)}`}>{category}</span>
      </div>
      <AssessmentOverview scanData={scanData} dimensions={['quantum']} />
      <ChartGrid charts={[charts.quantum[0], charts.pqcComponents, charts.quantum.at(-1)]} />
      <Link to="/assets" className="inline-block text-sm font-semibold text-blue-800 underline">Open asset checks</Link>
    </div>
  );
}
