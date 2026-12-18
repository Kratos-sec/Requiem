import { Link } from 'react-router-dom';
import { assessmentTone } from '../utils/assessments';
import { reportTarget, scanObservationLabel } from '../utils/scanCharts';

const DIMENSIONS = { tls: 'TLS security', quantum: 'PQC posture' };
const RATING_COLORS = {
  Strong: '#047857',
  Good: '#176b8e',
  Fair: '#996219',
  'Needs attention': '#a44a25',
  Critical: '#b91c1c',
};

function DomainScoreCard({ title, score, max, assessment, dimension }) {
  const scored = Number.isFinite(score?.value);
  const color = RATING_COLORS[score?.rating] || '#64748b';
  const critical = score?.deductions.some(deduction => deduction.severity === 'Critical');
  const hosts = score?.hosts;
  return (
    <article className="grid min-w-0 gap-3 rounded-xl border border-[#e5dfd3] bg-[#fdfbf6] p-4 sm:grid-cols-[auto_1fr]">
      <div className="space-y-2">
        <h3 className="font-bold text-[#721c24]">{title}</h3>
        {scored ? (
          <div className="relative grid h-24 w-24 place-items-center" style={{ color }}>
            <span aria-hidden="true" className="absolute inset-0 rounded-full" style={{ background: `conic-gradient(${color} 0turn ${score.value / max}turn, #ebe4da ${score.value / max}turn 1turn)` }} />
            <span className="relative grid h-[83%] w-[83%] content-center rounded-full bg-[#fdfbf6] text-center">
              <span className="text-2xl font-bold leading-none tabular-nums">{score.value}</span>
              <span className="mt-1 text-xs text-slate-600">/ {max.toLocaleString()}</span>
            </span>
          </div>
        ) : <p className="text-xl font-semibold text-slate-600">Not scored</p>}
      </div>
      <div className="min-w-0 space-y-2 sm:pt-7">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          {scored && <span className="font-bold" style={{ color }}>{score.rating}</span>}
          {score?.status === 'provisional' && <span className="rounded-full bg-amber-100 px-2 py-0.5 font-semibold text-amber-900">Provisional</span>}
          <span className={`rounded-full px-2 py-0.5 font-semibold ${assessmentTone(assessment)}`}>{assessment || 'Unknown'}</span>
        </div>
        {critical && <p className="text-xs font-semibold text-red-800">Critical finding confirmed</p>}
        {hosts ? (
          <div className="space-y-0.5 text-xs text-slate-600">
            <p>{hosts.assessed} of {hosts.total} hosts assessed · {hosts.unassessed} without evidence</p>
            <p>{hosts.complete} complete · {hosts.partial} partial · {score.checks.completed}/{score.checks.total} checks with evidence</p>
          </div>
        ) : <p className="text-xs text-slate-600">Score coverage unavailable.</p>}
        {score?.deductions.length > 0 ? (
          <details className="text-xs">
            <summary className="cursor-pointer font-semibold text-[#721c24]">{score.deduction_points} points deducted · View breakdown</summary>
            <ul className="mt-2 space-y-2">
              {score.deductions.map(finding => (
                <li key={finding.id}>
                  <Link to={'/assets?' + new URLSearchParams({ issueDimension: dimension, issue: finding.id })} className="font-semibold text-blue-800 underline">
                    {finding.reason}
                  </Link>
                  <span className="block text-slate-600">{finding.severity} · −{finding.points.toLocaleString()} points · {finding.affected}/{finding.assessed} affected · {finding.unknown} unknown</span>
                </li>
              ))}
            </ul>
            <p className="mt-2 text-xs text-slate-500">The total is rounded and capped at {max.toLocaleString()} points.</p>
          </details>
        ) : scored ? <p className="text-xs text-slate-600">No deductions from the available evidence.</p> : null}
      </div>
    </article>
  );
}

export default function AssessmentOverview({ scanData, dimensions = ['tls', 'quantum'] }) {
  const summary = scanData?.assessment_summary;
  const scores = summary?.domain_scores;
  return (
    <section className="space-y-2">
      <div>
        <h2 className="break-words font-bold text-[#721c24]">{scores?.target || reportTarget(scanData || {})}</h2>
        <p className="text-xs text-slate-600">{scanObservationLabel(scanData || {})}{scores?.version ? ` · Domain scoring policy ${scores.version}` : ''}</p>
      </div>
      <div className={dimensions.length > 1 ? 'grid gap-3 md:grid-cols-2' : 'grid gap-3'}>
        {dimensions.map(dimension => (
          <DomainScoreCard key={dimension} title={DIMENSIONS[dimension]} dimension={dimension} score={scores?.[dimension]} max={scores?.max || 1000} assessment={summary?.[dimension]} />
        ))}
      </div>
    </section>
  );
}
