import { assessmentTone } from '../utils/assessments';
import { collectionFindings, observedDate } from '../utils/evidenceDisplay';

export default function AssessmentDetails({ asset, dimension = 'tls' }) {
  const assessment = asset?.assessments;
  const result = assessment?.[dimension];
  const category = result?.category || 'Unknown';
  return (
    <details className="max-w-lg text-xs whitespace-normal">
      <summary className="cursor-pointer space-y-1" aria-label={`${asset?.domain || 'Asset'} ${dimension === 'tls' ? 'TLS security' : 'quantum readiness'} details`}>
        <span className={`inline-block rounded-full px-2 py-1 font-bold ${assessmentTone(category)}`}>{category}</span>
        <span className="block text-gray-500">{result?.coverage ? `${result.coverage.completed}/${result.coverage.total} checks · ${result.coverage.unknown} unknown` : 'Evidence unavailable'}</span>
      </summary>
      <div className="mt-3 space-y-3 break-words">
        <p className="text-gray-500">Observed {observedDate(assessment?.observed_at)} · Assessment {assessment?.version || 'unavailable'}</p>
        {Object.entries(result?.components || {}).map(([key, component]) => (
          <p key={key}><strong>{key.replaceAll('_', ' ')} — {component.category}</strong></p>
        ))}
        <ul className="space-y-2">
          {collectionFindings(asset, dimension).map((finding) => (
            <li key={finding.id}>
              <span className="font-semibold uppercase text-[10px]">{finding.status}</span> {finding.reason}
              {finding.checks.length > 1 && <span className="block text-slate-600">Affected checks: {finding.checks.join(', ')}</span>}
              {finding.source && <a className="block underline text-blue-700" href={finding.source} target="_blank" rel="noreferrer">Rule reference</a>}
            </li>
          ))}
        </ul>
      </div>
    </details>
  );
}
