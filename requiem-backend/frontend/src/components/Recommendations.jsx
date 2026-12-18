export default function Recommendations({ items }) {
  if (!items || !items.length) return null;

  return (
    <section
      className="col-span-12 backdrop-blur rounded-xl p-4 shadow-sm border border-[#e5dfd3]"
      style={{ background: 'linear-gradient(135deg, #fdfbf6 0%, #f8f4ec 100%)' }}
    >
      <div className="flex items-center justify-between mb-3">
        <div>
          <h4 className="font-semibold text-sm text-on-surface tracking-wide">Recommended Actions</h4>
        </div>
      </div>
      <ul className="space-y-2">
        {items.slice(0, 5).map((rec, index) => (
          <li key={index} className="flex gap-2 text-[11px] text-on-surface leading-tight">
            <span aria-hidden="true" className={`material-symbols-outlined text-sm ${['Critical', 'High'].includes(rec.severity) ? 'text-error' : 'text-slate-500'}`}>{['Critical', 'High'].includes(rec.severity) ? 'warning' : 'info'}</span>
            <div>
              <div>{rec.title}</div>
              <div className="text-[10px] uppercase tracking-[0.18em] text-on-surface-variant mt-0.5">
                {rec.severity === 'Unknown' ? 'Evidence gap' : `${rec.severity} priority`}
              </div>
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}
