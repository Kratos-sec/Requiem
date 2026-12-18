export default function ScanProgress({ stopping, importProgress }) {
  const { processed = 0, total } = importProgress || {};
  return (
    <div className="grid min-h-[65vh] place-items-center">
      <section role="status" className="w-full max-w-lg space-y-4 rounded-3xl border border-[#e5dfd3] bg-gradient-to-br from-[#fdfbf6] to-[#f8f4ec] p-5 shadow-xl sm:p-7">
        <div className="flex items-center gap-3">
          <span aria-hidden="true" className="material-symbols-outlined text-3xl text-secondary motion-safe:animate-spin">autorenew</span>
          <div>
            <h1 className="text-lg font-bold text-on-surface">{stopping ? 'Stopping scan…' : importProgress ? 'Assessing imported hosts…' : 'Scanning infrastructure…'}</h1>
            <p className="text-sm text-on-surface-variant">{total ? `${processed.toLocaleString()} of ${total.toLocaleString()} hosts processed` : 'Waiting for scan evidence.'}</p>
          </div>
        </div>
        <div className="rounded-2xl border border-[#e5dfd3] bg-white/70 p-3">
          {total ? <progress className="h-2 w-full accent-amber-600" max={total} value={processed} aria-label="Imported hosts processed" /> :
          <div className="h-1.5 overflow-hidden rounded-full bg-amber-100" aria-hidden="true">
            <div className="h-full w-1/3 rounded-full bg-amber-500 motion-safe:animate-pulse" />
          </div>}
          <ul className="mt-3 flex flex-wrap gap-x-3 gap-y-1 text-xs text-slate-600">
            {importProgress ? <li>TLS and PQC evidence only</li> :
              <><li>Asset discovery</li><li>· Service inventory</li><li>· TLS and certificate evidence</li></>}
          </ul>
        </div>
      </section>
    </div>
  );
}
