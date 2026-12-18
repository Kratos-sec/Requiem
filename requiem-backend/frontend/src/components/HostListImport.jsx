import { useRef, useState } from 'react';

const MAX_FILE_SIZE = 4_000_000;

export default function HostListImport({ onImport, suggestedDomain }) {
  const dialog = useRef(null);
  const [domain, setDomain] = useState('');
  const [hosts, setHosts] = useState('');
  const [reading, setReading] = useState(false);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState('');

  async function readList(event) {
    const file = event.target.files?.[0];
    if (!file) return;
    setError('');
    if (file.size > MAX_FILE_SIZE) {
      setError('Choose a file under 4 MB.');
      return;
    }
    setReading(true);
    try {
      setHosts(await file.text());
    } catch {
      setError('Could not read the file. You can paste the list instead.');
    } finally {
      setReading(false);
    }
  }

  async function submit(event) {
    event.preventDefault();
    setError('');
    setStarting(true);
    try {
      await onImport(domain.trim(), hosts);
      dialog.current?.close();
    } catch (failure) {
      setError(failure.message || 'Could not start the import.');
    } finally {
      setStarting(false);
    }
  }

  return (
    <>
      <button type="button" className="rounded-lg border border-white/40 px-3 py-2 text-xs font-semibold text-white hover:bg-white/15"
        onClick={() => {
          if (!domain && suggestedDomain) setDomain(suggestedDomain);
          dialog.current?.showModal();
        }}>
        Import host list
      </button>
      <dialog ref={dialog} aria-labelledby="tls-import-title" className="w-[min(92vw,40rem)] rounded-2xl border border-[#e5dfd3] bg-[#fdfbf6] p-5 text-slate-900 shadow-xl backdrop:bg-black/50"
        onCancel={event => { if (starting) event.preventDefault(); }}>
        <form className="space-y-4" onSubmit={submit}>
          <div>
            <h2 id="tls-import-title" className="text-xl font-bold text-[#721c24]">Import host list · TLS/PQC only</h2>
            <p className="mt-1 text-sm text-slate-600">Assess up to 2,000 hosts in one domain scope. TLS is checked on port 443.</p>
          </div>
          <label className="block text-sm font-semibold">Domain scope
            <input className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-normal" value={domain} onChange={event => setDomain(event.target.value)} placeholder="example.com" required maxLength={253} />
          </label>
          <label className="block text-sm font-semibold">Upload a text or HTTPx JSONL file
            <input className="mt-1 block w-full text-sm font-normal" type="file" accept=".txt,.jsonl,.ndjson,text/plain" onChange={readList} disabled={reading || starting} />
          </label>
          <label className="block text-sm font-semibold">Host list
            <textarea className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs font-normal" value={hosts} onChange={event => setHosts(event.target.value)} rows={8} maxLength={MAX_FILE_SIZE} placeholder="One host, URL, or HTTPx JSON record per line" required />
          </label>
          {error && <p role="alert" className="text-sm text-red-800">{error}</p>}
          <div className="flex justify-end gap-2">
            <button type="button" disabled={starting} onClick={() => dialog.current?.close()} className="rounded-lg border border-slate-300 px-3 py-2 text-sm">Cancel</button>
            <button type="submit" disabled={starting || reading || !domain.trim() || !hosts.trim()} className="rounded-lg bg-[#721c24] px-3 py-2 text-sm font-semibold text-white disabled:opacity-50">
              {starting ? 'Starting…' : 'Run TLS/PQC assessment'}
            </button>
          </div>
        </form>
      </dialog>
    </>
  );
}
