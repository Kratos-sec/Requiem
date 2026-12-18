import AssessmentOverview from '../components/AssessmentOverview';
import { tlsCategory } from '../utils/assessments';
import { ChartGrid } from '../components/ScanCharts';
import Recommendations from '../components/Recommendations';
import TopAssets from '../components/TopAssets';
import { useNavigate } from 'react-router-dom';
import { buildPriorityActions } from '../utils/priorityActions';
import { displayType, expiresSoon } from '../utils/assetInventory';
import { scanCharts } from '../utils/scanCharts';

export default function Dashboard({ scanData, error }) {
  const navigate = useNavigate();

  if (error) {
    return (
      <div className="bg-error-container text-on-error-container p-4 flex items-center gap-3 rounded-lg shadow-sm border border-error/20">
        <span className="material-symbols-outlined text-error">error</span>
        <div className="flex-1">
          <h4 className="font-bold text-sm">Scan Failed</h4>
          <p className="text-xs">{error}</p>
        </div>
      </div>
    );
  }

  if (!scanData) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[50vh] opacity-50">
        <span className="material-symbols-outlined text-4xl text-on-surface-variant mb-4" style={{ fontVariationSettings: "'wght' 200" }}>manage_search</span>
        <h3 className="font-bold text-lg text-on-surface">No Active Scan Data</h3>
        <p className="text-sm text-on-surface-variant mt-2">Enter a domain in the top search bar to initiate a scan.</p>
      </div>
    );
  }

  const charts = scanCharts(scanData);
  const sourceAssets = charts.assets;
  const deriveRiskLevel = tlsCategory;

  const totalAssets = sourceAssets.length;
  const highRisk = sourceAssets.filter((a) => {
    const level = deriveRiskLevel(a);
    return level === 'Needs attention';
  }).length;
  const expiringSoon = sourceAssets.filter(expiresSoon).length;

  const apis = sourceAssets.filter(asset => displayType(asset) === 'API').length;
  const servers = sourceAssets.filter(asset => displayType(asset) === 'Server').length;
  const otherAssets = Math.max(0, totalAssets - apis - servers);

  const kpiCards = [
    { title: 'Total Assets', value: totalAssets, accentClass: 'border-l-4 border-blue-500', filter: '', delay: '0ms' },
    { title: 'TLS needs attention', value: highRisk, accentClass: 'border-l-4 border-primary', filter: '?tls=Needs+attention', delay: '60ms' },
    { title: 'Expiring Soon', value: expiringSoon, accentClass: 'border-l-4 border-secondary', filter: '?expiry=soon', delay: '120ms' },
    { title: 'APIs', value: apis, accentClass: 'border-l-4 border-indigo-500', filter: '?type=API', delay: '180ms' },
    { title: 'Servers', value: servers, accentClass: 'border-l-4 border-emerald-500', filter: '?type=Server', delay: '240ms' },
    { title: 'Other Assets', value: otherAssets, accentClass: 'border-l-4 border-amber-500', filter: '', delay: '300ms' },
  ];

  const handleCardClick = (filter) => {
    navigate(`/assets${filter}`);
  };
  const priorityActions = buildPriorityActions(scanData);

  return (
    <div className="grid grid-cols-12 gap-4 auto-rows-min">
      <h1 className="col-span-12 text-xl font-bold text-[#721c24]">Dashboard</h1>
      {scanData.scan_mode === 'tls_import' && <p className="col-span-12 text-sm text-slate-700">
        TLS/PQC only · Imported host list · {scanData.import_summary?.processed ?? 0} of {scanData.import_summary?.hosts ?? totalAssets} processed
        {scanData.import_summary?.duplicates > 0 && ` · ${scanData.import_summary.duplicates} duplicates skipped`}
        {scanData.import_summary?.failed_httpx_rows > 0 && ` · ${scanData.import_summary.failed_httpx_rows} failed HTTPx rows skipped`}
      </p>}
      {scanData.stopped && <p role="status" className="col-span-12 text-sm text-amber-800">Scan stopped. Some evidence may be missing.</p>}
      <div className="col-span-12"><AssessmentOverview scanData={scanData} /></div>
      <section className="col-span-12">
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
          {kpiCards.map((card) => (
            <div
              key={card.title}
              role="button"
              tabIndex={0}
              onClick={() => handleCardClick(card.filter)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' || event.key === ' ') {
                  event.preventDefault();
                  handleCardClick(card.filter);
                }
              }}
              className={`glass-card card-rise rounded-2xl w-full min-w-0 p-3 flex flex-col justify-between gap-1 overflow-hidden truncate text-slate-800 ${card.accentClass} cursor-pointer transition-all duration-200 ease-out transform hover:-translate-y-1 hover:scale-[1.02] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-secondary`}
              style={{ background: 'linear-gradient(135deg, #fdfbf6 0%, #f8f4ec 100%)', animationDelay: card.delay }}
            >
              <span className="text-[10px] font-bold uppercase tracking-[0.2em] text-slate-400 truncate leading-tight">{card.title}</span>
              <div className="text-3xl font-black text-slate-800 leading-tight mt-1">{card.value}</div>
            </div>
          ))}
        </div>
      </section>
      <div className="col-span-12 space-y-4">
        <ChartGrid title="Inventory" charts={charts.inventory} />
        <ChartGrid title="TLS and certificates" charts={[...charts.tls, ...charts.quantum.slice(-2, -1)]} />
        <ChartGrid title="Quantum readiness" charts={[charts.quantum[0], charts.pqcComponents, charts.quantum.at(-1)]} />
      </div>
      <Recommendations items={priorityActions} />
      <TopAssets data={scanData} />
    </div>
  );
}
