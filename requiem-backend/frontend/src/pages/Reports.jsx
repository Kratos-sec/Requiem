import AssessmentOverview from '../components/AssessmentOverview';
import { useState } from 'react';
import OnDemandReporting from '../components/OnDemandReporting';
import ScheduleReporting from '../components/ScheduleReporting';
import ExecutiveReporting from '../components/ExecutiveReporting';

export default function Reports({ scanData, reportExtras, isLoading, error }) {
  const [activeReportView, setActiveReportView] = useState(null);

  if (isLoading) {
    return (
      <div className="flex flex-col items-center justify-center min-h-[50vh]">
        <span className="material-symbols-outlined animate-spin text-4xl text-secondary mb-4">autorenew</span>
        <h3 className="font-bold text-lg text-on-surface">Scanning Infrastructure...</h3>
        <p className="text-sm text-on-surface-variant mt-2">Running PQC Risk Assessment and CBOM Generation</p>
      </div>
    );
  }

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

  const { summary, inventory, counts } = scanData;
  const activeAssets = summary?.total_assets || 0;
  const pqcDisplayRisk = scanData.assessment_summary?.quantum || 'Unknown';

  const transitioning = scanData.assessment_summary?.counts?.quantum?.['Partial readiness'] || 0;
  const reportInsights = scanData.insights || [];

  return (
    <div className="grid grid-cols-12 gap-8 auto-rows-min">
      {activeReportView ? (
        <div className="col-span-12 space-y-4">
          <button
            onClick={() => setActiveReportView(null)}
            className="flex items-center gap-2 text-on-surface-variant hover:text-on-surface transition-colors font-bold text-sm bg-surface-variant/30 hover:bg-surface-variant/50 py-2 px-4 rounded-lg w-fit"
          >
            <span className="material-symbols-outlined text-sm">arrow_back</span>
            Back to Reports
          </button>
          <div className="mt-2">
            {activeReportView === 'ondemand' && <OnDemandReporting scanData={scanData} reportExtras={reportExtras} />}
            {activeReportView === 'schedule' && <ScheduleReporting />}
            {activeReportView === 'executive' && <ExecutiveReporting scanData={scanData} />}
          </div>
        </div>
      ) : (
        <>
          {/* Cards Section */}
      <section className="col-span-12 grid grid-cols-1 md:grid-cols-3 gap-6">
        {/* Executive Reporting Card */}
        <div
          onClick={() => setActiveReportView('executive')}
          className={`glass-card rounded-2xl p-6 flex flex-col justify-between cursor-pointer border transition-all ${
            activeReportView === 'executive'
              ? 'border-primary ring-2 ring-primary/20 shadow-primary/10 shadow-xl scale-[1.02]'
              : 'border-transparent hover:border-outline-variant/30 shadow-lg hover:shadow-xl hover:-translate-y-1'
          }`}
        >
          <div>
            <div className="w-12 h-12 rounded-xl bg-primary/10 flex items-center justify-center mb-5">
              <span className="material-symbols-outlined text-primary text-2xl" style={{ fontVariationSettings: "'FILL' 1" }}>supervisor_account</span>
            </div>
            <h3 className="text-xl font-bold text-on-surface mb-2">Executive and Technical PDFs</h3>
            <p className="text-sm text-on-surface-variant font-medium leading-relaxed">
              Export a leadership briefing or a technical report with per-asset evidence.
            </p>
          </div>
          <div className={`mt-6 flex items-center font-bold text-sm ${activeReportView === 'executive' ? 'text-primary' : 'text-primary/80'} hover:underline`}>
            <span>{activeReportView === 'executive' ? 'Currently viewing' : 'Get started'}</span>
            <span className="material-symbols-outlined text-sm ml-1">chevron_right</span>
          </div>
        </div>

        {/* Scheduled Reporting Card */}
        <div
          onClick={() => setActiveReportView('schedule')}
          className={`glass-card rounded-2xl p-6 flex flex-col justify-between cursor-pointer border transition-all ${activeReportView === 'schedule'
              ? 'border-secondary ring-2 ring-secondary/20 shadow-secondary/10 shadow-xl scale-[1.02]'
              : 'border-transparent hover:border-outline-variant/30 shadow-lg hover:shadow-xl hover:-translate-y-1'
            }`}
        >
          <div>
            <div className="w-12 h-12 rounded-xl bg-secondary/10 flex items-center justify-center mb-5">
              <span className="material-symbols-outlined text-secondary text-2xl">calendar_month</span>
            </div>
            <h3 className="text-xl font-bold text-on-surface mb-2">Scheduled Reporting</h3>
            <p className="text-sm text-on-surface-variant font-medium leading-relaxed">
              Automate periodic report generation with email and storage delivery.
            </p>
          </div>
          <div className={`mt-6 flex items-center font-bold text-sm ${activeReportView === 'schedule' ? 'text-secondary' : 'text-secondary/80'} hover:underline`}>
            <span>{activeReportView === 'schedule' ? 'Currently viewing' : 'Get started'}</span>
            <span className="material-symbols-outlined text-sm ml-1">chevron_right</span>
          </div>
        </div>

        {/* On-Demand Reporting Card */}
        <div
          onClick={() => setActiveReportView('ondemand')}
          className={`glass-card rounded-2xl p-6 flex flex-col justify-between cursor-pointer border transition-all ${activeReportView === 'ondemand'
              ? 'border-primary ring-2 ring-primary/20 shadow-primary/10 shadow-xl scale-[1.02]'
              : 'border-transparent hover:border-outline-variant/30 shadow-lg hover:shadow-xl hover:-translate-y-1'
            }`}
        >
          <div>
            <div className="w-12 h-12 rounded-xl bg-primary/10 flex items-center justify-center mb-5">
              <span className="material-symbols-outlined text-primary text-2xl">find_in_page</span>
            </div>
            <h3 className="text-xl font-bold text-on-surface mb-2">On-Demand Reporting</h3>
            <p className="text-sm text-on-surface-variant font-medium leading-relaxed">
              Download a complete scan PDF with charts, inventory, and findings.
            </p>
          </div>
          <div className={`mt-6 flex items-center font-bold text-sm ${activeReportView === 'ondemand' ? 'text-primary' : 'text-primary/80'} hover:underline`}>
            <span>{activeReportView === 'ondemand' ? 'Currently viewing' : 'Get started'}</span>
            <span className="material-symbols-outlined text-sm ml-1">chevron_right</span>
          </div>
        </div>
      </section>

      {/* Selected Reporting Component (Moved up) */}

      {/* Overview Stats */}
      <section className="col-span-12 lg:col-span-8 glass-card rounded-lg p-8 shadow-2xl shadow-[#1d1b19]/5 flex flex-col justify-between min-h-[280px]">
        <div className="flex justify-between items-start mb-6">
          <div>
            <h3 className="font-headline text-2xl font-extrabold text-on-surface tracking-tight">Overview Stats</h3>
            <p className="text-on-surface-variant text-sm mt-1">Real-time engagement and throughput metrics.</p>
          </div>
          <span className="bg-secondary/10 text-secondary px-3 py-1 rounded-full text-[10px] font-bold uppercase tracking-wider">Live Feed</span>
        </div>
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-8">
          <div className="space-y-1">
            <span className="text-[10px] font-bold uppercase tracking-[0.15em] text-on-surface-variant/60">Scanned Assets</span>
            <div className="text-4xl font-black text-primary">{counts?.domains || 0}</div>
            <div className="flex items-center gap-1 text-xs text-green-600 font-bold">
              <span className="material-symbols-outlined text-sm">check_circle</span> Discovered
            </div>
          </div>
          <div className="space-y-1">
            <span className="text-[10px] font-bold uppercase tracking-[0.15em] text-on-surface-variant/60">PQC observed</span>
            <div className="text-4xl font-black text-on-surface">{summary?.quantum_safe || 0}</div>
            <div className="flex items-center gap-1 text-xs text-secondary font-bold">
              <span className="material-symbols-outlined text-sm">shield</span> Verified
            </div>
          </div>
          <div className="space-y-1">
            <span className="text-[10px] font-bold uppercase tracking-[0.15em] text-on-surface-variant/60">TLS needs attention Assets</span>
            <div className={`text-4xl font-black ${summary?.high_risk_assets > 0 ? 'text-error' : 'text-green-600'}`}>
              {summary?.high_risk_assets || 0}
            </div>
            <div className={`flex items-center gap-1 text-xs font-bold ${summary?.high_risk_assets > 0 ? 'text-error' : 'text-green-600'}`}>
              <span className="material-symbols-outlined text-sm">{summary?.high_risk_assets > 0 ? 'warning' : 'gpp_good'}</span> {summary?.high_risk_assets > 0 ? 'Action Required' : 'Review Coverage'}
            </div>
          </div>
          <div className="space-y-1">
            <span className="text-[10px] font-bold uppercase tracking-[0.15em] text-on-surface-variant/60">Transitioning Assets</span>
            <div className={`text-4xl font-black ${transitioning > 0 ? 'text-secondary' : 'text-green-600'}`}>
              {transitioning}
            </div>
            <div className={`flex items-center gap-1 text-xs font-bold ${transitioning > 0 ? 'text-secondary' : 'text-green-600'}`}>
              <span className="material-symbols-outlined text-sm">{transitioning > 0 ? 'sync_alt' : 'check_circle'}</span> {'Partial readiness observed'}
            </div>
          </div>
        </div>
      </section>

      {/* System Health */}
      <section className="col-span-12 lg:col-span-4 glass-card rounded-lg p-8 shadow-2xl shadow-[#1d1b19]/5 min-h-[280px]">
        <h3 className="font-headline text-lg font-bold text-on-surface mb-6">System Health</h3>
        <div className="space-y-6">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <span className={`w-3 h-3 rounded-full shadow-lg ${activeAssets > 0 ? 'bg-green-500 shadow-green-500/30' : 'bg-surface-dim'}`}></span>
              <span className="font-medium text-sm">Main Infrastructure</span>
            </div>
            <span className="text-xs font-bold text-on-surface-variant uppercase">{activeAssets > 0 ? 'Good' : 'Unknown'}</span>
          </div>
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <span className={`w-3 h-3 rounded-full shadow-lg ${(scanData.assessment_summary?.tls === 'Needs attention') ? 'bg-error shadow-error/30' : scanData.assessment_summary?.tls === 'Meets baseline' ? 'bg-green-500' : 'bg-slate-400'}`}></span>
              <span className="font-medium text-sm">TLS security</span>
            </div>
            <span className="text-xs font-bold text-on-surface-variant uppercase">{scanData.assessment_summary?.tls || 'Unknown'}</span>
          </div>
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <span className={`w-3 h-3 rounded-full shadow-lg ${pqcDisplayRisk === 'Migration needed' ? 'bg-error shadow-error/30' : pqcDisplayRisk === 'Partial readiness' ? 'bg-secondary shadow-secondary/30' : pqcDisplayRisk === 'PQC observed' ? 'bg-green-500' : 'bg-slate-400'}`}></span>
              <span className="font-medium text-sm">Encryption Modules (PQC)</span>
            </div>
            <span className="text-xs font-bold text-on-surface-variant uppercase">{pqcDisplayRisk}</span>
          </div>
          <div className="pt-4 mt-2 border-t border-outline-variant/20">
            <button className="text-xs font-bold text-secondary uppercase hover:underline">Full Diagnostic</button>
          </div>
        </div>
      </section>

      {/* Resource Summary */}
      <section className="col-span-12 md:col-span-6 lg:col-span-4 bg-surface-container-low rounded-lg p-8">
        <h3 className="font-headline text-lg font-bold text-on-surface mb-6">Resource Summary</h3>
        <div className="space-y-3">
          <div className="p-4 bg-surface rounded-xl flex items-center justify-between shadow-sm">
            <div className="flex items-center gap-3">
              <span className="material-symbols-outlined text-secondary">dns</span>
              <span className="font-bold text-sm">Hosts</span>
            </div>
            <span className="text-sm font-black text-on-surface-variant">{counts?.domains || 0} Active</span>
          </div>
          <div className="p-4 bg-surface rounded-xl flex items-center justify-between shadow-sm">
            <div className="flex items-center gap-3">
              <span className="material-symbols-outlined text-secondary">api</span>
              <span className="font-bold text-sm">Open Ports</span>
            </div>
            <span className="text-sm font-black text-on-surface-variant">{inventory?.ports?.length || 0} Total</span>
          </div>
          <div className="p-4 bg-surface rounded-xl flex items-center justify-between shadow-sm">
            <div className="flex items-center gap-3">
              <span className="material-symbols-outlined text-secondary">devices</span>
              <span className="font-bold text-sm">IP Addresses</span>
            </div>
            <span className="text-sm font-black text-on-surface-variant">{counts?.ips || 0} Unique</span>
          </div>
        </div>
      </section>

      <div className="col-span-12"><AssessmentOverview scanData={scanData} /></div>

      {/* Recent Alerts (Insights) */}
      <section className="col-span-12 lg:col-span-4 glass-card rounded-lg p-8 shadow-2xl shadow-[#1d1b19]/5 row-span-1 lg:row-span-1">
        <h3 className="font-headline text-lg font-bold text-on-surface mb-6">Key Insights</h3>
        <div className="space-y-4 max-h-[220px] overflow-y-auto pr-2 custom-scrollbar">
          {reportInsights && reportInsights.length > 0 ? (
            reportInsights.map((insight, idx) => (
              <div key={idx} className="relative pl-6 pb-6 border-l-2 border-outline-variant/30 last:pb-0">
                <div className="absolute -left-[7px] top-0 w-3 h-3 rounded-full bg-secondary ring-4 ring-surface"></div>
                <h4 className="text-sm font-bold mt-1">Platform Insight</h4>
                <p className="text-xs text-on-surface-variant mt-1 leading-relaxed">{insight}</p>
              </div>
            ))
          ) : (
            <p className="text-sm text-on-surface-variant italic">No insights generated for this scan yet.</p>
          )}
        </div>
      </section>
        </>
      )}
    </div>
  );
}
