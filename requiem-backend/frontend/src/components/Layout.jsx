import { Outlet, useLocation } from 'react-router-dom';
import Sidebar from './Sidebar';
import TopBar from './TopBar';
import Assistant from './Assistant';
import ScanProgress from './ScanProgress';

export default function Layout({ onScan, onImport, onStopScan, isScanning, isStopping, importProgress, error, scanData, nucleiResults }) {
  const location = useLocation();
  const isDashboard = location.pathname === '/';

  return (
    <>
      <Sidebar />
      <main className="fixed top-0 right-0 left-64 bottom-0 flex flex-col overflow-y-auto bg-surface-dim tech-pattern">
        {(isDashboard || isScanning) && <TopBar onScan={onScan} onImport={onImport} onStopScan={onStopScan} isScanning={isScanning} isStopping={isStopping} />}
        <div className={`w-full max-w-[1600px] mx-auto p-4 lg:p-6 ${isDashboard || isScanning ? 'mt-16' : ''}`}>
          {isScanning && error && <p role="alert" className="text-sm text-red-700">{error}</p>}
          {isScanning ? <ScanProgress stopping={isStopping} importProgress={importProgress} /> : <Outlet />}
        </div>
        {/* <footer className="mt-auto p-4 border-t border-outline-variant/10 text-on-surface-variant/40 text-[10px] font-bold uppercase tracking-widest flex justify-between items-center">
          <span>© 2024 Luminous Guardian Security Services</span>
          <div className="flex gap-4">
            <a className="hover:text-secondary transition-colors" href="#">Privacy</a>
            <a className="hover:text-secondary transition-colors" href="#">Compliance</a>
            <a className="hover:text-secondary transition-colors" href="#">Support</a>
          </div>
        </footer> */}
        <Assistant scanData={scanData} nucleiResults={nucleiResults} />
      </main>
    </>
  );
}
