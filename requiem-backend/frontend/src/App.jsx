import { useContext, useEffect, useState, useRef } from 'react';
import { BrowserRouter, Navigate, Routes, Route } from 'react-router-dom';
import Layout from './components/Layout';
import Dashboard from './pages/Dashboard';
import Assets from './pages/Assets';
import AssetInventory from './pages/AssetInventory';
import Analytics from './pages/Analytics';
import CBOM from './pages/CBOM';
import Reports from './pages/Reports';
import Settings from './pages/Settings';
import VulnerabilityScan from './pages/VulnerabilityScan';
import Login from './pages/Login';
import Signup from './pages/Signup';
import Unauthorized from './pages/Unauthorized';
import ProtectedRoute from './components/ProtectedRoute';
import { AuthContext, AuthProvider } from './context/AuthContext';
import { getFirstAuthorizedRoute } from './utils/roleAccess';

function PublicRoute({ children }) {
  const { isAuthenticated, isReady, user } = useContext(AuthContext);

  if (!isReady) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#fdf9f2]">
        <span className="material-symbols-outlined animate-spin text-4xl text-primary">autorenew</span>
      </div>
    );
  }

  if (isAuthenticated) {
    return <Navigate to={getFirstAuthorizedRoute(user?.role)} replace />;
  }

  return children;
}

export default function App() {
  return <AuthProvider><RequiemApp /></AuthProvider>;
}

const IMPORT_JOB_KEY = 'requiem.tlsImport';

function rememberedImport() {
  try { return sessionStorage.getItem(IMPORT_JOB_KEY); } catch { return null; }
}

function rememberImport(id) {
  try {
    if (id) sessionStorage.setItem(IMPORT_JOB_KEY, id);
    else sessionStorage.removeItem(IMPORT_JOB_KEY);
  } catch { /* The import can still run without browser storage. */ }
}

function RequiemApp() {
  const { token } = useContext(AuthContext);
  const scanGeneration = useRef(0);
  const [scanData, setScanData] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [isStopping, setIsStopping] = useState(false);
  const [importId, setImportId] = useState(rememberedImport);
  const [importProgress, setImportProgress] = useState(null);
  const [error, setError] = useState(null);
  const [nucleiResults, setNucleiResults] = useState([]);
  const [threatResults, setThreatResults] = useState([]);
  const [threatSummary, setThreatSummary] = useState(null);
  const nucleiStorageKey = 'nucleiResults';
  const threatStorageKey = 'threatResults';

  useEffect(() => {
    if (!importId || !token) return;
    const controller = new AbortController();
    let timer;
    async function poll() {
      try {
        const response = await fetch(`/api/tls-import/${encodeURIComponent(importId)}`, {
          headers: { Authorization: `Bearer ${token}` },
          signal: controller.signal,
        });
        if (response.status === 404 || response.status === 403) {
          rememberImport(null);
          setImportId(null);
          setIsStopping(false);
          setError('The imported scan is no longer available.');
          return;
        }
        if (response.ok) {
          const job = await response.json();
          if (controller.signal.aborted) return;
          setImportProgress({ processed: job.processed, total: job.total });
          if (job.status !== 'running') {
            if (job.result) {
              scanGeneration.current++;
              setScanData(job.result);
              setError(null);
              try { localStorage.setItem('scanData', JSON.stringify(job.result)); } catch { /* Large scans can exceed browser storage. */ }
            } else {
              setError(job.error || 'TLS import failed.');
              rememberImport(null);
            }
            setImportId(null);
            setIsStopping(false);
            return;
          }
        }
      } catch { /* Retry after a temporary connection failure. */ }
      if (!controller.signal.aborted) timer = setTimeout(poll, 2000);
    }
    void poll();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [importId, token]);

  useEffect(() => {
    const controller = new AbortController();
    try {
      const saved = localStorage.getItem('scanData');
      const generation = scanGeneration.current;
      if (saved) {
        const payload = JSON.parse(saved);
        setScanData(payload);
        fetch('/api/assessments/reassess', {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
          signal: controller.signal,
        }).then(async (response) => {
          if (!response.ok) throw new Error('Saved assessment could not be refreshed');
          const data = await response.json();
          if (generation !== scanGeneration.current) return;
          setScanData(data);
          localStorage.setItem('scanData', JSON.stringify(data));
        }).catch((failure) => {
          if (failure.name !== 'AbortError' && generation === scanGeneration.current) {
            console.warn('Using saved scan because reassessment is unavailable:', failure.message);
          }
        });
      }
    } catch (err) {
      console.error('Failed to load scanData from storage:', err);
    }
    return () => controller.abort();
  }, []);

  useEffect(() => {
    try {
      const saved = localStorage.getItem(nucleiStorageKey);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) {
          setNucleiResults(parsed);
        }
      }
    } catch {
      // ignore storage errors
    }
  }, []);

  useEffect(() => {
    try {
      const saved = localStorage.getItem(threatStorageKey);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (parsed && typeof parsed === 'object') {
          if (Array.isArray(parsed.results)) setThreatResults(parsed.results);
          if (parsed.summary) setThreatSummary(parsed.summary);
        }
      }
    } catch {
      // ignore storage errors
    }
  }, []);

  useEffect(() => {
    try {
      localStorage.setItem(nucleiStorageKey, JSON.stringify(nucleiResults));
    } catch {
      // ignore storage errors
    }
  }, [nucleiResults]);

  useEffect(() => {
    try {
      localStorage.setItem(threatStorageKey, JSON.stringify({
        results: threatResults,
        summary: threatSummary,
      }));
    } catch {
      // ignore storage errors
    }
  }, [threatResults, threatSummary]);

  const handleScan = async (domain) => {
    scanGeneration.current++;
    setIsLoading(true);
    setIsScanning(true);
    setError(null);
    try {
      // Proxy setup in Vite, or complete URL if CORS is enabled
      const response = await fetch('/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain })
      });
      if (!response.ok) {
        const failure = await response.json().catch(() => null);
        throw new Error(typeof failure?.detail === 'string' ? failure.detail : 'Scan failed');
      }
      const data = await response.json();
      rememberImport(null);
      setScanData(data);
      try {
        localStorage.setItem('scanData', JSON.stringify(data));
      } catch (err) {
        console.error('Failed to persist scanData:', err);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setIsLoading(false);
      setIsScanning(false);
      setIsStopping(false);
    }
  };

  const handleImport = async (domain, hosts) => {
    const response = await fetch('/api/tls-import', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
      body: JSON.stringify({ domain, hosts }),
    });
    const data = await response.json().catch(() => null);
    if (!response.ok || !data?.id) {
      throw new Error(typeof data?.detail === 'string' ? data.detail : 'Could not start the import. Check the domain and file size.');
    }
    scanGeneration.current++;
    setError(null);
    setImportProgress({ processed: 0, total: data.total });
    rememberImport(data.id);
    setImportId(data.id);
  };

  const stopScan = async () => {
    if ((!isScanning && !importId) || isStopping) return;
    const generation = scanGeneration.current;
    setIsStopping(true);
    try {
      const response = await fetch(importId ? `/api/tls-import/${encodeURIComponent(importId)}/stop` : '/stop-scan', {
        method: 'POST',
        headers: importId ? { Authorization: `Bearer ${token}` } : undefined,
      });
      const result = await response.json();
      if (!response.ok || !result.success) throw new Error(result.message || 'Could not stop the scan.');
    } catch (err) {
      if (generation === scanGeneration.current) {
        setError(err.message);
        setIsStopping(false);
      }
    }
  };

  return (
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<PublicRoute><Login /></PublicRoute>} />
          <Route path="/signup" element={<PublicRoute><Signup /></PublicRoute>} />
          <Route path="/unauthorized" element={<Unauthorized />} />

          <Route element={<ProtectedRoute />}>
            <Route
              path="/"
              element={
                <Layout
                  onScan={handleScan}
                  onImport={handleImport}
                  onStopScan={stopScan}
                  isScanning={isScanning || Boolean(importId && token)}
                  importProgress={importId ? importProgress || {} : null}
                  isStopping={isStopping}
                  error={error}
                  scanData={scanData}
                  nucleiResults={nucleiResults}
                />
              }
            >
              <Route index element={<Dashboard scanData={scanData} error={error} />} />
              <Route path="assets" element={<Assets key={scanData?.observed_at} scanData={scanData} error={error} />} />
              <Route path="asset-inventory" element={<AssetInventory scanData={scanData} isLoading={isLoading} error={error} />} />
              <Route path="vulnerability-scan" element={<VulnerabilityScan scanData={scanData} isLoading={isLoading} error={error} setNucleiResults={setNucleiResults} threatResults={threatResults} setThreatResults={setThreatResults} threatSummary={threatSummary} setThreatSummary={setThreatSummary} />} />
              <Route path="analytics" element={<Analytics scanData={scanData} isLoading={isLoading} error={error} />} />
              <Route path="reports" element={<Reports scanData={scanData} reportExtras={{ nucleiResults, threatResults, threatSummary }} isLoading={isLoading} error={error} />} />
              <Route path="cbom" element={<CBOM scanData={scanData} error={error} />} />
              <Route path="cyber-rating" element={<Navigate to="/assets" replace />} />
              <Route path="settings" element={<Settings />} />
            </Route>
          </Route>
        </Routes>
      </BrowserRouter>
  );
}
