import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Bot, FileText, Link2, ShieldAlert, Trash2 } from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';

export default function UrlScannerPage() {
  const navigate = useNavigate();
  const [url, setUrl] = useState('');
  const [useThreatFeed, setUseThreatFeed] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [history, setHistory] = useState([]);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);

  const loadHistory = async (targetPage = 1) => {
    try {
      const res = await api.get(`/api/scans?page=${targetPage}&limit=6`);
      setHistory(res.data.items || []);
      setPage(res.data.page || 1);
      setTotalPages(res.data.total_pages || 1);
    } catch {
      // handled gracefully
    }
  };

  useEffect(() => {
    loadHistory(1);
  }, []);

  const handleScan = async (e) => {
    e.preventDefault();
    setError('');
    setScanning(true);
    try {
      const res = await api.post('/api/scan', { url, use_threat_feed: useThreatFeed });
      setResult(res.data);
      loadHistory(1);
    } catch (err) {
      setError(err.response?.data?.detail || 'URL scan failed.');
    } finally {
      setScanning(false);
    }
  };

  const handleGenerateReport = async (scanId) => {
    try {
      const res = await api.post('/api/reports/generate', {
        scan_id: scanId,
        title: `URL Threat Report — ${result?.hostname || ''}`,
      });
      navigate('/reports', { state: { highlightReportId: res.data.report_id } });
    } catch (err) {
      setError(err.response?.data?.detail || 'Could not generate report.');
    }
  };

  const handleDeleteScan = async (e, scanId) => {
    e.stopPropagation();
    try {
      await api.delete(`/api/scans/${scanId}`);
      if (result?.id === scanId) setResult(null);
      loadHistory(page);
    } catch {
      setError('Could not delete scan record.');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900 dark:text-white">URL Threat Scanner</h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          SSRF-safe static feature extraction, scikit-learn ML phishing classification, and optional threat-feed lookup.
        </p>
      </div>

      <form onSubmit={handleScan} className="glass-card rounded-xl p-5 space-y-4">
        <div className="flex flex-col md:flex-row gap-3">
          <div className="relative flex-1">
            <Link2 className="w-4 h-4 text-cyan-400 absolute left-3.5 top-3.5" />
            <input
              type="text"
              required
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="Enter suspicious URL (e.g., http://sbi-kyc-update.xyz/login)"
              className="w-full pl-10 pr-4 py-2.5 rounded-lg bg-slate-100 dark:bg-slate-900/90 border border-slate-300 dark:border-slate-700 focus:border-cyan-500 outline-none text-sm font-mono"
            />
          </div>
          <button
            type="submit"
            disabled={scanning}
            className="px-6 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-white font-semibold text-sm transition disabled:opacity-50"
          >
            {scanning ? 'Analyzing...' : 'Scan URL'}
          </button>
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
          <input
            type="checkbox"
            checked={useThreatFeed}
            onChange={(e) => setUseThreatFeed(e.target.checked)}
            className="rounded border-slate-600"
          />
          Query configured external threat feed (VirusTotal, if API key is set on backend)
        </label>

        {error && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-400 text-sm">
            {error}
          </div>
        )}
      </form>

      {result && (
        <div className="glass-card rounded-xl p-6 space-y-5">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-4">
            <div>
              <p className="text-xs font-mono text-cyan-400">ANALYZED TARGET (NOT OPENED)</p>
              <h3 className="text-base font-mono break-all text-slate-900 dark:text-white mt-1">
                {result.normalized_url}
              </h3>
              <p className="text-xs text-slate-500 mt-1">Timestamp: {result.analyzed_at}</p>
            </div>
            <div className="flex items-center gap-4">
              <div className="text-right">
                <p className="text-xs text-slate-500">Risk Score</p>
                <p className="text-3xl font-bold font-mono text-slate-900 dark:text-white">
                  {result.risk_score}<span className="text-sm text-slate-500">/100</span>
                </p>
              </div>
              <RiskBadge level={result.risk_level} />
            </div>
          </div>

          {/* Action Buttons */}
          <div className="flex flex-wrap gap-3">
            <button
              onClick={() =>
                navigate('/investigator', {
                  state: { scanId: result.id, subject: result.normalized_url },
                })
              }
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500/15 border border-cyan-500/30 text-cyan-400 hover:bg-cyan-500/25 text-xs font-semibold transition"
            >
              <Bot className="w-4 h-4" /> Investigate with Gemini AI
            </button>
            <button
              onClick={() => handleGenerateReport(result.id)}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/25 text-xs font-semibold transition"
            >
              <FileText className="w-4 h-4" /> Generate PDF Report
            </button>
          </div>

          {/* Indicators */}
          <div>
            <h4 className="text-sm font-semibold text-slate-800 dark:text-slate-200 mb-3">
              Detected Indicators ({result.indicators?.length || 0})
            </h4>
            {result.indicators?.length ? (
              <div className="space-y-2.5">
                {result.indicators.map((ind, idx) => (
                  <div
                    key={idx}
                    className="p-3 rounded-lg bg-slate-100 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-semibold text-slate-800 dark:text-slate-100">{ind.name}</span>
                        <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-slate-200 dark:bg-slate-800 text-cyan-400">
                          {ind.source}
                        </span>
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">{ind.explanation}</p>
                    </div>
                    <RiskBadge level={ind.severity} />
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-sm text-slate-500 dark:text-slate-400">
                No heuristic indicators triggered. Remember: absence of indicators never proves a URL is safe.
              </p>
            )}
          </div>

          {/* ML & Threat Feed & Limitations */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="p-4 rounded-lg bg-slate-100 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800">
              <p className="font-semibold text-cyan-400 mb-1">ML Model Layer</p>
              {result.ml_prediction?.available ? (
                <p className="text-slate-600 dark:text-slate-300">
                  Prediction: <strong className="uppercase">{result.ml_prediction.prediction}</strong> (Confidence:{' '}
                  {Math.round(result.ml_prediction.confidence * 100)}%)
                </p>
              ) : (
                <p className="text-slate-500">{result.ml_prediction?.note}</p>
              )}
              <p className="font-semibold text-blue-400 mt-3 mb-1">Threat Feed Layer</p>
              <p className="text-slate-600 dark:text-slate-300">{result.threat_feed?.detail}</p>
            </div>

            <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/25">
              <p className="font-semibold text-amber-400 mb-1 flex items-center gap-1.5">
                <ShieldAlert className="w-4 h-4" /> Limitations & Safety Steps
              </p>
              <ul className="list-disc pl-4 space-y-1 text-slate-600 dark:text-slate-300">
                {result.limitations?.map((l, i) => (
                  <li key={i}>{l}</li>
                ))}
                {result.recommended_safety_steps?.map((s, i) => (
                  <li key={`s-${i}`}>{s}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* Scan History */}
      <div className="glass-card rounded-xl p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold text-slate-800 dark:text-slate-200">Your Scan History</h3>
          <div className="flex items-center gap-2 text-xs">
            <button
              disabled={page <= 1}
              onClick={() => loadHistory(page - 1)}
              className="px-2.5 py-1 rounded border border-slate-700 disabled:opacity-40"
            >
              Prev
            </button>
            <span className="font-mono">
              {page} / {totalPages}
            </span>
            <button
              disabled={page >= totalPages}
              onClick={() => loadHistory(page + 1)}
              className="px-2.5 py-1 rounded border border-slate-700 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>

        {history.length === 0 ? (
          <p className="text-sm text-slate-500">No scans recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
                  <th className="py-2 pr-3">URL</th>
                  <th className="py-2 px-3">Score</th>
                  <th className="py-2 px-3">Risk</th>
                  <th className="py-2 px-3">Timestamp</th>
                  <th className="py-2 pl-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {history.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => setResult(item)}
                    className="border-b border-slate-200/50 dark:border-slate-800/50 hover:bg-slate-100 dark:hover:bg-slate-800/40 cursor-pointer"
                  >
                    <td className="py-2.5 pr-3 font-mono max-w-xs truncate">{item.normalized_url}</td>
                    <td className="py-2.5 px-3 font-mono">{item.risk_score}/100</td>
                    <td className="py-2.5 px-3">
                      <RiskBadge level={item.risk_level} />
                    </td>
                    <td className="py-2.5 px-3 text-slate-500">{new Date(item.created_at).toLocaleString()}</td>
                    <td className="py-2.5 pl-3 text-right">
                      <button
                        type="button"
                        onClick={(e) => handleDeleteScan(e, item.id)}
                        className="p-1.5 rounded text-rose-400 hover:bg-rose-500/15"
                        title="Delete scan"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
