import React, { useState } from 'react';
import { Smartphone, Upload } from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';

export default function ApkAnalyzerPage() {
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (!file) return;
    setLoading(true);
    setError('');
    try {
      const formData = new FormData();
      formData.append('file', file);
      const res = await api.post('/api/apk/analyze', formData);
      setResult(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || 'APK static analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900 dark:text-white flex items-center gap-2">
          <Smartphone className="w-6 h-6 text-cyan-400" /> Android APK Static Analyzer
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Inspects SHA-256 hash, archive metadata, and manifest permissions safely. Uploaded APKs are NEVER installed or executed.
        </p>
      </div>

      <form onSubmit={handleAnalyze} className="glass-card rounded-xl p-5 space-y-4">
        <label className="flex flex-col items-center justify-center border-2 border-dashed border-cyan-500/30 rounded-xl p-8 cursor-pointer hover:border-cyan-400 transition">
          <Upload className="w-8 h-8 text-cyan-400 mb-2" />
          <span className="text-sm font-medium text-slate-700 dark:text-slate-200">
            {file ? file.name : 'Select an Android .apk file (max 15 MB)'}
          </span>
          <input
            type="file"
            accept=".apk"
            className="hidden"
            onChange={(e) => setFile(e.target.files?.[0] || null)}
          />
        </label>

        <button
          type="submit"
          disabled={!file || loading}
          className="px-6 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold text-sm disabled:opacity-50"
        >
          {loading ? 'Inspecting Archive...' : 'Run Static APK Analysis'}
        </button>

        {error && <div className="p-3 rounded-lg bg-rose-500/10 text-rose-400 text-sm">{error}</div>}
      </form>

      {result && (
        <div className="glass-card rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <div>
              <p className="text-xs font-mono text-cyan-400">SHA-256: {result.sha256}</p>
              <h3 className="text-lg font-bold text-slate-900 dark:text-white mt-1">
                {result.filename} ({(result.file_size_bytes / 1024).toFixed(1)} KB)
              </h3>
            </div>
            <RiskBadge level={result.risk_level} />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="p-4 rounded-lg bg-slate-100 dark:bg-slate-900/70 space-y-1">
              <p className="font-semibold text-cyan-400 mb-1">Package Metadata</p>
              <p>Package Hint: {result.package_metadata?.package_name_hint}</p>
              <p>Manifest Present: {String(result.package_metadata?.has_android_manifest)}</p>
              <p>DEX Files: {result.package_metadata?.dex_count}</p>
              <p>Signing Cert Present: {String(result.package_metadata?.has_signing_certificate)}</p>
            </div>
            <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20 space-y-1">
              <p className="font-semibold text-amber-400 mb-1">Limitations</p>
              {result.limitations?.map((l, i) => (
                <p key={i}>• {l}</p>
              ))}
            </div>
          </div>

          {result.suspicious_combinations?.length > 0 && (
            <div className="space-y-2">
              <h4 className="text-sm font-semibold text-rose-400">Suspicious Permission Combinations</h4>
              {result.suspicious_combinations.map((c, idx) => (
                <div key={idx} className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs">
                  <p className="font-semibold text-rose-300">{c.title}</p>
                  <p className="text-slate-300 mt-1">{c.explanation}</p>
                </div>
              ))}
            </div>
          )}

          <div>
            <h4 className="text-sm font-semibold text-slate-800 dark:text-slate-200 mb-2">
              Detected Permissions ({result.permissions?.length || 0})
            </h4>
            <div className="space-y-2">
              {result.permissions?.map((p, idx) => (
                <div key={idx} className="p-3 rounded-lg bg-slate-100 dark:bg-slate-900/70 flex justify-between gap-2 text-xs">
                  <div>
                    <p className="font-mono text-cyan-400">{p.permission}</p>
                    <p className="text-slate-500 dark:text-slate-300 mt-0.5">{p.explanation}</p>
                  </div>
                  <RiskBadge level={p.severity} />
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
