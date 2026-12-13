import React, { useState } from 'react';
import { FileCheck2 } from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';

const DOC_TYPES = [
  'Aadhaar',
  'PAN',
  'Voter ID',
  'Driving Licence',
  'Passport',
  'Bank Statement',
  'College ID',
  'Marksheet / Certificate',
];

export default function DocumentIntelPage() {
  const [docType, setDocType] = useState('Aadhaar');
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
      formData.append('document_type', docType);
      formData.append('file', file);
      const res = await api.post('/api/document/analyze', formData);
      setResult(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || 'Document analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900 dark:text-white flex items-center gap-2">
          <FileCheck2 className="w-6 h-6 text-cyan-400" /> Document Misuse Intelligence
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Inspects image metadata/editing markers and masks sensitive IDs. Documents are processed in memory and NOT retained.
        </p>
      </div>

      <form onSubmit={handleAnalyze} className="glass-card rounded-xl p-5 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">Document Category</label>
            <select
              value={docType}
              onChange={(e) => setDocType(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
            >
              {DOC_TYPES.map((t) => (
                <option key={t}>{t}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">Upload Document Image / PDF</label>
            <input
              type="file"
              accept=".png,.jpg,.jpeg,.webp,.pdf"
              required
              onChange={(e) => setFile(e.target.files?.[0] || null)}
              className="w-full text-xs text-slate-400 file:mr-3 file:py-2 file:px-3 file:rounded-lg file:border-0 file:bg-cyan-500/20 file:text-cyan-400"
            />
          </div>
        </div>

        <button
          type="submit"
          disabled={!file || loading}
          className="px-6 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold text-sm disabled:opacity-50"
        >
          {loading ? 'Inspecting...' : 'Analyze Document Indicators'}
        </button>

        {error && <div className="p-3 rounded-lg bg-rose-500/10 text-rose-400 text-sm">{error}</div>}
      </form>

      {result && (
        <div className="glass-card rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <div>
              <p className="text-xs font-mono text-cyan-400">{result.document_info?.document_type}</p>
              <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                {result.document_info?.filename} ({result.document_info?.dimensions || result.document_info?.format})
              </h3>
            </div>
            <RiskBadge level={result.risk_level} />
          </div>

          <div className="text-xs text-slate-400">
            OCR Status: <span className="font-mono text-cyan-400">{result.ocr_status}</span>
          </div>

          {result.extracted_text_masked && (
            <div className="p-3 rounded-lg bg-slate-900 font-mono text-xs text-slate-300 whitespace-pre-wrap">
              {result.extracted_text_masked}
            </div>
          )}

          {result.alteration_indicators?.length > 0 && (
            <div className="space-y-2">
              {result.alteration_indicators.map((ind, idx) => (
                <div key={idx} className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs">
                  <p className="font-semibold text-rose-300">{ind.title}</p>
                  <p className="text-slate-300 mt-1">{ind.explanation}</p>
                </div>
              ))}
            </div>
          )}

          <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20 text-xs space-y-1">
            <p className="font-semibold text-amber-400">Privacy & Verification Limitations</p>
            {result.limitations?.map((l, i) => <p key={i}>• {l}</p>)}
            {result.recommended_safety_steps?.map((s, i) => <p key={`s-${i}`} className="text-emerald-400">• {s}</p>)}
          </div>
        </div>
      )}
    </div>
  );
}
