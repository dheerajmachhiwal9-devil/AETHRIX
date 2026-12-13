import React, { useEffect, useState } from 'react';
import { PhoneCall, ShieldAlert, Trash2 } from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';

export default function FraudIntelligencePage() {
  const [category, setCategory] = useState('upi_financial');
  const [messageText, setMessageText] = useState('');
  const [senderInfo, setSenderInfo] = useState('');
  const [amountMentioned, setAmountMentioned] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [reports, setReports] = useState([]);

  const loadReports = async () => {
    try {
      const res = await api.get('/api/fraud/reports?page=1&limit=10');
      setReports(res.data.items || []);
    } catch {
      // handled gracefully
    }
  };

  useEffect(() => {
    loadReports();
  }, []);

  const handleDeleteReport = async (id) => {
    try {
      await api.delete(`/api/fraud/reports/${id}`);
      loadReports();
    } catch {
      setError('Could not delete fraud report.');
    }
  };

  const handleAnalyze = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    try {
      const res = await api.post('/api/fraud/analyze', {
        category,
        message_text: messageText,
        sender_info: senderInfo || undefined,
        amount_mentioned: amountMentioned || undefined,
      });
      setResult(res.data);
      loadReports();
    } catch (err) {
      setError(err.response?.data?.detail || 'Fraud analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-slate-900 dark:text-white">
            UPI Fraud, Digital Arrest & Investment Scam Detector
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Evidence-based scam pattern detection for payment traps, fake police video calls, and guaranteed-return lures.
          </p>
        </div>
        <div className="inline-flex items-center gap-2 px-3 py-2 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-400 text-xs font-semibold">
          <PhoneCall className="w-4 h-4" /> India Cyber Fraud Helpline: 1930
        </div>
      </div>

      <form onSubmit={handleAnalyze} className="glass-card rounded-xl p-5 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">Scam Category</label>
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
            >
              <option value="upi_financial">UPI & Financial Fraud</option>
              <option value="digital_arrest">Digital Arrest / Fake Police</option>
              <option value="investment_scam">Investment / Task Scam</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">Sender / Caller Info (Optional)</label>
            <input
              type="text"
              value={senderInfo}
              onChange={(e) => setSenderInfo(e.target.value)}
              placeholder="e.g., +91-98XXXXXX, unknown WhatsApp"
              className="w-full px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">Amount Demanded (Optional)</label>
            <input
              type="text"
              value={amountMentioned}
              onChange={(e) => setAmountMentioned(e.target.value)}
              placeholder="e.g., ₹25,000"
              className="w-full px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
            />
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-400 mb-1">Message or Incident Description</label>
          <textarea
            required
            rows={4}
            value={messageText}
            onChange={(e) => setMessageText(e.target.value)}
            placeholder="Paste the SMS, WhatsApp message, QR refund claim, or describe what the caller demanded..."
            className="w-full p-3 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
          />
        </div>

        <button
          type="submit"
          disabled={loading}
          className="px-6 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold text-sm disabled:opacity-50"
        >
          {loading ? 'Analyzing...' : 'Analyze Fraud Indicators'}
        </button>

        {error && <div className="p-3 rounded-lg bg-rose-500/10 text-rose-400 text-sm">{error}</div>}
      </form>

      {result && (
        <div className="glass-card rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <div>
              <p className="text-xs font-mono text-cyan-400 uppercase">{result.category.replace('_', ' ')}</p>
              <h3 className="text-xl font-bold text-slate-900 dark:text-white">
                Risk Score: {result.risk_score}/100
              </h3>
            </div>
            <RiskBadge level={result.risk_level} />
          </div>

          <div className="space-y-3">
            {result.matched_indicators?.map((ind, idx) => (
              <div key={idx} className="p-3.5 rounded-lg bg-slate-100 dark:bg-slate-900/70 border border-slate-800">
                <div className="flex items-center justify-between">
                  <span className="font-semibold text-sm text-slate-900 dark:text-white">{ind.title}</span>
                  <RiskBadge level={ind.severity} />
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-300 mt-1">{ind.explanation}</p>
                <p className="text-[11px] font-mono text-amber-400 mt-1">
                  Matched: {ind.matched_phrases?.join(', ')}
                </p>
              </div>
            ))}
          </div>

          <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20 text-xs space-y-1">
            <p className="font-semibold text-amber-400 flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4" /> Limitations & Reporting Guidance
            </p>
            {result.limitations?.map((l, i) => (
              <p key={i} className="text-slate-500 dark:text-slate-300">• {l}</p>
            ))}
            {result.recommended_safety_steps?.map((s, i) => (
              <p key={`s-${i}`} className="text-emerald-400">• {s}</p>
            ))}
          </div>
        </div>
      )}

      {/* Saved Fraud Reports */}
      <div className="glass-card rounded-xl p-5 space-y-3">
        <h3 className="text-sm font-semibold text-slate-800 dark:text-slate-200">Your Saved Fraud Reports</h3>
        {reports.length === 0 ? (
          <p className="text-xs text-slate-500">No fraud reports saved yet.</p>
        ) : (
          <div className="space-y-2">
            {reports.map((rep) => (
              <div
                key={rep.id}
                className="p-3 rounded-lg bg-slate-100 dark:bg-slate-900/70 border border-slate-800 flex items-center justify-between gap-3 text-xs"
              >
                <div className="min-w-0">
                  <p className="font-mono text-cyan-400 uppercase">{rep.category?.replace('_', ' ')}</p>
                  <p className="text-slate-700 dark:text-slate-200 truncate">{rep.message_preview}</p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <RiskBadge level={rep.risk_level} />
                  <button
                    type="button"
                    onClick={() => handleDeleteReport(rep.id)}
                    className="p-1.5 rounded text-rose-400 hover:bg-rose-500/15"
                    title="Delete fraud report"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
