import React, { useEffect, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { AlertCircle, Bot, FileText, Send, Trash2 } from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';

export default function GeminiInvestigatorPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const linkedScanId = location.state?.scanId || '';
  const initialSubject = location.state?.subject || '';

  const [mode, setMode] = useState(linkedScanId ? 'investigate' : 'message');
  const [subject, setSubject] = useState(initialSubject);
  const [channel, setChannel] = useState('whatsapp');
  const [question, setQuestion] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [history, setHistory] = useState([]);

  const loadHistory = async () => {
    try {
      const res = await api.get('/api/investigations?page=1&limit=10');
      setHistory(res.data.items || []);
    } catch {
      // handled gracefully
    }
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const handleDeleteInv = async (id) => {
    try {
      await api.delete(`/api/investigations/${id}`);
      loadHistory();
    } catch {
      setError('Could not delete investigation.');
    }
  };

  const handleRun = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      if (mode === 'message') {
        const res = await api.post('/api/analyze-message', {
          message_text: subject,
          channel,
        });
        setResult(res.data);
      } else {
        const res = await api.post('/api/investigate', {
          scan_id: linkedScanId || undefined,
          indicator_type: linkedScanId ? 'url' : 'general',
          subject,
          question: question || undefined,
        });
        setResult(res.data);
      }
    } catch (err) {
      setError(err.response?.data?.detail || 'Investigation request failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleFollowup = async (e) => {
    e.preventDefault();
    if (!question.trim()) return;
    setLoading(true);
    setError('');
    try {
      const res = await api.post('/api/investigate', {
        scan_id: linkedScanId || undefined,
        indicator_type: 'general',
        subject,
        context: result?.investigation || result?.heuristic_analysis || {},
        question,
      });
      setResult(res.data);
      setQuestion('');
    } catch (err) {
      setError(err.response?.data?.detail || 'Follow-up failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleDownloadPdf = async () => {
    if (!result?.id) return;
    try {
      const res = await api.post('/api/reports/generate', {
        investigation_id: result.id,
        scan_id: linkedScanId || undefined,
        title: 'Gemini AI Investigation Report',
      });
      navigate('/reports', { state: { highlightReportId: res.data.report_id } });
    } catch (err) {
      setError(err.response?.data?.detail || 'Could not generate PDF report.');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900 dark:text-white flex items-center gap-2">
          <Bot className="w-6 h-6 text-cyan-400" /> Gemini AI Investigation Engine
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Evidence-grounded threat explanations, fraud message analysis, structured summaries, and safe follow-up Q&A.
        </p>
      </div>

      <div className="flex gap-2">
        <button
          onClick={() => setMode('message')}
          className={`px-4 py-2 rounded-lg text-xs font-semibold border transition ${
            mode === 'message'
              ? 'bg-cyan-500/20 border-cyan-500/40 text-cyan-400'
              : 'border-slate-700 text-slate-400'
          }`}
        >
          Fraud Message Analysis (SMS / WhatsApp / Email)
        </button>
        <button
          onClick={() => setMode('investigate')}
          className={`px-4 py-2 rounded-lg text-xs font-semibold border transition ${
            mode === 'investigate'
              ? 'bg-cyan-500/20 border-cyan-500/40 text-cyan-400'
              : 'border-slate-700 text-slate-400'
          }`}
        >
          URL / Threat Investigation
        </button>
      </div>

      <form onSubmit={handleRun} className="glass-card rounded-xl p-5 space-y-4">
        {mode === 'message' && (
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">Message Channel</label>
            <select
              value={channel}
              onChange={(e) => setChannel(e.target.value)}
              className="px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
            >
              <option value="whatsapp">WhatsApp</option>
              <option value="sms">SMS</option>
              <option value="email">Email</option>
              <option value="other">Other</option>
            </select>
          </div>
        )}

        <div>
          <label className="block text-xs font-medium text-slate-400 mb-1">
            {mode === 'message' ? 'Paste Suspicious Message Text' : 'URL or Indicator Subject'}
          </label>
          <textarea
            required
            rows={4}
            value={subject}
            onChange={(e) => setSubject(e.target.value)}
            placeholder={
              mode === 'message'
                ? 'Example: Urgent! Your SBI KYC has expired. Click http://sbi-kyc-alert.xyz and share OTP to avoid account block.'
                : 'Enter URL or threat indicator to investigate...'
            }
            className="w-full p-3 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 focus:border-cyan-500 outline-none text-sm"
          />
        </div>

        {mode === 'investigate' && (
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">
              Investigation Question (Optional)
            </label>
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="e.g., Why is this URL suspicious and what should I do if I clicked it?"
              className="w-full px-3.5 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
            />
          </div>
        )}

        <button
          type="submit"
          disabled={loading}
          className="px-5 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold text-sm disabled:opacity-50"
        >
          {loading ? 'Running Investigation...' : 'Run Gemini Investigation'}
        </button>

        {error && (
          <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-400 text-sm">{error}</div>
        )}
      </form>

      {result && (
        <div className="glass-card rounded-xl p-6 space-y-5">
          {!result.ai_available && (
            <div className="p-4 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-sm flex items-start gap-3">
              <AlertCircle className="w-5 h-5 shrink-0 mt-0.5" />
              <div>
                <p className="font-semibold">Gemini AI Unavailable</p>
                <p className="text-xs mt-1">{result.error}</p>
              </div>
            </div>
          )}

          {result.heuristic_analysis && (
            <div className="p-4 rounded-lg bg-slate-100 dark:bg-slate-900/70 border border-slate-200 dark:border-slate-800">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-mono text-cyan-400">NON-AI HEURISTIC FRAUD LAYER</span>
                <RiskBadge level={result.heuristic_analysis.risk_level} />
              </div>
              <p className="text-xs text-slate-400">
                Score: {result.heuristic_analysis.risk_score}/100 • {result.heuristic_analysis.indicator_count} indicators matched
              </p>
            </div>
          )}

          {result.investigation && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <div>
                  <p className="text-xs font-mono text-cyan-400">GEMINI STRUCTURED OUTPUT ({result.model})</p>
                  <h3 className="text-lg font-bold text-slate-900 dark:text-white">
                    {result.investigation.threat_type}
                  </h3>
                </div>
                <div className="flex items-center gap-3">
                  <RiskBadge level={result.investigation.severity} />
                  <button
                    onClick={handleDownloadPdf}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 text-xs font-semibold"
                  >
                    <FileText className="w-3.5 h-3.5" /> Save PDF Report
                  </button>
                </div>
              </div>

              <p className="text-sm text-slate-700 dark:text-slate-200 leading-relaxed">
                {result.investigation.summary}
              </p>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="p-4 rounded-lg bg-slate-100 dark:bg-slate-900/70">
                  <p className="font-semibold text-cyan-400 mb-2">Evidence Explanation</p>
                  <ul className="list-disc pl-4 space-y-1 text-slate-600 dark:text-slate-300">
                    {result.investigation.evidence_explanation?.map((item, i) => (
                      <li key={i}>{item}</li>
                    ))}
                  </ul>
                </div>

                <div className="p-4 rounded-lg bg-slate-100 dark:bg-slate-900/70">
                  <p className="font-semibold text-emerald-400 mb-2">Safety Action Plan</p>
                  <ul className="list-disc pl-4 space-y-1 text-slate-600 dark:text-slate-300">
                    {result.investigation.safety_action_plan?.map((item, i) => (
                      <li key={i}>{item}</li>
                    ))}
                  </ul>
                </div>
              </div>

              <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20 text-xs">
                <p className="font-semibold text-amber-400 mb-1">Analysis Limitations</p>
                <ul className="list-disc pl-4 space-y-1 text-slate-500 dark:text-slate-300">
                  {result.investigation.limitations?.map((l, i) => (
                    <li key={i}>{l}</li>
                  ))}
                </ul>
                <p className="mt-2 text-cyan-400 font-medium">{result.investigation.reporting_guidance}</p>
              </div>
            </div>
          )}

          {/* Follow-up Assistant */}
          <form onSubmit={handleFollowup} className="pt-3 border-t border-slate-800 flex gap-2">
            <input
              type="text"
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
              placeholder="Ask a follow-up question about this investigation..."
              className="flex-1 px-3.5 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
            />
            <button
              type="submit"
              disabled={loading}
              className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-semibold text-sm inline-flex items-center gap-1.5"
            >
              <Send className="w-4 h-4" /> Ask
            </button>
          </form>
        </div>
      )}

      {/* Saved Investigation Records */}
      <div className="glass-card rounded-xl p-5 space-y-3">
        <h3 className="text-sm font-semibold text-slate-800 dark:text-slate-200">Your Investigation History</h3>
        {history.length === 0 ? (
          <p className="text-xs text-slate-500">No investigation records saved yet.</p>
        ) : (
          <div className="space-y-2">
            {history.map((inv) => (
              <div
                key={inv.id}
                className="p-3 rounded-lg bg-slate-100 dark:bg-slate-900/70 border border-slate-800 flex items-center justify-between gap-3 text-xs"
              >
                <div className="min-w-0">
                  <p className="font-mono text-cyan-400 uppercase">{inv.indicator_type}</p>
                  <p className="text-slate-700 dark:text-slate-200 truncate">{inv.subject}</p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <RiskBadge level={inv.investigation?.severity || 'Uncertain'} />
                  <button
                    type="button"
                    onClick={() => handleDeleteInv(inv.id)}
                    className="p-1.5 rounded text-rose-400 hover:bg-rose-500/15"
                    title="Delete investigation"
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
