import React, { useEffect, useState } from 'react';
import { Download, FileText } from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';

export default function ReportsPage() {
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .get('/api/reports')
      .then((res) => setReports(res.data.reports || []))
      .catch(() => setError('Could not load generated reports.'))
      .finally(() => setLoading(false));
  }, []);

  const downloadPdf = async (reportId) => {
    try {
      const res = await api.get(`/api/reports/${reportId}?format=pdf`, { responseType: 'blob' });
      const url = window.URL.createObjectURL(new Blob([res.data], { type: 'application/pdf' }));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `${reportId}.pdf`);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch {
      setError('Failed to download PDF report.');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900 dark:text-white flex items-center gap-2">
          <FileText className="w-6 h-6 text-cyan-400" /> Investigation PDF Reports
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Download ReportLab-generated PDF reports built directly from your stored URL scans and Gemini AI investigations.
        </p>
      </div>

      {error && <div className="p-3 rounded-lg bg-rose-500/10 text-rose-400 text-sm">{error}</div>}

      {loading ? (
        <div className="text-cyan-400 font-mono text-sm">Loading Reports...</div>
      ) : reports.length === 0 ? (
        <div className="glass-card rounded-xl p-8 text-center text-slate-500 dark:text-slate-400">
          No reports generated yet. Run a URL scan or Gemini investigation and click "Generate PDF Report".
        </div>
      ) : (
        <div className="space-y-3">
          {reports.map((rep) => (
            <div
              key={rep.report_id}
              className="glass-card rounded-xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
            >
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-xs font-mono text-cyan-400">{rep.report_id}</span>
                  <RiskBadge level={rep.risk_level} />
                </div>
                <p className="font-semibold text-sm text-slate-900 dark:text-white mt-1">{rep.title}</p>
                <p className="text-xs text-slate-500 truncate">{rep.subject}</p>
              </div>
              <button
                onClick={() => downloadPdf(rep.report_id)}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/25 text-xs font-semibold shrink-0"
              >
                <Download className="w-4 h-4" /> Download PDF
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
