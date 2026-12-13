import React, { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Lock, LogOut, Shield, Trash2, XCircle } from 'lucide-react';
import api from '../services/api';
import { useAuth } from '../context/AuthContext';

export default function SecurityCenterPage() {
  const { user, logoutAll } = useAuth();
  const [statusData, setStatusData] = useState(null);
  const [auditLogs, setAuditLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [actionMsg, setActionMsg] = useState('');

  useEffect(() => {
    const load = async () => {
      try {
        const res = await api.get('/api/security-center/status');
        setStatusData(res.data);
        if (user?.role === 'admin') {
          const logsRes = await api.get('/api/admin/audit-logs?limit=25');
          setAuditLogs(logsRes.data.events || []);
        }
      } catch {
        setActionMsg('Could not load security center status.');
      } finally {
        setLoading(false);
      }
    };
    load();
  }, [user?.role]);

  const handleDeleteMyData = async () => {
    if (!window.confirm('Delete all your stored URL scans, fraud reports, investigations, incidents, and PDF reports?')) {
      return;
    }
    try {
      const res = await api.delete('/api/privacy/my-data');
      setActionMsg(`Personal records deleted: ${JSON.stringify(res.data.deleted_counts)}`);
    } catch (err) {
      setActionMsg(err.response?.data?.detail || 'Failed to delete personal data.');
    }
  };

  const badge = (status) => {
    if (status === 'PASS') {
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
          <CheckCircle2 className="w-3.5 h-3.5" /> PASS
        </span>
      );
    }
    if (status === 'WARN') {
      return (
        <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-amber-500/15 text-amber-400 border border-amber-500/30">
          <AlertTriangle className="w-3.5 h-3.5" /> WARN
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-rose-500/15 text-rose-400 border border-rose-500/30">
        <XCircle className="w-3.5 h-3.5" /> FAIL
      </span>
    );
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900 dark:text-white flex items-center gap-2">
          <Lock className="w-6 h-6 text-cyan-400" /> AETHRIX Security Center
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Live verified security posture checks, session management, and user privacy controls.
        </p>
      </div>

      {actionMsg && (
        <div className="p-3 rounded-lg bg-cyan-500/10 border border-cyan-500/30 text-cyan-300 text-xs">{actionMsg}</div>
      )}

      {loading ? (
        <div className="text-cyan-400 font-mono text-sm">Running live security checks...</div>
      ) : (
        statusData && (
          <div className="glass-card rounded-xl p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div>
                <p className="text-sm font-semibold text-slate-900 dark:text-white">
                  Verified Checks: {statusData.summary.passed} / {statusData.summary.total} Passed
                </p>
                <p className="text-xs text-slate-500">{statusData.summary.note}</p>
              </div>
              <span className="text-xs font-mono text-slate-400">
                Last Audit: {new Date(statusData.last_audit_timestamp).toLocaleString()}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {statusData.checks.map((c) => (
                <div key={c.id} className="p-4 rounded-lg bg-slate-100 dark:bg-slate-900/70 border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-sm text-slate-900 dark:text-white">{c.name}</span>
                    {badge(c.status)}
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-300">{c.detail}</p>
                </div>
              ))}
            </div>
          </div>
        )
      )}

      {/* Privacy & Session Controls */}
      <div className="glass-card rounded-xl p-6 space-y-4">
        <h3 className="text-sm font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-2">
          <Shield className="w-4 h-4 text-emerald-400" /> Session & Privacy Controls
        </h3>
        <div className="flex flex-wrap gap-3">
          <button
            onClick={logoutAll}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-amber-500/40 text-amber-400 hover:bg-amber-500/10 text-xs font-semibold"
          >
            <LogOut className="w-4 h-4" /> Logout All Active Sessions
          </button>
          <button
            onClick={handleDeleteMyData}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-rose-500/40 text-rose-400 hover:bg-rose-500/10 text-xs font-semibold"
          >
            <Trash2 className="w-4 h-4" /> Delete My Stored Data & Reports
          </button>
        </div>
      </div>

      {/* Admin Audit Logs (only shown when backend role is admin) */}
      {user?.role === 'admin' && (
        <div className="glass-card rounded-xl p-6 space-y-3">
          <h3 className="text-sm font-semibold text-cyan-400">Admin Security Audit Logs</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-500">
                  <th className="py-2 pr-3">Event</th>
                  <th className="py-2 px-3">Severity</th>
                  <th className="py-2 px-3">Detail</th>
                  <th className="py-2 pl-3">Time</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((ev) => (
                  <tr key={ev.id} className="border-b border-slate-800/50">
                    <td className="py-2 pr-3 font-mono text-cyan-400">{ev.event_type}</td>
                    <td className="py-2 px-3">{ev.severity}</td>
                    <td className="py-2 px-3 text-slate-400">{ev.detail}</td>
                    <td className="py-2 pl-3 text-slate-500">{new Date(ev.created_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
