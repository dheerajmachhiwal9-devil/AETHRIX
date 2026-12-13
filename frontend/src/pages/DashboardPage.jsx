import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Activity, AlertTriangle, Bot, CheckCircle2, Globe2, Link2, Network, ShieldAlert } from 'lucide-react';
import { Bar, BarChart, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';

export default function DashboardPage() {
  const [stats, setStats] = useState(null);
  const [recent, setRecent] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    Promise.all([api.get('/api/dashboard/stats'), api.get('/api/dashboard/recent')])
      .then(([statsRes, recentRes]) => {
        setStats(statsRes.data);
        setRecent(recentRes.data);
      })
      .catch((err) => {
        setError(err.response?.data?.detail || 'Unable to load dashboard telemetry.');
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return <div className="text-cyan-400 font-mono text-sm animate-pulse">Loading SOC Telemetry...</div>;
  }

  if (error) {
    return (
      <div className="glass-card rounded-xl p-6 text-rose-400 border-rose-500/30">
        {error}
      </div>
    );
  }

  const distributionData = [
    { name: 'High Risk', value: stats?.high_risk_detections || 0, color: '#F43F5E' },
    { name: 'Medium Risk', value: stats?.medium_risk_detections || 0, color: '#F59E0B' },
    { name: 'Low Risk', value: stats?.low_risk_detections || 0, color: '#10B981' },
  ];

  const hasAnyDetections = distributionData.some((d) => d.value > 0);

  const cards = [
    { label: 'Total URL Scans', value: stats?.total_scans ?? 0, icon: Link2, accent: 'text-cyan-400' },
    { label: 'High-Risk Detections', value: stats?.high_risk_detections ?? 0, icon: ShieldAlert, accent: 'text-rose-400' },
    { label: 'Medium-Risk Detections', value: stats?.medium_risk_detections ?? 0, icon: AlertTriangle, accent: 'text-amber-400' },
    { label: 'Low-Risk Detections', value: stats?.low_risk_detections ?? 0, icon: CheckCircle2, accent: 'text-emerald-400' },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold text-slate-900 dark:text-white">SOC Threat Overview</h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Live metrics computed strictly from your persisted scans, AI investigations, and incident reports.
          </p>
        </div>
        <div className="flex gap-2">
          <Link
            to="/scanner"
            className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition"
          >
            + New URL Scan
          </Link>
          <Link
            to="/investigator"
            className="px-4 py-2 rounded-lg border border-cyan-500/40 text-cyan-400 hover:bg-cyan-500/10 font-semibold text-sm transition"
          >
            Ask Gemini AI
          </Link>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {cards.map((c) => {
          const Icon = c.icon;
          return (
            <div key={c.label} className="glass-card rounded-xl p-5 flex items-center justify-between">
              <div>
                <p className="text-xs text-slate-500 dark:text-slate-400 font-medium">{c.label}</p>
                <p className="text-3xl font-bold mt-1 text-slate-900 dark:text-white">{c.value}</p>
              </div>
              <div className={`p-3 rounded-xl bg-slate-100 dark:bg-slate-800/80 ${c.accent}`}>
                <Icon className="w-6 h-6" />
              </div>
            </div>
          );
        })}
      </div>

      {/* Charts + Campaign / Geo Overview */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="glass-card rounded-xl p-5 lg:col-span-2">
          <h3 className="text-sm font-semibold text-slate-800 dark:text-slate-200 mb-4 flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" /> Threat Severity Distribution
          </h3>
          {!hasAnyDetections ? (
            <div className="h-56 flex flex-col items-center justify-center text-center text-slate-500 dark:text-slate-400">
              <p className="text-sm">No threat detections recorded yet.</p>
              <Link to="/scanner" className="text-xs text-cyan-400 hover:underline mt-2">
                Run your first URL scan to populate live telemetry →
              </Link>
            </div>
          ) : (
            <div className="h-56 grid grid-cols-1 md:grid-cols-2 gap-4">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={distributionData} dataKey="value" nameKey="name" innerRadius={45} outerRadius={75} paddingAngle={4}>
                    {distributionData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={distributionData}>
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                  <YAxis allowDecimals={false} stroke="#94a3b8" fontSize={12} />
                  <Tooltip />
                  <Bar dataKey="value" radius={[6, 6, 0, 0]}>
                    {distributionData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="glass-card rounded-xl p-5 flex flex-col justify-between space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-800 dark:text-slate-200 mb-3 flex items-center gap-2">
              <Network className="w-4 h-4 text-emerald-400" /> Threat Campaigns & Geo Shield
            </h3>
            <div className="space-y-3 text-sm">
              <div className="flex justify-between items-center p-3 rounded-lg bg-slate-100 dark:bg-slate-900/70">
                <span className="text-slate-600 dark:text-slate-300">Active Campaign Clusters</span>
                <span className="font-mono font-bold text-cyan-400">{stats?.active_campaign_clusters ?? 0}</span>
              </div>
              <div className="flex justify-between items-center p-3 rounded-lg bg-slate-100 dark:bg-slate-900/70">
                <span className="text-slate-600 dark:text-slate-300">AI Investigations</span>
                <span className="font-mono font-bold text-blue-400">{stats?.total_investigations ?? 0}</span>
              </div>
              <div className="flex justify-between items-center p-3 rounded-lg bg-slate-100 dark:bg-slate-900/70">
                <span className="text-slate-600 dark:text-slate-300">Reported Incidents</span>
                <span className="font-mono font-bold text-emerald-400">{stats?.total_incidents_reported ?? 0}</span>
              </div>
            </div>
          </div>
          <Link
            to="/geo-shield"
            className="flex items-center justify-center gap-2 py-2.5 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/25 text-xs font-semibold transition"
          >
            <Globe2 className="w-4 h-4" /> Open GEO SHIELD Incident Map
          </Link>
        </div>
      </div>

      {/* Recent Investigations & Incident Reports */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-card rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-800 dark:text-slate-200 mb-4 flex items-center gap-2">
            <Bot className="w-4 h-4 text-cyan-400" /> Recent AI Investigations
          </h3>
          {recent?.recent_investigations?.length ? (
            <div className="space-y-3">
              {recent.recent_investigations.map((inv) => (
                <div
                  key={inv.id}
                  className="p-3 rounded-lg bg-slate-100 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <p className="text-xs font-mono uppercase text-cyan-400">{inv.indicator_type}</p>
                    <p className="text-sm text-slate-800 dark:text-slate-200 truncate">{inv.subject}</p>
                  </div>
                  <RiskBadge level={inv.severity} />
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-slate-500 dark:text-slate-400">
              No AI investigations yet. Use the Gemini AI Investigator to analyze a URL or scam message.
            </p>
          )}
        </div>

        <div className="glass-card rounded-xl p-5">
          <h3 className="text-sm font-semibold text-slate-800 dark:text-slate-200 mb-4 flex items-center gap-2">
            <Globe2 className="w-4 h-4 text-emerald-400" /> Recent Incident Reports
          </h3>
          {recent?.recent_incidents?.length ? (
            <div className="space-y-3">
              {recent.recent_incidents.map((inc) => (
                <div
                  key={inc.id}
                  className="p-3 rounded-lg bg-slate-100 dark:bg-slate-900/60 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-800 dark:text-slate-200 truncate">{inc.title}</p>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      {inc.city} • {inc.category.replace('_', ' ')}
                    </p>
                  </div>
                  <span className="text-[11px] font-mono text-emerald-400">LOGGED</span>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm text-slate-500 dark:text-slate-400">
              No user-submitted incidents yet. Report suspected cyber incidents in GEO SHIELD.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
