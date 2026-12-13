import React, { useEffect, useState } from 'react';
import { Network } from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';

export default function CampaignsPage() {
  const [campaigns, setCampaigns] = useState([]);
  const [selected, setSelected] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api
      .get('/api/campaigns')
      .then((res) => {
        const list = res.data.campaigns || [];
        setCampaigns(list);
        if (list.length > 0) setSelected(list[0]);
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="text-cyan-400 font-mono text-sm">Loading Threat Graph...</div>;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900 dark:text-white flex items-center gap-2">
          <Network className="w-6 h-6 text-cyan-400" /> Campaign Detection & Relationship Graph
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Explainable indicator clustering across your scanned URLs, domains, file hashes, and reported incidents.
        </p>
      </div>

      {campaigns.length === 0 ? (
        <div className="glass-card rounded-xl p-8 text-center text-slate-500 dark:text-slate-400">
          No campaign clusters yet. Scan URLs, analyze APKs, or report incidents to build your threat graph.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="space-y-3">
            {campaigns.map((camp) => (
              <button
                key={camp.campaign_id}
                onClick={() => setSelected(camp)}
                className={`w-full text-left glass-card rounded-xl p-4 transition border ${
                  selected?.campaign_id === camp.campaign_id
                    ? 'border-cyan-400 ring-1 ring-cyan-400/40'
                    : 'border-transparent'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-mono text-cyan-400">{camp.link_rule}</span>
                  <RiskBadge level={camp.severity} />
                </div>
                <p className="font-semibold text-sm text-slate-900 dark:text-white mt-1">{camp.title}</p>
                <p className="text-xs text-slate-500 mt-1">
                  {camp.node_count} nodes • {camp.edge_count} links
                </p>
              </button>
            ))}
          </div>

          {selected && (
            <div className="lg:col-span-2 glass-card rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between border-b border-slate-800 pb-3">
                <div>
                  <h3 className="text-lg font-bold text-slate-900 dark:text-white">{selected.title}</h3>
                  <p className="text-xs text-slate-400">{selected.caveat}</p>
                </div>
                <RiskBadge level={selected.severity} />
              </div>

              {/* Simple SVG Relationship Graph */}
              <div className="bg-slate-950/70 rounded-xl border border-slate-800 p-4 overflow-x-auto">
                <svg viewBox="0 0 600 260" className="w-full h-60">
                  {selected.nodes.map((node, idx) => {
                    const isHub = idx === 0;
                    const cx = isHub ? 300 : 80 + ((idx - 1) * 440) / Math.max(1, selected.nodes.length - 2);
                    const cy = isHub ? 60 : 190;
                    return (
                      <g key={node.id}>
                        {!isHub && (
                          <line x1={300} y1={60} x2={cx} y2={cy} stroke="#06B6D4" strokeOpacity="0.4" strokeWidth="1.5" />
                        )}
                        <circle
                          cx={cx}
                          cy={cy}
                          r={isHub ? 22 : 16}
                          fill={isHub ? '#0891B2' : '#1E293B'}
                          stroke="#22D3EE"
                          strokeWidth="2"
                        />
                        <text x={cx} y={cy + (isHub ? -28 : 30)} textAnchor="middle" fill="#CBD5E1" fontSize="10">
                          {node.label.slice(0, 24)}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>

              <div className="space-y-2">
                <h4 className="text-xs font-semibold uppercase tracking-wider text-cyan-400">
                  Why Indicators Are Linked
                </h4>
                {selected.edges.map((edge, idx) => (
                  <div key={idx} className="p-2.5 rounded-lg bg-slate-100 dark:bg-slate-900/70 text-xs text-slate-600 dark:text-slate-300">
                    • {edge.link_reason}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
