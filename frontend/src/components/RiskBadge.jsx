import React from 'react';

export default function RiskBadge({ level }) {
  const normalized = (level || 'Uncertain').toLowerCase();
  const styles = {
    high: 'bg-rose-500/15 text-rose-400 border-rose-500/40',
    medium: 'bg-amber-500/15 text-amber-400 border-amber-500/40',
    low: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/40',
    uncertain: 'bg-slate-500/15 text-slate-400 border-slate-500/40',
  };
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border ${
        styles[normalized] || styles.uncertain
      }`}
    >
      {level || 'Uncertain'}
    </span>
  );
}
