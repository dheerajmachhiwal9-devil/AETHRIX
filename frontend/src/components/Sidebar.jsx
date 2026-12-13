import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  Activity,
  Bot,
  FileCheck2,
  FileText,
  Globe2,
  Link2,
  Lock,
  Network,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  UserCheck,
  X,
} from 'lucide-react';

const navItems = [
  { to: '/', label: 'SOC Dashboard', icon: Activity },
  { to: '/scanner', label: 'URL Threat Scanner', icon: Link2 },
  { to: '/investigator', label: 'Gemini AI Investigator', icon: Bot },
  { to: '/fraud', label: 'Fraud & Digital Arrest', icon: ShieldAlert },
  { to: '/apk', label: 'APK Static Analyzer', icon: Smartphone },
  { to: '/identity', label: 'Identity Shield', icon: UserCheck },
  { to: '/documents', label: 'Document Intel', icon: FileCheck2 },
  { to: '/campaigns', label: 'Campaign Graph', icon: Network },
  { to: '/geo-shield', label: 'GEO SHIELD Map', icon: Globe2 },
  { to: '/reports', label: 'PDF Reports', icon: FileText },
  { to: '/security-center', label: 'Security Center', icon: Lock },
  { to: '/safety-center', label: 'Gov Safety Center', icon: ShieldCheck },
];

export default function Sidebar({ open, onClose }) {
  return (
    <>
      {open && (
        <div
          className="fixed inset-0 bg-black/60 z-30 lg:hidden"
          onClick={onClose}
        />
      )}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-40 w-64 transform transition-transform duration-200 ease-in-out ${
          open ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
        } bg-white/95 dark:bg-[#080E1C]/95 backdrop-blur-xl border-r border-slate-200 dark:border-cyan-500/20 flex flex-col`}
      >
        <div className="p-5 border-b border-slate-200 dark:border-cyan-500/20 flex items-center justify-between">
          <div>
            <div className="flex items-center gap-2">
              <span className="h-2.5 w-2.5 rounded-full bg-cyan-400 animate-pulse" />
              <span className="font-bold tracking-wider text-lg bg-gradient-to-r from-cyan-400 via-blue-500 to-emerald-400 bg-clip-text text-transparent">
                AETHRIX
              </span>
            </div>
            <p className="text-[10px] font-mono tracking-widest text-slate-500 dark:text-cyan-400/70 mt-1">
              DETECT. ANALYZE. DEFEND.
            </p>
          </div>
          <button onClick={onClose} className="lg:hidden p-1 text-slate-400 hover:text-white">
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto p-3 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/'}
                onClick={onClose}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all ${
                    isActive
                      ? 'bg-cyan-500/15 text-cyan-600 dark:text-cyan-300 border border-cyan-500/30 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 hover:text-slate-900 dark:hover:text-slate-100'
                  }`
                }
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 dark:border-cyan-500/20 text-[11px] text-slate-500 dark:text-slate-400">
          <div className="font-semibold text-emerald-500">Helpline: 1930</div>
          <div>cybercrime.gov.in</div>
        </div>
      </aside>
    </>
  );
}
