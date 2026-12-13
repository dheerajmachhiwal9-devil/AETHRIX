import React from 'react';
import { ExternalLink, PhoneCall, ShieldCheck } from 'lucide-react';

const RESOURCES = [
  {
    name: 'National Cyber Crime Reporting Portal',
    url: 'https://cybercrime.gov.in/',
    description:
      'Official Government of India portal to report financial cyber fraud, phishing, social media impersonation, and cybercrime.',
  },
  {
    name: 'CERT-In (Indian Computer Emergency Response Team)',
    url: 'https://www.cert-in.org.in/',
    description:
      'National nodal agency for responding to computer security incidents, vulnerability advisories, and cyber alerts.',
  },
  {
    name: 'Cyber Swachhta Kendra (Botnet Cleaning & Malware Analysis)',
    url: 'https://www.csk.gov.in/',
    description:
      'Provides free security tools and guidance to detect and clean malware/botnets on citizen devices.',
  },
];

export default function CyberSafetyCenterPage() {
  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900 dark:text-white flex items-center gap-2">
          <ShieldCheck className="w-6 h-6 text-emerald-400" /> Government Cyber Safety Center
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Verified Indian cybercrime reporting portals and emergency response guidance.
        </p>
      </div>

      <div className="glass-card rounded-xl p-6 border-rose-500/30 bg-rose-500/5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <PhoneCall className="w-7 h-7 text-rose-400 shrink-0 mt-1" />
          <div>
            <h3 className="text-lg font-bold text-rose-400">National Cyber Fraud Helpline: 1930</h3>
            <p className="text-sm text-slate-600 dark:text-slate-300 mt-1">
              If you have suffered financial fraud (UPI, card, netbanking, or digital arrest extortion), call{' '}
              <strong>1930</strong> immediately (within the golden hour) to help freeze fraudulent fund transfers, and
              file a formal complaint at cybercrime.gov.in.
            </p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {RESOURCES.map((res) => (
          <a
            key={res.url}
            href={res.url}
            target="_blank"
            rel="noopener noreferrer"
            className="glass-card rounded-xl p-5 hover:border-cyan-400/50 transition flex flex-col justify-between gap-4"
          >
            <div>
              <h3 className="font-semibold text-base text-slate-900 dark:text-white flex items-center justify-between gap-2">
                {res.name}
                <ExternalLink className="w-4 h-4 text-cyan-400 shrink-0" />
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-2 leading-relaxed">{res.description}</p>
            </div>
            <span className="text-xs font-mono text-cyan-400 break-all">{res.url}</span>
          </a>
        ))}
      </div>
    </div>
  );
}
