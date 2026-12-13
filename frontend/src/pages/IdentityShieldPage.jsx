import React, { useState } from 'react';
import { UserCheck } from 'lucide-react';
import api from '../services/api';
import RiskBadge from '../components/RiskBadge';

export default function IdentityShieldPage() {
  const [profileUrl, setProfileUrl] = useState('');
  const [platform, setPlatform] = useState('Instagram');
  const [claimedName, setClaimedName] = useState('');
  const [description, setDescription] = useState('');
  const [evidenceFile, setEvidenceFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    try {
      const formData = new FormData();
      formData.append('profile_url', profileUrl);
      formData.append('platform', platform);
      formData.append('description', description);
      if (claimedName) formData.append('claimed_person_name', claimedName);
      if (evidenceFile) formData.append('evidence_image', evidenceFile);

      const res = await api.post('/api/identity/report', formData);
      setResult(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || 'Identity assessment failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900 dark:text-white flex items-center gap-2">
          <UserCheck className="w-6 h-6 text-cyan-400" /> Identity Shield
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Report suspected fake social profiles or identity impersonation for structured risk assessment.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="glass-card rounded-xl p-5 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="md:col-span-2">
            <label className="block text-xs font-medium text-slate-400 mb-1">Suspected Profile URL</label>
            <input
              type="text"
              required
              value={profileUrl}
              onChange={(e) => setProfileUrl(e.target.value)}
              placeholder="https://instagram.com/official_user_backup01"
              className="w-full px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">Platform</label>
            <select
              value={platform}
              onChange={(e) => setPlatform(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
            >
              <option>Instagram</option>
              <option>Facebook</option>
              <option>WhatsApp</option>
              <option>X / Twitter</option>
              <option>LinkedIn</option>
              <option>Telegram</option>
            </select>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">Impersonated Person Name (Optional)</label>
            <input
              type="text"
              value={claimedName}
              onChange={(e) => setClaimedName(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1">Evidence Screenshot (Optional)</label>
            <input
              type="file"
              accept=".png,.jpg,.jpeg,.webp"
              onChange={(e) => setEvidenceFile(e.target.files?.[0] || null)}
              className="w-full text-xs text-slate-400 file:mr-3 file:py-2 file:px-3 file:rounded-lg file:border-0 file:bg-cyan-500/20 file:text-cyan-400"
            />
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-400 mb-1">Description of Impersonation</label>
          <textarea
            required
            rows={3}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Describe how the profile is misusing your name/photo or soliciting money from contacts..."
            className="w-full p-3 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
          />
        </div>

        <button
          type="submit"
          disabled={loading}
          className="px-6 py-2.5 rounded-lg bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold text-sm disabled:opacity-50"
        >
          {loading ? 'Assessing...' : 'Assess Impersonation Risk'}
        </button>

        {error && <div className="p-3 rounded-lg bg-rose-500/10 text-rose-400 text-sm">{error}</div>}
      </form>

      {result && (
        <div className="glass-card rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-slate-800 pb-3">
            <div>
              <p className="text-xs font-mono text-cyan-400">{result.platform}</p>
              <h3 className="text-base font-bold text-slate-900 dark:text-white break-all">{result.profile_url}</h3>
            </div>
            <RiskBadge level={result.risk_level} />
          </div>

          <div className="space-y-2">
            {result.indicators?.map((ind, idx) => (
              <div key={idx} className="p-3 rounded-lg bg-slate-100 dark:bg-slate-900/70 text-xs">
                <p className="font-semibold text-slate-900 dark:text-white">{ind.title}</p>
                <p className="text-slate-500 dark:text-slate-300 mt-1">{ind.explanation}</p>
              </div>
            ))}
          </div>

          <div className="p-4 rounded-lg bg-amber-500/5 border border-amber-500/20 text-xs space-y-1">
            <p className="font-semibold text-amber-400">Limitations & Next Steps</p>
            {result.limitations?.map((l, i) => <p key={i}>• {l}</p>)}
            {result.recommended_safety_steps?.map((s, i) => <p key={`s-${i}`} className="text-emerald-400">• {s}</p>)}
          </div>
        </div>
      )}
    </div>
  );
}
