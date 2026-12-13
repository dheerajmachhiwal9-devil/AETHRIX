import React, { useEffect, useState } from 'react';
import { Globe2, MapPin, Search } from 'lucide-react';
import { CircleMarker, MapContainer, Popup, TileLayer } from 'react-leaflet';
import api from '../services/api';

export default function GeoShieldPage() {
  const [incidents, setIncidents] = useState([]);
  const [counts, setCounts] = useState({ real: 0, demo: 0 });
  const [alerts, setAlerts] = useState([]);
  const [cityFilter, setCityFilter] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [includeDemo, setIncludeDemo] = useState(true);

  // Incident form
  const [title, setTitle] = useState('');
  const [category, setCategory] = useState('phishing');
  const [city, setCity] = useState('Mumbai');
  const [description, setDescription] = useState('');
  const [consent, setConsent] = useState(false);
  const [coords, setCoords] = useState({ lat: null, lng: null });
  const [formMsg, setFormMsg] = useState('');

  // IP Intel
  const [ipQuery, setIpQuery] = useState('');
  const [ipResult, setIpResult] = useState(null);
  const [ipError, setIpError] = useState('');

  const loadMap = async () => {
    try {
      const params = new URLSearchParams();
      if (cityFilter) params.append('city', cityFilter);
      if (categoryFilter) params.append('category', categoryFilter);
      params.append('include_demo', String(includeDemo));
      const res = await api.get(`/api/incidents/map?${params.toString()}`);
      setIncidents(res.data.incidents || []);
      setCounts({ real: res.data.real_count || 0, demo: res.data.demo_count || 0 });
      setAlerts(res.data.safety_alerts || []);
    } catch {
      // handled gracefully
    }
  };

  useEffect(() => {
    loadMap();
  }, [cityFilter, categoryFilter, includeDemo]);

  const requestConsentLocation = () => {
    if (!navigator.geolocation) {
      setFormMsg('Geolocation is not supported by your browser.');
      return;
    }
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        setConsent(true);
        setCoords({ lat: pos.coords.latitude, lng: pos.coords.longitude });
        setFormMsg('Consent granted. Coordinates will be rounded (~1 km) for privacy.');
      },
      () => {
        setConsent(false);
        setFormMsg('Location permission denied. You can still submit using city name only.');
      }
    );
  };

  const handleReportSubmit = async (e) => {
    e.preventDefault();
    setFormMsg('');
    try {
      await api.post('/api/incidents', {
        title,
        category,
        city,
        description,
        location_consent: consent,
        latitude: consent ? coords.lat : null,
        longitude: consent ? coords.lng : null,
      });
      setTitle('');
      setDescription('');
      setFormMsg('Incident logged to GEO SHIELD.');
      loadMap();
    } catch (err) {
      setFormMsg(err.response?.data?.detail || 'Failed to submit incident.');
    }
  };

  const handleIpLookup = async (e) => {
    e.preventDefault();
    setIpError('');
    setIpResult(null);
    try {
      const res = await api.get(`/api/geo/ip-intelligence?ip=${encodeURIComponent(ipQuery)}`);
      setIpResult(res.data);
    } catch (err) {
      setIpError(err.response?.data?.detail || 'IP lookup failed.');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-slate-900 dark:text-white flex items-center gap-2">
          <Globe2 className="w-6 h-6 text-emerald-400" /> GEO SHIELD — Cyber Incident Map
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Consent-based incident reporting, aggregated regional awareness, and approximate IP intelligence.
        </p>
      </div>

      {/* Safety Alerts */}
      {alerts.length > 0 && (
        <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-300 space-y-1">
          {alerts.map((a, idx) => (
            <p key={idx}>• {a}</p>
          ))}
        </div>
      )}

      {/* Filters */}
      <div className="glass-card rounded-xl p-4 flex flex-wrap items-center gap-3">
        <input
          type="text"
          value={cityFilter}
          onChange={(e) => setCityFilter(e.target.value)}
          placeholder="Filter by city (e.g. Mumbai)"
          className="px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
        />
        <select
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          className="px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
        >
          <option value="">All Categories</option>
          <option value="phishing">Phishing</option>
          <option value="upi_fraud">UPI Fraud</option>
          <option value="digital_arrest">Digital Arrest</option>
          <option value="investment_scam">Investment Scam</option>
          <option value="malicious_apk">Malicious APK</option>
        </select>
        <label className="inline-flex items-center gap-2 text-xs text-slate-400">
          <input type="checkbox" checked={includeDemo} onChange={(e) => setIncludeDemo(e.target.checked)} />
          Show labelled [DEMO SAMPLE] incidents ({counts.demo})
        </label>
        <span className="ml-auto text-xs font-mono text-emerald-400">Your Real Reports: {counts.real}</span>
      </div>

      {/* Leaflet Map */}
      <div className="glass-card rounded-xl p-3 h-96">
        <MapContainer center={[20.59, 78.96]} zoom={5} className="h-full w-full">
          <TileLayer
            attribution="&copy; OpenStreetMap contributors"
            url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
          />
          {incidents
            .filter((i) => i.latitude != null && i.longitude != null)
            .map((inc) => {
              const isReal = inc.data_origin === 'user_report';
              return (
                <CircleMarker
                  key={inc.id}
                  center={[inc.latitude, inc.longitude]}
                  radius={9}
                  pathOptions={{
                    color: isReal ? '#10B981' : '#06B6D4',
                    fillColor: isReal ? '#10B981' : '#06B6D4',
                    fillOpacity: 0.6,
                  }}
                >
                  <Popup>
                    <div className="text-xs text-slate-900 space-y-1">
                      <p className="font-bold">{inc.title}</p>
                      <p>
                        Origin: <strong>{isReal ? 'User Report' : 'Demonstration Sample'}</strong>
                      </p>
                      <p>
                        {inc.city} • {inc.category}
                      </p>
                      <p>{inc.description}</p>
                    </div>
                  </Popup>
                </CircleMarker>
              );
            })}
        </MapContainer>
      </div>

      {/* Report Incident + Approximate IP Geolocation */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleReportSubmit} className="glass-card rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-2">
            <MapPin className="w-4 h-4 text-emerald-400" /> Report Incident (Consent-Based)
          </h3>
          <input
            type="text"
            required
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Incident title (e.g., Fake Bank KYC SMS)"
            className="w-full px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
          />
          <div className="grid grid-cols-2 gap-3">
            <select
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
            >
              <option value="phishing">Phishing</option>
              <option value="upi_fraud">UPI Fraud</option>
              <option value="digital_arrest">Digital Arrest</option>
              <option value="investment_scam">Investment Scam</option>
              <option value="malicious_apk">Malicious APK</option>
            </select>
            <input
              type="text"
              required
              value={city}
              onChange={(e) => setCity(e.target.value)}
              placeholder="City"
              className="px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
            />
          </div>
          <textarea
            required
            rows={2}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Brief description of the incident..."
            className="w-full p-3 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm"
          />
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={requestConsentLocation}
              className="px-3 py-2 rounded-lg border border-emerald-500/40 text-emerald-400 text-xs font-semibold"
            >
              Attach My Approximate Location (Consent)
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold text-xs"
            >
              Submit Report
            </button>
          </div>
          {formMsg && <p className="text-xs text-cyan-400">{formMsg}</p>}
        </form>

        <div className="glass-card rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-2">
            <Search className="w-4 h-4 text-cyan-400" /> Approximate IP Geolocation
          </h3>
          <form onSubmit={handleIpLookup} className="flex gap-2">
            <input
              type="text"
              required
              value={ipQuery}
              onChange={(e) => setIpQuery(e.target.value)}
              placeholder="Enter public IPv4 (e.g. 8.8.8.8)"
              className="flex-1 px-3 py-2 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-sm font-mono"
            />
            <button type="submit" className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 font-semibold text-xs">
              Lookup
            </button>
          </form>
          {ipError && <p className="text-xs text-rose-400">{ipError}</p>}
          {ipResult && (
            <div className="p-3 rounded-lg bg-slate-100 dark:bg-slate-900/70 text-xs space-y-1">
              <p className="font-mono text-cyan-400">
                IP: {ipResult.ip} ({ipResult.provider})
              </p>
              {ipResult.available ? (
                <p>
                  Approx Location: {ipResult.approximate_location?.city}, {ipResult.approximate_location?.region},{' '}
                  {ipResult.approximate_location?.country} ({ipResult.approximate_location?.org})
                </p>
              ) : (
                <p className="text-amber-400">{ipResult.detail}</p>
              )}
              <div className="text-slate-500 pt-1">
                {ipResult.caveats?.map((c, i) => (
                  <p key={i}>• {c}</p>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
