import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export function WebsitesPage() {
  const [websites, setWebsites] = useState([]);
  const [name, setName] = useState('');
  const [domain, setDomain] = useState('');
  const [originUrl, setOriginUrl] = useState('https://');
  const [error, setError] = useState('');

  const load = async () => {
    const res = await apiRequest('/api/websites');
    setWebsites(res.websites || []);
  };

  useEffect(() => {
    load().catch(() => {});
  }, []);

  const handleAdd = async (e) => {
    e.preventDefault();
    setError('');
    try {
      await apiRequest('/api/websites', {
        method: 'POST',
        body: { name, domain, origin_url: originUrl, protection_enabled: true },
      });
      setName('');
      setDomain('');
      setOriginUrl('https://');
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const toggleProtection = async (site) => {
    await apiRequest(`/api/websites/${site.id}`, {
      method: 'PUT',
      body: { protection_enabled: !site.protection_enabled },
    });
    await load();
  };

  const updateOrigin = async (site) => {
    const next = window.prompt('Update Origin Server URL:', site.origin_url);
    if (!next || next === site.origin_url) return;
    try {
      await apiRequest(`/api/websites/${site.id}`, {
        method: 'PUT',
        body: { origin_url: next },
      });
      await load();
    } catch (err) {
      setError(err.message);
    }
  };

  const removeWebsite = async (id) => {
    await apiRequest(`/api/websites/${id}`, { method: 'DELETE' });
    await load();
  };

  return (
    <div className="space-y-6">
      <form
        onSubmit={handleAdd}
        className="rounded-xl border border-slate-800 bg-slate-900/70 p-5"
      >
        <h3 className="mb-4 text-sm font-semibold text-white">Add Protected Website</h3>
        {error && (
          <div className="mb-3 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
            {error}
          </div>
        )}
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <input
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Site Name (e.g. Storefront)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <input
            required
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="Domain (e.g. app.example.com)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <input
            required
            value={originUrl}
            onChange={(e) => setOriginUrl(e.target.value)}
            placeholder="Origin (https://10.0.1.25:8443)"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
          />
          <button
            type="submit"
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500"
          >
            Add Website
          </button>
        </div>
      </form>

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 bg-slate-950/60 text-xs uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Website</th>
              <th className="px-4 py-3">Origin Server</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Blocked</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800">
            {websites.map((site) => (
              <tr key={site.id} className="hover:bg-slate-800/30">
                <td className="px-4 py-3">
                  <p className="font-medium text-white">{site.name}</p>
                  <p className="text-xs text-slate-400">{site.domain}</p>
                </td>
                <td className="px-4 py-3 text-xs text-slate-300">{site.origin_url}</td>
                <td className="px-4 py-3">
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                      site.protection_enabled
                        ? 'bg-emerald-500/15 text-emerald-300'
                        : 'bg-slate-700 text-slate-300'
                    }`}
                  >
                    {site.protection_enabled ? 'Protected' : 'Paused'}
                  </span>
                </td>
                <td className="px-4 py-3 text-xs text-slate-300">{site.blocked_count ?? 0}</td>
                <td className="px-4 py-3 text-right text-xs space-x-2">
                  <button
                    onClick={() => toggleProtection(site)}
                    className="rounded-md border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                  >
                    {site.protection_enabled ? 'Disable' : 'Enable'}
                  </button>
                  <button
                    onClick={() => updateOrigin(site)}
                    className="rounded-md border border-slate-700 px-2.5 py-1 text-slate-200 hover:bg-slate-800"
                  >
                    Edit Origin
                  </button>
                  <button
                    onClick={() => removeWebsite(site.id)}
                    className="rounded-md border border-rose-500/30 px-2.5 py-1 text-rose-300 hover:bg-rose-500/10"
                  >
                    Remove
                  </button>
                </td>
              </tr>
            ))}
            {!websites.length && (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                  No websites configured yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
