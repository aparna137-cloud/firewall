import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export function WebControlPage() {
  const [tab, setTab] = useState('urls'); // urls | apps | threats | bandwidth
  const [policy, setPolicy] = useState(null);
  const [catalog, setCatalog] = useState({ categories: [], applications: [] });
  const [whitelistText, setWhitelistText] = useState('');
  const [blacklistText, setBlacklistText] = useState('');
  const [extensionsText, setExtensionsText] = useState('');
  const [priorityText, setPriorityText] = useState('');
  const [siteToBlock, setSiteToBlock] = useState('');
  const [saving, setSaving] = useState(false);
  const [newRule, setNewRule] = useState({
    name: 'School Hours Rule',
    role: 'student',
    user_email: '',
    blocked_categories: ['social_media', 'gaming'],
    blocked_domains: '',
    start_time: '09:00',
    end_time: '17:00',
  });
  const [testUrl, setTestUrl] = useState('https://youtube.com');
  const [testRole, setTestRole] = useState('student');
  const [testFile, setTestFile] = useState('');
  const [testSize, setTestSize] = useState('0');
  const [testResult, setTestResult] = useState(null);
  const [fileScanResult, setFileScanResult] = useState(null);
  const [fileSample, setFileSample] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');

  const load = async () => {
    const res = await apiRequest('/api/webfilter/policy');
    setPolicy(res.policy);
    setCatalog(res.catalog || { categories: [], applications: [] });
    setWhitelistText((res.policy.url_whitelist || []).join(', '));
    setBlacklistText((res.policy.url_blacklist || []).join(', '));
    setExtensionsText((res.policy.blocked_extensions || []).join(', '));
    setPriorityText((res.policy.priority_domains || []).join(', '));
  };

  useEffect(() => {
    load().catch((err) => setError(err.message));
  }, []);

  const savePolicy = async (
    customPolicy = policy,
    {
      urlWhitelist = whitelistText,
      urlBlacklist = blacklistText,
      successNotice = 'Web filtering & access policies saved.',
    } = {}
  ) => {
    setError('');
    setNotice('');
    setSaving(true);
    try {
      const payload = {
        ...customPolicy,
        url_whitelist: urlWhitelist.split(',').map((s) => s.trim()).filter(Boolean),
        url_blacklist: urlBlacklist.split(',').map((s) => s.trim()).filter(Boolean),
        blocked_extensions: extensionsText.split(',').map((s) => s.trim()).filter(Boolean),
        priority_domains: priorityText.split(',').map((s) => s.trim()).filter(Boolean),
        bandwidth_limit_mbps: Number(customPolicy.bandwidth_limit_mbps),
        max_download_mb: Number(customPolicy.max_download_mb),
      };
      const res = await apiRequest('/api/webfilter/policy', { method: 'PUT', body: payload });
      setPolicy(res.policy);
      setNotice(successNotice);
      return true;
    } catch (err) {
      setError(err.message);
      return false;
    } finally {
      setSaving(false);
    }
  };

  const blockSite = async (e) => {
    e.preventDefault();
    const entry = siteToBlock.trim();
    if (!entry) {
      setError('Enter a domain or URL to block.');
      return;
    }

    const entries = blacklistText.split(',').map((item) => item.trim()).filter(Boolean);
    const nextEntries = entries.some((item) => item.toLowerCase() === entry.toLowerCase())
      ? entries
      : [...entries, entry];
    const saved = await savePolicy(policy, {
      urlBlacklist: nextEntries.join(', '),
      successNotice: `Block rule saved for ${entry}. The gateway will apply it within a few seconds.`,
    });
    if (saved) {
      setBlacklistText(nextEntries.join(', '));
      setSiteToBlock('');
    }
  };

  const toggleListItem = async (field, id) => {
    const current = policy[field] || [];
    const next = current.includes(id) ? current.filter((x) => x !== id) : [...current, id];
    const updated = { ...policy, [field]: next };
    setPolicy(updated);
    await savePolicy(updated);
  };

  const addAccessRule = (e) => {
    e.preventDefault();
    const rule = {
      name: newRule.name || 'Time Restriction',
      role: newRule.role,
      user_email: newRule.user_email.trim(),
      blocked_categories: newRule.blocked_categories,
      blocked_domains: newRule.blocked_domains.split(',').map((d) => d.trim()).filter(Boolean),
      start_time: newRule.start_time,
      end_time: newRule.end_time,
      enabled: true,
    };
    setPolicy({ ...policy, access_rules: [...(policy.access_rules || []), rule] });
    setNewRule({ ...newRule, user_email: '', blocked_domains: '' });
  };

  const removeAccessRule = (idx) => {
    setPolicy({
      ...policy,
      access_rules: (policy.access_rules || []).filter((_, i) => i !== idx),
    });
  };

  const runUrlCheck = async (e) => {
    e.preventDefault();
    setError('');
    try {
      const res = await apiRequest('/api/webfilter/check', {
        method: 'POST',
        body: {
          url: testUrl,
          user_role: testRole,
          download_filename: testFile,
          download_size_mb: Number(testSize) || 0,
        },
      });
      setTestResult(res);
    } catch (err) {
      setError(err.message);
    }
  };

  const runFileScan = async (e) => {
    e.preventDefault();
    const res = await apiRequest('/api/webfilter/scan-file', {
      method: 'POST',
      body: {
        filename: testFile || 'installer.exe',
        content_sample: fileSample,
        source_url: testUrl,
      },
    });
    setFileScanResult(res);
  };

  if (!policy) return <p className="text-sm text-slate-400">Loading Web Filtering & Controls...</p>;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex flex-wrap rounded-xl border border-slate-800 bg-slate-900 p-1 text-xs font-medium">
          {[
            ['urls', '1. URLs & Categories'],
            ['apps', '2. Apps & Access'],
            ['threats', '3. HTTPS, Malware & Phishing'],
            ['bandwidth', '4. Bandwidth'],
          ].map(([id, label]) => (
            <button
              key={id}
              onClick={() => setTab(id)}
              className={`rounded-lg px-3.5 py-2 transition ${
                tab === id ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <button
          disabled={saving}
          onClick={() => savePolicy()}
          className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {saving ? 'Saving...' : 'Save All Policies'}
        </button>
      </div>

      {notice && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs text-emerald-300">
          {notice}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* TAB 1: URL FILTERING & WEBSITE CATEGORIES */}
      {tab === 'urls' && (
        <div className="space-y-5">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-white">URL Filtering (Blacklist & Whitelist)</h3>
                <p className="text-xs text-slate-400">
                  Domains block the whole site, including subdomains. URL paths work for HTTP; HTTPS paths are encrypted, so add the domain to block an HTTPS site. Block Site saves immediately; other edits need Save All Policies.
                </p>
              </div>
              <select
                value={policy.url_mode}
                onChange={(e) => setPolicy({ ...policy, url_mode: e.target.value })}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
              >
                <option value="blacklist">Standard Mode (Block Blacklist)</option>
                <option value="whitelist_only">Strict Mode (Allow Only Whitelist)</option>
              </select>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 text-xs">
              <div>
                <label className="mb-1 block text-slate-300">Approved Websites (Whitelist)</label>
                <input
                  value={whitelistText}
                  onChange={(e) => setWhitelistText(e.target.value)}
                  placeholder="wikipedia.org, https://example.com/approved"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                />
              </div>
              <div>
                <label className="mb-1 block text-slate-300">Blocked Websites / URLs (Blacklist)</label>
                <input
                  value={blacklistText}
                  onChange={(e) => setBlacklistText(e.target.value)}
                  placeholder="badsite.com, https://example.com/private"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
                />
              </div>
            </div>
            <form onSubmit={blockSite} className="flex flex-col gap-2 border-t border-slate-800 pt-4 sm:flex-row">
              <input
                required
                value={siteToBlock}
                onChange={(e) => setSiteToBlock(e.target.value)}
                placeholder="Domain to block (e.g. example.com)"
                aria-label="Domain or URL to block"
                className="min-w-0 flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
              <button
                type="submit"
                disabled={saving}
                className="rounded-lg bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-500 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {saving ? 'Applying...' : 'Block Site'}
              </button>
            </form>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">Website Category Filtering</h3>
            <p className="text-xs text-slate-400">Click any category to switch between Allowed and Blocked.</p>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
              {catalog.categories.map((cat) => {
                const blocked = (policy.blocked_categories || []).includes(cat.id);
                return (
                  <button
                    key={cat.id}
                    type="button"
                    onClick={() => toggleListItem('blocked_categories', cat.id)}
                    className={`flex items-center justify-between rounded-xl border p-3.5 text-left transition ${
                      blocked
                        ? 'border-rose-500/40 bg-rose-950/30 text-rose-200'
                        : 'border-emerald-500/30 bg-emerald-950/15 text-emerald-200'
                    }`}
                  >
                    <span className="font-medium">{cat.label}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                        blocked ? 'bg-rose-500/20 text-rose-300' : 'bg-emerald-500/20 text-emerald-300'
                      }`}
                    >
                      {blocked ? 'Blocked' : 'Allowed'}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* SIMPLE POLICY TESTER */}
          <form onSubmit={runUrlCheck} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-white">Test Any URL / App / Role Against Your Policies</h3>
            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-5">
              <input
                required
                value={testUrl}
                onChange={(e) => setTestUrl(e.target.value)}
                placeholder="https://youtube.com or http://paypa1-login.com"
                className="md:col-span-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              />
              <select
                value={testRole}
                onChange={(e) => setTestRole(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              >
                <option value="student">Role: Student</option>
                <option value="employee">Role: Employee</option>
                <option value="admin">Role: Admin</option>
              </select>
              <input
                type="number"
                value={testSize}
                onChange={(e) => setTestSize(e.target.value)}
                placeholder="Download MB"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              />
              <button type="submit" className="rounded-lg bg-indigo-600 px-4 py-2 font-semibold text-white">
                Test Policy
              </button>
            </div>
            {testResult && (
              <div className={`rounded-lg border p-3 ${testResult.action === 'blocked' ? 'border-rose-500/40 bg-rose-950/30 text-rose-200' : 'border-emerald-500/40 bg-emerald-950/20 text-emerald-200'}`}>
                <strong className="uppercase">{testResult.action}</strong> ({testResult.category}): {testResult.reason}
              </div>
            )}
          </form>
        </div>
      )}

      {/* TAB 2: APPLICATION CONTROL & ACCESS CONTROL */}
      {tab === 'apps' && (
        <div className="space-y-5">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">Application Control</h3>
            <p className="text-xs text-slate-400">One-click allow or block for popular web applications.</p>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
              {catalog.applications.map((app) => {
                const blocked = (policy.blocked_apps || []).includes(app.id);
                return (
                  <button
                    key={app.id}
                    type="button"
                    onClick={() => toggleListItem('blocked_apps', app.id)}
                    className={`flex items-center justify-between rounded-xl border p-3.5 text-left transition ${
                      blocked
                        ? 'border-rose-500/40 bg-rose-950/30 text-rose-200'
                        : 'border-emerald-500/30 bg-emerald-950/15 text-emerald-200'
                    }`}
                  >
                    <span className="font-medium">{app.label}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${
                        blocked ? 'bg-rose-500/20 text-rose-300' : 'bg-emerald-500/20 text-emerald-300'
                      }`}
                    >
                      {blocked ? 'Blocked' : 'Allowed'}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
            <h3 className="text-sm font-semibold text-white">Role & Time-Based Access Control (IST)</h3>
            <form onSubmit={addAccessRule} className="grid grid-cols-1 gap-2.5 md:grid-cols-6 text-xs">
              <input
                value={newRule.name}
                onChange={(e) => setNewRule({ ...newRule, name: e.target.value })}
                placeholder="Rule Name"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              />
              <select
                value={newRule.role}
                onChange={(e) => setNewRule({ ...newRule, role: e.target.value })}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              >
                <option value="student">Students</option>
                <option value="employee">Employees</option>
                <option value="admin">Administrators</option>
                <option value="all">All Users</option>
              </select>
              <input
                value={newRule.blocked_domains}
                onChange={(e) => setNewRule({ ...newRule, blocked_domains: e.target.value })}
                placeholder="Domains (youtube.com)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              />
              <input
                type="time"
                value={newRule.start_time}
                onChange={(e) => setNewRule({ ...newRule, start_time: e.target.value })}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              />
              <input
                type="time"
                value={newRule.end_time}
                onChange={(e) => setNewRule({ ...newRule, end_time: e.target.value })}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              />
              <button type="submit" className="rounded-lg bg-indigo-600 px-3 py-2 font-semibold text-white">
                + Add Rule
              </button>
            </form>

            <div className="space-y-2 text-xs">
              {(policy.access_rules || []).map((r, idx) => (
                <div key={idx} className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/60 px-3.5 py-2.5">
                  <div>
                    <strong className="text-white">{r.name}</strong> · Role:{' '}
                    <span className="uppercase text-indigo-300">{r.role}</span> · Window:{' '}
                    <span className="text-slate-300">{r.start_time}–{r.end_time} IST</span>
                    {r.blocked_domains?.length > 0 && (
                      <span className="ml-2 text-slate-400">({r.blocked_domains.join(', ')})</span>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => removeAccessRule(idx)}
                    className="rounded border border-rose-500/30 px-2.5 py-1 text-rose-300 hover:bg-rose-500/10"
                  >
                    Remove
                  </button>
                </div>
              ))}
              {!policy.access_rules?.length && (
                <p className="text-slate-500">No role or time restrictions added yet.</p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: HTTPS INSPECTION, MALWARE & PHISHING PROTECTION */}
      {tab === 'threats' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">HTTPS (SSL/TLS) Inspection</h3>
                <input
                  type="checkbox"
                  checked={policy.https_inspection_enabled}
                  onChange={(e) => setPolicy({ ...policy, https_inspection_enabled: e.target.checked })}
                  className="h-4 w-4"
                />
              </div>
              <p className="text-slate-400">Inspect encrypted HTTPS traffic on managed proxy routes when legally permitted.</p>
              <label className="flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={policy.https_legal_consent}
                  onChange={(e) => setPolicy({ ...policy, https_legal_consent: e.target.checked })}
                />
                Authorized & legally permitted
              </label>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">Malware Protection</h3>
                <input
                  type="checkbox"
                  checked={policy.malware_protection_enabled}
                  onChange={(e) => setPolicy({ ...policy, malware_protection_enabled: e.target.checked })}
                  className="h-4 w-4"
                />
              </div>
              <label className="flex items-center gap-2 text-slate-300">
                <input
                  type="checkbox"
                  checked={policy.block_dangerous_downloads}
                  onChange={(e) => setPolicy({ ...policy, block_dangerous_downloads: e.target.checked })}
                />
                Prevent drive-by & dangerous downloads
              </label>
              <input
                value={extensionsText}
                onChange={(e) => setExtensionsText(e.target.value)}
                placeholder=".exe, .bat, .ps1, .vbs"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-white font-mono"
              />
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">Phishing Protection</h3>
                <input
                  type="checkbox"
                  checked={policy.phishing_protection_enabled}
                  onChange={(e) => setPolicy({ ...policy, phishing_protection_enabled: e.target.checked })}
                  className="h-4 w-4"
                />
              </div>
              <p className="text-slate-400">
                Detects fake login pages, lookalike domains (like paypa1 or g00gle), and credential-stealing URLs.
              </p>
            </div>
          </div>

          <form onSubmit={runFileScan} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3 text-xs">
            <h3 className="text-sm font-semibold text-white">Quick Malware & Download Scanner</h3>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <input
                value={testFile}
                onChange={(e) => setTestFile(e.target.value)}
                placeholder="Filename (e.g. update.exe or notes.txt)"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              />
              <input
                value={fileSample}
                onChange={(e) => setFileSample(e.target.value)}
                placeholder="Optional script/file content to scan"
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              />
              <button type="submit" className="rounded-lg bg-indigo-600 px-4 py-2 font-semibold text-white">
                Scan File
              </button>
            </div>
            {fileScanResult && (
              <div className={`rounded-lg border p-3 ${fileScanResult.safe ? 'border-emerald-500/40 bg-emerald-950/20 text-emerald-300' : 'border-rose-500/40 bg-rose-950/30 text-rose-300'}`}>
                <strong>{fileScanResult.action.toUpperCase()}:</strong>{' '}
                {fileScanResult.safe ? 'File passed malware & extension checks.' : fileScanResult.threats.join(' ')}
              </div>
            )}
          </form>
        </div>
      )}

      {/* TAB 4: BANDWIDTH MANAGEMENT */}
      {tab === 'bandwidth' && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4 text-xs">
          <h3 className="text-sm font-semibold text-white">Bandwidth Management</h3>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div>
              <label className="mb-1 block text-slate-400">Website Bandwidth Limit (Mbps)</label>
              <input
                type="number"
                value={policy.bandwidth_limit_mbps}
                onChange={(e) => setPolicy({ ...policy, bandwidth_limit_mbps: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              />
            </div>
            <div>
              <label className="mb-1 block text-slate-400">Max Download Size (MB)</label>
              <input
                type="number"
                value={policy.max_download_mb}
                onChange={(e) => setPolicy({ ...policy, max_download_mb: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
              />
            </div>
            <label className="mt-5 flex items-center gap-2 text-slate-200">
              <input
                type="checkbox"
                checked={policy.limit_streaming}
                onChange={(e) => setPolicy({ ...policy, limit_streaming: e.target.checked })}
                className="h-4 w-4"
              />
              Limit Streaming & Large Downloads
            </label>
          </div>
          <div>
            <label className="mb-1 block text-slate-400">Prioritized Important Domains (comma-separated)</label>
            <input
              value={priorityText}
              onChange={(e) => setPriorityText(e.target.value)}
              placeholder="wikipedia.org, coursera.org, edu"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-white"
            />
          </div>
        </div>
      )}
    </div>
  );
}
