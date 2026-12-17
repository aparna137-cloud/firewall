import React, { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { SimpleDonutChart } from '../components/enterprise/Common';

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
  const [scanningUrl, setScanningUrl] = useState(false);
  const [scanHistory, setScanHistory] = useState([]);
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

  const classifyUrlResult = (res) => {
    if (!res) return 'Unknown';
    const cat = String(res.category || '').toLowerCase();
    if (cat.includes('phishing') || cat.includes('malware')) return 'Malicious / Phishing';
    if (res.action === 'blocked') return 'Blocked';
    if (res.action === 'throttled') return 'Suspicious';
    return 'Passed Policy (Not Guaranteed Safe)';
  };

  const runUrlCheck = async (e) => {
    e.preventDefault();
    setError('');
    setScanningUrl(true);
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
      const classification = classifyUrlResult(res);
      setScanHistory((prev) => [
        {
          url: testUrl,
          classification,
          category: res.category,
          reason: res.reason,
          action: res.action,
          checkedAt: new Date().toLocaleTimeString(),
        },
        ...prev.slice(0, 14),
      ]);
    } catch (err) {
      setError(err.message);
    } finally {
      setScanningUrl(false);
    }
  };

  const runFileScan = async (e) => {
    e.preventDefault();
    setError('');
    try {
      const res = await apiRequest('/api/webfilter/scan-file', {
        method: 'POST',
        body: {
          filename: testFile || 'installer.exe',
          content_sample: fileSample,
          source_url: testUrl,
        },
      });
      setFileScanResult(res);
    } catch (err) {
      setError(err.message);
    }
  };

  if (!policy) return <p className="text-sm text-[#6E5045]">Loading URL Scanner &amp; Web Filtering...</p>;

  const scanCounts = {
    passed: scanHistory.filter((s) => s.classification.startsWith('Passed')).length,
    suspicious: scanHistory.filter((s) => s.classification === 'Suspicious').length,
    blocked: scanHistory.filter((s) => s.classification === 'Blocked' || s.classification.includes('Phishing')).length,
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex flex-wrap rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-1 text-xs font-semibold shadow-sm">
          {[
            ['urls', '1. Phishing URL Scanner & Categories'],
            ['apps', '2. Apps & Access'],
            ['threats', '3. HTTPS, Malware & Phishing'],
            ['bandwidth', '4. Bandwidth'],
          ].map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`rounded-xl px-3.5 py-2 transition cursor-pointer ${
                tab === id ? 'bg-[#E39A7B] text-[#2D1E18] shadow-sm' : 'text-[#6E5045] hover:bg-[#FAF0E6]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <button
          type="button"
          disabled={saving}
          onClick={() => savePolicy()}
          className="rounded-xl bg-[#E39A7B] px-4 py-2 text-xs font-bold text-[#2D1E18] shadow-sm hover:bg-[#d78665] disabled:cursor-not-allowed disabled:opacity-60 transition cursor-pointer"
        >
          {saving ? 'Saving...' : 'Save All Policies'}
        </button>
      </div>

      {notice && (
        <div className="rounded-xl border border-[#DBB06B] bg-[#FFF6E5] px-4 py-2.5 text-xs font-medium text-[#5C3D0E]">
          {notice}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-4 py-2.5 text-xs font-medium text-[#7A1E17]">
          {error}
        </div>
      )}

      {/* TAB 1: PHISHING URL SCANNER + FILTERING */}
      {tab === 'urls' && (
        <div className="space-y-5">
          {/* Dedicated Phishing & URL Safety Scanner */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            <form onSubmit={runUrlCheck} className="lg:col-span-2 rounded-2xl border border-[#FFD3AC] bg-gradient-to-br from-[#FFFDF9] to-[#FFF6EC] p-5 space-y-3 text-xs shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-base font-bold text-[#2D1E18]">Phishing &amp; Policy URL Scanner</h3>
                  <p className="text-[#6E5045]">
                    Inspects domains against lookalike/phishing indicators, blacklists, categories, and download rules. Never assumes an unlisted URL is guaranteed safe.
                  </p>
                </div>
                {scanningUrl && (
                  <span className="inline-flex items-center gap-1.5 rounded-full border border-[#E39A7B] bg-[#FFD3AC]/50 px-3 py-1 font-semibold text-[#6E4523] animate-pulse">
                    Scanning URL...
                  </span>
                )}
              </div>

              <div className="grid grid-cols-1 gap-2.5 md:grid-cols-5">
                <input
                  required
                  value={testUrl}
                  onChange={(e) => setTestUrl(e.target.value)}
                  placeholder="https://youtube.com or http://paypa1-login.com"
                  className="md:col-span-2 rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
                />
                <select
                  value={testRole}
                  onChange={(e) => setTestRole(e.target.value)}
                  className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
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
                  className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
                />
                <button
                  type="submit"
                  disabled={scanningUrl}
                  className="rounded-xl bg-[#E39A7B] px-4 py-2 font-bold text-[#2D1E18] hover:bg-[#d78665] disabled:opacity-60 transition cursor-pointer"
                >
                  {scanningUrl ? 'Scanning...' : 'Scan URL'}
                </button>
              </div>

              {testResult && (
                <div className={`rounded-xl border p-3.5 ${
                  testResult.action === 'blocked'
                    ? 'border-[#E06D60] bg-[#FFB5AB]/30 text-[#7A1E17]'
                    : testResult.action === 'throttled'
                    ? 'border-[#DBB06B] bg-[#FFD3AC]/40 text-[#6E4523]'
                    : 'border-[#DBB06B] bg-[#FFF6E5] text-[#5C3D0E]'
                }`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <strong className="uppercase">{classifyUrlResult(testResult)} ({testResult.category})</strong>
                    <span className="rounded-full bg-[#FFFDF9]/80 px-2 py-0.5 text-[10px] font-bold uppercase text-[#2D1E18]">
                      Action: {testResult.action}
                    </span>
                  </div>
                  <p className="mt-1">{testResult.reason}</p>
                  {testResult.action === 'allowed' && (
                    <p className="mt-1 text-[11px] text-[#7C5C4E]">
                      Advisory: No local blacklist or phishing pattern triggered, but passing local policy checks does not guarantee an external URL is risk-free.
                    </p>
                  )}
                </div>
              )}
            </form>

            <SimpleDonutChart
              title="URL Scan Classifications"
              subtitle="Session scan outcomes"
              slices={[
                { label: 'Passed Policy', count: scanCounts.passed, color: '#DBB06B' },
                { label: 'Suspicious', count: scanCounts.suspicious, color: '#FFD3AC' },
                { label: 'Blocked / Phishing', count: scanCounts.blocked, color: '#FFB5AB' },
              ]}
            />
          </div>

          {scanHistory.length > 0 && (
            <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-2.5 text-xs shadow-sm">
              <h3 className="text-sm font-bold text-[#2D1E18]">Recent URL Scan History ({scanHistory.length})</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left">
                  <thead className="border-b border-[#EED5BE] bg-[#FAF0E6] text-[11px] uppercase text-[#6E5045]">
                    <tr>
                      <th className="px-3 py-2">Time</th>
                      <th className="px-3 py-2">URL Tested</th>
                      <th className="px-3 py-2">Classification</th>
                      <th className="px-3 py-2">Reason</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F3DFCE]">
                    {scanHistory.map((item, idx) => (
                      <tr key={`${item.url}-${idx}`} className="hover:bg-[#FFF5EC]">
                        <td className="px-3 py-2 text-[#8B6A5C] whitespace-nowrap">{item.checkedAt}</td>
                        <td className="px-3 py-2 font-mono text-[#7A3519]">{item.url}</td>
                        <td className="px-3 py-2 font-semibold text-[#2D1E18]">{item.classification}</td>
                        <td className="px-3 py-2 text-[#5C4339]">{item.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* URL Filtering Whitelist / Blacklist */}
          <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-4 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-bold text-[#2D1E18]">URL Filtering (Blacklist &amp; Whitelist)</h3>
                <p className="text-xs text-[#6E5045]">
                  Domains block the whole site, including subdomains. URL paths work for HTTP; HTTPS paths are encrypted, so add the domain to block an HTTPS site. Block Site saves immediately; other edits need Save All Policies.
                </p>
              </div>
              <select
                value={policy.url_mode}
                onChange={(e) => setPolicy({ ...policy, url_mode: e.target.value })}
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 text-xs font-medium text-[#2D1E18]"
              >
                <option value="blacklist">Standard Mode (Block Blacklist)</option>
                <option value="whitelist_only">Strict Mode (Allow Only Whitelist)</option>
              </select>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 text-xs">
              <div>
                <label className="mb-1 block font-semibold text-[#5C4339]">Approved Websites (Whitelist)</label>
                <input
                  value={whitelistText}
                  onChange={(e) => setWhitelistText(e.target.value)}
                  placeholder="wikipedia.org, https://example.com/approved"
                  className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
                />
              </div>
              <div>
                <label className="mb-1 block font-semibold text-[#5C4339]">Blocked Websites / URLs (Blacklist)</label>
                <input
                  value={blacklistText}
                  onChange={(e) => setBlacklistText(e.target.value)}
                  placeholder="badsite.com, https://example.com/private"
                  className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
                />
              </div>
            </div>
            <form onSubmit={blockSite} className="flex flex-col gap-2 border-t border-[#F3DFCE] pt-4 sm:flex-row">
              <input
                required
                value={siteToBlock}
                onChange={(e) => setSiteToBlock(e.target.value)}
                placeholder="Domain to block (e.g. example.com)"
                aria-label="Domain or URL to block"
                className="min-w-0 flex-1 rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-xs text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
              />
              <button
                type="submit"
                disabled={saving}
                className="rounded-xl bg-[#FFB5AB] px-4 py-2 text-xs font-bold text-[#5B1711] hover:bg-[#f79d91] disabled:cursor-not-allowed disabled:opacity-60 transition cursor-pointer"
              >
                {saving ? 'Applying...' : 'Block Site'}
              </button>
            </form>
          </div>

          <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
            <h3 className="text-sm font-bold text-[#2D1E18]">Website Category Filtering</h3>
            <p className="text-xs text-[#6E5045]">Click any category to switch between Allowed and Blocked.</p>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
              {catalog.categories.map((cat) => {
                const blocked = (policy.blocked_categories || []).includes(cat.id);
                return (
                  <button
                    key={cat.id}
                    type="button"
                    onClick={() => toggleListItem('blocked_categories', cat.id)}
                    className={`flex items-center justify-between rounded-2xl border p-3.5 text-left transition cursor-pointer ${
                      blocked
                        ? 'border-[#E06D60] bg-[#FFB5AB]/30 text-[#7A1E17]'
                        : 'border-[#DBB06B] bg-[#FFF6E5] text-[#5C3D0E]'
                    }`}
                  >
                    <span className="font-semibold">{cat.label}</span>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase ${
                        blocked ? 'bg-[#FFB5AB] text-[#5B1711]' : 'bg-[#DBB06B]/40 text-[#5C3D0E]'
                      }`}
                    >
                      {blocked ? 'Blocked' : 'Allowed'}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: APPLICATION CONTROL & ACCESS CONTROL */}
      {tab === 'apps' && (
        <div className="space-y-5">
          <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-sm">
            <h3 className="text-sm font-bold text-[#2D1E18]">Application Control</h3>
            <p className="text-xs text-[#6E5045]">One-click allow or block for popular web applications.</p>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4 text-xs">
              {catalog.applications.map((app) => {
                const blocked = (policy.blocked_apps || []).includes(app.id);
                return (
                  <button
                    key={app.id}
                    type="button"
                    onClick={() => toggleListItem('blocked_apps', app.id)}
                    className={`flex items-center justify-between rounded-2xl border p-3.5 text-left transition cursor-pointer ${
                      blocked
                        ? 'border-[#E06D60] bg-[#FFB5AB]/30 text-[#7A1E17]'
                        : 'border-[#DBB06B] bg-[#FFF6E5] text-[#5C3D0E]'
                    }`}
                  >
                    <span className="font-semibold">{app.label}</span>
                    <span
                      className={`rounded-full px-2.5 py-0.5 text-[10px] font-bold uppercase ${
                        blocked ? 'bg-[#FFB5AB] text-[#5B1711]' : 'bg-[#DBB06B]/40 text-[#5C3D0E]'
                      }`}
                    >
                      {blocked ? 'Blocked' : 'Allowed'}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-4 shadow-sm">
            <h3 className="text-sm font-bold text-[#2D1E18]">Role &amp; Time-Based Access Control (IST)</h3>
            <form onSubmit={addAccessRule} className="grid grid-cols-1 gap-2.5 md:grid-cols-6 text-xs">
              <input
                value={newRule.name}
                onChange={(e) => setNewRule({ ...newRule, name: e.target.value })}
                placeholder="Rule Name"
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
              />
              <select
                value={newRule.role}
                onChange={(e) => setNewRule({ ...newRule, role: e.target.value })}
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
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
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
              />
              <input
                type="time"
                value={newRule.start_time}
                onChange={(e) => setNewRule({ ...newRule, start_time: e.target.value })}
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
              />
              <input
                type="time"
                value={newRule.end_time}
                onChange={(e) => setNewRule({ ...newRule, end_time: e.target.value })}
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
              />
              <button type="submit" className="rounded-xl bg-[#E39A7B] px-3 py-2 font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer">
                + Add Rule
              </button>
            </form>

            <div className="space-y-2 text-xs">
              {(policy.access_rules || []).map((r, idx) => (
                <div key={idx} className="flex items-center justify-between rounded-xl border border-[#EED5BE] bg-[#FAF0E6]/65 px-3.5 py-2.5">
                  <div>
                    <strong className="text-[#2D1E18]">{r.name}</strong> · Role:{' '}
                    <span className="uppercase font-semibold text-[#7A3519]">{r.role}</span> · Window:{' '}
                    <span className="text-[#5C4339]">{r.start_time}–{r.end_time} IST</span>
                    {r.blocked_domains?.length > 0 && (
                      <span className="ml-2 text-[#8B6A5C]">({r.blocked_domains.join(', ')})</span>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => removeAccessRule(idx)}
                    className="rounded-xl border border-[#E06D60] bg-[#FFB5AB]/30 px-2.5 py-1 font-medium text-[#7A1E17] hover:bg-[#FFB5AB]/60 cursor-pointer"
                  >
                    Remove
                  </button>
                </div>
              ))}
              {!policy.access_rules?.length && (
                <p className="text-[#967568]">No role or time restrictions added yet.</p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: HTTPS, MALWARE & PHISHING */}
      {tab === 'threats' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3 text-xs">
            <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-sm">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-bold text-[#2D1E18]">HTTPS (SSL/TLS) Inspection</h3>
                <input
                  type="checkbox"
                  checked={policy.https_inspection_enabled}
                  onChange={(e) => setPolicy({ ...policy, https_inspection_enabled: e.target.checked })}
                  className="h-4 w-4"
                />
              </div>
              <p className="text-[#6E5045]">Inspect encrypted HTTPS traffic on managed proxy routes when legally permitted.</p>
              <label className="flex items-center gap-2 text-[#2D1E18]">
                <input
                  type="checkbox"
                  checked={policy.https_legal_consent}
                  onChange={(e) => setPolicy({ ...policy, https_legal_consent: e.target.checked })}
                />
                Authorized &amp; legally permitted
              </label>
            </div>

            <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-sm">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-bold text-[#2D1E18]">Malware Protection</h3>
                <input
                  type="checkbox"
                  checked={policy.malware_protection_enabled}
                  onChange={(e) => setPolicy({ ...policy, malware_protection_enabled: e.target.checked })}
                  className="h-4 w-4"
                />
              </div>
              <label className="flex items-center gap-2 text-[#2D1E18]">
                <input
                  type="checkbox"
                  checked={policy.block_dangerous_downloads}
                  onChange={(e) => setPolicy({ ...policy, block_dangerous_downloads: e.target.checked })}
                />
                Prevent drive-by &amp; dangerous downloads
              </label>
              <input
                value={extensionsText}
                onChange={(e) => setExtensionsText(e.target.value)}
                placeholder=".exe, .bat, .ps1, .vbs"
                className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-1.5 text-[#2D1E18] font-mono"
              />
            </div>

            <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 shadow-sm">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-bold text-[#2D1E18]">Phishing Protection</h3>
                <input
                  type="checkbox"
                  checked={policy.phishing_protection_enabled}
                  onChange={(e) => setPolicy({ ...policy, phishing_protection_enabled: e.target.checked })}
                  className="h-4 w-4"
                />
              </div>
              <p className="text-[#6E5045]">
                Detects fake login pages, lookalike domains (like paypa1 or g00gle), and credential-stealing URLs.
              </p>
            </div>
          </div>

          <form onSubmit={runFileScan} className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-3 text-xs shadow-sm">
            <h3 className="text-sm font-bold text-[#2D1E18]">Quick Malware &amp; Download Scanner</h3>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <input
                value={testFile}
                onChange={(e) => setTestFile(e.target.value)}
                placeholder="Filename (e.g. update.exe or notes.txt)"
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
              />
              <input
                value={fileSample}
                onChange={(e) => setFileSample(e.target.value)}
                placeholder="Optional script/file content to scan"
                className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
              />
              <button type="submit" className="rounded-xl bg-[#E39A7B] px-4 py-2 font-bold text-[#2D1E18] hover:bg-[#d78665] cursor-pointer">
                Scan File
              </button>
            </div>
            {fileScanResult && (
              <div className={`rounded-xl border p-3 ${fileScanResult.safe ? 'border-[#DBB06B] bg-[#FFF6E5] text-[#5C3D0E]' : 'border-[#E06D60] bg-[#FFB5AB]/30 text-[#7A1E17]'}`}>
                <strong>{fileScanResult.action.toUpperCase()}:</strong>{' '}
                {fileScanResult.safe ? 'File passed malware & extension checks.' : fileScanResult.threats.join(' ')}
              </div>
            )}
          </form>
        </div>
      )}

      {/* TAB 4: BANDWIDTH MANAGEMENT */}
      {tab === 'bandwidth' && (
        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 space-y-4 text-xs shadow-sm">
          <h3 className="text-sm font-bold text-[#2D1E18]">Bandwidth Management</h3>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div>
              <label className="mb-1 block font-semibold text-[#6E5045]">Website Bandwidth Limit (Mbps)</label>
              <input
                type="number"
                value={policy.bandwidth_limit_mbps}
                onChange={(e) => setPolicy({ ...policy, bandwidth_limit_mbps: e.target.value })}
                className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
              />
            </div>
            <div>
              <label className="mb-1 block font-semibold text-[#6E5045]">Max Download Size (MB)</label>
              <input
                type="number"
                value={policy.max_download_mb}
                onChange={(e) => setPolicy({ ...policy, max_download_mb: e.target.value })}
                className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
              />
            </div>
            <label className="mt-5 flex items-center gap-2 font-medium text-[#2D1E18]">
              <input
                type="checkbox"
                checked={policy.limit_streaming}
                onChange={(e) => setPolicy({ ...policy, limit_streaming: e.target.checked })}
                className="h-4 w-4"
              />
              Limit Streaming &amp; Large Downloads
            </label>
          </div>
          <div>
            <label className="mb-1 block font-semibold text-[#6E5045]">Prioritized Important Domains (comma-separated)</label>
            <input
              value={priorityText}
              onChange={(e) => setPriorityText(e.target.value)}
              placeholder="wikipedia.org, coursera.org, edu"
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FAF0E6]/60 px-3 py-2 text-[#2D1E18]"
            />
          </div>
        </div>
      )}
    </div>
  );
}
