import React, { useCallback, useEffect, useState } from 'react';
import { apiRequest } from '../../api/client';
import { KpiCard, SeverityPill } from '../../components/enterprise/Common';
import { formatIST } from '../../utils/time';

function SidecarStatusBanner({ status, syncing, onSync, onRefresh }) {
  const connected = Boolean(status?.connected);
  const syncSummary = status?.sync_summary || {};

  return (
    <div
      className={`flex flex-wrap items-center justify-between gap-3 rounded-2xl border p-4 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)] ${
        connected
          ? 'border-[#EED5BE] bg-[#FFFDF9]'
          : 'border-[#FFB5AB] bg-[#FFF0ED]'
      }`}
    >
      <div className="space-y-0.5 text-xs">
        <div className="flex items-center gap-2">
          <span
            className={`inline-flex h-2.5 w-2.5 rounded-full ${
              connected ? 'bg-emerald-600' : 'bg-[#E06D60]'
            }`}
          />
          <h3 className="text-sm font-bold text-[#2D1E18]">
            ZPlus DLP Sidecar Engine ({connected ? 'Connected' : 'Disconnected'})
          </h3>
          {status?.service_url && (
            <span className="rounded-lg border border-[#E6CBB3] bg-[#FAF0E6] px-2 py-0.5 font-mono text-[11px] text-[#6E5045]">
              {status.service_url}
            </span>
          )}
        </div>
        {connected ? (
          <p className="text-[#6E5045]">
            Forwarded to SentinelWAF: <strong>{syncSummary.forwarded_events ?? 0}</strong> events ·{' '}
            <strong>{syncSummary.forwarded_alerts ?? 0}</strong> alerts ·{' '}
            <strong>{syncSummary.forwarded_incidents ?? 0}</strong> incidents
            {syncSummary.last_synced_at ? ` · Last synced ${formatIST(syncSummary.last_synced_at)}` : ''}
          </p>
        ) : (
          <p className="font-medium text-[#7A1E17]">
            {status?.error || 'DLP sidecar service is not reachable. Start it via run.py or docker compose.'}
          </p>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-2 text-xs">
        <button
          type="button"
          onClick={onRefresh}
          className="rounded-xl border border-[#E6CBB3] bg-[#FAF0E6] px-3 py-1.5 font-medium text-[#2D1E18] hover:bg-[#FFD3AC]/45 transition cursor-pointer"
        >
          Refresh
        </button>
        <button
          type="button"
          onClick={onSync}
          disabled={!connected || syncing}
          className="rounded-xl bg-gradient-to-r from-[#FFD3AC] to-[#E39A7B] px-3.5 py-1.5 font-semibold text-[#2D1E18] shadow-sm hover:opacity-95 disabled:opacity-50 transition cursor-pointer"
        >
          {syncing ? 'Syncing...' : 'Sync to Unified Events & Incidents'}
        </button>
      </div>
    </div>
  );
}

export function DlpOverviewPage({ onNavigate }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [feedback, setFeedback] = useState('');
  const [error, setError] = useState('');

  // Enrollment form
  const [hostname, setHostname] = useState('');
  const [assignedUser, setAssignedUser] = useState('');
  const [operatingSystem, setOperatingSystem] = useState('Windows 11');
  const [ipAddress, setIpAddress] = useState('');
  const [enrolling, setEnrolling] = useState(false);
  const [enrolledTokenInfo, setEnrolledTokenInfo] = useState(null);

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const res = await apiRequest('/api/dlp/overview');
      setData(res);
    } catch (err) {
      setError(err.message || 'Failed to load DLP overview.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  const handleSync = async () => {
    setSyncing(true);
    setFeedback('');
    setError('');
    try {
      const res = await apiRequest('/api/dlp/sync', { method: 'POST' });
      setFeedback(
        `Synced ${res.forwarded_events} new event(s), ${res.forwarded_alerts} alert(s), and ${res.forwarded_incidents} incident(s) into SentinelWAF.`
      );
      await loadOverview();
    } catch (err) {
      setError(err.message || 'DLP sync failed.');
    } finally {
      setSyncing(false);
    }
  };

  const handleEnroll = async (e) => {
    e.preventDefault();
    if (!hostname.trim()) return;
    setEnrolling(true);
    setError('');
    setFeedback('');
    try {
      const created = await apiRequest('/api/dlp/endpoints/enroll', {
        method: 'POST',
        body: {
          hostname: hostname.trim(),
          assigned_user: assignedUser.trim() || null,
          operating_system: operatingSystem.trim() || 'Windows 11',
          ip_address: ipAddress.trim() || null,
        },
      });
      setEnrolledTokenInfo(created);
      setHostname('');
      setAssignedUser('');
      setIpAddress('');
      await loadOverview();
    } catch (err) {
      setError(err.message || 'Failed to enroll endpoint.');
    } finally {
      setEnrolling(false);
    }
  };

  const metrics = data?.metrics;
  const endpoints = data?.endpoints || [];
  const uamRules = data?.uam_rules || [];

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-extrabold text-[#2D1E18]">Data Loss Prevention (DLP) Overview</h2>
          <p className="text-xs text-[#6E5045]">
            Live endpoint agent telemetry, policy enforcement, and automated forwarding into SentinelWAF Unified Events &amp; Incidents.
          </p>
        </div>
        <div className="flex flex-wrap gap-2 text-xs">
          <button
            type="button"
            onClick={() => onNavigate('dlp-policies')}
            className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#FAF0E6] transition cursor-pointer"
          >
            Manage DLP Policies
          </button>
          <button
            type="button"
            onClick={() => onNavigate('dlp-events')}
            className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#FAF0E6] transition cursor-pointer"
          >
            DLP Alerts &amp; Events
          </button>
        </div>
      </div>

      <SidecarStatusBanner
        status={data}
        syncing={syncing}
        onSync={handleSync}
        onRefresh={loadOverview}
      />

      {feedback && (
        <div className="rounded-xl border border-[#DBB06B] bg-[#FDF6E7] px-4 py-2.5 text-xs font-medium text-[#6D4C12]">
          {feedback}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-[#FFB5AB] bg-[#FFF0ED] px-4 py-2.5 text-xs font-medium text-[#7A1E17]">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <KpiCard
          label="Enrolled Endpoints"
          value={loading ? '...' : metrics?.total_endpoints ?? 0}
          subtitle={`${metrics?.endpoints_online ?? 0} online · ${metrics?.endpoints_pending ?? 0} pending`}
          accent="peach"
        />
        <KpiCard
          label="Verified Enforcement"
          value={loading ? '...' : `${metrics?.verified_enforcement_rate ?? 0}%`}
          subtitle="Active endpoint protection rate"
          accent="amber"
        />
        <KpiCard
          label="DLP Policies"
          value={loading ? '...' : (data?.policies || []).length}
          subtitle={`${(data?.policies || []).filter((p) => p.is_enabled).length} enabled`}
          accent="sand"
          onClick={() => onNavigate('dlp-policies')}
        />
        <KpiCard
          label="Policy Violations"
          value={loading ? '...' : metrics?.policy_violations_today ?? 0}
          subtitle={`${metrics?.events_today ?? 0} total DLP events`}
          accent="orange"
          onClick={() => onNavigate('dlp-events')}
        />
        <KpiCard
          label="Critical / High Alerts"
          value={loading ? '...' : (metrics?.open_critical_alerts ?? 0) + (metrics?.open_high_alerts ?? 0)}
          subtitle={`${metrics?.open_incidents ?? 0} open DLP incidents`}
          accent="rose"
          onClick={() => onNavigate('dlp-events')}
        />
      </div>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
        <div className="lg:col-span-2 rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-bold text-[#2D1E18]">Enrolled DLP Endpoints</h3>
            <span className="text-[11px] font-medium text-[#8B6A5C]">{endpoints.length} endpoint(s)</span>
          </div>

          {endpoints.length === 0 ? (
            <div className="rounded-xl border border-dashed border-[#E6CBB3] bg-[#FAF0E6]/60 p-6 text-center text-xs text-[#6E5045]">
              No DLP endpoints enrolled yet. Use the enrollment form to register a Windows workstation and obtain its agent token.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#F3DFCE] text-[11px] uppercase text-[#8B6A5C]">
                    <th className="py-2 pr-3">Hostname</th>
                    <th className="py-2 pr-3">OS / Agent</th>
                    <th className="py-2 pr-3">User / IP</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2">Enforcement</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F7E8D9]">
                  {endpoints.map((ep) => (
                    <tr key={ep.id} className="hover:bg-[#FAF0E6]/50">
                      <td className="py-2.5 pr-3 font-semibold text-[#2D1E18]">{ep.hostname}</td>
                      <td className="py-2.5 pr-3 text-[#6E5045]">
                        {ep.operating_system || 'Unknown'} · v{ep.agent_version || '0.1.0'}
                      </td>
                      <td className="py-2.5 pr-3 text-[#6E5045]">
                        {ep.assigned_user || '-'} {ep.ip_address ? `(${ep.ip_address})` : ''}
                      </td>
                      <td className="py-2.5 pr-3">
                        <span className="rounded-full border border-[#E6CBB3] bg-[#FAF0E6] px-2 py-0.5 text-[10px] font-semibold uppercase text-[#2D1E18]">
                          {ep.status}
                        </span>
                      </td>
                      <td className="py-2.5 text-[#6E5045]">{ep.enforcement_status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)] space-y-3">
          <h3 className="text-sm font-bold text-[#2D1E18]">Enroll Endpoint Agent</h3>
          <p className="text-[11px] text-[#6E5045]">
            Registers a workstation in ZPlus DLP and generates a one-time <code className="font-mono">ZPLUS_AGENT_TOKEN</code> for the Go agent in <code className="font-mono">services/dlp/endpoint-agent</code>.
          </p>
          <form onSubmit={handleEnroll} className="space-y-2.5 text-xs">
            <input
              type="text"
              required
              placeholder="Hostname (e.g. WIN11-FIN-01)"
              value={hostname}
              onChange={(e) => setHostname(e.target.value)}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            />
            <input
              type="text"
              placeholder="Assigned User (optional)"
              value={assignedUser}
              onChange={(e) => setAssignedUser(e.target.value)}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            />
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                placeholder="OS (Windows 11)"
                value={operatingSystem}
                onChange={(e) => setOperatingSystem(e.target.value)}
                className="w-full rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
              />
              <input
                type="text"
                placeholder="IP Address (optional)"
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
                className="w-full rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
              />
            </div>
            <button
              type="submit"
              disabled={enrolling || !data?.connected}
              className="w-full rounded-xl bg-gradient-to-r from-[#FFD3AC] to-[#E39A7B] px-4 py-2 font-semibold text-[#2D1E18] shadow-sm hover:opacity-95 disabled:opacity-50 transition cursor-pointer"
            >
              {enrolling ? 'Enrolling...' : 'Enroll Endpoint'}
            </button>
          </form>

          {enrolledTokenInfo?.agent_token && (
            <div className="rounded-xl border border-[#DBB06B] bg-[#FDF6E7] p-3 text-[11px] space-y-1">
              <p className="font-bold text-[#6D4C12]">Enrollment Token (copy now — shown once):</p>
              <p className="break-all rounded bg-[#FFFDF9] p-2 font-mono text-[10px] text-[#2D1E18] border border-[#E6CBB3]">
                {enrolledTokenInfo.agent_token}
              </p>
            </div>
          )}
        </div>
      </div>

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-bold text-[#2D1E18]">User Activity Monitoring (UAM) Rules</h3>
          <span className="text-[11px] font-medium text-[#8B6A5C]">{uamRules.length} rule(s)</span>
        </div>
        {uamRules.length === 0 ? (
          <p className="text-xs text-[#6E5045]">No UAM detection rules configured in ZPlus DLP yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#F3DFCE] text-[11px] uppercase text-[#8B6A5C]">
                  <th className="py-2 pr-3">Rule Name</th>
                  <th className="py-2 pr-3">Event Type</th>
                  <th className="py-2 pr-3">Threshold</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F7E8D9]">
                {uamRules.map((rule) => (
                  <tr key={rule.id}>
                    <td className="py-2 pr-3 font-semibold text-[#2D1E18]">{rule.name}</td>
                    <td className="py-2 pr-3 font-mono text-[#6E5045]">{rule.event_type}</td>
                    <td className="py-2 pr-3 text-[#6E5045]">
                      {rule.threshold} in {rule.window_minutes}m
                    </td>
                    <td className="py-2 pr-3"><SeverityPill severity={rule.severity} /></td>
                    <td className="py-2 text-[#6E5045]">{rule.is_enabled ? 'Enabled' : 'Disabled'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export function DlpPoliciesPage() {
  const [policies, setPolicies] = useState([]);
  const [status, setStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');

  // Create form
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [classification, setClassification] = useState('confidential');
  const [destinationType, setDestinationType] = useState('usb');
  const [action, setAction] = useState('block');
  const [severity, setSeverity] = useState('high');
  const [keywordsText, setKeywordsText] = useState('');
  const [patternsText, setPatternsText] = useState('');
  const [extensionsText, setExtensionsText] = useState('');
  const [creating, setCreating] = useState(false);

  // Simulator form
  const [simFilename, setSimFilename] = useState('customer_export.csv');
  const [simDestination, setSimDestination] = useState('removable_usb');
  const [simContent, setSimContent] = useState('');
  const [simKeywords, setSimKeywords] = useState('confidential, ssn');
  const [simPatterns, setSimPatterns] = useState('ssn, credit_card, private_key');
  const [simExtensions, setSimExtensions] = useState('.pem, .key, .csv');
  const [simResult, setSimResult] = useState(null);
  const [simulating, setSimulating] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const st = await apiRequest('/api/dlp/status');
      setStatus(st);
      if (st.connected) {
        const list = await apiRequest('/api/dlp/policies');
        setPolicies(Array.isArray(list) ? list : []);
      } else {
        setPolicies([]);
      }
    } catch (err) {
      setError(err.message || 'Failed to load DLP policies.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const splitCsv = (raw) =>
    raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

  const handleCreate = async (e) => {
    e.preventDefault();
    if (!name.trim()) return;
    setCreating(true);
    setError('');
    setFeedback('');
    try {
      await apiRequest('/api/dlp/policies', {
        method: 'POST',
        body: {
          name: name.trim(),
          description: description.trim(),
          data_classification: classification,
          data_classifications: [classification],
          destination_type: destinationType,
          action,
          severity,
          is_enabled: true,
          detection_criteria: {
            keywords: splitCsv(keywordsText),
            patterns: splitCsv(patternsText),
            fileExtensions: splitCsv(extensionsText),
          },
        },
      });
      setName('');
      setDescription('');
      setKeywordsText('');
      setPatternsText('');
      setExtensionsText('');
      setFeedback('DLP policy created.');
      await loadData();
    } catch (err) {
      setError(err.message || 'Failed to create DLP policy.');
    } finally {
      setCreating(false);
    }
  };

  const handleToggle = async (policy) => {
    setError('');
    try {
      await apiRequest(`/api/dlp/policies/${policy.id}`, {
        method: 'PATCH',
        body: { is_enabled: !policy.is_enabled },
      });
      await loadData();
    } catch (err) {
      setError(err.message || 'Failed to update DLP policy.');
    }
  };

  const handleSimulate = async (e) => {
    e.preventDefault();
    setSimulating(true);
    setError('');
    try {
      const res = await apiRequest('/api/dlp/policies/simulate', {
        method: 'POST',
        body: {
          sample_content: simContent,
          filename: simFilename,
          destination: simDestination,
          detection_criteria: {
            keywords: splitCsv(simKeywords),
            patterns: splitCsv(simPatterns),
            fileExtensions: splitCsv(simExtensions),
          },
        },
      });
      setSimResult(res);
    } catch (err) {
      setError(err.message || 'Simulation failed.');
    } finally {
      setSimulating(false);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-lg font-extrabold text-[#2D1E18]">DLP Policies &amp; Dry-Run Simulator</h2>
        <p className="text-xs text-[#6E5045]">
          Author data protection policies for USB, Web Upload, Cloud Storage, Email, and Clipboard channels, and test detection criteria before enforcement.
        </p>
      </div>

      {status && !status.connected && (
        <div className="rounded-xl border border-[#FFB5AB] bg-[#FFF0ED] px-4 py-2.5 text-xs font-medium text-[#7A1E17]">
          {status.error || 'DLP sidecar is disconnected.'}
        </div>
      )}
      {feedback && (
        <div className="rounded-xl border border-[#DBB06B] bg-[#FDF6E7] px-4 py-2.5 text-xs font-medium text-[#6D4C12]">
          {feedback}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-[#FFB5AB] bg-[#FFF0ED] px-4 py-2.5 text-xs font-medium text-[#7A1E17]">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)] space-y-3">
          <h3 className="text-sm font-bold text-[#2D1E18]">Create DLP Policy</h3>
          <form onSubmit={handleCreate} className="space-y-2.5 text-xs">
            <input
              type="text"
              required
              minLength={3}
              placeholder="Policy Name (e.g. Block Confidential USB Copy)"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            />
            <input
              type="text"
              placeholder="Description (optional)"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            />
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <select
                value={classification}
                onChange={(e) => setClassification(e.target.value)}
                className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
              >
                <option value="confidential">Confidential</option>
                <option value="confidential_pii">Confidential PII</option>
                <option value="restricted">Restricted</option>
                <option value="pci_financial">PCI / Financial</option>
                <option value="source_code">Source Code</option>
              </select>
              <select
                value={destinationType}
                onChange={(e) => setDestinationType(e.target.value)}
                className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
              >
                <option value="usb">USB / Removable</option>
                <option value="web_upload">Web Upload</option>
                <option value="cloud_storage">Cloud Storage</option>
                <option value="email">Email</option>
                <option value="clipboard">Clipboard</option>
                <option value="print">Print</option>
                <option value="external">External Network</option>
              </select>
              <select
                value={action}
                onChange={(e) => setAction(e.target.value)}
                className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
              >
                <option value="block">Block</option>
                <option value="alert">Alert</option>
                <option value="quarantine">Quarantine</option>
                <option value="allow">Allow (Log)</option>
              </select>
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value)}
                className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>
            <input
              type="text"
              placeholder="Keywords (comma-separated, e.g. confidential, secret_key)"
              value={keywordsText}
              onChange={(e) => setKeywordsText(e.target.value)}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            />
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                type="text"
                placeholder="Pattern tags (e.g. ssn, credit_card, key)"
                value={patternsText}
                onChange={(e) => setPatternsText(e.target.value)}
                className="w-full rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
              />
              <input
                type="text"
                placeholder="Extensions (e.g. .pem, .key, .env)"
                value={extensionsText}
                onChange={(e) => setExtensionsText(e.target.value)}
                className="w-full rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
              />
            </div>
            <button
              type="submit"
              disabled={creating || !status?.connected}
              className="rounded-xl bg-gradient-to-r from-[#FFD3AC] to-[#E39A7B] px-4 py-2 font-semibold text-[#2D1E18] shadow-sm hover:opacity-95 disabled:opacity-50 transition cursor-pointer"
            >
              {creating ? 'Creating...' : 'Create DLP Policy'}
            </button>
          </form>
        </div>

        <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)] space-y-3">
          <h3 className="text-sm font-bold text-[#2D1E18]">Policy Dry-Run Simulator</h3>
          <form onSubmit={handleSimulate} className="space-y-2.5 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                placeholder="Filename (e.g. secrets.pem)"
                value={simFilename}
                onChange={(e) => setSimFilename(e.target.value)}
                className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
              />
              <select
                value={simDestination}
                onChange={(e) => setSimDestination(e.target.value)}
                className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
              >
                <option value="removable_usb">Removable USB</option>
                <option value="web_upload">Web Upload</option>
                <option value="cloud_storage">Cloud Storage</option>
                <option value="email">Email</option>
              </select>
            </div>
            <textarea
              rows={3}
              placeholder="Paste sample text payload to inspect (e.g. SSN 123-45-6789 or AKIA...)"
              value={simContent}
              onChange={(e) => setSimContent(e.target.value)}
              className="w-full rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            />
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <input
                type="text"
                placeholder="Keywords"
                value={simKeywords}
                onChange={(e) => setSimKeywords(e.target.value)}
                className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-1.5 text-[#2D1E18] outline-none"
              />
              <input
                type="text"
                placeholder="Patterns"
                value={simPatterns}
                onChange={(e) => setSimPatterns(e.target.value)}
                className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-1.5 text-[#2D1E18] outline-none"
              />
              <input
                type="text"
                placeholder="Extensions"
                value={simExtensions}
                onChange={(e) => setSimExtensions(e.target.value)}
                className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-1.5 text-[#2D1E18] outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={simulating || !status?.connected}
              className="rounded-xl border border-[#E39A7B] bg-[#FAF0E6] px-4 py-2 font-semibold text-[#2D1E18] hover:bg-[#FFD3AC]/50 disabled:opacity-50 transition cursor-pointer"
            >
              {simulating ? 'Simulating...' : 'Run Inspection Simulation'}
            </button>
          </form>

          {simResult && (
            <div
              className={`rounded-xl border p-3 text-xs space-y-1 ${
                simResult.matched
                  ? 'border-[#FFB5AB] bg-[#FFF0ED] text-[#7A1E17]'
                  : 'border-[#DBB06B] bg-[#FDF6E7] text-[#6D4C12]'
              }`}
            >
              <p className="font-bold">{simResult.simulated_decision}</p>
              <p>
                Matched Keywords: {(simResult.matched_keywords || []).join(', ') || 'None'} ·
                Patterns: {(simResult.matched_patterns || []).join(', ') || 'None'} ·
                Extension Match: {simResult.matched_extension ? 'Yes' : 'No'}
              </p>
            </div>
          )}
        </div>
      </div>

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-bold text-[#2D1E18]">Configured DLP Policies</h3>
          <span className="text-[11px] font-medium text-[#8B6A5C]">{policies.length} policy(s)</span>
        </div>

        {loading ? (
          <p className="text-xs text-[#6E5045]">Loading DLP policies...</p>
        ) : policies.length === 0 ? (
          <div className="rounded-xl border border-dashed border-[#E6CBB3] bg-[#FAF0E6]/60 p-6 text-center text-xs text-[#6E5045]">
            No DLP policies configured yet. Create a policy above to start enforcing data protection rules.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#F3DFCE] text-[11px] uppercase text-[#8B6A5C]">
                  <th className="py-2 pr-3">Policy Name</th>
                  <th className="py-2 pr-3">Classification</th>
                  <th className="py-2 pr-3">Channel</th>
                  <th className="py-2 pr-3">Action</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 text-right">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F7E8D9]">
                {policies.map((p) => (
                  <tr key={p.id} className="hover:bg-[#FAF0E6]/50">
                    <td className="py-2.5 pr-3">
                      <p className="font-semibold text-[#2D1E18]">{p.name}</p>
                      {p.description && <p className="text-[11px] text-[#8B6A5C]">{p.description}</p>}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[#6E5045]">{p.data_classification}</td>
                    <td className="py-2.5 pr-3 font-mono text-[#6E5045]">{p.destination_type}</td>
                    <td className="py-2.5 pr-3 uppercase font-semibold text-[#2D1E18]">{p.action}</td>
                    <td className="py-2.5 pr-3"><SeverityPill severity={p.severity} /></td>
                    <td className="py-2.5 text-right">
                      <button
                        type="button"
                        onClick={() => handleToggle(p)}
                        className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition cursor-pointer ${
                          p.is_enabled
                            ? 'border-[#DBB06B] bg-[#FDF6E7] text-[#6D4C12]'
                            : 'border-[#E6CBB3] bg-[#FAF0E6] text-[#8B6A5C]'
                        }`}
                      >
                        {p.is_enabled ? 'Enabled' : 'Disabled'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

export function DlpEventsAndAlertsPage({ onNavigate }) {
  const [status, setStatus] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [error, setError] = useState('');
  const [feedback, setFeedback] = useState('');

  // Submit event form
  const [username, setUsername] = useState('');
  const [eventType, setEventType] = useState('file_transfer');
  const [source, setSource] = useState('');
  const [destination, setDestination] = useState('usb');
  const [classification, setClassification] = useState('confidential');
  const [submitting, setSubmitting] = useState(false);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const st = await apiRequest('/api/dlp/status');
      setStatus(st);
      if (st.connected) {
        const [alRes, evRes] = await Promise.all([
          apiRequest('/api/dlp/alerts?limit=50'),
          apiRequest('/api/dlp/events?limit=50'),
        ]);
        setAlerts(Array.isArray(alRes) ? alRes : []);
        setEvents(Array.isArray(evRes?.items) ? evRes.items : []);
      } else {
        setAlerts([]);
        setEvents([]);
      }
    } catch (err) {
      setError(err.message || 'Failed to load DLP alerts and events.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleSync = async () => {
    setSyncing(true);
    setError('');
    setFeedback('');
    try {
      const res = await apiRequest('/api/dlp/sync', { method: 'POST' });
      setFeedback(
        `Synced ${res.forwarded_events} event(s), ${res.forwarded_alerts} alert(s), and ${res.forwarded_incidents} incident(s) to SentinelWAF.`
      );
      await loadData();
    } catch (err) {
      setError(err.message || 'Failed to sync DLP telemetry.');
    } finally {
      setSyncing(false);
    }
  };

  const handleAlertStatus = async (alertId, nextStatus) => {
    setError('');
    try {
      await apiRequest(`/api/dlp/alerts/${alertId}`, {
        method: 'PATCH',
        body: { status: nextStatus },
      });
      await loadData();
    } catch (err) {
      setError(err.message || 'Failed to update alert status.');
    }
  };

  const handleSubmitEvent = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setError('');
    setFeedback('');
    try {
      const res = await apiRequest('/api/dlp/events', {
        method: 'POST',
        body: {
          username: username.trim() || null,
          event_type: eventType,
          source: source.trim() || null,
          destination,
          data_classification: classification,
        },
      });
      setSource('');
      setFeedback(
        `DLP event #${res?.event?.id} evaluated (${res?.event?.policy_decision}) and forwarded to SentinelWAF (${res?.sync?.forwarded_events ?? 0} event, ${res?.sync?.forwarded_alerts ?? 0} alert).`
      );
      await loadData();
    } catch (err) {
      setError(err.message || 'Failed to submit DLP event.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-extrabold text-[#2D1E18]">DLP Alerts &amp; Activity Events</h2>
          <p className="text-xs text-[#6E5045]">
            Review DLP policy alerts, endpoint activity telemetry, and forward them directly into SentinelWAF Unified Events &amp; Incidents.
          </p>
        </div>
        <div className="flex flex-wrap gap-2 text-xs">
          <button
            type="button"
            onClick={() => onNavigate('unified-events')}
            className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#FAF0E6] transition cursor-pointer"
          >
            Open Unified Events
          </button>
          <button
            type="button"
            onClick={() => onNavigate('incidents')}
            className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-1.5 font-semibold text-[#2D1E18] hover:bg-[#FAF0E6] transition cursor-pointer"
          >
            Open Incident Management
          </button>
        </div>
      </div>

      <SidecarStatusBanner
        status={status}
        syncing={syncing}
        onSync={handleSync}
        onRefresh={loadData}
      />

      {feedback && (
        <div className="rounded-xl border border-[#DBB06B] bg-[#FDF6E7] px-4 py-2.5 text-xs font-medium text-[#6D4C12]">
          {feedback}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-[#FFB5AB] bg-[#FFF0ED] px-4 py-2.5 text-xs font-medium text-[#7A1E17]">
          {error}
        </div>
      )}

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)] space-y-3">
        <h3 className="text-sm font-bold text-[#2D1E18]">Record &amp; Evaluate DLP Event</h3>
        <form onSubmit={handleSubmitEvent} className="grid grid-cols-1 gap-2.5 text-xs sm:grid-cols-6">
          <input
            type="text"
            placeholder="Username (e.g. alice)"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
          />
          <select
            value={eventType}
            onChange={(e) => setEventType(e.target.value)}
            className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-2 text-[#2D1E18] outline-none"
          >
            <option value="file_transfer">File Transfer</option>
            <option value="usb_write">USB Write</option>
            <option value="web_upload">Web Upload</option>
            <option value="clipboard_copy">Clipboard Copy</option>
            <option value="email_attachment">Email Attachment</option>
          </select>
          <input
            type="text"
            placeholder="Source path / file"
            value={source}
            onChange={(e) => setSource(e.target.value)}
            className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-3 py-2 text-[#2D1E18] outline-none focus:border-[#E39A7B]"
          />
          <select
            value={destination}
            onChange={(e) => setDestination(e.target.value)}
            className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-2 text-[#2D1E18] outline-none"
          >
            <option value="usb">USB</option>
            <option value="web_upload">Web Upload</option>
            <option value="cloud_storage">Cloud Storage</option>
            <option value="email">Email</option>
            <option value="clipboard">Clipboard</option>
          </select>
          <select
            value={classification}
            onChange={(e) => setClassification(e.target.value)}
            className="rounded-xl border border-[#E6CBB3] bg-[#FFFDF9] px-2.5 py-2 text-[#2D1E18] outline-none"
          >
            <option value="confidential">Confidential</option>
            <option value="confidential_pii">Confidential PII</option>
            <option value="restricted">Restricted</option>
            <option value="pci_financial">PCI / Financial</option>
            <option value="source_code">Source Code</option>
            <option value="public">Public</option>
          </select>
          <button
            type="submit"
            disabled={submitting || !status?.connected}
            className="rounded-xl bg-gradient-to-r from-[#FFD3AC] to-[#E39A7B] px-3 py-2 font-semibold text-[#2D1E18] shadow-sm hover:opacity-95 disabled:opacity-50 transition cursor-pointer"
          >
            {submitting ? 'Evaluating...' : 'Evaluate & Sync'}
          </button>
        </form>
      </div>

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-bold text-[#2D1E18]">DLP Security Alerts</h3>
          <span className="text-[11px] font-medium text-[#8B6A5C]">{alerts.length} alert(s)</span>
        </div>

        {loading ? (
          <p className="text-xs text-[#6E5045]">Loading DLP alerts...</p>
        ) : alerts.length === 0 ? (
          <div className="rounded-xl border border-dashed border-[#E6CBB3] bg-[#FAF0E6]/60 p-6 text-center text-xs text-[#6E5045]">
            No DLP alerts recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#F3DFCE] text-[11px] uppercase text-[#8B6A5C]">
                  <th className="py-2 pr-3">Alert</th>
                  <th className="py-2 pr-3">Host / User</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Created</th>
                  <th className="py-2 text-right">Triage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F7E8D9]">
                {alerts.map((al) => (
                  <tr key={al.id} className="hover:bg-[#FAF0E6]/50">
                    <td className="py-2.5 pr-3">
                      <p className="font-semibold text-[#2D1E18]">{al.title}</p>
                      <p className="text-[11px] text-[#8B6A5C]">{al.matched_policy_name || al.description || '-'}</p>
                    </td>
                    <td className="py-2.5 pr-3 text-[#6E5045]">
                      {al.hostname || '-'} / {al.username || '-'}
                    </td>
                    <td className="py-2.5 pr-3"><SeverityPill severity={al.severity} /></td>
                    <td className="py-2.5 pr-3 uppercase font-semibold text-[#2D1E18]">{al.status}</td>
                    <td className="py-2.5 pr-3 text-[#6E5045]">{formatIST(al.created_at)}</td>
                    <td className="py-2.5 text-right space-x-1">
                      <button
                        type="button"
                        onClick={() => handleAlertStatus(al.id, 'investigating')}
                        className="rounded-lg border border-[#E6CBB3] bg-[#FAF0E6] px-2 py-1 text-[10px] font-semibold text-[#2D1E18] hover:bg-[#FFD3AC]/40 cursor-pointer"
                      >
                        Investigate
                      </button>
                      <button
                        type="button"
                        onClick={() => handleAlertStatus(al.id, 'resolved')}
                        className="rounded-lg border border-[#DBB06B] bg-[#FDF6E7] px-2 py-1 text-[10px] font-semibold text-[#6D4C12] hover:opacity-90 cursor-pointer"
                      >
                        Resolve
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="rounded-2xl border border-[#EED5BE] bg-[#FFFDF9] p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-bold text-[#2D1E18]">DLP Activity Events</h3>
          <span className="text-[11px] font-medium text-[#8B6A5C]">{events.length} event(s)</span>
        </div>

        {loading ? (
          <p className="text-xs text-[#6E5045]">Loading DLP activity events...</p>
        ) : events.length === 0 ? (
          <div className="rounded-xl border border-dashed border-[#E6CBB3] bg-[#FAF0E6]/60 p-6 text-center text-xs text-[#6E5045]">
            No DLP activity events recorded yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#F3DFCE] text-[11px] uppercase text-[#8B6A5C]">
                  <th className="py-2 pr-3">Event Type</th>
                  <th className="py-2 pr-3">Host / User</th>
                  <th className="py-2 pr-3">Source → Destination</th>
                  <th className="py-2 pr-3">Classification</th>
                  <th className="py-2 pr-3">Decision</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2">Time</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F7E8D9]">
                {events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-[#FAF0E6]/50">
                    <td className="py-2.5 pr-3 font-semibold text-[#2D1E18]">{ev.event_type}</td>
                    <td className="py-2.5 pr-3 text-[#6E5045]">
                      {ev.hostname || '-'} / {ev.username || '-'}
                    </td>
                    <td className="py-2.5 pr-3 text-[#6E5045]">
                      {ev.source || '-'} → {ev.destination || '-'}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[#6E5045]">{ev.data_classification || '-'}</td>
                    <td className="py-2.5 pr-3 uppercase font-semibold text-[#2D1E18]">{ev.policy_decision}</td>
                    <td className="py-2.5 pr-3 font-semibold text-[#2D1E18]">{ev.risk_score ?? 0}</td>
                    <td className="py-2.5 text-[#6E5045]">{formatIST(ev.occurred_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
