import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiRequest } from '../../api/client';

function StatusBadge({ status }) {
  const s = String(status || 'Unknown');
  const lower = s.toLowerCase();
  let cls = 'bg-[#FAF0E6] text-[#6E5045] border-[#E6CBB3]';
  if (lower === 'online' || lower === 'on' || lower === 'protected' || lower === 'allowlisted' || lower.includes('standard')) {
    cls = 'bg-[#FFF6E5] text-[#5C3D0E] border-[#DBB06B]';
  } else if (lower === 'offline') {
    cls = 'bg-[#FAF0E6] text-[#8B6A5C] border-[#EED5BE]';
  } else if (lower.includes('attention') || lower.includes('block') || lower === 'critical' || lower === 'off') {
    cls = 'bg-[#FFB5AB]/40 text-[#7A1E17] border-[#E06D60]';
  } else if (lower.includes('unknown') || lower === 'medium' || lower === 'high' || lower.includes('suspicious')) {
    cls = 'bg-[#FFD3AC]/50 text-[#6E4523] border-[#E39A7B]';
  }
  return <span className={`inline-flex items-center px-2.5 py-0.5 text-[11px] font-semibold rounded-full border ${cls}`}>{s}</span>;
}

function DeviceTypePill({ type }) {
  const t = String(type || 'Unknown');
  const colorMap = {
    Router: 'text-[#7A3519] border-[#E39A7B] bg-[#FFD3AC]/40',
    PC: 'text-[#5C3D0E] border-[#DBB06B] bg-[#FFF6E5]',
    Laptop: 'text-[#6E4523] border-[#FFD3AC] bg-[#FFF5EC]',
    Mobile: 'text-[#7A1E17] border-[#FFB5AB] bg-[#FFF0ED]',
    IoT: 'text-[#6D4C12] border-[#DBB06B] bg-[#FDF6E7]',
    Unknown: 'text-[#6E5045] border-[#E6CBB3] bg-[#FAF0E6]',
  };
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 text-[11px] font-medium rounded-full border ${colorMap[t] || colorMap.Unknown}`}>
      {t}
    </span>
  );
}

function ActivityBarChart({ series }) {
  if (!series || series.length === 0) {
    return (
      <div className="h-44 flex items-center justify-center border border-dashed border-[#E6CBB3] rounded-2xl bg-[#FAF0E6]/60 text-xs text-[#8B6A5C]">
        No recorded firewall or security events available yet. Real events appear here once captured.
      </div>
    );
  }
  const maxVal = Math.max(1, ...series.map((s) => Number(s.total_events || 0)));
  return (
    <div className="bg-[#FAF0E6]/60 border border-[#EED5BE] rounded-2xl p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <span className="text-xs font-bold text-[#2D1E18] uppercase tracking-wider">Firewall &amp; Security Event Timeline (Real DB Counts)</span>
        <div className="flex items-center gap-4 text-[11px] text-[#6E5045]">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-sm bg-[#E39A7B] inline-block" /> Total Events
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-sm bg-[#FFB5AB] inline-block" /> Blocked
          </span>
        </div>
      </div>
      <div className="grid gap-2 items-end h-36 pt-2" style={{ gridTemplateColumns: `repeat(${series.length}, minmax(0, 1fr))` }}>
        {series.map((item) => {
          const totalH = Math.max(6, Math.round((Number(item.total_events || 0) / maxVal) * 100));
          const blockedH = item.blocked_events > 0 ? Math.max(4, Math.round((Number(item.blocked_events || 0) / maxVal) * 100)) : 0;
          return (
            <div key={item.bucket} className="flex flex-col items-center justify-end h-full group" title={`${item.bucket}: ${item.total_events} events, ${item.blocked_events} blocked`}>
              <div className="w-full flex items-end justify-center gap-0.5 h-28">
                <div className="w-3 bg-[#E39A7B] rounded-t transition-all" style={{ height: `${totalH}%` }} />
                {blockedH > 0 && <div className="w-2 bg-[#FFB5AB] rounded-t transition-all" style={{ height: `${blockedH}%` }} />}
              </div>
              <span className="text-[10px] text-[#8B6A5C] mt-1 truncate max-w-full">{String(item.bucket).slice(11, 16) || item.bucket}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function LanTopologySvg({ devices, localIp, onInspect }) {
  const centerX = 320;
  const centerY = 145;
  const peers = (devices || []).filter((d) => d.ip_address !== localIp).slice(0, 14);
  return (
    <svg viewBox="0 0 640 290" className="w-full h-72 bg-[#FAF0E6]/70 rounded-2xl border border-[#EED5BE]">
      <defs>
        <radialGradient id="warmLanGlow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#FFD3AC" stopOpacity="0.65" />
          <stop offset="100%" stopColor="#FAF0E6" stopOpacity="0" />
        </radialGradient>
      </defs>
      <circle cx={centerX} cy={centerY} r="130" fill="url(#warmLanGlow)" />
      {peers.map((dev, idx) => {
        const angle = (idx / Math.max(1, peers.length)) * Math.PI * 2 - Math.PI / 2;
        const radius = idx % 2 === 0 ? 112 : 86;
        const x = centerX + Math.cos(angle) * (radius * 1.45);
        const y = centerY + Math.sin(angle) * radius;
        const stroke = dev.blocklisted
          ? '#E06D60'
          : dev.duplicate_ip_detected
          ? '#E39A7B'
          : dev.status === 'Online'
          ? '#DBB06B'
          : '#B89B8C';
        return (
          <g key={dev.ip_address} className="cursor-pointer" onClick={() => onInspect(dev)}>
            <line x1={centerX} y1={centerY} x2={x} y2={y} stroke={stroke} strokeOpacity="0.7" strokeDasharray={dev.status === 'Offline' ? '4 4' : undefined} strokeWidth="1.8" />
            <circle cx={x} cy={y} r="16" fill="#FFFDF9" stroke={stroke} strokeWidth="2.2" />
            <text x={x} y={y + 3} textAnchor="middle" fill="#2D1E18" fontSize="8" fontWeight="700">
              {dev.is_gateway ? 'GW' : dev.device_type?.slice(0, 4).toUpperCase() || 'NODE'}
            </text>
            <text x={x} y={y + 27} textAnchor="middle" fill="#6E5045" fontSize="8.5" fontWeight="600">
              {dev.ip_address}
            </text>
          </g>
        );
      })}
      <circle cx={centerX} cy={centerY} r="24" fill="#FFD3AC" stroke="#E39A7B" strokeWidth="2.5" />
      <text x={centerX} y={centerY + 3} textAnchor="middle" fill="#2D1E18" fontSize="9" fontWeight="800">
        THIS HOST
      </text>
      <text x={centerX} y={centerY + 36} textAnchor="middle" fill="#7A3519" fontSize="9" fontWeight="700">
        {localIp || 'Local Sensor'}
      </text>
    </svg>
  );
}

export function NetworkDiscoveryPage({ onSelectHost }) {
  const [dashboard, setDashboard] = useState(null);
  const [legacyHosts, setLegacyHosts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState('');
  const [actionBanner, setActionBanner] = useState(null);

  const [authorized, setAuthorized] = useState(false);
  const [selectedIface, setSelectedIface] = useState('');
  const [refreshSeconds, setRefreshSeconds] = useState(0);

  const [activeTab, setActiveTab] = useState('devices'); // devices | observed | firewall | topology
  const [fwSubTab, setFwSubTab] = useState('incoming'); // incoming | outgoing | listening | logs | alerts
  const [search, setSearch] = useState('');
  const [observedSearch, setObservedSearch] = useState('');
  const [deviceFilter, setDeviceFilter] = useState('all');

  const [selectedDevice, setSelectedDevice] = useState(null);
  const [portCheckingIp, setPortCheckingIp] = useState('');
  const [blockModalDevice, setBlockModalDevice] = useState(null);
  const [blockReason, setBlockReason] = useState('Administrator-authorized LAN device isolation');

  const loadDashboard = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    setError('');
    try {
      const [lanData, hostsData] = await Promise.all([
        apiRequest('/api/discovery/lan-dashboard'),
        apiRequest('/api/discovery/hosts').catch(() => ({ hosts: [] })),
      ]);
      setDashboard(lanData);
      setLegacyHosts(hostsData.hosts || []);
      if (!selectedIface && lanData.interfaces?.length > 0) {
        setSelectedIface(lanData.interfaces[0].name);
      }
    } catch (err) {
      setError(err.message || 'Unable to load network discovery dashboard.');
    } finally {
      if (!quiet) setLoading(false);
    }
  }, [selectedIface]);

  useEffect(() => {
    loadDashboard(false);
  }, [loadDashboard]);

  useEffect(() => {
    if (!refreshSeconds || refreshSeconds <= 0) return undefined;
    const timer = setInterval(async () => {
      if (authorized) {
        try {
          await apiRequest('/api/discovery/scan-lan', {
            method: 'POST',
            body: { authorized: true, interface_name: selectedIface || undefined },
          });
        } catch {
          // Non-fatal during background refresh
        }
      }
      loadDashboard(true);
    }, refreshSeconds * 1000);
    return () => clearInterval(timer);
  }, [refreshSeconds, authorized, selectedIface, loadDashboard]);

  const handleScanNetwork = async () => {
    if (!authorized) {
      setError('Please check the authorization confirmation box before scanning your local network.');
      return;
    }
    setScanning(true);
    setError('');
    setActionBanner(null);
    try {
      const res = await apiRequest('/api/discovery/scan-lan', {
        method: 'POST',
        body: { authorized: true, interface_name: selectedIface || undefined },
      });
      await loadDashboard(true);
      setActionBanner({
        tone: res.errors?.length ? 'warning' : 'success',
        title: `LAN Scan Complete (${res.scan_method})`,
        detail: `Discovered ${res.devices?.length || 0} device(s) on ${res.selected_interface?.cidr || 'subnet'}. Newly joined: ${res.newly_connected?.length || 0}, Disconnected: ${res.disconnected?.length || 0}, Duplicate IP conflicts: ${res.duplicate_ips?.length || 0}.`,
        warnings: res.errors || [],
      });
    } catch (err) {
      setError(err.message || 'LAN scan failed.');
    } finally {
      setScanning(false);
    }
  };

  const handleInspectPorts = async (ip) => {
    if (!authorized) {
      setError('Check the network ownership authorization box before probing device ports.');
      return;
    }
    setPortCheckingIp(ip);
    setError('');
    try {
      const res = await apiRequest(`/api/discovery/devices/${encodeURIComponent(ip)}/scan-ports`, {
        method: 'POST',
        body: { authorized: true },
      });
      await loadDashboard(true);
      setActionBanner({
        tone: res.suspicious_ports?.length ? 'warning' : 'success',
        title: `Port Check Complete for ${ip}`,
        detail: res.open_ports?.length
          ? `Open TCP ports found: ${res.open_ports.join(', ')}. Suspicious: ${res.suspicious_ports?.length || 0}.`
          : 'No checked common TCP ports responded open on this host.',
      });
    } catch (err) {
      setError(err.message || `Port check failed for ${ip}.`);
    } finally {
      setPortCheckingIp('');
    }
  };

  const handleAllowlist = async (ip, currentlyAllowlisted) => {
    setError('');
    try {
      await apiRequest(`/api/discovery/devices/${encodeURIComponent(ip)}/allowlist`, {
        method: currentlyAllowlisted ? 'DELETE' : 'POST',
      });
      await loadDashboard(true);
      setActionBanner({
        tone: 'success',
        title: currentlyAllowlisted ? `Removed ${ip} from Allowlist` : `Allowlisted ${ip}`,
        detail: currentlyAllowlisted
          ? `${ip} is no longer marked as an allowlisted trusted device.`
          : `${ip} is marked trusted in firewall allowlist configuration.`,
      });
    } catch (err) {
      setError(err.message || 'Allowlist update failed (requires manage_firewall permission).');
    }
  };

  const handleConfirmBlock = async () => {
    if (!blockModalDevice) return;
    const ip = blockModalDevice.ip_address;
    setError('');
    try {
      const res = await apiRequest(`/api/discovery/devices/${encodeURIComponent(ip)}/block`, {
        method: 'POST',
        body: { confirm: true, reason: blockReason },
      });
      setBlockModalDevice(null);
      await loadDashboard(true);
      setActionBanner({
        tone: res.os_enforced ? 'success' : 'warning',
        title: `Device Block Applied for ${ip}`,
        detail: res.message,
        commands: res.manual_commands || [],
      });
    } catch (err) {
      setError(err.message || 'Device block failed (requires manage_firewall permission).');
    }
  };

  const handleUnblock = async (ip) => {
    setError('');
    try {
      const res = await apiRequest(`/api/discovery/devices/${encodeURIComponent(ip)}/block`, {
        method: 'DELETE',
      });
      await loadDashboard(true);
      setActionBanner({
        tone: 'success',
        title: `Removed Block for ${ip}`,
        detail: res.requires_admin
          ? `Removed ${ip} from SentinelWAF blocklist. If you manually added Windows Firewall rules as Administrator, delete them via netsh.`
          : `Removed ${ip} from blocklist and OS firewall rules.`,
      });
    } catch (err) {
      setError(err.message || 'Unblock failed.');
    }
  };

  const devices = dashboard?.devices || [];
  const filteredDevices = useMemo(() => {
    const q = search.trim().toLowerCase();
    return devices.filter((d) => {
      if (deviceFilter === 'online' && d.status !== 'Online') return false;
      if (deviceFilter === 'offline' && d.status !== 'Offline') return false;
      if (deviceFilter === 'unknown' && !d.is_unknown) return false;
      if (deviceFilter === 'new' && !d.is_newly_joined) return false;
      if (deviceFilter === 'allowlisted' && !d.allowlisted) return false;
      if (deviceFilter === 'blocklisted' && !d.blocklisted) return false;
      if (!q) return true;
      return (
        String(d.ip_address || '').toLowerCase().includes(q) ||
        String(d.hostname || '').toLowerCase().includes(q) ||
        String(d.mac_address || '').toLowerCase().includes(q) ||
        String(d.manufacturer || '').toLowerCase().includes(q)
      );
    });
  }, [devices, search, deviceFilter]);

  const kpis = dashboard?.kpis || {};
  const fwMon = dashboard?.firewall_monitoring || {};
  const fwStatus = fwMon.status || {};
  const primaryIface = dashboard?.interfaces?.find((i) => i.name === selectedIface) || dashboard?.interfaces?.[0];

  if (loading && !dashboard) {
    return (
      <div className="p-6 text-[#6E5045] text-sm min-h-[60vh] flex items-center justify-center">
        Detecting operating system interfaces, ARP inventory, and Windows Defender Firewall status...
      </div>
    );
  }

  return (
    <div className="space-y-5 text-[#2D1E18]">
      {/* Command Header */}
      <div className="bg-gradient-to-r from-[#FFF7EE] via-[#FFFDF9] to-[#FFF0ED] border border-[#EED5BE] rounded-2xl p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.1)]">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <div className="flex items-center gap-2.5 flex-wrap">
              <span className="h-2.5 w-2.5 rounded-full bg-[#DBB06B] animate-pulse" />
              <h1 className="text-lg font-bold tracking-tight text-[#2D1E18]">
                LAN Device Discovery &amp; Host Firewall Monitor
              </h1>
              <span className="px-2.5 py-0.5 text-[11px] font-semibold rounded-full border border-[#FFD3AC] bg-[#FFD3AC]/50 text-[#6E4523]">
                {dashboard?.os_info?.os_name || 'Host OS'} &bull; {dashboard?.os_info?.local_hostname || 'localhost'}
              </span>
            </div>
            <p className="text-xs text-[#6E5045] mt-1">
              Real-time local Wi-Fi/LAN ARP discovery clearly separated from confirmed Windows socket connections and Defender Firewall logs.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <select
              value={selectedIface}
              onChange={(e) => setSelectedIface(e.target.value)}
              className="bg-[#FFFDF9] border border-[#E6CBB3] text-xs font-medium text-[#2D1E18] rounded-xl px-3 py-2 outline-none focus:border-[#E39A7B]"
            >
              {(dashboard?.interfaces || []).length === 0 ? (
                <option value="">No active IPv4 subnet detected</option>
              ) : (
                dashboard.interfaces.map((iface) => (
                  <option key={iface.name} value={iface.name}>
                    {iface.name} ({iface.cidr}) {iface.is_primary ? '[Primary]' : ''}
                  </option>
                ))
              )}
            </select>

            <select
              value={refreshSeconds}
              onChange={(e) => setRefreshSeconds(Number(e.target.value))}
              className="bg-[#FFFDF9] border border-[#E6CBB3] text-xs font-medium text-[#2D1E18] rounded-xl px-3 py-2 outline-none focus:border-[#E39A7B]"
            >
              <option value={0}>Auto-Refresh: Off</option>
              <option value={10}>Auto-Refresh: 10s</option>
              <option value={15}>Auto-Refresh: 15s</option>
              <option value={30}>Auto-Refresh: 30s</option>
            </select>

            <button
              type="button"
              onClick={handleScanNetwork}
              disabled={scanning || !authorized}
              className="px-4 py-2 rounded-xl text-xs font-bold bg-[#E39A7B] hover:bg-[#d78665] disabled:bg-[#FAF0E6] disabled:text-[#967568] text-[#2D1E18] transition cursor-pointer shadow-sm"
            >
              {scanning ? 'Scanning LAN...' : 'Scan Local Network'}
            </button>

            <button
              type="button"
              onClick={() => loadDashboard(false)}
              className="px-3.5 py-2 rounded-xl text-xs font-semibold border border-[#E6CBB3] bg-[#FAF0E6] hover:bg-[#FFD3AC]/50 text-[#2D1E18] transition cursor-pointer"
            >
              Refresh
            </button>
          </div>
        </div>

        {/* Ownership Authorization Gate */}
        <div className="mt-4 pt-3 border-t border-[#F0D6BE] flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <label className="inline-flex items-center gap-2 text-xs text-[#5C4339] cursor-pointer select-none">
            <input
              type="checkbox"
              checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)}
              className="rounded border-[#E39A7B] text-[#E39A7B] focus:ring-0"
            />
            <span>
              I confirm I own or have explicit authorization to scan and monitor this local subnet (
              <span className="text-[#7A3519] font-mono font-semibold">{primaryIface?.cidr || 'auto-detected LAN'}</span>).
            </span>
          </label>
          <span className="text-[11px] text-[#7C5C4E]">
            Active Firewall: <strong className={fwStatus.active ? 'text-[#5C3D0E]' : 'text-[#7A1E17]'}>
              {fwStatus.firewall_available ? (fwStatus.active ? `${fwStatus.firewall_name} (ON)` : `${fwStatus.firewall_name} (OFF)`) : 'Inspection Restricted'}
            </strong>
            {fwStatus.is_admin ? ' · Elevated Admin' : ' · Standard User'}
          </span>
        </div>
      </div>

      {error && (
        <div className="bg-[#FFB5AB]/30 border border-[#E06D60] text-[#7A1E17] text-xs font-medium rounded-xl px-4 py-3">
          {error}
        </div>
      )}

      {actionBanner && (
        <div className={`border rounded-2xl px-4 py-3 text-xs ${actionBanner.tone === 'warning' ? 'bg-[#FFD3AC]/35 border-[#E39A7B] text-[#6E4523]' : 'bg-[#FFF6E5] border-[#DBB06B] text-[#5C3D0E]'}`}>
          <div className="font-bold">{actionBanner.title}</div>
          <div className="mt-1">{actionBanner.detail}</div>
          {actionBanner.commands?.length > 0 && (
            <div className="mt-2 bg-[#FFFDF9] p-2.5 rounded-xl border border-[#E6CBB3] font-mono text-[11px] text-[#2D1E18] space-y-1">
              <div className="text-[#7C5C4E]">Run in an Administrator PowerShell/Command Prompt for kernel-level OS enforcement:</div>
              {actionBanner.commands.map((cmd) => (
                <div key={cmd}>{cmd}</div>
              ))}
            </div>
          )}
          {actionBanner.warnings?.length > 0 && (
            <div className="mt-1 text-[11px] text-[#7A3519]">
              Sensor notes: {actionBanner.warnings.join(' | ')}
            </div>
          )}
        </div>
      )}

      {/* 6 KPI Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
        <div className="bg-[#FFFDF9] border border-[#FFD3AC] rounded-2xl p-4 shadow-sm">
          <div className="text-[11px] font-semibold text-[#7C5C4E] uppercase tracking-wider">Total Devices</div>
          <div className="text-2xl font-bold text-[#2D1E18] mt-1">{kpis.total_devices ?? 0}</div>
          <div className="text-[11px] text-[#9E4F30] mt-1">Discovered on LAN</div>
        </div>
        <div className="bg-[#FFFDF9] border border-[#DBB06B] rounded-2xl p-4 shadow-sm">
          <div className="text-[11px] font-semibold text-[#7C5C4E] uppercase tracking-wider">Online Devices</div>
          <div className="text-2xl font-bold text-[#5C3D0E] mt-1">{kpis.online_devices ?? 0}</div>
          <div className="text-[11px] text-[#8B6A5C] mt-1">Offline: {kpis.offline_devices ?? 0}</div>
        </div>
        <div className="bg-[#FFFDF9] border border-[#E39A7B] rounded-2xl p-4 shadow-sm">
          <div className="text-[11px] font-semibold text-[#7C5C4E] uppercase tracking-wider">Unknown Devices</div>
          <div className="text-2xl font-bold text-[#7A3519] mt-1">{kpis.unknown_devices ?? 0}</div>
          <div className="text-[11px] text-[#8B6A5C] mt-1">Newly joined: {kpis.newly_joined_count ?? 0}</div>
        </div>
        <div className="bg-[#FFFDF9] border border-[#FFD3AC] rounded-2xl p-4 shadow-sm">
          <div className="text-[11px] font-semibold text-[#7C5C4E] uppercase tracking-wider">Active Connections</div>
          <div className="text-2xl font-bold text-[#2D1E18] mt-1">{kpis.active_connections ?? 0}</div>
          <div className="text-[11px] text-[#8B6A5C] mt-1">Confirmed OS sockets</div>
        </div>
        <div className="bg-[#FFFDF9] border border-[#FFB5AB] rounded-2xl p-4 shadow-sm">
          <div className="text-[11px] font-semibold text-[#7C5C4E] uppercase tracking-wider">Blocked Connections</div>
          <div className="text-2xl font-bold text-[#7A1E17] mt-1">{kpis.blocked_connections ?? 0}</div>
          <div className="text-[11px] text-[#8B6A5C] mt-1">Firewall + WAF drops</div>
        </div>
        <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-4 shadow-sm">
          <div className="text-[11px] font-semibold text-[#7C5C4E] uppercase tracking-wider">Security Status</div>
          <div className="mt-2"><StatusBadge status={kpis.security_status || 'Protected'} /></div>
          <div className="text-[11px] text-[#8B6A5C] mt-2">Dup IPs: {kpis.duplicate_ip_count ?? 0}</div>
        </div>
      </div>

      {/* Live Alerts Strip */}
      {(dashboard?.duplicate_ip_alerts?.length > 0 || dashboard?.newly_joined_devices?.length > 0 || dashboard?.offline_devices?.length > 0) && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {dashboard.duplicate_ip_alerts?.length > 0 && (
            <div className="bg-[#FFF0ED] border border-[#FFB5AB] rounded-2xl p-3.5 text-xs">
              <div className="font-bold text-[#7A1E17]">Duplicate IP / ARP Conflict Alert</div>
              {dashboard.duplicate_ip_alerts.map((dup) => (
                <div key={dup.ip_address} className="text-[#5B1711] mt-1 font-mono text-[11px]">
                  {dup.ip_address} &rarr; {(dup.macs || []).join(', ')}
                </div>
              ))}
            </div>
          )}
          {dashboard.newly_joined_devices?.length > 0 && (
            <div className="bg-[#FFF5EC] border border-[#FFD3AC] rounded-2xl p-3.5 text-xs">
              <div className="font-bold text-[#6E4523]">Newly Connected Devices ({dashboard.newly_joined_devices.length})</div>
              <div className="mt-1 space-y-0.5 text-[11px] text-[#5C4339]">
                {dashboard.newly_joined_devices.slice(0, 4).map((d) => (
                  <div key={d.ip_address}>{d.ip_address} ({d.hostname !== 'Unknown' ? d.hostname : d.manufacturer})</div>
                ))}
              </div>
            </div>
          )}
          {dashboard.offline_devices?.length > 0 && (
            <div className="bg-[#FAF0E6] border border-[#E6CBB3] rounded-2xl p-3.5 text-xs">
              <div className="font-bold text-[#5C4339]">Disconnected / Offline Devices ({dashboard.offline_devices.length})</div>
              <div className="mt-1 space-y-0.5 text-[11px] text-[#7C5C4E]">
                {dashboard.offline_devices.slice(0, 4).map((d) => (
                  <div key={d.ip_address}>{d.ip_address} ({d.hostname}) &bull; Last seen {d.last_seen}</div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Main Navigation Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-[#EED5BE] pb-2">
        {[
          { id: 'devices', label: `Discovered LAN Devices (${devices.length})` },
          { id: 'observed', label: `Observed Event IPs (${legacyHosts.length})` },
          { id: 'firewall', label: `Firewall Monitoring & Live Sockets (${kpis.active_connections ?? 0})` },
          { id: 'topology', label: 'Network Topology & Activity Graphs' },
        ].map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`px-4 py-2 rounded-xl text-xs font-semibold transition cursor-pointer ${
              activeTab === tab.id
                ? 'bg-[#E39A7B] text-[#2D1E18] shadow-sm'
                : 'bg-[#FFFDF9] text-[#6E5045] border border-[#EED5BE] hover:bg-[#FAF0E6]'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* TAB 1: DISCOVERED LAN DEVICES */}
      {activeTab === 'devices' && (
        <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-5 space-y-4 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
          <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by IP, hostname, MAC address, or vendor..."
              className="w-full md:w-80 bg-[#FAF0E6]/60 border border-[#E6CBB3] rounded-xl px-3 py-2 text-xs text-[#2D1E18] outline-none focus:border-[#E39A7B] focus:bg-[#FFFDF9]"
            />
            <div className="flex flex-wrap gap-1.5">
              {[
                { id: 'all', label: 'All' },
                { id: 'online', label: 'Online' },
                { id: 'offline', label: 'Offline' },
                { id: 'unknown', label: 'Unknown' },
                { id: 'new', label: 'Newly Joined' },
                { id: 'allowlisted', label: 'Allowlisted' },
                { id: 'blocklisted', label: 'Blocked' },
              ].map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setDeviceFilter(f.id)}
                  className={`px-3 py-1 rounded-full text-[11px] font-semibold cursor-pointer border transition ${
                    deviceFilter === f.id
                      ? 'bg-[#FFD3AC] border-[#E39A7B] text-[#2D1E18]'
                      : 'bg-[#FAF0E6] border-[#EED5BE] text-[#6E5045] hover:bg-[#FFD3AC]/40'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="border-b border-[#EED5BE] bg-[#FAF0E6] text-[11px] text-[#6E5045] uppercase tracking-wider">
                  <th className="py-2.5 px-3">Device / Hostname</th>
                  <th className="py-2.5 px-3">IP Address</th>
                  <th className="py-2.5 px-3">MAC &amp; Manufacturer</th>
                  <th className="py-2.5 px-3">Type</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Open Ports</th>
                  <th className="py-2.5 px-3">First / Last Seen</th>
                  <th className="py-2.5 px-3 text-right">Management Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F3DFCE]">
                {filteredDevices.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="py-8 text-center text-[#8B6A5C]">
                      No LAN devices match right now. Confirm network authorization above and click <strong className="text-[#7A3519]">Scan Local Network</strong>.
                    </td>
                  </tr>
                ) : (
                  filteredDevices.map((dev) => (
                    <tr key={dev.ip_address} className="hover:bg-[#FFF5EC]">
                      <td className="py-3 px-3">
                        <div className="font-bold text-[#2D1E18] flex items-center gap-1.5 flex-wrap">
                          <span>{dev.hostname || 'Unknown'}</span>
                          {dev.is_gateway && <span className="text-[10px] px-2 py-0.5 rounded-full bg-[#FFD3AC] text-[#2D1E18] font-semibold">Gateway</span>}
                          {dev.is_newly_joined && <span className="text-[10px] px-2 py-0.5 rounded-full bg-[#DBB06B]/40 text-[#5C3D0E] font-semibold">New</span>}
                          {dev.duplicate_ip_detected && <span className="text-[10px] px-2 py-0.5 rounded-full bg-[#FFB5AB] text-[#7A1E17] font-semibold">Dup IP</span>}
                        </div>
                        <div className="text-[11px] text-[#8B6A5C]">{dev.interface_name} &bull; {dev.subnet}</div>
                      </td>
                      <td className="py-3 px-3 font-mono font-semibold text-[#7A3519]">{dev.ip_address}</td>
                      <td className="py-3 px-3">
                        <div className="font-mono text-[11px] text-[#2D1E18]">{dev.mac_address}</div>
                        <div className="text-[11px] text-[#7C5C4E]">{dev.manufacturer}</div>
                      </td>
                      <td className="py-3 px-3"><DeviceTypePill type={dev.device_type} /></td>
                      <td className="py-3 px-3">
                        <div className="flex flex-col gap-1 items-start">
                          <StatusBadge status={dev.status} />
                          {dev.allowlisted && <StatusBadge status="Allowlisted" />}
                          {dev.blocklisted && <StatusBadge status="Blocked" />}
                        </div>
                      </td>
                      <td className="py-3 px-3">
                        {dev.open_ports?.length > 0 ? (
                          <div className="flex flex-wrap gap-1">
                            {dev.open_ports.map((p) => {
                              const risky = (dev.suspicious_ports || []).includes(p);
                              return (
                                <span key={p} className={`px-1.5 py-0.5 text-[10px] font-mono rounded-lg border ${risky ? 'bg-[#FFB5AB]/40 text-[#7A1E17] border-[#E06D60]' : 'bg-[#FAF0E6] text-[#5C4339] border-[#E6CBB3]'}`}>
                                  {p}
                                </span>
                              );
                            })}
                          </div>
                        ) : (
                          <span className="text-[11px] text-[#967568]">Not checked</span>
                        )}
                      </td>
                      <td className="py-3 px-3 text-[11px] text-[#7C5C4E]">
                        <div>First: {dev.first_seen}</div>
                        <div>Last: {dev.last_seen}</div>
                      </td>
                      <td className="py-3 px-3 text-right">
                        <div className="flex flex-wrap justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => setSelectedDevice(dev)}
                            className="px-2.5 py-1 rounded-xl text-[11px] font-medium bg-[#FAF0E6] hover:bg-[#FFD3AC]/50 border border-[#E6CBB3] text-[#2D1E18] cursor-pointer"
                          >
                            Details
                          </button>
                          <button
                            type="button"
                            disabled={portCheckingIp === dev.ip_address || !authorized}
                            onClick={() => handleInspectPorts(dev.ip_address)}
                            className="px-2.5 py-1 rounded-xl text-[11px] font-medium bg-[#FFD3AC]/40 hover:bg-[#FFD3AC] disabled:opacity-40 border border-[#E39A7B] text-[#6E4523] cursor-pointer"
                          >
                            {portCheckingIp === dev.ip_address ? 'Probing...' : 'Ports'}
                          </button>
                          <button
                            type="button"
                            onClick={() => handleAllowlist(dev.ip_address, dev.allowlisted)}
                            className={`px-2.5 py-1 rounded-xl text-[11px] font-medium border cursor-pointer ${
                              dev.allowlisted
                                ? 'bg-[#FAF0E6] border-[#E6CBB3] text-[#6E5045] hover:bg-[#FFD3AC]/30'
                                : 'bg-[#FFF6E5] border-[#DBB06B] text-[#5C3D0E] hover:bg-[#DBB06B]/30'
                            }`}
                          >
                            {dev.allowlisted ? 'Unallow' : 'Allowlist'}
                          </button>
                          {dev.blocklisted ? (
                            <button
                              type="button"
                              onClick={() => handleUnblock(dev.ip_address)}
                              className="px-2.5 py-1 rounded-xl text-[11px] font-medium bg-[#FAF0E6] hover:bg-[#FFD3AC]/40 border border-[#E6CBB3] text-[#2D1E18] cursor-pointer"
                            >
                              Unblock
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setBlockModalDevice(dev)}
                              className="px-2.5 py-1 rounded-xl text-[11px] font-semibold bg-[#FFB5AB]/35 hover:bg-[#FFB5AB]/70 border border-[#E06D60] text-[#7A1E17] cursor-pointer"
                            >
                              Block
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 1B: OBSERVED EVENT IP HOSTS */}
      {activeTab === 'observed' && (
        <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-5 space-y-3 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <h2 className="text-sm font-bold text-[#2D1E18]">Observed IP Addresses &amp; Hosts (Security Events + Sockets)</h2>
              <p className="text-[11px] text-[#7C5C4E]">
                All source/destination IP addresses and domains observed across SentinelWAF security events and OS sockets.
              </p>
            </div>
            <input
              type="text"
              value={observedSearch}
              onChange={(e) => setObservedSearch(e.target.value)}
              placeholder="Search IP address, hostname, or app..."
              className="w-full sm:w-72 bg-[#FAF0E6]/60 border border-[#E6CBB3] rounded-xl px-3 py-2 text-xs text-[#2D1E18] outline-none focus:border-[#E39A7B]"
            />
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#EED5BE] bg-[#FAF0E6] text-[11px] text-[#6E5045] uppercase">
                  <th className="py-2 px-3">Host IP / Key</th>
                  <th className="py-2 px-3">Hostname</th>
                  <th className="py-2 px-3">Open Ports</th>
                  <th className="py-2 px-3">Events</th>
                  <th className="py-2 px-3">Attacks</th>
                  <th className="py-2 px-3">Status</th>
                  <th className="py-2 px-3 text-right">Profile</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F3DFCE]">
                {legacyHosts
                  .filter((h) => {
                    const q = observedSearch.trim().toLowerCase();
                    if (!q) return true;
                    return (
                      String(h.ip_address || '').toLowerCase().includes(q) ||
                      String(h.host_key || '').toLowerCase().includes(q) ||
                      String(h.hostname || '').toLowerCase().includes(q)
                    );
                  })
                  .map((h) => {
                    const ipDisplay = h.ip_address || h.host_key || 'Unknown';
                    const targetKey = h.host_key || h.ip_address;
                    return (
                      <tr key={targetKey} className="hover:bg-[#FFF5EC]">
                        <td className="py-2.5 px-3 font-mono font-semibold text-[#7A3519]">{ipDisplay}</td>
                        <td className="py-2.5 px-3 text-[#2D1E18]">{h.hostname || 'Unknown'}</td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-[#6E5045]">
                          {h.open_ports?.length ? h.open_ports.join(', ') : '-'}
                        </td>
                        <td className="py-2.5 px-3 font-semibold">{h.event_count}</td>
                        <td className="py-2.5 px-3 font-semibold text-[#9E4F30]">{h.attack_count ?? 0}</td>
                        <td className="py-2.5 px-3"><StatusBadge status={h.security_status} /></td>
                        <td className="py-2.5 px-3 text-right">
                          {onSelectHost && (
                            <button
                              type="button"
                              onClick={() => onSelectHost(targetKey)}
                              className="px-3 py-1 rounded-xl text-[11px] font-semibold border border-[#E39A7B] bg-[#FAF0E6] text-[#2D1E18] hover:bg-[#FFD3AC]/60 cursor-pointer"
                            >
                              Open Profile
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                {legacyHosts.length === 0 && (
                  <tr><td colSpan={7} className="py-6 text-center text-[#967568]">No host IPs observed in security events yet.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 2: FIREWALL MONITORING & LIVE SOCKETS */}
      {activeTab === 'firewall' && (
        <div className="space-y-4">
          <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 mb-3">
              <div>
                <h2 className="text-sm font-bold text-[#2D1E18]">
                  {fwStatus.firewall_name || 'Windows Defender Firewall'} Profiles
                </h2>
                <p className="text-[11px] text-[#7C5C4E]">
                  Real OS firewall inspection via netsh advfirewall / pfirewall.log and live kernel TCP/UDP socket tables.
                </p>
              </div>
              <StatusBadge status={fwStatus.active ? 'ON' : fwStatus.firewall_available ? 'OFF' : 'Unavailable'} />
            </div>

            {fwStatus.error ? (
              <div className="text-xs text-[#6E4523] bg-[#FFD3AC]/35 border border-[#E39A7B] rounded-xl p-3">
                OS Firewall status query notice: {fwStatus.error}
              </div>
            ) : (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                {(fwStatus.profiles || []).map((prof) => (
                  <div key={prof.profile} className="bg-[#FAF0E6]/65 border border-[#EED5BE] rounded-xl p-3.5 text-xs space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-[#2D1E18]">{prof.profile} Profile</span>
                      <StatusBadge status={prof.state} />
                    </div>
                    <div className="text-[11px] text-[#6E5045]">Policy: {prof.firewall_policy}</div>
                    <div className="text-[11px] text-[#6E5045]">Drop Logging: {prof.log_dropped_packets}</div>
                    {prof.log_file && <div className="text-[10px] font-mono text-[#8B6A5C] truncate">{prof.log_file}</div>}
                  </div>
                ))}
              </div>
            )}

            {fwMon.pfirewall_log && !fwMon.pfirewall_log.log_available && (
              <div className="mt-3 text-[11px] text-[#6E4523] bg-[#FFF5EC] border border-[#FFD3AC] rounded-xl p-2.5">
                Windows Firewall Log ({fwMon.pfirewall_log.log_path}): {fwMon.pfirewall_log.error}
              </div>
            )}
          </div>

          <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-5 space-y-3 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
            <div className="flex flex-wrap gap-2">
              {[
                { id: 'incoming', label: `Incoming (${fwMon.incoming_connections?.length || 0})` },
                { id: 'outgoing', label: `Outgoing (${fwMon.outgoing_connections?.length || 0})` },
                { id: 'listening', label: `Open Listening Ports (${fwMon.listening_ports?.length || 0})` },
                { id: 'alerts', label: `Suspicious Alerts (${fwMon.suspicious_alerts?.length || 0})` },
                { id: 'logs', label: `Blocked & Firewall Logs (${fwMon.logs?.length || 0})` },
              ].map((st) => (
                <button
                  key={st.id}
                  type="button"
                  onClick={() => setFwSubTab(st.id)}
                  className={`px-3 py-1.5 rounded-xl text-xs font-semibold cursor-pointer border transition ${
                    fwSubTab === st.id
                      ? 'bg-[#E39A7B] border-[#E39A7B] text-[#2D1E18]'
                      : 'bg-[#FAF0E6] border-[#EED5BE] text-[#6E5045] hover:bg-[#FFD3AC]/40'
                  }`}
                >
                  {st.label}
                </button>
              ))}
            </div>

            {!fwMon.telemetry_available && fwSubTab !== 'logs' && (
              <div className="text-xs text-[#6E4523] bg-[#FFD3AC]/35 border border-[#E39A7B] rounded-xl p-3">
                OS Socket Monitor unavailable: {fwMon.telemetry_error || 'Live socket table cannot be read from this environment.'}
              </div>
            )}

            {(fwSubTab === 'incoming' || fwSubTab === 'outgoing') && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#EED5BE] bg-[#FAF0E6] text-[11px] text-[#6E5045] uppercase">
                      <th className="py-2 px-3">Protocol</th>
                      <th className="py-2 px-3">Source IP : Port</th>
                      <th className="py-2 px-3">Destination IP : Port</th>
                      <th className="py-2 px-3">State</th>
                      <th className="py-2 px-3">Process</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F3DFCE]">
                    {((fwSubTab === 'incoming' ? fwMon.incoming_connections : fwMon.outgoing_connections) || []).map((c, i) => (
                      <tr key={`${c.source_ip}-${c.destination_ip}-${c.source_port}-${i}`} className="hover:bg-[#FFF5EC]">
                        <td className="py-2 px-3 font-mono font-semibold text-[#7A3519]">{c.protocol}</td>
                        <td className="py-2 px-3 font-mono">{c.source_ip}:{c.source_port ?? '-'}</td>
                        <td className="py-2 px-3 font-mono">{c.destination_ip}:{c.destination_port ?? '-'}</td>
                        <td className="py-2 px-3"><StatusBadge status={c.state} /></td>
                        <td className="py-2 px-3 text-[#5C4339]">{c.process_name || 'Unknown'} (PID {c.pid ?? '-'})</td>
                      </tr>
                    ))}
                    {((fwSubTab === 'incoming' ? fwMon.incoming_connections : fwMon.outgoing_connections) || []).length === 0 && (
                      <tr><td colSpan={5} className="py-6 text-center text-[#967568]">No {fwSubTab} connections observed right now.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}

            {fwSubTab === 'listening' && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#EED5BE] bg-[#FAF0E6] text-[11px] text-[#6E5045] uppercase">
                      <th className="py-2 px-3">Protocol</th>
                      <th className="py-2 px-3">Bind IP</th>
                      <th className="py-2 px-3">Port</th>
                      <th className="py-2 px-3">Process</th>
                      <th className="py-2 px-3">Assessment</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F3DFCE]">
                    {(fwMon.listening_ports || []).map((lp, i) => (
                      <tr key={`${lp.protocol}-${lp.local_ip}-${lp.port}-${i}`} className="hover:bg-[#FFF5EC]">
                        <td className="py-2 px-3 font-mono font-semibold text-[#7A3519]">{lp.protocol}</td>
                        <td className="py-2 px-3 font-mono">{lp.local_ip}</td>
                        <td className="py-2 px-3 font-mono font-bold text-[#2D1E18]">{lp.port ?? '-'}</td>
                        <td className="py-2 px-3">{lp.process_name} (PID {lp.pid ?? '-'})</td>
                        <td className="py-2 px-3">
                          <StatusBadge status={lp.suspicious ? 'Suspicious Port' : 'Standard Listener'} />
                        </td>
                      </tr>
                    ))}
                    {(fwMon.listening_ports || []).length === 0 && (
                      <tr><td colSpan={5} className="py-6 text-center text-[#967568]">No listening ports captured.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}

            {fwSubTab === 'alerts' && (
              <div className="space-y-2">
                {(fwMon.suspicious_alerts || []).length === 0 ? (
                  <div className="py-6 text-center text-xs font-medium text-[#5C3D0E]">No active suspicious socket connections detected at this moment.</div>
                ) : (
                  fwMon.suspicious_alerts.map((al, i) => (
                    <div key={`${al.source_ip}-${al.destination_port}-${i}`} className="bg-[#FFF5EC] border border-[#FFD3AC] rounded-xl p-3 text-xs">
                      <div className="font-bold text-[#7A3519]">
                        {al.protocol} {al.source_ip}:{al.source_port ?? '-'} &rarr; {al.destination_ip}:{al.destination_port ?? '-'} ({al.process_name})
                      </div>
                      <div className="text-[#5C4339] mt-0.5">{al.reason}</div>
                    </div>
                  ))
                )}
              </div>
            )}

            {fwSubTab === 'logs' && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#EED5BE] bg-[#FAF0E6] text-[11px] text-[#6E5045] uppercase">
                      <th className="py-2 px-3">Timestamp</th>
                      <th className="py-2 px-3">Source Component</th>
                      <th className="py-2 px-3">Source IP</th>
                      <th className="py-2 px-3">Dest IP</th>
                      <th className="py-2 px-3">Proto / Port</th>
                      <th className="py-2 px-3">Event / Reason</th>
                      <th className="py-2 px-3">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F3DFCE]">
                    {(fwMon.logs || []).map((log, idx) => (
                      <tr key={`${log.timestamp}-${idx}`} className="hover:bg-[#FFF5EC]">
                        <td className="py-2 px-3 text-[11px] text-[#8B6A5C]">{log.timestamp}</td>
                        <td className="py-2 px-3 text-[11px] font-medium text-[#7A3519]">{log.source}</td>
                        <td className="py-2 px-3 font-mono">{log.source_ip}</td>
                        <td className="py-2 px-3 font-mono">{log.destination_ip}</td>
                        <td className="py-2 px-3 font-mono">{log.protocol} {log.destination_port ? `:${log.destination_port}` : ''}</td>
                        <td className="py-2 px-3 text-[#5C4339]">{log.reason || log.direction}</td>
                        <td className="py-2 px-3"><StatusBadge status={log.action} /></td>
                      </tr>
                    ))}
                    {(fwMon.logs || []).length === 0 && (
                      <tr><td colSpan={7} className="py-6 text-center text-[#967568]">No firewall logs or security events recorded yet.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: NETWORK TOPOLOGY & ACTIVITY GRAPHS */}
      {activeTab === 'topology' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-5 space-y-2 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
              <div className="text-xs font-bold text-[#2D1E18] uppercase tracking-wider">Live Local LAN Topology Map</div>
              <LanTopologySvg
                devices={devices}
                localIp={primaryIface?.ip_address}
                onInspect={(d) => setSelectedDevice(d)}
              />
              <div className="text-[11px] text-[#7C5C4E]">
                Click any node to inspect hardware vendor, MAC history, open ports, and allowlist/block controls.
              </div>
            </div>
            <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-5 space-y-3 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
              <div className="text-xs font-bold text-[#2D1E18] uppercase tracking-wider">Network Activity Overview</div>
              <ActivityBarChart series={dashboard?.activity_series || []} />
            </div>
          </div>

          {legacyHosts.length > 0 && (
            <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
              <div className="text-xs font-bold text-[#2D1E18] mb-2">Security Event Observed Hosts (Enterprise Correlation)</div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#EED5BE] bg-[#FAF0E6] text-[11px] text-[#6E5045] uppercase">
                      <th className="py-2 px-3">Host IP</th>
                      <th className="py-2 px-3">Hostname</th>
                      <th className="py-2 px-3">Events</th>
                      <th className="py-2 px-3">Status</th>
                      <th className="py-2 px-3 text-right">Profile</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F3DFCE]">
                    {legacyHosts.slice(0, 20).map((h) => {
                      const ipDisplay = h.ip_address || h.host_key || 'Unknown';
                      const targetKey = h.host_key || h.ip_address;
                      return (
                        <tr key={targetKey} className="hover:bg-[#FFF5EC]">
                          <td className="py-2 px-3 font-mono font-semibold text-[#7A3519]">{ipDisplay}</td>
                          <td className="py-2 px-3">{h.hostname}</td>
                          <td className="py-2 px-3">{h.event_count}</td>
                          <td className="py-2 px-3"><StatusBadge status={h.security_status} /></td>
                          <td className="py-2 px-3 text-right">
                            {onSelectHost && (
                              <button
                                type="button"
                                onClick={() => onSelectHost(targetKey)}
                                className="px-2.5 py-1 rounded-xl text-[11px] font-semibold border border-[#E39A7B] bg-[#FAF0E6] text-[#2D1E18] hover:bg-[#FFD3AC]/60 cursor-pointer"
                              >
                                Open Profile
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Device Details Modal */}
      {selectedDevice && (
        <div className="fixed inset-0 bg-[#2D1E18]/45 z-50 flex items-center justify-center p-4 backdrop-blur-sm">
          <div className="animate-fade-slide bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl max-w-lg w-full p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-base font-bold text-[#2D1E18]">{selectedDevice.hostname || selectedDevice.ip_address}</h3>
                <div className="text-xs font-mono text-[#7A3519]">{selectedDevice.ip_address} &bull; {selectedDevice.mac_address}</div>
              </div>
              <button type="button" onClick={() => setSelectedDevice(null)} className="text-xs font-semibold text-[#6E5045] hover:text-[#2D1E18] cursor-pointer">Close</button>
            </div>
            <div className="grid grid-cols-2 gap-3 text-xs bg-[#FAF0E6]/70 p-3.5 rounded-xl border border-[#EED5BE]">
              <div><span className="text-[#8B6A5C]">Manufacturer:</span> <span className="font-medium text-[#2D1E18]">{selectedDevice.manufacturer}</span></div>
              <div><span className="text-[#8B6A5C]">Device Type:</span> <span className="font-medium text-[#2D1E18]">{selectedDevice.device_type}</span></div>
              <div><span className="text-[#8B6A5C]">Status:</span> <StatusBadge status={selectedDevice.status} /></div>
              <div><span className="text-[#8B6A5C]">Duplicate IP:</span> <span className="font-medium text-[#2D1E18]">{selectedDevice.duplicate_ip_detected ? 'YES (Conflict)' : 'No'}</span></div>
              <div><span className="text-[#8B6A5C]">First Seen:</span> <span className="text-[#2D1E18]">{selectedDevice.first_seen}</span></div>
              <div><span className="text-[#8B6A5C]">Last Seen:</span> <span className="text-[#2D1E18]">{selectedDevice.last_seen}</span></div>
              <div className="col-span-2">
                <span className="text-[#8B6A5C]">MAC History:</span>{' '}
                <span className="font-mono text-[#2D1E18]">{(selectedDevice.previous_macs || []).join(', ') || selectedDevice.mac_address}</span>
              </div>
              <div className="col-span-2">
                <span className="text-[#8B6A5C]">Open Ports:</span>{' '}
                <span className="font-mono text-[#2D1E18]">{selectedDevice.open_ports?.length ? selectedDevice.open_ports.join(', ') : 'Not checked yet'}</span>
              </div>
            </div>
            <div className="flex justify-end gap-2">
              {onSelectHost && (
                <button
                  type="button"
                  onClick={() => {
                    const ip = selectedDevice.ip_address;
                    setSelectedDevice(null);
                    onSelectHost(ip);
                  }}
                  className="px-4 py-2 rounded-xl text-xs font-bold bg-[#E39A7B] text-[#2D1E18] hover:bg-[#d78665] cursor-pointer"
                >
                  View Security Activity Profile
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Confirmation-Gated Block Modal */}
      {blockModalDevice && (
        <div className="fixed inset-0 bg-[#2D1E18]/45 z-50 flex items-center justify-center p-4 backdrop-blur-sm">
          <div className="animate-fade-slide bg-[#FFFDF9] border border-[#E06D60] rounded-2xl max-w-md w-full p-6 space-y-4 shadow-2xl">
            <h3 className="text-base font-bold text-[#7A1E17]">Confirm Device Block</h3>
            <p className="text-xs text-[#5C4339]">
              You are about to add <strong className="font-mono text-[#2D1E18]">{blockModalDevice.ip_address}</strong> ({blockModalDevice.hostname}) to the SentinelWAF blocklist and attempt Windows Defender Firewall inbound/outbound rule enforcement (requires Administrator privileges).
            </p>
            <div>
              <label className="block text-[11px] font-semibold text-[#6E5045] mb-1">Reason for audit log</label>
              <input
                type="text"
                value={blockReason}
                onChange={(e) => setBlockReason(e.target.value)}
                className="w-full bg-[#FAF0E6] border border-[#E6CBB3] rounded-xl px-3 py-2 text-xs text-[#2D1E18] outline-none focus:border-[#E39A7B]"
              />
            </div>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setBlockModalDevice(null)}
                className="px-3.5 py-2 rounded-xl text-xs font-medium bg-[#FAF0E6] text-[#2D1E18] border border-[#E6CBB3] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmBlock}
                className="px-4 py-2 rounded-xl text-xs font-bold bg-[#FFB5AB] hover:bg-[#f79d91] text-[#5B1711] cursor-pointer"
              >
                Confirm &amp; Block Device
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function HostProfilePage({ initialHostKey, onSelectHost }) {
  const [hosts, setHosts] = useState([]);
  const [hostKey, setHostKey] = useState(initialHostKey || '');
  const [profile, setProfile] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    if (initialHostKey) setHostKey(initialHostKey);
  }, [initialHostKey]);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      setLoading(true);
      setError('');
      try {
        const listRes = await apiRequest('/api/discovery/hosts');
        if (cancelled) return;
        const list = listRes.hosts || [];
        setHosts(list);
        const target = hostKey || list[0]?.host_key || list[0]?.ip_address || '';
        if (target) {
          const profRes = await apiRequest(`/api/discovery/hosts/${encodeURIComponent(target)}`);
          if (!cancelled) setProfile(profRes);
        } else {
          setProfile(null);
        }
      } catch (err) {
        if (!cancelled) setError(err.message || 'Unable to load host profile.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    }
    load();
    return () => {
      cancelled = true;
    };
  }, [hostKey]);

  if (loading && !profile) {
    return <div className="p-6 text-[#6E5045] text-xs">Loading host security profile...</div>;
  }

  return (
    <div className="space-y-4 text-[#2D1E18]">
      <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
        <div>
          <h1 className="text-lg font-bold text-[#2D1E18]">Host Security Profile</h1>
          <p className="text-xs text-[#6E5045]">Real host connections, detected attacks, and correlated incidents.</p>
        </div>
        <select
          value={hostKey || profile?.host?.host_key || profile?.host?.ip_address || ''}
          onChange={(e) => {
            setHostKey(e.target.value);
            if (onSelectHost) onSelectHost(e.target.value);
          }}
          className="bg-[#FAF0E6] border border-[#E6CBB3] rounded-xl px-3 py-2 text-xs font-medium text-[#2D1E18]"
        >
          {hosts.length === 0 ? (
            <option value="">No discovered event hosts yet</option>
          ) : (
            hosts.map((h) => {
              const keyVal = h.host_key || h.ip_address;
              return (
                <option key={keyVal} value={keyVal}>
                  {h.ip_address || h.host_key} ({h.hostname}) &bull; {h.event_count} events
                </option>
              );
            })
          )}
        </select>
      </div>

      {error && <div className="bg-[#FFB5AB]/30 border border-[#E06D60] text-[#7A1E17] text-xs rounded-xl p-3">{error}</div>}

      {!profile ? (
        <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-6 text-center text-xs text-[#8B6A5C]">
          Select a discovered host or trigger a LAN scan to view host-level network telemetry.
        </div>
      ) : (
        <div className="space-y-4">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            <div className="bg-[#FFFDF9] border border-[#FFD3AC] rounded-2xl p-4">
              <div className="text-[11px] font-semibold text-[#7C5C4E]">Host IP / Key</div>
              <div className="text-sm font-mono font-bold text-[#7A3519] mt-1">{profile.host.ip_address || profile.host.host_key}</div>
            </div>
            <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-4">
              <div className="text-[11px] font-semibold text-[#7C5C4E]">Hostname / OS</div>
              <div className="text-sm font-bold text-[#2D1E18] mt-1">{profile.host.hostname}</div>
              <div className="text-[11px] text-[#7C5C4E]">{profile.host.os_name || 'Unknown'}</div>
            </div>
            <div className="bg-[#FFFDF9] border border-[#DBB06B] rounded-2xl p-4">
              <div className="text-[11px] font-semibold text-[#7C5C4E]">Security Events / Attacks</div>
              <div className="text-sm font-bold text-[#7A3519] mt-1">
                {profile.associated_events?.length || 0} / {profile.detected_attacks?.length || 0}
              </div>
            </div>
            <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-4">
              <div className="text-[11px] font-semibold text-[#7C5C4E]">Vulnerabilities</div>
              <div className="text-xs font-bold text-[#2D1E18] mt-1">{profile.vulnerability_status?.status || 'Unknown'}</div>
              <div className="text-[10px] text-[#8B6A5C] mt-0.5">{profile.vulnerability_status?.detail}</div>
            </div>
          </div>

          <div className="bg-[#FFFDF9] border border-[#EED5BE] rounded-2xl p-5 shadow-[0_4px_18px_-6px_rgba(120,66,42,0.08)]">
            <h2 className="text-xs font-bold text-[#2D1E18] uppercase mb-3">
              Recent Associated Security Events ({profile.associated_events?.length || 0})
            </h2>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-[#EED5BE] bg-[#FAF0E6] text-[11px] text-[#6E5045] uppercase">
                    <th className="py-2 px-3">Timestamp</th>
                    <th className="py-2 px-3">Attack / Event</th>
                    <th className="py-2 px-3">Protocol</th>
                    <th className="py-2 px-3">Severity</th>
                    <th className="py-2 px-3">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F3DFCE]">
                  {(profile.associated_events || []).slice(0, 20).map((ev) => (
                    <tr key={ev.id} className="hover:bg-[#FFF5EC]">
                      <td className="py-2 px-3 text-[11px] text-[#8B6A5C]">{ev.timestamp}</td>
                      <td className="py-2 px-3 font-medium text-[#2D1E18]">{ev.attack_type}</td>
                      <td className="py-2 px-3 font-mono text-[#7A3519]">{ev.protocol}</td>
                      <td className="py-2 px-3"><StatusBadge status={ev.risk_level} /></td>
                      <td className="py-2 px-3"><StatusBadge status={ev.enforcement_status || ev.action_taken} /></td>
                    </tr>
                  ))}
                  {(profile.associated_events || []).length === 0 && (
                    <tr><td colSpan={5} className="py-4 text-center text-[#967568]">No security events recorded for this host.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
