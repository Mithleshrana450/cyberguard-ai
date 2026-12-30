import React, { useCallback, useEffect, useState } from 'react';
import { showOnce } from '../network/ui';
import {
    AlertTriangle, Ban, Check, CheckCircle2, Copy, ExternalLink, KeyRound, Laptop, Plus, RefreshCw, Search, Server,
    Trash2, X,
} from 'lucide-react';
import {
    getEndpointOverview,
    listDevices,
    getDevice,
    getDeviceSoftware,
    getDeviceEvents,
    updateDevice,
    revokeDevice,
    deleteDevice,
    listEnrollmentTokens,
    createEnrollmentToken,
    revokeEnrollmentToken,
} from '../../api';
import PageHead from '../PageHead';
import { useRecordAddress, writeAddress } from '../../pageAddress';

const card = 'bg-[#0B1120] border border-[#1E293B] rounded-xl';
const input = 'px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500';
const btn = 'px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer disabled:opacity-50 flex items-center gap-1.5';
const ghost = 'px-3 py-2 rounded-lg border border-[#1E293B] text-xs text-slate-300 hover:text-white cursor-pointer flex items-center gap-1.5 disabled:opacity-50';
const chip = (on) => `px-3 py-1.5 rounded-lg text-xs font-medium border cursor-pointer flex items-center gap-1.5 ${on ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-400 hover:text-white'}`;

const STATUS_CLS = {
    online: 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30',
    offline: 'text-amber-300 bg-amber-500/15 border-amber-500/30',
    revoked: 'text-slate-400 bg-slate-500/15 border-slate-500/30',
};
const SOURCE_CLS = { ok: 'text-emerald-300', unavailable: 'text-slate-400', denied: 'text-amber-300', disabled: 'text-slate-500', error: 'text-red-300' };
const TOKEN_CLS = { active: 'text-emerald-300', expired: 'text-slate-500', used_up: 'text-slate-500', revoked: 'text-red-300' };
const PLATFORM_LABEL = { windows: 'Windows', linux: 'Linux', macos: 'macOS', other: 'Other' };

const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString() : '—');
function ago(iso) {
    if (!iso) return 'never';
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 90) return 'just now';
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
}
function uptime(sec) {
    if (sec == null) return '—';
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    return d ? `${d} d ${h} h` : `${h} h ${Math.floor((sec % 3600) / 60)} min`;
}

const Status = ({ s }) => <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase ${STATUS_CLS[s] || STATUS_CLS.revoked}`}>{s}</span>;

function Bar({ value }) {
    if (value == null) return <span className="text-slate-500">—</span>;
    const color = value >= 90 ? 'bg-red-500' : value >= 75 ? 'bg-amber-500' : 'bg-cyan-500';
    return (
        <div className="flex items-center gap-2 min-w-[5rem]">
            <div className="h-1.5 rounded-full bg-[#111827] overflow-hidden flex-1"><div className={`h-full ${color}`} style={{ width: `${Math.min(100, value)}%` }} /></div>
            <span className="text-[10px] font-mono text-slate-400 w-8 text-right">{Math.round(value)}%</span>
        </div>
    );
}

function Notice({ message, onClose }) {
    if (!message) return null;
    return (
        <div className="flex items-start gap-2 px-3 py-2 rounded-lg border border-red-500/30 bg-red-500/10 text-red-300 text-xs">
            <AlertTriangle className="w-4 h-4 shrink-0" /><span className="flex-1">{message}</span>
            {onClose && <button onClick={onClose} className="cursor-pointer"><X className="w-3.5 h-3.5" /></button>}
        </div>
    );
}

function CopyBlock({ text, label }) {
    const [copied, setCopied] = useState(false);
    const copy = async () => {
        try { await navigator.clipboard.writeText(text); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* clipboard unavailable */ }
    };
    return (
        <div>
            {label && <div className="text-[10px] uppercase font-mono text-slate-500 mb-1">{label}</div>}
            <div className="flex items-start gap-2 bg-[#060A12] border border-[#1E293B] rounded-lg px-3 py-2">
                <pre className="flex-1 text-[11px] font-mono text-slate-200 whitespace-pre-wrap break-all">{text}</pre>
                <button onClick={copy} className="text-slate-400 hover:text-white cursor-pointer shrink-0" title="Copy">
                    {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
            </div>
        </div>
    );
}

export function installCommands(server, token) {
    return {
        linux: `cd cyberguard-ai/agent\nsudo bash install/install-linux.sh --server ${server} --token ${token}`,
        windows: `cd cyberguard-ai\\agent\npowershell -ExecutionPolicy Bypass -File .\\install\\install-windows.ps1 -Server ${server} -Token ${token}`,
    };
}

// ------------------------------------------------------------------ device detail

function DeviceDetail({ id, can, showToast, onChanged, onClose }) {
    const [device, setDevice] = useState(null);
    const [software, setSoftware] = useState(null);
    const [swQuery, setSwQuery] = useState('');
    const [events, setEvents] = useState(null);
    const [section, setSection] = useState('health');
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const [name, setName] = useState('');
    const [interval, setIntervalSec] = useState(60);

    useEffect(() => {
        let alive = true;
        getDevice(id).then((d) => { if (alive) { setDevice(d); setName(d.display_name); setIntervalSec(d.heartbeat_interval); } })
            .catch((e) => alive && setError(e.message));
        return () => { alive = false; };
    }, [id]);
    useEffect(() => {
        if (section !== 'software') return undefined;
        const t = setTimeout(() => getDeviceSoftware(id, swQuery).then(setSoftware).catch((e) => setError(e.message)), swQuery ? 300 : 0);
        return () => clearTimeout(t);
    }, [id, section, swQuery]);
    useEffect(() => {
        if (section === 'events' && events === null) getDeviceEvents(id).then(setEvents).catch((e) => setError(e.message));
    }, [id, section, events]);

    const act = async (fn, msg, close = false) => {
        setBusy(true); setError('');
        try { const r = await fn(); if (r && r.id) setDevice(r); showToast?.(msg); onChanged(); if (close) onClose(); } catch (e) { setError(e.message); } finally { setBusy(false); }
    };
    const manage = can('endpoints:manage');
    const d = device;
    return (
        <div className={`${card} p-5 space-y-4`}>
            <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                    <div className="text-[10px] uppercase font-mono text-slate-500">{d ? `${PLATFORM_LABEL[d.platform]} · ${d.os_name} ${d.os_version}` : ''}</div>
                    <div className="text-sm text-white font-semibold break-all">{d ? (d.display_name || d.hostname) : 'Loading…'}</div>
                    {d?.display_name && <div className="text-[11px] font-mono text-slate-400">{d.hostname}</div>}
                </div>
                <div className="flex items-center gap-2">{d && <Status s={d.status} />}<button onClick={onClose} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button></div>
            </div>
            <Notice message={error} onClose={() => setError('')} />
            {d && (
                <>
                    <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
                        <div><span className="text-slate-500">Last check-in</span><div className="text-slate-200">{ago(d.last_seen_at)} <span className="text-slate-500">({fmtTime(d.last_seen_at)})</span></div></div>
                        <div><span className="text-slate-500">From IP</span><div className="text-slate-200 font-mono">{d.last_ip || '—'}</div></div>
                        <div><span className="text-slate-500">Agent</span><div className="text-slate-200">{d.agent_version || '—'} · every {d.heartbeat_interval}s</div></div>
                        <div><span className="text-slate-500">Enrolled</span><div className="text-slate-200">{fmtTime(d.enrolled_at)}</div></div>
                    </div>
                    <div className="flex flex-wrap gap-2 border-b border-[#1E293B] pb-2">
                        {[['health', 'Health'], ['software', `Software (${d.software_count})`], ['events', `Events (${d.events_received})`]].map(([k, l]) => (
                            <button key={k} onClick={() => setSection(k)} className={chip(section === k)}>{l}</button>
                        ))}
                    </div>
                    {section === 'health' && (
                        <div className="space-y-3 text-xs">
                            <div className="grid grid-cols-2 gap-3">
                                <div><div className="text-slate-500 mb-1">CPU ({d.cpu_count || '?'} cores)</div><Bar value={d.cpu_percent} /></div>
                                <div><div className="text-slate-500 mb-1">Memory ({d.memory_total_mb ? `${(d.memory_total_mb / 1024).toFixed(1)} GB` : '?'})</div><Bar value={d.memory_percent} /></div>
                            </div>
                            <div><span className="text-slate-500">Uptime</span> <span className="text-slate-200">{uptime(d.uptime_seconds)}</span></div>
                            {d.disks.length > 0 && (
                                <div className="space-y-1.5">
                                    <div className="text-slate-500">Disks</div>
                                    {d.disks.map((k) => (
                                        <div key={k.mount} className="flex items-center gap-2"><span className="font-mono text-slate-300 w-24 truncate">{k.mount}</span><span className="text-slate-500 w-16">{k.total_gb} GB</span><div className="flex-1"><Bar value={k.used_percent} /></div></div>
                                    ))}
                                </div>
                            )}
                            {d.ip_addresses.length > 0 && <div><span className="text-slate-500">Addresses</span><div className="font-mono text-slate-300 break-all">{d.ip_addresses.join(', ')}</div></div>}
                            <div className="space-y-1">
                                <div className="text-slate-500">Security log sources</div>
                                {d.log_sources.length === 0 && <div className="text-slate-500">Not reported yet.</div>}
                                {d.log_sources.map((s) => (
                                    <div key={s.name} className="flex gap-2"><span className="font-mono text-slate-300 w-36">{s.name}</span><span className={SOURCE_CLS[s.status]}>{s.status}</span><span className="text-slate-500 flex-1">{s.detail}</span></div>
                                ))}
                            </div>
                            <div className="text-slate-500">Inventory updated {ago(d.inventory_at)}.</div>
                        </div>
                    )}
                    {section === 'software' && (
                        <div className="space-y-2">
                            <input value={swQuery} onChange={(e) => setSwQuery(e.target.value)} placeholder="Search software or publisher" className={`${input} w-full`} />
                            <div className="max-h-72 overflow-y-auto divide-y divide-[#1E293B] text-xs">
                                {software === null && <div className="py-3 text-slate-500">Loading…</div>}
                                {software?.length === 0 && <div className="py-3 text-slate-500">No software reported{swQuery ? ' matching this search' : ''}.</div>}
                                {software?.map((s) => (
                                    <div key={`${s.name}|${s.version}`} className="py-1.5 flex gap-2"><span className="text-slate-200 flex-1 truncate">{s.name}</span><span className="font-mono text-slate-400">{s.version}</span><span className="text-slate-500 w-32 truncate text-right">{s.publisher}</span></div>
                                ))}
                            </div>
                            {software?.length === 500 && <p className="text-[10px] text-slate-500">Showing the first 500; search to narrow down.</p>}
                        </div>
                    )}
                    {section === 'events' && (
                        <div className="max-h-72 overflow-y-auto divide-y divide-[#1E293B] text-xs">
                            {events === null && <div className="py-3 text-slate-500">Loading…</div>}
                            {events?.length === 0 && <div className="py-3 text-slate-500">No security events received from this device yet.</div>}
                            {events?.map((e) => (
                                <div key={e.id} className="py-1.5">
                                    <div className="flex gap-2"><span className="text-slate-500 whitespace-nowrap">{fmtTime(e.event_time)}</span><span className="text-slate-300">{e.category}/{e.action}</span><span className={e.outcome === 'failure' ? 'text-amber-300' : 'text-slate-400'}>{e.outcome}</span></div>
                                    <div className="text-slate-400 truncate">{e.message}</div>
                                </div>
                            ))}
                            {events?.length > 0 && <p className="pt-2 text-[10px] text-slate-500">Detections from these events appear in SIEM → Detections.</p>}
                        </div>
                    )}
                    {manage && d.status !== 'revoked' && (
                        <div className="space-y-2 border-t border-[#1E293B] pt-3">
                            <div className="flex gap-2">
                                <input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} placeholder="Display name (optional)" className={`${input} flex-1`} />
                                <select value={interval} aria-label="Check-in interval" onChange={(e) => setIntervalSec(Number(e.target.value))} className={input}>
                                    {[30, 60, 120, 300, 600, 1800].map((s) => <option key={s} value={s}>Check-in every {s < 60 ? `${s}s` : `${s / 60} min`}</option>)}
                                </select>
                            </div>
                            <div className="flex gap-2">
                                <button disabled={busy} className={btn} onClick={() => act(() => updateDevice(id, { display_name: name, heartbeat_interval: interval }), 'Device saved')}>Save</button>
                                <button disabled={busy} className={`${ghost} text-red-300`} onClick={() => {
                                    if (window.confirm(`Revoke ${d.hostname}? Its agent can no longer send data. To monitor it again, enrol it with a new token.`)) act(() => revokeDevice(id), 'Device revoked');
                                }}><Ban className="w-3.5 h-3.5" />Revoke</button>
                            </div>
                        </div>
                    )}
                    {manage && d.status === 'revoked' && (
                        <button disabled={busy} className={`${ghost} text-red-300`} onClick={() => {
                            if (window.confirm(`Remove ${d.hostname} and its software inventory? SIEM events it sent are kept.`)) act(async () => { await deleteDevice(id); }, 'Device removed', true);
                        }}><Trash2 className="w-3.5 h-3.5" />Remove device</button>
                    )}
                </>
            )}
        </div>
    );
}

// ------------------------------------------------------------------ devices tab

function DevicesTab({ initialId, can, showToast, onChanged, onEnrol }) {
    const [q, setQ] = useState('');
    const [state, setState] = useState('');
    const [platform, setPlatform] = useState('');
    const [data, setData] = useState({ items: [], total: 0 });
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const [selected, setSelected] = useState(initialId);
    useRecordAddress('endpoints', selected);

    const load = useCallback(async () => {
        setLoading(true);
        try { setData(await listDevices({ q: q.trim(), state, platform, limit: 200 })); setError(''); } catch (e) { setError(e.message); } finally { setLoading(false); }
    }, [q, state, platform]);
    useEffect(() => { const t = setTimeout(load, q ? 300 : 0); return () => clearTimeout(t); }, [load, q]);

    const refresh = () => { load(); onChanged(); };
    return (
        <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                    <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-slate-500" />
                    <input value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search devices" placeholder="Search hostname, name, IP, OS…" className={`${input} pl-8 w-64`} />
                </div>
                <select value={state} aria-label="Status" onChange={(e) => setState(e.target.value)} className={input}>
                    <option value="">All states</option><option value="online">Online</option><option value="offline">Offline</option><option value="revoked">Revoked</option>
                </select>
                <select value={platform} aria-label="Platform" onChange={(e) => setPlatform(e.target.value)} className={input}>
                    <option value="">All platforms</option><option value="windows">Windows</option><option value="linux">Linux</option><option value="macos">macOS</option>
                </select>
                <button onClick={refresh} className={`${ghost} ml-auto`}><RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />Refresh</button>
            </div>
            <Notice message={error} onClose={() => setError('')} />
            <div className="grid grid-cols-1 xl:grid-cols-5 gap-4">
                <div className={`${selected ? 'xl:col-span-3' : 'xl:col-span-5'} ${card} overflow-x-auto`}>
                    {data.items.length === 0 ? (
                        <div className="p-8 text-center text-xs text-slate-500 space-y-3">
                            <div>{loading ? 'Loading…' : (q || state || platform) ? 'No devices match these filters.' : 'No devices enrolled yet.'}</div>
                            {!loading && !q && !state && !platform && can('endpoints:manage') && <button onClick={onEnrol} className={`${btn} mx-auto`}><Plus className="w-3.5 h-3.5" />Enrol your first device</button>}
                        </div>
                    ) : (
                        <table className="w-full text-left text-xs">
                            <thead className="bg-[#111827] text-slate-400 uppercase font-mono text-[10px]">
                                <tr><th className="px-3 py-3">Device</th><th className="px-3 py-3">Status</th><th className="px-3 py-3">Last check-in</th><th className="px-3 py-3">CPU</th><th className="px-3 py-3">Memory</th><th className="px-3 py-3">Agent</th></tr>
                            </thead>
                            <tbody className="divide-y divide-[#1E293B]">
                                {data.items.map((d) => (
                                    <tr key={d.id} onClick={() => setSelected(d.id)} className={`cursor-pointer ${selected === d.id ? 'bg-cyan-500/5' : 'hover:bg-slate-800/40'} ${d.status === 'revoked' ? 'opacity-60' : ''}`}>
                                        <td className="px-3 py-2.5">
                                            <div className="flex items-center gap-2">
                                                {d.platform === 'linux' ? <Server className="w-3.5 h-3.5 text-slate-500" /> : <Laptop className="w-3.5 h-3.5 text-slate-500" />}
                                                <div className="min-w-0">
                                                    <div className="text-slate-100 truncate max-w-[14rem]">{d.display_name || d.hostname}</div>
                                                    <div className="text-[10px] text-slate-500 truncate max-w-[14rem]">{d.os_name} {d.os_version}{d.ip_addresses[0] ? ` · ${d.ip_addresses[0]}` : ''}</div>
                                                </div>
                                            </div>
                                        </td>
                                        <td className="px-3 py-2.5"><Status s={d.status} /></td>
                                        <td className="px-3 py-2.5 text-slate-400 whitespace-nowrap">{ago(d.last_seen_at)}</td>
                                        <td className="px-3 py-2.5"><Bar value={d.status === 'online' ? d.cpu_percent : null} /></td>
                                        <td className="px-3 py-2.5"><Bar value={d.status === 'online' ? d.memory_percent : null} /></td>
                                        <td className="px-3 py-2.5 font-mono text-slate-400">{d.agent_version || '—'}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    )}
                </div>
                {selected && (
                    <div ref={showOnce} key={`at-${selected}`} className="xl:col-span-2">
                        <DeviceDetail key={selected} id={selected} can={can} showToast={showToast} onChanged={refresh} onClose={() => setSelected(null)} />
                    </div>
                )}
            </div>
        </div>
    );
}

// ------------------------------------------------------------------ enrolment tab

function EnrolmentTab({ showToast, downloadUrl, onChanged }) {
    const [tokens, setTokens] = useState([]);
    const [name, setName] = useState('');
    const [hours, setHours] = useState(168);
    const [uses, setUses] = useState('10');
    const [created, setCreated] = useState(null);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');

    const load = useCallback(() => listEnrollmentTokens().then(setTokens).catch((e) => setError(e.message)), []);
    useEffect(() => { load(); }, [load]);

    const create = async (e) => {
        e.preventDefault();
        setBusy(true); setError('');
        try {
            const t = await createEnrollmentToken({ name: name.trim() || 'Enrolment token', expires_in_hours: Number(hours), max_uses: uses === '' ? null : Number(uses) });
            setCreated(t); setName(''); load(); onChanged();
        } catch (err) { setError(err.message); } finally { setBusy(false); }
    };
    const revoke = async (t) => {
        if (!window.confirm(`Revoke token "${t.name}"? Devices already enrolled with it keep working.`)) return;
        try { await revokeEnrollmentToken(t.id); showToast?.('Token revoked'); load(); } catch (e) { setError(e.message); }
    };
    const server = window.location.origin;
    const cmds = created ? installCommands(server, created.token) : null;

    return (
        <div className="space-y-4">
            <form onSubmit={create} className={`${card} p-4 space-y-3`}>
                <div className="text-xs text-slate-300">Create an enrolment token, then run the install command on each machine you want to monitor. The agent trades the token for its own credential.</div>
                <div className="flex flex-wrap gap-2">
                    <input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} placeholder="Token name, e.g. Office laptops" className={`${input} flex-1 min-w-[12rem]`} />
                    <select value={hours} aria-label="Token validity" onChange={(e) => setHours(e.target.value)} className={input}>
                        {[[1, '1 hour'], [24, '1 day'], [168, '7 days'], [720, '30 days']].map(([v, l]) => <option key={v} value={v}>Valid for {l}</option>)}
                    </select>
                    <select value={uses} aria-label="Number of devices" onChange={(e) => setUses(e.target.value)} className={input}>
                        {[['1', '1 device'], ['10', '10 devices'], ['100', '100 devices'], ['', 'Unlimited devices']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                    </select>
                    <button disabled={busy} className={btn}><KeyRound className="w-3.5 h-3.5" />Create token</button>
                </div>
            </form>
            <Notice message={error} onClose={() => setError('')} />
            {created && (
                <div className={`${card} p-4 space-y-3 border-cyan-500/30`}>
                    <div className="flex items-start justify-between">
                        <div className="text-xs text-amber-300 flex items-center gap-1.5"><AlertTriangle className="w-3.5 h-3.5" />Copy this token now: it is shown only once.</div>
                        <button onClick={() => setCreated(null)} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
                    </div>
                    <CopyBlock label="Enrolment token" text={created.token} />
                    <div className="text-xs text-slate-300 space-y-1">
                        <div>1. Download the agent (Python 3.9+ required) from{' '}
                            <a href={downloadUrl} target="_blank" rel="noopener noreferrer" className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1">the CyberGuard repository <ExternalLink className="w-3 h-3" /></a>{' '}
                            (or <span className="font-mono">git clone</span> it).</div>
                        <div>2. Run the command for the machine's platform:</div>
                    </div>
                    <CopyBlock label="Linux (systemd), as root" text={cmds.linux} />
                    <CopyBlock label="Windows, in an Administrator PowerShell" text={cmds.windows} />
                    <p className="text-[11px] text-slate-500">The command line contains the token; it expires and only enrols devices into this organization. Revoke it below once you are done.</p>
                </div>
            )}
            <div className={`${card} overflow-x-auto`}>
                <table className="w-full text-left text-xs">
                    <thead className="bg-[#111827] text-slate-400 uppercase font-mono text-[10px]">
                        <tr><th className="px-3 py-3">Token</th><th className="px-3 py-3">State</th><th className="px-3 py-3">Used</th><th className="px-3 py-3">Expires</th><th className="px-3 py-3">Last used</th><th className="px-3 py-3" /></tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E293B]">
                        {tokens.length === 0 && <tr><td colSpan={6} className="px-3 py-6 text-center text-slate-500">No enrolment tokens yet.</td></tr>}
                        {tokens.map((t) => (
                            <tr key={t.id}>
                                <td className="px-3 py-2.5"><div className="text-slate-200">{t.name}</div><div className="text-[10px] font-mono text-slate-500">cge_{t.prefix}_…</div></td>
                                <td className={`px-3 py-2.5 ${TOKEN_CLS[t.state]}`}>{t.state.replace('_', ' ')}</td>
                                <td className="px-3 py-2.5 text-slate-300">{t.uses}{t.max_uses ? ` / ${t.max_uses}` : ''}</td>
                                <td className="px-3 py-2.5 text-slate-400">{fmtTime(t.expires_at)}</td>
                                <td className="px-3 py-2.5 text-slate-400">{ago(t.last_used_at)}</td>
                                <td className="px-3 py-2.5 text-right">{t.state === 'active' && <button onClick={() => revoke(t)} className="text-red-300 hover:text-red-200 cursor-pointer text-[11px]">Revoke</button>}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        </div>
    );
}

// ------------------------------------------------------------------ page

export default function EndpointsPage({ can, showToast, initialId = null }) {
    const [tab, setTab] = useState('devices');
    const [overview, setOverview] = useState(null);
    const [error, setError] = useState('');

    const loadOverview = useCallback(() => getEndpointOverview().then((o) => { setOverview(o); setError(''); }).catch((e) => setError(e.message)), []);
    useEffect(() => { loadOverview(); }, [loadOverview, tab]);

    const o = overview;
    return (
        <div className="space-y-5">
            <PageHead page="endpoints">
                <h1 className="text-xl font-semibold text-white">Endpoints</h1>
                <p className="text-xs text-slate-400">A lightweight agent on your servers and workstations reports health, installed software and OS security events (sign-ins, account and group changes, log clearing) into the SIEM. Monitoring only: it does not block threats and is not antivirus or EDR.</p>
            </PageHead>
            <Notice message={error} onClose={() => setError('')} />
            {o && (
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
                    {[['Online', o.online, 'text-emerald-300'], ['Offline', o.offline, o.offline ? 'text-amber-300' : 'text-white'],
                        ['Revoked', o.revoked, 'text-white'], ['Devices', o.total, 'text-white', o.limit ? `of ${o.limit} on your plan` : 'no plan limit'],
                        ['Security events (24h)', o.events_24h, 'text-white'], ['Inventory > 2 days old', o.stale_inventory, 'text-white']].map(([l, v, cls, sub]) => (
                        <div key={l} className={`${card} px-3 py-2.5`}>
                            <div className="text-[10px] uppercase font-mono text-slate-500">{l}</div>
                            <div className={`text-lg font-semibold ${cls}`}>{v}</div>
                            {sub && <div className="text-[10px] text-slate-500">{sub}</div>}
                        </div>
                    ))}
                </div>
            )}
            <div className="flex flex-wrap gap-2 border-b border-[#1E293B] pb-3">
                <button onClick={() => setTab('devices')} className={chip(tab === 'devices')}><Laptop className="w-3.5 h-3.5" />Devices</button>
                {can('endpoints:manage') && <button onClick={() => { setTab('enrol'); writeAddress('endpoints'); }} className={chip(tab === 'enrol')}><KeyRound className="w-3.5 h-3.5" />Enrol devices</button>}
            </div>
            {tab === 'devices' && <DevicesTab initialId={initialId} can={can} showToast={showToast} onChanged={loadOverview} onEnrol={() => { setTab('enrol'); writeAddress('endpoints'); }} />}
            {tab === 'enrol' && can('endpoints:manage') && <EnrolmentTab showToast={showToast} downloadUrl={o?.download_url} onChanged={loadOverview} />}
            <p className="text-[11px] text-slate-500 flex items-center gap-1.5"><CheckCircle2 className="w-3.5 h-3.5" />Devices that stop checking in raise an "Endpoint stopped reporting" SIEM detection (checked by the hourly maintenance tick; can be turned off under SIEM → Rules).</p>
        </div>
    );
}
