import React, { useCallback, useEffect, useState } from 'react';
import {
    Activity, ArrowLeftRight, Bell, BellOff, Cable, Pause, Play, Plus, Radar, RefreshCw, Router, Search, Server, Trash2, X,
} from 'lucide-react';
import {
    getNetworkOverview,
    listCollectors,
    setCollectorEnabled,
    updateCollector,
    listMonitors,
    createMonitor,
    updateMonitor,
    deleteMonitor,
    getMonitorHistory,
    getMonitorInterfaces,
    setInterfaceAlert,
    getInterfaceSamples,
    runNetworkScan,
    listNetworkScans,
    getNetworkScan,
} from '../../api';
import { BandwidthChart, LatencyChart, fmtBps } from './NetworkCharts';
import { Badge, Notice, STATUS, Tile, ago, btn, card, chip, fmtTime, ghost, input } from './ui';
import { SourcesTab, TrafficTab } from './TelemetryTabs';

const TYPE_LABEL = { icmp: 'Ping', tcp: 'TCP port', snmp: 'SNMP' };
const OPER_CLS = { up: 'text-emerald-300', down: 'text-red-300', lowerLayerDown: 'text-red-300', dormant: 'text-slate-400' };
function uptime(sec) {
    if (sec == null) return '—';
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    return d ? `${d} d ${h} h` : `${h} h ${Math.floor((sec % 3600) / 60)} min`;
}
const target = (m) => (m.port && m.check_type === 'tcp' ? `${m.target}:${m.port}` : m.target);

// ---------------------------------------------------------------- monitors

const BLANK = { name: '', check_type: 'icmp', target: '', port: '', collector_id: '', snmp_profile: 'default', interval_seconds: '', latency_warn_ms: '' };

function AddMonitor({ collectors, onCreated, onCancel }) {
    const [f, setF] = useState({ ...BLANK, collector_id: collectors[0]?.id || '' });
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const set = (k) => (e) => setF((p) => ({ ...p, [k]: e.target.value }));
    const submit = async (e) => {
        e.preventDefault();
        setBusy(true);
        setError('');
        try {
            const body = { name: f.name, check_type: f.check_type, target: f.target.trim(), collector_id: f.collector_id };
            if (f.check_type !== 'icmp' && f.port) body.port = Number(f.port);
            if (f.check_type === 'snmp') body.snmp_profile = f.snmp_profile || 'default';
            if (f.interval_seconds) body.interval_seconds = Number(f.interval_seconds);
            if (f.latency_warn_ms) body.latency_warn_ms = Number(f.latency_warn_ms);
            onCreated(await createMonitor(body));
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };
    const minInterval = f.check_type === 'snmp' ? 60 : 30;
    return (
        <form onSubmit={submit} className={`${card} p-4 space-y-3`}>
            <div className="flex items-center justify-between"><div className="text-sm font-semibold text-white">Add monitor</div>
                <button type="button" onClick={onCancel} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button></div>
            <Notice message={error} />
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                <select value={f.check_type} aria-label="Check type" onChange={set('check_type')} className={input}>
                    <option value="icmp">Ping (ICMP): reachability, latency, loss</option>
                    <option value="tcp">TCP port: service accepting connections</option>
                    <option value="snmp">SNMP v2c: interfaces and bandwidth</option>
                </select>
                <input value={f.target} onChange={set('target')} required placeholder={f.check_type === 'snmp' ? 'Device IP, e.g. 192.168.1.1' : 'IP or hostname'} className={`${input} font-mono`} />
                {f.check_type !== 'icmp' ? (
                    <input value={f.port} onChange={set('port')} type="number" min="1" max="65535" required={f.check_type === 'tcp'} placeholder={f.check_type === 'snmp' ? 'Port (161)' : 'Port, e.g. 443'} className={input} />
                ) : <div />}
                <input value={f.name} onChange={set('name')} maxLength={120} placeholder="Name, e.g. Office router" className={input} />
                <select value={f.collector_id} aria-label="Collector" onChange={set('collector_id')} required className={input}>
                    {collectors.map((c) => <option key={c.id} value={c.id}>Run from {c.display_name || c.hostname}</option>)}
                </select>
                <input value={f.interval_seconds} onChange={set('interval_seconds')} type="number" min={minInterval} max="3600" placeholder={`Every … s (default ${f.check_type === 'snmp' ? 300 : 60})`} className={input} />
                {f.check_type === 'snmp' && (
                    <input value={f.snmp_profile} onChange={set('snmp_profile')} maxLength={40} placeholder="SNMP profile on the collector" className={`${input} font-mono`} />
                )}
                {f.check_type !== 'snmp' && (
                    <input value={f.latency_warn_ms} onChange={set('latency_warn_ms')} type="number" min="1" placeholder="Degraded above … ms (optional)" className={input} />
                )}
            </div>
            {f.check_type === 'snmp' && (
                <p className="text-[11px] text-slate-400">The community string never leaves the collector. Set it once on that machine:
                    <code className="ml-1 px-1.5 py-0.5 rounded bg-[#060A12] text-cyan-300">python -m cyberguard_agent snmp-profile set {f.snmp_profile || 'default'}</code>
                    {' '}from the agent's install folder with its <code className="text-cyan-300">--state-dir</code> (on Linux: <code className="text-cyan-300">cd /opt/cyberguard-agent</code>, then run it with <code className="text-cyan-300">sudo -u cyberguard-agent python3</code> and <code className="text-cyan-300">--state-dir /var/lib/cyberguard-agent</code>). SNMP is limited to private addresses.</p>
            )}
            <div className="flex justify-end"><button disabled={busy} className={btn}><Plus className="w-3.5 h-3.5" />{busy ? 'Adding…' : 'Add monitor'}</button></div>
        </form>
    );
}

function InterfaceRow({ iface, hours, canManage, onToggle }) {
    const [open, setOpen] = useState(false);
    const [samples, setSamples] = useState(null);
    const [error, setError] = useState('');
    const util = iface.speed_bps && (iface.in_bps != null || iface.out_bps != null)
        ? (100 * Math.max(iface.in_bps || 0, iface.out_bps || 0)) / iface.speed_bps : null;
    useEffect(() => {
        if (!open) return undefined;
        let live = true;
        setError('');
        getInterfaceSamples(iface.id, hours)
            .then((r) => { if (live) setSamples(r.points); })
            .catch((err) => { if (live) setError(err.message); });
        return () => { live = false; };
    }, [open, hours, iface.id, iface.updated_at]);
    const expand = () => setOpen((o) => !o);
    return (
        <>
            <tr className="hover:bg-slate-800/30 cursor-pointer" onClick={expand}>
                <td className="px-3 py-2 font-mono text-slate-500">{iface.if_index}</td>
                <td className="px-3 py-2"><div className="text-white font-mono">{iface.name || '—'}</div>{iface.alias && <div className="text-[10px] text-slate-500">{iface.alias}</div>}</td>
                <td className={`px-3 py-2 font-mono ${OPER_CLS[iface.oper_status] || 'text-slate-400'}`}>{iface.oper_status}{iface.admin_status !== 'up' && <span className="text-slate-500"> (admin {iface.admin_status})</span>}</td>
                <td className="px-3 py-2 font-mono text-slate-300">{fmtBps(iface.speed_bps)}</td>
                <td className="px-3 py-2 font-mono text-slate-300">{fmtBps(iface.in_bps)}</td>
                <td className="px-3 py-2 font-mono text-slate-300">{fmtBps(iface.out_bps)}</td>
                <td className="px-3 py-2 font-mono text-slate-400">{util == null ? '—' : `${util.toFixed(util < 1 ? 2 : 0)}%`}</td>
                <td className="px-3 py-2 font-mono text-slate-400">{iface.in_errors_per_min || iface.out_errors_per_min ? `${(iface.in_errors_per_min || 0) + (iface.out_errors_per_min || 0)}/min` : '0'}</td>
                <td className="px-3 py-2" onClick={(e) => e.stopPropagation()}>
                    {canManage ? (
                        <button onClick={() => onToggle(iface)} title={iface.alert_on_down ? 'Alerting when this link goes down' : 'Alert when this link goes down'}
                            className={`cursor-pointer ${iface.alert_on_down ? 'text-cyan-400' : 'text-slate-600 hover:text-slate-300'}`}>
                            {iface.alert_on_down ? <Bell className="w-4 h-4" /> : <BellOff className="w-4 h-4" />}
                        </button>
                    ) : iface.alert_on_down ? <Bell className="w-4 h-4 text-cyan-400" /> : null}
                </td>
            </tr>
            {open && (
                <tr><td colSpan={9} className="px-3 py-3 bg-[#060A12]">
                    <Notice message={error} />
                    {samples ? <BandwidthChart samples={samples} hours={hours} /> : !error && <div className="text-xs text-slate-500">Loading…</div>}
                </td></tr>
            )}
        </>
    );
}

function MonitorDetail({ monitor, collectors, canManage, onChanged, onDeleted, onClose, showToast }) {
    const [hours, setHours] = useState(24);
    const [history, setHistory] = useState(null);
    const [ifaces, setIfaces] = useState([]);
    const [error, setError] = useState('');
    const [edit, setEdit] = useState({ interval_seconds: monitor.interval_seconds, failure_threshold: monitor.failure_threshold, latency_warn_ms: monitor.latency_warn_ms ?? '', collector_id: monitor.collector_id || '' });

    const load = useCallback(async () => {
        setError('');
        try {
            const [h, i] = await Promise.all([getMonitorHistory(monitor.id, hours),
                monitor.check_type === 'snmp' ? getMonitorInterfaces(monitor.id) : Promise.resolve([])]);
            setHistory(h);
            setIfaces(i);
        } catch (err) { setError(err.message); }
    }, [monitor.id, monitor.check_type, hours]);
    useEffect(() => { load(); }, [load]);

    const patch = async (body, msg) => {
        try { onChanged(await updateMonitor(monitor.id, body)); showToast(msg); } catch (err) { setError(err.message); }
    };
    const save = () => patch({
        interval_seconds: Number(edit.interval_seconds), failure_threshold: Number(edit.failure_threshold),
        latency_warn_ms: edit.latency_warn_ms === '' ? null : Number(edit.latency_warn_ms),
        ...(edit.collector_id && edit.collector_id !== monitor.collector_id ? { collector_id: edit.collector_id } : {}),
    }, 'Monitor updated');
    const remove = async () => {
        if (!window.confirm(`Delete monitor "${monitor.name}" and its history?`)) return;
        try { await deleteMonitor(monitor.id); onDeleted(monitor.id); showToast('Monitor deleted'); } catch (err) { setError(err.message); }
    };
    const toggleIface = async (iface) => {
        try {
            const updated = await setInterfaceAlert(iface.id, !iface.alert_on_down);
            setIfaces((list) => list.map((x) => (x.id === updated.id ? updated : x)));
        } catch (err) { setError(err.message); }
    };

    return (
        <div className={`${card} p-5 space-y-4`}>
            <div className="flex items-start justify-between gap-3">
                <div>
                    <div className="text-[10px] font-mono uppercase text-slate-500">{TYPE_LABEL[monitor.check_type]} · {target(monitor)} · every {monitor.interval_seconds}s</div>
                    <div className="text-base font-semibold text-white">{monitor.name}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">Collected by <span className="text-slate-200">{monitor.collector_name || '—'}</span> · last result {ago(monitor.last_check_at)}{monitor.last_change_at && ` · state since ${fmtTime(monitor.last_change_at)}`}</div>
                    {monitor.last_error && monitor.status !== 'up' && <div className="text-[11px] text-red-300 mt-1">Last error: {monitor.last_error}</div>}
                </div>
                <div className="flex items-center gap-2"><Badge s={monitor.status} /><button onClick={onClose} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button></div>
            </div>
            <Notice message={error} onClose={() => setError('')} />

            <div className="flex flex-wrap items-center gap-2">
                {[1, 24, 168].map((h) => <button key={h} onClick={() => setHours(h)} className={chip(hours === h)}>{h === 168 ? '7 days' : `${h} h`}</button>)}
                <button onClick={load} className={ghost}><RefreshCw className="w-3.5 h-3.5" />Refresh</button>
                {history && (
                    <div className="ml-auto flex gap-4 text-xs text-slate-400">
                        <span>Uptime <span className="text-white font-mono">{history.uptime_pct == null ? '—' : `${history.uptime_pct}%`}</span></span>
                        <span>Avg latency <span className="text-white font-mono">{history.avg_latency_ms == null ? '—' : `${history.avg_latency_ms} ms`}</span></span>
                        <span>Checks <span className="text-white font-mono">{history.checks}</span></span>
                    </div>
                )}
            </div>
            {history ? <LatencyChart history={history} /> : <div className="text-xs text-slate-500">Loading…</div>}

            {monitor.check_type === 'snmp' && (
                <div className="space-y-2">
                    <div className="text-xs text-slate-400">
                        {monitor.sys_name ? <><span className="text-white font-mono">{monitor.sys_name}</span> · up {uptime(monitor.sys_uptime_seconds)}</> : 'No SNMP data yet.'}
                        {monitor.sys_descr && <div className="text-[10px] text-slate-500 truncate" title={monitor.sys_descr}>{monitor.sys_descr}</div>}
                    </div>
                    {ifaces.length > 0 && (
                        <div className="overflow-x-auto border border-[#1E293B] rounded-lg">
                            <table className="w-full text-left text-xs">
                                <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase">
                                    <tr><th className="px-3 py-2">#</th><th className="px-3 py-2">Interface</th><th className="px-3 py-2">Status</th><th className="px-3 py-2">Speed</th><th className="px-3 py-2">In</th><th className="px-3 py-2">Out</th><th className="px-3 py-2">Util.</th><th className="px-3 py-2">Errors</th><th className="px-3 py-2">Alert</th></tr>
                                </thead>
                                <tbody className="divide-y divide-[#1E293B]">
                                    {ifaces.map((i) => <InterfaceRow key={i.id} iface={i} hours={hours} canManage={canManage} onToggle={toggleIface} />)}
                                </tbody>
                            </table>
                        </div>
                    )}
                    {ifaces.length > 0 && <p className="text-[10px] text-slate-500">Click an interface to see its traffic for the selected period. Use the bell to raise a SIEM alert when a link goes down (only for links you choose, so desk ports don't create noise).</p>}
                </div>
            )}

            {canManage && (
                <div className="border-t border-[#1E293B] pt-3 flex flex-wrap items-end gap-2">
                    <label className="text-[10px] text-slate-500">Interval (s)<input type="number" value={edit.interval_seconds} onChange={(e) => setEdit({ ...edit, interval_seconds: e.target.value })} className={`${input} block w-24 mt-1`} /></label>
                    <label className="text-[10px] text-slate-500">Down after N failures<input type="number" min="1" max="10" value={edit.failure_threshold} onChange={(e) => setEdit({ ...edit, failure_threshold: e.target.value })} className={`${input} block w-24 mt-1`} /></label>
                    {monitor.check_type !== 'snmp' && <label className="text-[10px] text-slate-500">Degraded above (ms)<input type="number" value={edit.latency_warn_ms} onChange={(e) => setEdit({ ...edit, latency_warn_ms: e.target.value })} className={`${input} block w-28 mt-1`} /></label>}
                    <label className="text-[10px] text-slate-500">Collector<select value={edit.collector_id} onChange={(e) => setEdit({ ...edit, collector_id: e.target.value })} className={`${input} block mt-1`}>
                        {!monitor.collector_id && <option value="">—</option>}
                        {collectors.map((c) => <option key={c.id} value={c.id}>{c.display_name || c.hostname}</option>)}
                    </select></label>
                    <button onClick={save} className={btn}>Save</button>
                    <button onClick={() => patch({ enabled: !monitor.enabled }, monitor.enabled ? 'Monitor paused' : 'Monitor resumed')} className={ghost}>
                        {monitor.enabled ? <><Pause className="w-3.5 h-3.5" />Pause</> : <><Play className="w-3.5 h-3.5" />Resume</>}
                    </button>
                    <button onClick={remove} className={`${ghost} hover:!text-red-300`}><Trash2 className="w-3.5 h-3.5" />Delete</button>
                </div>
            )}
        </div>
    );
}

function MonitorsTab({ collectors, canManage, showToast, onCount, goCollectors }) {
    const [items, setItems] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const [filters, setFilters] = useState({ q: '', check_type: '', state: '' });
    const [adding, setAdding] = useState(false);
    const [selected, setSelected] = useState(null);
    const active = collectors.filter((c) => c.collector_enabled);

    const load = useCallback(async () => {
        setError('');
        try {
            const list = await listMonitors(filters);
            setItems(list);
            setSelected((s) => (s ? list.find((m) => m.id === s.id) || s : s));
        } catch (err) { setError(err.message); } finally { setLoading(false); }
    }, [filters]);
    useEffect(() => { load(); const t = setInterval(load, 30000); return () => clearInterval(t); }, [load]);

    const changed = (m) => { setItems((list) => list.map((x) => (x.id === m.id ? m : x))); setSelected(m); onCount(); };
    return (
        <div className="space-y-4">
            <Notice message={error} onClose={() => setError('')} />
            <div className="flex flex-wrap items-center gap-2">
                <div className="relative flex-1 min-w-[12rem]"><Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5" />
                    <input value={filters.q} aria-label="Search monitors" onChange={(e) => setFilters({ ...filters, q: e.target.value })} placeholder="Search name or target" className={`${input} pl-8 w-full`} /></div>
                <select value={filters.check_type} aria-label="Check type" onChange={(e) => setFilters({ ...filters, check_type: e.target.value })} className={input}>
                    <option value="">All types</option><option value="icmp">Ping</option><option value="tcp">TCP port</option><option value="snmp">SNMP</option>
                </select>
                <select value={filters.state} aria-label="State" onChange={(e) => setFilters({ ...filters, state: e.target.value })} className={input}>
                    <option value="">All states</option>{['up', 'degraded', 'down', 'stale', 'pending', 'paused', 'no_collector'].map((s) => <option key={s} value={s}>{STATUS[s][0]}</option>)}
                </select>
                <button onClick={load} className={ghost}><RefreshCw className="w-3.5 h-3.5" />Refresh</button>
                {canManage && active.length > 0 && <button onClick={() => setAdding(true)} className={btn}><Plus className="w-3.5 h-3.5" />Add monitor</button>}
            </div>
            {adding && <AddMonitor collectors={active} onCancel={() => setAdding(false)} onCreated={(m) => { setAdding(false); setItems((l) => [...l, m]); setSelected(m); onCount(); showToast(`Monitor "${m.name}" added`); }} />}

            {!loading && items.length === 0 && !adding ? (
                <div className={`${card} p-8 text-center space-y-3`}>
                    <Radar className="w-8 h-8 text-slate-600 mx-auto" />
                    {active.length === 0 ? (
                        <>
                            <div className="text-sm text-white">No collector yet</div>
                            <p className="text-xs text-slate-400 max-w-lg mx-auto">Checks run from inside your network, on an enrolled CyberGuard agent with <b>collector mode</b> turned on. Enrol a machine that stays on (a server or always-on PC) under Endpoints, then turn on collector mode for it.</p>
                            <button onClick={goCollectors} className={`${btn} mx-auto`}><Server className="w-3.5 h-3.5" />Choose a collector</button>
                        </>
                    ) : (
                        <>
                            <div className="text-sm text-white">No monitors yet</div>
                            <p className="text-xs text-slate-400">Watch routers, servers, printers or your internet link with ping, TCP port or SNMP checks.</p>
                            {canManage && <button onClick={() => setAdding(true)} className={`${btn} mx-auto`}><Plus className="w-3.5 h-3.5" />Add your first monitor</button>}
                        </>
                    )}
                </div>
            ) : (
                <div className={`${card} overflow-x-auto`}>
                    <table className="w-full text-left text-xs">
                        <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase">
                            <tr><th className="px-4 py-3">Monitor</th><th className="px-4 py-3">Type</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Latency</th><th className="px-4 py-3">Loss</th><th className="px-4 py-3">Last result</th><th className="px-4 py-3">Collector</th></tr>
                        </thead>
                        <tbody className="divide-y divide-[#1E293B]">
                            {loading && items.length === 0 && <tr><td colSpan={7} className="px-4 py-6 text-center text-slate-500">Loading…</td></tr>}
                            {items.map((m) => (
                                <tr key={m.id} onClick={() => setSelected(m)} className={`cursor-pointer hover:bg-slate-800/30 ${selected?.id === m.id ? 'bg-slate-800/40' : ''}`}>
                                    <td className="px-4 py-3"><div className="text-white">{m.name}</div><div className="font-mono text-[10px] text-slate-500">{target(m)}</div></td>
                                    <td className="px-4 py-3 text-slate-300">{TYPE_LABEL[m.check_type]}</td>
                                    <td className="px-4 py-3"><Badge s={m.status} /></td>
                                    <td className="px-4 py-3 font-mono text-slate-300">{m.last_latency_ms == null ? '—' : `${m.last_latency_ms} ms`}</td>
                                    <td className="px-4 py-3 font-mono text-slate-300">{m.last_loss_pct == null ? '—' : `${m.last_loss_pct}%`}</td>
                                    <td className="px-4 py-3 text-slate-400">{ago(m.last_check_at)}</td>
                                    <td className="px-4 py-3 text-slate-400">{m.collector_name || '—'}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
            {selected && (
                <MonitorDetail key={selected.id} monitor={selected} collectors={active} canManage={canManage} showToast={showToast}
                    onChanged={changed} onClose={() => setSelected(null)}
                    onDeleted={(id) => { setItems((l) => l.filter((x) => x.id !== id)); setSelected(null); onCount(); }} />
            )}
        </div>
    );
}

// ---------------------------------------------------------------- discovery

function DiscoveryTab({ collectors, canScan, serverSide, showToast }) {
    const active = collectors.filter((c) => c.collector_enabled);
    const [scans, setScans] = useState([]);
    const [detail, setDetail] = useState(null);
    const [error, setError] = useState('');
    const [form, setForm] = useState({ range: '192.168.1.0/24', collector: active[0]?.id || '', confirm: false });
    const [busy, setBusy] = useState(false);

    const load = useCallback(async () => {
        try { setScans(await listNetworkScans(50)); } catch (err) { setError(err.message); }
    }, []);
    useEffect(() => { load(); }, [load]);
    const busyScans = scans.some((s) => s.status === 'pending' || s.status === 'running');
    useEffect(() => {
        if (!busyScans) return undefined;
        const t = setInterval(async () => {
            await load();
            if (detail && (detail.status === 'pending' || detail.status === 'running')) {
                try { setDetail(await getNetworkScan(detail.id)); } catch { /* shown on next load */ }
            }
        }, 5000);
        return () => clearInterval(t);
    }, [busyScans, load, detail]);
    useEffect(() => { if (!form.collector && active[0]) setForm((f) => ({ ...f, collector: active[0].id })); }, [active, form.collector]);

    const run = async (e) => {
        e.preventDefault();
        setBusy(true);
        setError('');
        try {
            const scan = form.collector === 'server'
                ? await runNetworkScan(form.range.trim())
                : await runNetworkScan(form.range.trim(), form.collector, form.confirm);
            setDetail(scan);
            setScans((list) => [scan, ...list.filter((s) => s.id !== scan.id)]);
            showToast(scan.status === 'pending' ? 'Discovery queued: the collector picks it up within a minute' : `Scanned ${scan.target_range}`);
        } catch (err) { setError(err.message); } finally { setBusy(false); }
    };
    const open = async (id) => { try { setDetail(await getNetworkScan(id)); } catch (err) { setError(err.message); } };
    const name = (id) => { const c = collectors.find((x) => x.id === id); return c ? c.display_name || c.hostname : null; };

    return (
        <div className="space-y-4">
            <Notice message={error} onClose={() => setError('')} />
            {canScan && (
                <form onSubmit={run} className={`${card} p-4 space-y-3`}>
                    <div className="text-sm font-semibold text-white">Discover hosts</div>
                    <p className="text-[11px] text-slate-400">A TCP connect check of {18} common ports (SSH, RDP, HTTP(S), SMB, databases…) on each address, run by your collector from inside your network. Private IPv4 ranges only, up to /24 (254 addresses). Nothing is exploited or logged into.</p>
                    {active.length === 0 && !serverSide ? (
                        <p className="text-xs text-amber-300">Turn on collector mode for an enrolled device first (Collectors tab).</p>
                    ) : (
                        <>
                            <div className="flex flex-wrap gap-2">
                                <input value={form.range} onChange={(e) => setForm({ ...form, range: e.target.value })} placeholder="192.168.1.0/24" className={`${input} font-mono flex-1 min-w-[10rem]`} />
                                <select value={form.collector} aria-label="Collector" onChange={(e) => setForm({ ...form, collector: e.target.value })} className={input}>
                                    {active.map((c) => <option key={c.id} value={c.id}>From {c.display_name || c.hostname}</option>)}
                                    {serverSide && <option value="server">From the CyberGuard server (self-hosted)</option>}
                                </select>
                                <button disabled={busy || (form.collector !== 'server' && !form.confirm)} className={btn}><Radar className="w-3.5 h-3.5" />{busy ? 'Starting…' : 'Run discovery'}</button>
                            </div>
                            {form.collector !== 'server' && (
                                <label className="flex items-start gap-2 text-xs text-slate-300 cursor-pointer">
                                    <input type="checkbox" checked={form.confirm} onChange={(e) => setForm({ ...form, confirm: e.target.checked })} className="mt-0.5" />
                                    I confirm my organization owns this network or is explicitly authorized to scan it. (Recorded in the audit log.)
                                </label>
                            )}
                        </>
                    )}
                </form>
            )}
            <div className="grid grid-cols-1 lg:grid-cols-5 gap-4">
                <div className={`${card} lg:col-span-2 overflow-hidden`}>
                    <div className="p-3 border-b border-[#1E293B] text-xs font-semibold text-white flex items-center justify-between">History{busyScans && <span className="text-[10px] text-cyan-400 flex items-center gap-1"><RefreshCw className="w-3 h-3 animate-spin" />updating</span>}</div>
                    {scans.length === 0 ? <div className="p-6 text-center text-xs text-slate-500">No discovery scans yet.</div> : (
                        <div className="divide-y divide-[#1E293B] max-h-[28rem] overflow-y-auto">
                            {scans.map((s) => (
                                <button key={s.id} onClick={() => open(s.id)} className={`w-full p-3 text-left hover:bg-slate-800/30 text-xs cursor-pointer ${detail?.id === s.id ? 'bg-slate-800/40' : ''}`}>
                                    <div className="flex items-center justify-between"><span className="font-mono text-cyan-400">{s.target_range}</span><Badge s={s.status} /></div>
                                    <div className="text-[10px] text-slate-500 mt-1">{s.status === 'completed' ? `${s.hosts_up} hosts found · ` : ''}{name(s.collector_id) ? `via ${name(s.collector_id)} · ` : s.collector_id ? '' : 'server-side · '}{fmtTime(s.created_at)}</div>
                                </button>
                            ))}
                        </div>
                    )}
                </div>
                <div className={`${card} lg:col-span-3 overflow-hidden`}>
                    {!detail ? <div className="p-6 text-center text-xs text-slate-500">Select a scan to see the hosts found.</div> : (
                        <>
                            <div className="p-3 border-b border-[#1E293B] text-xs flex items-center justify-between">
                                <span className="font-mono text-white">{detail.target_range} <span className="text-slate-500">({detail.hosts_up}/{detail.hosts_scanned} responded)</span></span><Badge s={detail.status} />
                            </div>
                            {detail.error_message && <div className="p-3"><Notice message={detail.error_message} /></div>}
                            {(detail.status === 'pending' || detail.status === 'running') ? (
                                <div className="p-6 text-center text-xs text-slate-400">{detail.status === 'pending' ? 'Waiting for the collector to pick up the job…' : 'The collector is scanning…'}</div>
                            ) : (detail.hosts?.length || 0) === 0 ? (
                                <div className="p-6 text-center text-xs text-slate-500">No hosts with open ports were found.</div>
                            ) : (
                                <table className="w-full text-left text-xs">
                                    <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase"><tr><th className="px-4 py-2">IP address</th><th className="px-4 py-2">Hostname</th><th className="px-4 py-2">Open ports</th></tr></thead>
                                    <tbody className="divide-y divide-[#1E293B]">
                                        {detail.hosts.map((h) => {
                                            let ports = [];
                                            try { ports = JSON.parse(h.open_ports_json || '[]'); } catch { ports = []; }
                                            return (
                                                <tr key={h.id}><td className="px-4 py-2 font-mono text-cyan-400">{h.ip_address}</td><td className="px-4 py-2 font-mono text-white">{h.hostname || '—'}</td><td className="px-4 py-2 font-mono text-slate-300">{ports.length ? ports.join(', ') : '—'}</td></tr>
                                            );
                                        })}
                                    </tbody>
                                </table>
                            )}
                        </>
                    )}
                </div>
            </div>
        </div>
    );
}

// ---------------------------------------------------------------- collectors

function Ports({ c, canManage, onSaved, setError }) {
    const [edit, setEdit] = useState(null);
    if (!edit) {
        return (
            <div className="flex items-center gap-2 font-mono text-slate-300 whitespace-nowrap">
                <span title="Firewall syslog, UDP and TCP">syslog {c.collector_syslog_port}</span>
                <span className="text-slate-600">·</span>
                <span title="NetFlow / IPFIX, UDP">flow {c.collector_flow_port}</span>
                {canManage && <button onClick={() => setEdit({ syslog: String(c.collector_syslog_port), flow: String(c.collector_flow_port) })} className="text-[10px] text-cyan-400 hover:text-cyan-300 cursor-pointer font-sans">Change</button>}
            </div>
        );
    }
    const save = async (e) => {
        e.preventDefault();
        try {
            await updateCollector(c.id, { syslog_port: Number(edit.syslog), flow_port: Number(edit.flow) });
            setEdit(null);
            onSaved(`Listener ports saved for ${c.display_name || c.hostname}. The agent switches within about a minute; update the firewall rules on that machine to match.`);
        } catch (err) { setError(err.message); }
    };
    const num = (k) => (e) => setEdit({ ...edit, [k]: e.target.value.replace(/\D/g, '').slice(0, 5) });
    return (
        <form onSubmit={save} className="flex items-center gap-1.5">
            <input value={edit.syslog} onChange={num('syslog')} aria-label="Syslog port" className={`${input} w-20 py-1 font-mono`} />
            <input value={edit.flow} onChange={num('flow')} aria-label="Flow port" className={`${input} w-20 py-1 font-mono`} />
            <button type="submit" className="text-[10px] text-cyan-400 hover:text-cyan-300 cursor-pointer">Save</button>
            <button type="button" onClick={() => setEdit(null)} className="text-[10px] text-slate-400 hover:text-white cursor-pointer">Cancel</button>
        </form>
    );
}

function CollectorsTab({ collectors, canManage, onChanged, showToast }) {
    const [error, setError] = useState('');
    const toggle = async (c) => {
        const parts = [c.monitors > 0 && `${c.monitors} monitors stop running`, c.sources > 0 && `${c.sources} syslog/flow sources stop being received`].filter(Boolean);
        if (c.collector_enabled && parts.length && !window.confirm(`Turn off collector mode for ${c.display_name || c.hostname}? Its ${parts.join(' and ')} until you assign another collector.`)) return;
        try {
            await setCollectorEnabled(c.id, !c.collector_enabled);
            showToast(`Collector mode ${c.collector_enabled ? 'turned off' : 'turned on'} for ${c.display_name || c.hostname}`);
            onChanged();
        } catch (err) { setError(err.message); }
    };
    return (
        <div className="space-y-4">
            <Notice message={error} onClose={() => setError('')} />
            <p className="text-xs text-slate-400">Any enrolled agent can act as a collector. Pick machines that stay on and can reach the devices you want to watch. The agent starts running checks at its next heartbeat (within about a minute); no reinstall is needed. Agent 0.2.0 or newer is required (0.3.0 for firewall syslog and flows, which the collector receives on the listener ports below: 1024 or higher, as the agent does not run as root).</p>
            {collectors.length === 0 ? (
                <div className={`${card} p-8 text-center text-xs text-slate-400`}>No enrolled devices yet. Enrol one under <b>Endpoints → Enrol devices</b>, then come back here.</div>
            ) : (
                <div className={`${card} overflow-x-auto`}>
                    <table className="w-full text-left text-xs">
                        <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase"><tr><th className="px-4 py-3">Device</th><th className="px-4 py-3">Agent</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Monitors</th><th className="px-4 py-3">Sources</th><th className="px-4 py-3">Listener ports</th><th className="px-4 py-3">Collector mode</th></tr></thead>
                        <tbody className="divide-y divide-[#1E293B]">
                            {collectors.map((c) => {
                                const old = c.agent_version && c.agent_version.localeCompare('0.2.0', undefined, { numeric: true }) < 0;
                                return (
                                    <tr key={c.id}>
                                        <td className="px-4 py-3"><div className="text-white">{c.display_name || c.hostname}</div><div className="text-[10px] text-slate-500">{c.platform} · last seen {ago(c.last_seen_at)}</div></td>
                                        <td className={`px-4 py-3 font-mono ${old ? 'text-amber-300' : 'text-slate-300'}`} title={old ? 'Update the agent to 0.2.0+ to use collector mode' : ''}>{c.agent_version || '—'}</td>
                                        <td className="px-4 py-3"><Badge s={c.status} /></td>
                                        <td className="px-4 py-3 font-mono text-slate-300">{c.monitors}</td>
                                        <td className="px-4 py-3 font-mono text-slate-300">{c.sources}</td>
                                        <td className="px-4 py-3"><Ports c={c} canManage={canManage} setError={setError} onSaved={(m) => { showToast(m); onChanged(); }} /></td>
                                        <td className="px-4 py-3">
                                            {canManage ? (
                                                <button onClick={() => toggle(c)} role="switch" aria-checked={c.collector_enabled} className={`w-10 h-5 rounded-full relative transition-colors cursor-pointer ${c.collector_enabled ? 'bg-cyan-500' : 'bg-slate-700'}`}>
                                                    <span className={`absolute top-0.5 w-4 h-4 rounded-full bg-white transition-all ${c.collector_enabled ? 'left-5' : 'left-0.5'}`} />
                                                </button>
                                            ) : <span className="text-slate-300">{c.collector_enabled ? 'On' : 'Off'}</span>}
                                        </td>
                                    </tr>
                                );
                            })}
                        </tbody>
                    </table>
                </div>
            )}
        </div>
    );
}

// ---------------------------------------------------------------- page

export default function NetworkPage({ can, showToast }) {
    const canManage = can('network:manage');
    const canScan = can('network:scan');
    const [tab, setTab] = useState('monitors');
    const [overview, setOverview] = useState(null);
    const [collectors, setCollectors] = useState([]);
    const [error, setError] = useState('');

    const refresh = useCallback(async () => {
        try {
            const [ov, cols] = await Promise.all([getNetworkOverview(), listCollectors()]);
            setOverview(ov);
            setCollectors(cols);
        } catch (err) { setError(err.message); }
    }, []);
    useEffect(() => { refresh(); const t = setInterval(refresh, 30000); return () => clearInterval(t); }, [refresh]);

    const by = overview?.by_status || {};
    return (
        <div className="space-y-6">
            <div>
                <h1 className="text-xl font-semibold text-white flex items-center gap-2"><Router className="w-5 h-5 text-cyan-400" />Network Monitoring</h1>
                <p className="text-xs text-slate-400 mt-1">Availability, latency, SNMP interface data, firewall logs and flow summaries <b>collected</b> by your own agents inside your network. Nothing here is estimated: when a collector stops reporting, monitors show "No data" rather than a guess.</p>
            </div>
            <Notice message={error} onClose={() => setError('')} />
            <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
                <Tile label="Up" value={by.up ?? 0} tone="text-emerald-300" />
                <Tile label="Degraded" value={by.degraded ?? 0} tone={by.degraded ? 'text-amber-300' : 'text-white'} />
                <Tile label="Down" value={by.down ?? 0} tone={by.down ? 'text-red-300' : 'text-white'} />
                <Tile label="No data" value={(by.stale ?? 0) + (by.no_collector ?? 0)} sub="stale or no collector" />
                <Tile label="Collectors" value={overview ? `${overview.collectors_online}/${overview.collectors}` : '—'} sub="online / enabled" />
                <Tile label="Watched links down" value={overview?.interfaces_down ?? 0} tone={overview?.interfaces_down ? 'text-red-300' : 'text-white'}
                    sub={overview ? `${overview.monitors}${overview.limit != null ? ` of ${overview.limit}` : ''} monitors` : ''} />
            </div>
            <div className="flex flex-wrap gap-2 border-b border-[#1E293B] pb-3">
                <button onClick={() => setTab('monitors')} className={chip(tab === 'monitors')}><Activity className="w-3.5 h-3.5" />Monitors</button>
                <button onClick={() => setTab('discovery')} className={chip(tab === 'discovery')}><Radar className="w-3.5 h-3.5" />Discovery</button>
                <button onClick={() => setTab('traffic')} className={chip(tab === 'traffic')}><ArrowLeftRight className="w-3.5 h-3.5" />Traffic</button>
                <button onClick={() => setTab('sources')} className={chip(tab === 'sources')}><Cable className="w-3.5 h-3.5" />Sources</button>
                <button onClick={() => setTab('collectors')} className={chip(tab === 'collectors')}><Server className="w-3.5 h-3.5" />Collectors</button>
            </div>
            {tab === 'monitors' && <MonitorsTab collectors={collectors} canManage={canManage} showToast={showToast} onCount={refresh} goCollectors={() => setTab('collectors')} />}
            {tab === 'discovery' && <DiscoveryTab collectors={collectors} canScan={canScan} serverSide={!!overview?.server_side_scan} showToast={showToast} />}
            {tab === 'traffic' && <TrafficTab goSources={() => setTab('sources')} />}
            {tab === 'sources' && <SourcesTab collectors={collectors} canManage={canManage} showToast={showToast} onChanged={refresh} goCollectors={() => setTab('collectors')} />}
            {tab === 'collectors' && <CollectorsTab collectors={collectors} canManage={canManage} onChanged={refresh} showToast={showToast} />}
            <p className="text-[10px] text-slate-500">Outages raise SIEM detections "Network target unreachable" and "Watched network interface went down" (on/off under SIEM → Rules). Results are kept {overview?.retention_days ? `${overview.retention_days} days` : 'per your plan'}.</p>
        </div>
    );
}
