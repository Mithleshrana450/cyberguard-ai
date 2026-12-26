import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Pause, Pencil, Play, Plus, RefreshCw, Search, TerminalSquare, Trash2, X } from 'lucide-react';
import { createSource, deleteSource, getTraffic, listFlows, listSources, updateSource } from '../../api';
import { TrafficChart } from './NetworkCharts';
import { Notice, Tile, ago, btn, card, ghost, input } from './ui';

const PROTO = { 1: 'icmp', 6: 'tcp', 17: 'udp', 47: 'gre', 50: 'esp', 58: 'icmpv6', 132: 'sctp' };
const DIRECTION = { in: 'Inbound', out: 'Outbound', internal: 'Internal', external: 'Transit' };
const FORMATS = [
    ['auto', 'Detect automatically'],
    ['netfilter', 'Linux netfilter / UFW / firewalld'],
    ['pfsense', 'pfSense / OPNsense (filterlog)'],
    ['fortigate', 'FortiGate'],
    ['cisco_asa', 'Cisco ASA / FTD'],
];
const FORMAT_LABEL = Object.fromEntries(FORMATS);
const MIN_AGENT = '0.3.0';
const oldAgent = (v) => !v || v.localeCompare(MIN_AGENT, undefined, { numeric: true }) < 0;

export function fmtBytes(v) {
    if (v == null) return '—';
    const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    let i = 0;
    let n = v;
    while (n >= 1000 && i < units.length - 1) { n /= 1000; i += 1; }
    return `${i === 0 ? n : n >= 100 ? n.toFixed(0) : n.toFixed(1)} ${units[i]}`;
}
const iconBtn = 'p-1.5 rounded-lg border border-[#1E293B] text-slate-300 hover:text-white cursor-pointer';
const fmtCount = (n) => (n == null ? '—' : Number(n).toLocaleString());

// ---------------------------------------------------------------- traffic

const TOP_ROWS = 8;

function TopTable({ title, rows, total, cols, onPick }) {
    return (
        <div className={`${card} overflow-hidden`}>
            <div className="px-4 py-2.5 text-[10px] font-mono uppercase text-slate-500 border-b border-[#1E293B]">{title}</div>
            {rows.length === 0 ? <div className="px-4 py-6 text-center text-xs text-slate-500">Nothing in this period.</div> : (
                <ul className="divide-y divide-[#1E293B] text-xs">
                    {rows.slice(0, TOP_ROWS).map((r, i) => {
                        const body = (
                            <>
                                <div className="min-w-0 flex-1">
                                    <div className="font-mono text-slate-200 truncate">{cols.label(r)}</div>
                                    <div className="h-1 mt-1 rounded-full bg-[#1E293B]"><div className="h-1 rounded-full bg-[var(--series-1)]" style={{ width: `${total ? Math.max(1, (100 * r.bytes) / total) : 0}%` }} /></div>
                                </div>
                                <div className="shrink-0 text-right font-mono text-slate-300 whitespace-nowrap">{fmtBytes(r.bytes)}<div className="text-[10px] text-slate-500">{fmtCount(r.flows)} flows</div></div>
                            </>
                        );
                        return (
                            <li key={i}>
                                {onPick
                                    ? <button type="button" onClick={() => onPick(r)} className="w-full flex items-center gap-3 px-4 py-2 text-left hover:bg-[#111827] cursor-pointer" title="Show these conversations">{body}</button>
                                    : <div className="flex items-center gap-3 px-4 py-2">{body}</div>}
                            </li>
                        );
                    })}
                </ul>
            )}
            {rows.length > TOP_ROWS && <div className="px-4 py-2 text-[10px] text-slate-500 border-t border-[#1E293B]">{rows.length - TOP_ROWS} more in the conversations table below</div>}
        </div>
    );
}

export function TrafficTab({ goSources }) {
    const [hours, setHours] = useState(24);
    const [sourceId, setSourceId] = useState('');
    const [sources, setSources] = useState(null);
    const [traffic, setTraffic] = useState(null);
    const [flows, setFlows] = useState([]);
    const [filter, setFilter] = useState({ ip: '', port: '' });
    const [applied, setApplied] = useState({ ip: '', port: '' });
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(false);

    const load = useCallback(async () => {
        setLoading(true);
        try {
            const [src, t, f] = await Promise.all([
                listSources('flow'),
                getTraffic(hours, sourceId),
                listFlows({ hours, source_id: sourceId, ip: applied.ip.trim(), port: applied.port, limit: 100 }),
            ]);
            setSources(src);
            setTraffic(t);
            setFlows(f);
            setError('');
        } catch (err) { setError(err.message); } finally { setLoading(false); }
    }, [hours, sourceId, applied]);
    useEffect(() => { load(); const t = setInterval(load, 60000); return () => clearInterval(t); }, [load]);

    const pickIp = (r) => { setFilter((f) => ({ ...f, ip: r.ip })); setApplied((a) => ({ ...a, ip: r.ip })); };
    const pickPort = (r) => { if (r.port != null) { setFilter((f) => ({ ...f, port: String(r.port) })); setApplied((a) => ({ ...a, port: String(r.port) })); } };

    if (sources && sources.length === 0) {
        return (
            <div className={`${card} p-8 text-center text-xs text-slate-400 space-y-3`}>
                <p>No NetFlow / IPFIX exporters yet. Traffic views show what your routers, firewalls or switches <b>export</b> to a collector agent; nothing is estimated.</p>
                <button onClick={goSources} className={`${btn} mx-auto`}><Plus className="w-3.5 h-3.5" />Add a flow exporter</button>
            </div>
        );
    }
    const totals = traffic?.totals || {};
    const all = (totals.bytes_in || 0) + (totals.bytes_out || 0) + (totals.bytes_internal || 0) + (totals.bytes_external || 0);
    const srcTotal = traffic ? traffic.top_sources.reduce((a, r) => a + r.bytes, 0) : 0;
    const dstTotal = traffic ? traffic.top_destinations.reduce((a, r) => a + r.bytes, 0) : 0;
    const portTotal = traffic ? traffic.top_ports.reduce((a, r) => a + r.bytes, 0) : 0;
    return (
        <div className="space-y-4">
            <Notice message={error} onClose={() => setError('')} />
            <div className="flex flex-wrap items-center gap-2">
                <select value={hours} onChange={(e) => setHours(Number(e.target.value))} className={input} aria-label="Period">
                    {[1, 6, 24, 48].map((h) => <option key={h} value={h}>Last {h} h</option>)}
                </select>
                <select value={sourceId} onChange={(e) => setSourceId(e.target.value)} className={input} aria-label="Exporter">
                    <option value="">All exporters</option>
                    {(sources || []).map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
                </select>
                <button onClick={load} disabled={loading} className={ghost}><RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />Refresh</button>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
                <Tile label="Inbound" value={fmtBytes(totals.bytes_in)} sub="external → internal" />
                <Tile label="Outbound" value={fmtBytes(totals.bytes_out)} sub="internal → external" />
                <Tile label="Internal" value={fmtBytes(totals.bytes_internal)} sub="between private addresses" />
                <Tile label="Flows" value={fmtCount(totals.flows)} sub={`${fmtCount(totals.packets)} packets`} />
                <Tile label="Summaries" value={fmtCount(traffic?.buckets)} sub="5-minute periods received" />
            </div>
            <div className={`${card} p-4`}>{traffic ? <TrafficChart traffic={traffic} /> : <div className="py-10 text-center text-xs text-slate-500">Loading…</div>}</div>
            {traffic && (traffic.sampling_intervals.length > 0 || traffic.coverage_pct != null) && (
                <p className="text-[10px] text-slate-500">
                    {traffic.sampling_intervals.length > 0 && <>Exporters sample 1 in {traffic.sampling_intervals.join(', ')} packets: figures are shown as exported, <b>not scaled up</b>, so real volumes are higher. </>}
                    {traffic.coverage_pct != null && all > 0 && <>The top lists and flow table cover the largest conversations of each period ({traffic.coverage_pct}% of all bytes); totals and the chart include everything.</>}
                </p>
            )}
            {traffic && (
                <div className="grid md:grid-cols-3 gap-3">
                    <TopTable title="Top sources" rows={traffic.top_sources} total={srcTotal} cols={{ label: (r) => <>{r.ip}{!r.internal && <span className="ml-1.5 text-[10px] text-slate-500">external</span>}</> }} onPick={pickIp} />
                    <TopTable title="Top destinations" rows={traffic.top_destinations} total={dstTotal} cols={{ label: (r) => <>{r.ip}{!r.internal && <span className="ml-1.5 text-[10px] text-slate-500">external</span>}</> }} onPick={pickIp} />
                    <TopTable title="Top services" rows={traffic.top_ports} total={portTotal} cols={{ label: (r) => (r.port != null ? `${r.port}/${r.protocol}` : r.protocol) }} onPick={pickPort} />
                </div>
            )}
            <div className={`${card} overflow-x-auto`}>
                <form onSubmit={(e) => { e.preventDefault(); setApplied({ ...filter }); }} className="flex flex-wrap items-center gap-2 px-4 py-3 border-b border-[#1E293B]">
                    <span className="text-[10px] font-mono uppercase text-slate-500 mr-2">Conversations</span>
                    <input value={filter.ip} onChange={(e) => setFilter({ ...filter, ip: e.target.value })} placeholder="IP address" className={`${input} w-40`} aria-label="Filter by IP address" />
                    <input value={filter.port} onChange={(e) => setFilter({ ...filter, port: e.target.value.replace(/\D/g, '') })} placeholder="Port" className={`${input} w-20`} aria-label="Filter by port" />
                    <button type="submit" className={ghost}><Search className="w-3.5 h-3.5" />Filter</button>
                    {(applied.ip || applied.port) && <button type="button" onClick={() => { setFilter({ ip: '', port: '' }); setApplied({ ip: '', port: '' }); }} className={ghost}><X className="w-3.5 h-3.5" />Clear</button>}
                </form>
                {flows.length === 0 ? <div className="px-4 py-6 text-center text-xs text-slate-500">No conversations match.</div> : (
                    <table className="w-full text-left text-xs">
                        <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase"><tr><th className="px-4 py-2">Period</th><th className="px-4 py-2">Source</th><th className="px-4 py-2">Destination</th><th className="px-4 py-2">Service</th><th className="px-4 py-2">Direction</th><th className="px-4 py-2 text-right">Bytes</th><th className="px-4 py-2 text-right">Packets</th></tr></thead>
                        <tbody className="divide-y divide-[#1E293B]">
                            {flows.map((f, i) => (
                                <tr key={i}>
                                    <td className="px-4 py-2 text-slate-400 whitespace-nowrap">{new Date(f.bucket_start).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })}</td>
                                    <td className="px-4 py-2 font-mono text-slate-200">{f.src_ip}</td>
                                    <td className="px-4 py-2 font-mono text-slate-200">{f.dst_ip}</td>
                                    <td className="px-4 py-2 font-mono text-slate-300">{f.dst_port != null ? `${f.dst_port}/` : ''}{PROTO[f.protocol] || f.protocol}</td>
                                    <td className="px-4 py-2 text-slate-300">{DIRECTION[f.direction] || f.direction}</td>
                                    <td className="px-4 py-2 text-right font-mono text-slate-200">{fmtBytes(f.bytes)}</td>
                                    <td className="px-4 py-2 text-right font-mono text-slate-400">{fmtCount(f.packets)}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                )}
            </div>
            <p className="text-[10px] text-slate-500">Port scans, traffic to known-bad addresses (from your Threat Intel indicators) and large outbound transfers raise SIEM detections. The outbound threshold is set per exporter under Sources.</p>
        </div>
    );
}

// ---------------------------------------------------------------- sources

const BLANK = { kind: 'syslog', name: '', collector_id: '', address: '', syslog_format: 'auto', outbound_alert_mb: '' };

function SourceForm({ initial, collectors, onSaved, onCancel }) {
    const editing = !!initial?.id;
    const [f, setF] = useState(() => (editing
        ? { ...initial, name: initial.name || '', outbound_alert_mb: initial.outbound_alert_mb == null ? '0' : String(initial.outbound_alert_mb) }
        : { ...BLANK, collector_id: collectors[0]?.id || '' }));
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const set = (k) => (e) => setF({ ...f, [k]: e.target.value });

    const submit = async (e) => {
        e.preventDefault();
        setBusy(true);
        setError('');
        const body = { name: f.name.trim() || null, collector_id: f.collector_id, address: f.address.trim() };
        if (f.kind === 'syslog') body.syslog_format = f.syslog_format;
        if (f.kind === 'flow') body.outbound_alert_mb = f.outbound_alert_mb === '' ? 1000 : Number(f.outbound_alert_mb);
        try {
            const saved = editing ? await updateSource(initial.id, body) : await createSource({ ...body, kind: f.kind });
            onSaved(saved, editing);
        } catch (err) { setError(err.message); } finally { setBusy(false); }
    };
    return (
        <form onSubmit={submit} className={`${card} p-4 space-y-3`}>
            <div className="flex items-center justify-between">
                <div className="text-sm font-semibold text-white">{editing ? `Edit ${initial.name}` : 'Add a source'}</div>
                <button type="button" onClick={onCancel} className="text-slate-400 hover:text-white cursor-pointer" aria-label="Close"><X className="w-4 h-4" /></button>
            </div>
            <Notice message={error} />
            <div className="grid md:grid-cols-3 gap-3">
                <label className="text-[10px] text-slate-400 space-y-1"><span>Type</span>
                    <select value={f.kind} onChange={set('kind')} disabled={editing} className={`${input} w-full`}>
                        <option value="syslog">Firewall syslog</option>
                        <option value="flow">NetFlow / IPFIX exporter</option>
                    </select>
                </label>
                <label className="text-[10px] text-slate-400 space-y-1"><span>Sender address (IP or private network)</span>
                    <input required value={f.address} onChange={set('address')} placeholder="10.0.0.1 or 10.0.0.0/24" className={`${input} w-full font-mono`} />
                </label>
                <label className="text-[10px] text-slate-400 space-y-1"><span>Name (optional)</span>
                    <input value={f.name} onChange={set('name')} maxLength={120} placeholder="Edge firewall" className={`${input} w-full`} />
                </label>
                <label className="text-[10px] text-slate-400 space-y-1"><span>Collector that receives it</span>
                    <select required value={f.collector_id} onChange={set('collector_id')} className={`${input} w-full`}>
                        {collectors.map((c) => <option key={c.id} value={c.id}>{c.display_name || c.hostname}{oldAgent(c.agent_version) ? ` (agent ${c.agent_version || '?'}: update to ${MIN_AGENT})` : ''}</option>)}
                    </select>
                </label>
                {f.kind === 'syslog' ? (
                    <label className="text-[10px] text-slate-400 space-y-1"><span>Log format</span>
                        <select value={f.syslog_format} onChange={set('syslog_format')} className={`${input} w-full`}>
                            {FORMATS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                        </select>
                    </label>
                ) : (
                    <label className="text-[10px] text-slate-400 space-y-1"><span>Outbound alert per host, MB per 5 min (blank = 1000, 0 = off)</span>
                        <input value={f.outbound_alert_mb} onChange={(e) => setF({ ...f, outbound_alert_mb: e.target.value.replace(/\D/g, '') })} placeholder="1000" className={`${input} w-full font-mono`} />
                    </label>
                )}
            </div>
            <p className="text-[10px] text-slate-500">Only messages from this address are accepted; the collector drops anything else before reading it. Use a single address where you can. Networks must be private (10/8, 172.16/12, 192.168/16, fc00::/7) and no wider than /16 (IPv6 /48).</p>
            <div className="flex justify-end gap-2">
                <button type="button" onClick={onCancel} className={ghost}>Cancel</button>
                <button type="submit" disabled={busy || !f.collector_id} className={btn}>{editing ? 'Save' : 'Add source'}</button>
            </div>
        </form>
    );
}

function Setup({ source, collector }) {
    const port = source.listen_port ?? (source.kind === 'syslog' ? collector?.collector_syslog_port : collector?.collector_flow_port);
    const host = '<collector-ip>';
    const pre = 'mt-1 p-2 rounded bg-[#060A12] border border-[#1E293B] text-[10px] text-slate-300 font-mono whitespace-pre overflow-x-auto';
    const proto = source.kind === 'syslog' ? 'UDP and TCP' : 'UDP';
    return (
        <div className="px-4 py-3 bg-[#060A12]/60 text-[11px] text-slate-400 space-y-3">
            <div>
                <div className="text-slate-300 font-medium">1. Let the collector ({collector?.display_name || collector?.hostname || 'collector'}) receive {proto} {port} from {source.address} only</div>
                <div className={pre}>{source.kind === 'syslog'
                    ? `# Linux (ufw)\nsudo ufw allow proto udp from ${source.address} to any port ${port}\nsudo ufw allow proto tcp from ${source.address} to any port ${port}\n# Windows (PowerShell as administrator)\nNew-NetFirewallRule -DisplayName "CyberGuard syslog" -Direction Inbound -Protocol UDP -LocalPort ${port} -RemoteAddress ${source.address} -Action Allow\nNew-NetFirewallRule -DisplayName "CyberGuard syslog TCP" -Direction Inbound -Protocol TCP -LocalPort ${port} -RemoteAddress ${source.address} -Action Allow`
                    : `# Linux (ufw)\nsudo ufw allow proto udp from ${source.address} to any port ${port}\n# Windows (PowerShell as administrator)\nNew-NetFirewallRule -DisplayName "CyberGuard flows" -Direction Inbound -Protocol UDP -LocalPort ${port} -RemoteAddress ${source.address} -Action Allow`}</div>
            </div>
            <div>
                <div className="text-slate-300 font-medium">2. Point the device at the collector ({host}, port {port})</div>
                {source.kind === 'syslog' ? (
                    <div className={pre}>{`# pfSense / OPNsense: Status > System Logs > Settings > Remote Logging,\n#   remote server ${host}:${port}, include "Firewall events"\n# FortiGate CLI\nconfig log syslogd setting\n    set status enable\n    set server "${host}"\n    set port ${port}\nend\n# Cisco ASA\nlogging enable\nlogging trap informational\nlogging host inside ${host} udp/${port}\n# Linux (rsyslog: forwards kernel firewall logs over UDP)\necho 'kern.* @${host}:${port}' | sudo tee /etc/rsyslog.d/60-cyberguard.conf && sudo systemctl restart rsyslog`}</div>
                ) : (
                    <div className={pre}>{`# Linux router (softflowd, NetFlow v9)\nsudo softflowd -i eth0 -n ${host}:${port} -v 9\n# pfSense / OPNsense: install softflowd (pfSense) or use Reporting > NetFlow (OPNsense),\n#   destination ${host}:${port}, version 9 or IPFIX\n# Cisco IOS (classic NetFlow v5)\nip flow-export destination ${host} ${port}\nip flow-export version 5\ninterface GigabitEthernet0/0\n ip flow ingress\n ip flow egress`}</div>
                )}
            </div>
            <div>3. Within a minute of the collector's next check-in, "Last received" updates here. Problems such as a port already in use on the collector are shown in the status column.</div>
        </div>
    );
}

export function SourcesTab({ collectors, canManage, showToast, onChanged, goCollectors }) {
    const [sources, setSources] = useState([]);
    const [form, setForm] = useState(null);
    const [open, setOpen] = useState(null);
    const [error, setError] = useState('');
    const enabled = collectors.filter((c) => c.collector_enabled);
    const byId = Object.fromEntries(collectors.map((c) => [c.id, c]));

    const load = useCallback(async () => {
        try { setSources(await listSources()); } catch (err) { setError(err.message); }
    }, []);
    useEffect(() => { load(); const t = setInterval(load, 30000); return () => clearInterval(t); }, [load]);

    const saved = (s, editing) => {
        setForm(null);
        if (!editing) setOpen(s.id);
        showToast(editing ? `Saved ${s.name}` : `Added ${s.name}. Allow it through the collector's firewall (steps below).`);
        load();
        onChanged();
    };
    const toggle = async (s) => {
        try { await updateSource(s.id, { enabled: !s.enabled }); showToast(`${s.name} ${s.enabled ? 'paused' : 'resumed'}`); load(); } catch (err) { setError(err.message); }
    };
    const remove = async (s) => {
        if (!window.confirm(`Delete ${s.name}? The collector stops accepting data from ${s.address}, and the stored flow summaries for this source are deleted. SIEM log events already received are kept.`)) return;
        try { await deleteSource(s.id); showToast(`Deleted ${s.name}`); load(); onChanged(); } catch (err) { setError(err.message); }
    };

    return (
        <div className="space-y-4">
            <Notice message={error} onClose={() => setError('')} />
            <div className="flex flex-wrap items-start justify-between gap-3">
                <p className="text-xs text-slate-400 max-w-3xl">Firewalls send their logs (syslog) and routers send traffic summaries (NetFlow v5/v9, IPFIX) to one of your collector agents, which forwards them here. Firewall logs land in <b>SIEM → Logs</b>; flows feed the Traffic tab. Requires agent {MIN_AGENT} or newer on the collector.</p>
                {canManage && !form && (enabled.length > 0
                    ? <button onClick={() => setForm({})} className={btn}><Plus className="w-3.5 h-3.5" />Add source</button>
                    : <button onClick={goCollectors} className={ghost}>Turn on a collector first</button>)}
            </div>
            {form && <SourceForm key={form.id || 'new'} initial={form} collectors={enabled.length ? enabled : collectors} onSaved={saved} onCancel={() => setForm(null)} />}
            {sources.length === 0 ? (
                <div className={`${card} p-8 text-center text-xs text-slate-400`}>No sources yet.</div>
            ) : (
                <div className={`${card} overflow-x-auto`}>
                    <table className="w-full text-left text-xs">
                        <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase"><tr><th className="px-3 py-3">Source</th><th className="px-3 py-3">Sender</th><th className="px-3 py-3">Collector</th><th className="px-3 py-3">Last received</th><th className="px-3 py-3 text-right">Received</th><th className="px-3 py-3" /></tr></thead>
                        <tbody className="divide-y divide-[#1E293B]">
                            {sources.map((s) => {
                                const col = byId[s.collector_id];
                                return (
                                    <React.Fragment key={s.id}>
                                        <tr className={s.enabled ? '' : 'opacity-60'}>
                                            <td className="px-3 py-3 min-w-[170px]">
                                                <div className="text-white">{s.name}</div>
                                                <div className="text-[10px] text-slate-500">{s.kind === 'syslog' ? `Syslog · ${FORMAT_LABEL[s.syslog_format] || s.syslog_format}` : `Flows${s.sampling_interval ? ` · sampled 1:${s.sampling_interval}` : ''} · outbound alert ${s.outbound_alert_mb == null ? 'off' : `${s.outbound_alert_mb} MB`}`}{!s.enabled && ' · paused'}</div>
                                            </td>
                                            <td className="px-3 py-3 font-mono text-slate-300">{s.address}</td>
                                            <td className="px-3 py-3 text-slate-300">{s.collector_name || <span className="text-amber-300">none</span>}{s.listen_port && <span className="font-mono text-slate-500"> :{s.listen_port}</span>}
                                                {col && !col.collector_enabled && <div className="text-[10px] text-amber-300">collector mode off</div>}
                                                {col && col.collector_enabled && oldAgent(col.agent_version) && <div className="text-[10px] text-amber-300">update agent to {MIN_AGENT}</div>}
                                            </td>
                                            <td className="px-3 py-3 text-slate-300 whitespace-nowrap">{ago(s.last_received_at)}
                                            </td>
                                            <td className="px-3 py-3 text-right font-mono text-slate-300 whitespace-nowrap">{fmtCount(s.received_total)}
                                                <div className={`text-[10px] ${s.dropped_total ? 'text-amber-300' : 'text-slate-500'}`} title="Messages the collector or server discarded (rate limit, full queue, plan cap or unregistered sender)">{fmtCount(s.dropped_total)} dropped</div>
                                            </td>
                                            <td className="px-3 py-3">
                                                <div className="flex justify-end gap-1">
                                                    <button onClick={() => setOpen(open === s.id ? null : s.id)} className={`${iconBtn} ${open === s.id ? 'text-cyan-400 border-cyan-500/40' : ''}`} aria-expanded={open === s.id} aria-label={`Setup steps for ${s.name}`} title={open === s.id ? 'Hide setup steps' : 'Setup steps'}><TerminalSquare className="w-3.5 h-3.5" /></button>
                                                    {canManage && <>
                                                        <button onClick={() => setForm(s)} className={iconBtn} aria-label={`Edit ${s.name}`} title="Edit"><Pencil className="w-3.5 h-3.5" /></button>
                                                        <button onClick={() => toggle(s)} className={iconBtn} aria-label={s.enabled ? `Pause ${s.name}` : `Resume ${s.name}`} title={s.enabled ? 'Pause' : 'Resume'}>{s.enabled ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}</button>
                                                        <button onClick={() => remove(s)} className={`${iconBtn} hover:text-red-300`} aria-label={`Delete ${s.name}`} title="Delete"><Trash2 className="w-3.5 h-3.5" /></button>
                                                    </>}
                                                </div>
                                            </td>
                                        </tr>
                                        {s.last_error && (
                                            <tr className="!border-t-0"><td colSpan={6} className="px-3 pb-3 pt-0 max-w-0">
                                                <div className="flex items-start gap-1.5 text-[11px] text-red-300"><AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-px" /><span className="break-words">{s.last_error}</span></div>
                                            </td></tr>
                                        )}
                                        {open === s.id && <tr><td colSpan={6} className="p-0 max-w-0"><Setup source={s} collector={col} /></td></tr>}
                                    </React.Fragment>
                                );
                            })}
                        </tbody>
                    </table>
                </div>
            )}
            <p className="text-[10px] text-slate-500">Syslog has no sign-in of its own: only registered senders are accepted, each is rate-limited, and the listener ports should be reachable only from your network devices. Firewall denies feed the port-scan rules; flows feed scan, known-bad-address and large-outbound detections (SIEM → Rules).</p>
        </div>
    );
}
