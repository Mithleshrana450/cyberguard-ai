import React, { useCallback, useEffect, useState } from 'react';
import { showOnce } from '../network/ui';
import {
    Activity, AlertTriangle, CheckCircle2, Copy, Database, KeyRound, ListChecks, Pause, Play, RefreshCw, Search,
    ShieldAlert, Trash2, X,
} from 'lucide-react';
import {
    getSiemOverview,
    listSiemDetections,
    getSiemDetection,
    changeSiemDetectionStatus,
    escalateSiemDetection,
    searchSiemLogs,
    getSiemLog,
    listSiemRules,
    setSiemRuleEnabled,
    listSiemSources,
    createSiemSource,
    revokeSiemSource,
    seedSiemDemo,
    deleteSiemDemo,
} from '../../api';
import PageHead from '../PageHead';
import { useRecordAddress, writeAddress } from '../../pageAddress';

const card = 'bg-[#0B1120] border border-[#1E293B] rounded-xl';
const input = 'px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500';
const btn = 'px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer disabled:opacity-50 flex items-center gap-1.5';
const ghost = 'px-3 py-2 rounded-lg border border-[#1E293B] text-xs text-slate-300 hover:text-white cursor-pointer flex items-center gap-1.5 disabled:opacity-50';
const chip = (on) => `px-3 py-1.5 rounded-lg text-xs font-medium border cursor-pointer ${on ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-400 hover:text-white'}`;

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const SEV_CLS = {
    critical: 'text-red-300 bg-red-500/15 border-red-500/30',
    high: 'text-orange-300 bg-orange-500/15 border-orange-500/30',
    medium: 'text-amber-300 bg-amber-500/15 border-amber-500/30',
    low: 'text-sky-300 bg-sky-500/15 border-sky-500/30',
    info: 'text-slate-300 bg-slate-500/15 border-slate-500/30',
};
const STATUS_LABEL = { new: 'New', acknowledged: 'Acknowledged', resolved: 'Resolved', false_positive: 'False positive' };
const STATUS_CLS = { new: 'text-red-300', acknowledged: 'text-amber-300', resolved: 'text-emerald-300', false_positive: 'text-slate-400' };
// Mirrors ALERT_TRANSITIONS in backend/app/services/siem_pipeline.py (the backend enforces it).
const NEXT = {
    new: ['acknowledged', 'resolved', 'false_positive'],
    acknowledged: ['new', 'resolved', 'false_positive'],
    resolved: ['new'],
    false_positive: ['new'],
};
const ACTION_LABEL = { new: 'Reopen', acknowledged: 'Acknowledge', resolved: 'Resolve', false_positive: 'False positive' };
const CATEGORIES = ['authentication', 'iam', 'audit', 'process', 'dns', 'network', 'file', 'cloud', 'other'];
const FORMATS = [
    ['linux_auth', 'Linux auth.log (sshd, sudo, useradd, usermod)'],
    ['windows_security', 'Windows Security events (JSON export)'],
    ['cloudtrail', 'AWS CloudTrail (records or {"Records": [...]})'],
    ['firewall', 'Firewall syslog lines (netfilter/UFW, pfSense, FortiGate, Cisco ASA)'],
    ['json', 'Generic JSON (timestamp, user, src_ip, action, outcome, message...)'],
];

const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString() : '—');
const Sev = ({ s }) => <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase ${SEV_CLS[s] || SEV_CLS.info}`}>{s}</span>;
const Demo = () => <span className="px-1.5 py-0.5 rounded border border-fuchsia-500/40 bg-fuchsia-500/15 text-fuchsia-300 text-[9px] font-bold tracking-wide">DEMO DATA</span>;

function Notice({ message, onClose }) {
    if (!message) return null;
    return (
        <div className="flex items-start gap-2 px-3 py-2 rounded-lg border border-red-500/30 bg-red-500/10 text-xs text-red-300">
            <AlertTriangle className="w-4 h-4 shrink-0" /><span className="flex-1">{message}</span>
            {onClose && <button onClick={onClose} className="cursor-pointer"><X className="w-3.5 h-3.5" /></button>}
        </div>
    );
}

function Tile({ label, value, sub, tone = 'text-white' }) {
    return (
        <div className={`${card} cg-lift p-4`}>
            <div className="text-[10px] uppercase font-mono text-slate-500">{label}</div>
            <div className={`text-2xl font-semibold mt-1 ${tone}`}>{value}</div>
            {sub && <div className="text-[11px] text-slate-500 mt-0.5">{sub}</div>}
        </div>
    );
}

// ------------------------------------------------------------------ detections

function DetectionDetail({ id, can, onChanged, onClose, showToast }) {
    const [alert, setAlert] = useState(null);
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const [pending, setPending] = useState(null);
    const [note, setNote] = useState('');
    const [openRaw, setOpenRaw] = useState(null);

    const load = useCallback(async () => {
        try { setAlert(await getSiemDetection(id)); setError(''); } catch (e) { setError(e.message); }
    }, [id]);
    useEffect(() => { load(); }, [load]);

    const change = async (to) => {
        if (to === 'false_positive' && note.trim().length < 5) { setError('Explain why this is a false positive (at least 5 characters).'); return; }
        setBusy(true);
        try {
            await changeSiemDetectionStatus(id, to, note.trim());
            setPending(null); setNote('');
            showToast?.(`Alert marked ${STATUS_LABEL[to].toLowerCase()}`);
            await load(); onChanged();
        } catch (e) { setError(e.message); } finally { setBusy(false); }
    };
    const escalate = async () => {
        setBusy(true);
        try {
            const r = await escalateSiemDetection(id);
            showToast?.(`Incident created (${r.incident_id.slice(0, 8)}) — see Incidents`);
            await load(); onChanged();
        } catch (e) { setError(e.message); } finally { setBusy(false); }
    };

    const canTriage = can('siem:triage');
    return (
        <div className={`${card} p-5 space-y-4`}>
            <div className="flex items-start justify-between gap-3">
                <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                        {alert && <Sev s={alert.severity} />}
                        {alert?.is_demo && <Demo />}
                        {alert && <span className={`text-xs font-medium ${STATUS_CLS[alert.status]}`}>{STATUS_LABEL[alert.status]}</span>}
                    </div>
                    <h2 className="text-sm font-semibold text-white">{alert?.title || 'Loading…'}</h2>
                </div>
                <button onClick={onClose} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <Notice message={error} onClose={() => setError('')} />
            {alert && (
                <>
                    <p className="text-xs text-slate-300 leading-relaxed">{alert.description}</p>
                    <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
                        <div><span className="text-slate-500">Rule</span><div className="text-slate-200">{alert.rule_name}</div></div>
                        <div><span className="text-slate-500">MITRE ATT&CK</span><div className="text-slate-200 font-mono">{alert.mitre || '—'}</div></div>
                        <div className="col-span-2"><span className="text-slate-500">Grouped by</span><div className="text-cyan-300 font-mono break-all">{alert.group_label}</div></div>
                        <div><span className="text-slate-500">Matching events</span><div className="text-slate-200">{alert.event_count}</div></div>
                        <div><span className="text-slate-500">Last seen</span><div className="text-slate-200">{fmtTime(alert.last_seen_at)}</div></div>
                        <div><span className="text-slate-500">First seen</span><div className="text-slate-200">{fmtTime(alert.first_seen_at)}</div></div>
                        {alert.incident_id && <div><span className="text-slate-500">Incident</span><div className="text-emerald-300 font-mono">{alert.incident_id.slice(0, 8)}</div></div>}
                        {alert.status_note && <div className="col-span-2"><span className="text-slate-500">Note</span><div className="text-slate-200">{alert.status_note}</div></div>}
                    </div>

                    {canTriage && (
                        <div className="space-y-2">
                            <div className="flex flex-wrap gap-2">
                                {NEXT[alert.status].map((to) => (
                                    <button key={to} disabled={busy} className={to === 'resolved' ? btn : ghost}
                                        onClick={() => (to === 'false_positive' || to === 'resolved' ? setPending(to) : change(to))}>
                                        {ACTION_LABEL[to]}
                                    </button>
                                ))}
                                {!alert.incident_id && can('incidents:create') && (
                                    <button disabled={busy} onClick={escalate} className={ghost}><ShieldAlert className="w-3.5 h-3.5" />Create incident</button>
                                )}
                            </div>
                            {pending && (
                                <div className="space-y-2">
                                    <textarea value={note} onChange={(e) => setNote(e.target.value)} rows={2} className={`${input} w-full`}
                                        placeholder={pending === 'false_positive' ? 'Why is this a false positive? (required)' : 'What was done? (optional)'} />
                                    <div className="flex gap-2">
                                        <button disabled={busy} onClick={() => change(pending)} className={btn}>Confirm: {ACTION_LABEL[pending]}</button>
                                        <button onClick={() => { setPending(null); setNote(''); }} className={ghost}>Cancel</button>
                                    </div>
                                </div>
                            )}
                        </div>
                    )}

                    <div>
                        <div className="text-[10px] uppercase font-mono text-slate-500 mb-2">Evidence (latest {alert.events.length} events)</div>
                        <div className="space-y-1 max-h-80 overflow-y-auto">
                            {alert.events.length === 0 && <div className="text-xs text-slate-500">Source events have been removed by retention.</div>}
                            {alert.events.map((e) => (
                                <div key={e.id} className="border border-[#1E293B] rounded-lg">
                                    <button onClick={() => setOpenRaw(openRaw === e.id ? null : e.id)} className="w-full text-left px-3 py-2 text-[11px] flex gap-2 cursor-pointer hover:bg-slate-800/40">
                                        <span className="font-mono text-slate-500 shrink-0">{fmtTime(e.event_time)}</span>
                                        <span className="text-slate-200 truncate">{e.message || `${e.action} ${e.outcome}`}</span>
                                    </button>
                                    {openRaw === e.id && <pre className="px-3 pb-2 text-[10px] text-slate-400 whitespace-pre-wrap break-all">{e.raw}</pre>}
                                </div>
                            ))}
                        </div>
                    </div>
                </>
            )}
        </div>
    );
}

function DetectionsTab({ initialId, can, showToast, refreshKey, onChanged }) {
    const [view, setView] = useState('open');
    const [severity, setSeverity] = useState('');
    const [q, setQ] = useState('');
    const [hideDemo, setHideDemo] = useState(false);
    const [data, setData] = useState({ items: [], total: 0 });
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');
    const [selected, setSelected] = useState(initialId);
    useRecordAddress('siem', selected);

    const load = useCallback(async () => {
        setLoading(true);
        try {
            setData(await listSiemDetections({ view, severity, q: q.trim(), include_demo: !hideDemo, limit: 100 }));
            setError('');
        } catch (e) { setError(e.message); } finally { setLoading(false); }
    }, [view, severity, q, hideDemo]);
    useEffect(() => { const t = setTimeout(load, q ? 300 : 0); return () => clearTimeout(t); }, [load, refreshKey, q]);

    return (
        <div className="grid grid-cols-1 xl:grid-cols-5 gap-4">
            <div className={`${selected ? 'xl:col-span-3' : 'xl:col-span-5'} space-y-3`}>
                <div className="flex flex-wrap items-center gap-2">
                    {[['open', 'Open'], ['closed', 'Closed'], ['all', 'All']].map(([v, l]) => (
                        <button key={v} onClick={() => setView(v)} className={chip(view === v)}>{l}</button>
                    ))}
                    <select value={severity} aria-label="Severity" onChange={(e) => setSeverity(e.target.value)} className={input}>
                        <option value="">All severities</option>
                        {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
                    </select>
                    <label className="flex items-center gap-1.5 text-xs text-slate-400 cursor-pointer">
                        <input type="checkbox" checked={hideDemo} onChange={(e) => setHideDemo(e.target.checked)} />Hide demo data
                    </label>
                    <div className="relative ml-auto">
                        <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-slate-500" />
                        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search title, IP, user…" aria-label="Search alerts" className={`${input} pl-8`} />
                    </div>
                </div>
                <Notice message={error} onClose={() => setError('')} />
                <div className={`${card} overflow-x-auto`}>
                    {data.items.length === 0 ? (
                        <div className="p-8 text-center text-xs text-slate-500">
                            {loading ? 'Loading…' : view === 'open' ? 'No open detections. Rules run automatically on every ingested batch.' : 'No detections.'}
                        </div>
                    ) : (
                        <table className="w-full text-left text-xs">
                            <thead className="bg-[#111827] text-slate-400 uppercase font-mono text-[10px]">
                                <tr><th className="px-4 py-3">Last seen</th><th className="px-4 py-3">Severity</th><th className="px-4 py-3">Detection</th><th className="px-4 py-3">Events</th><th className="px-4 py-3">Status</th></tr>
                            </thead>
                            <tbody className="divide-y divide-[#1E293B]">
                                {data.items.map((a) => (
                                    <tr key={a.id} onClick={() => setSelected(a.id)} className={`cursor-pointer transition ${selected === a.id ? 'bg-cyan-500/5' : 'hover:bg-slate-800/40'}`}>
                                        <td className="px-4 py-2.5 font-mono text-slate-400 whitespace-nowrap">{fmtTime(a.last_seen_at)}</td>
                                        <td className="px-4 py-2.5"><Sev s={a.severity} /></td>
                                        <td className="px-4 py-2.5">
                                            <div className="flex items-center gap-2"><span className="text-white">{a.rule_name}</span>{a.is_demo && <Demo />}</div>
                                            <div className="text-[11px] font-mono text-slate-500 truncate max-w-md">{a.group_label}</div>
                                        </td>
                                        <td className="px-4 py-2.5 text-slate-300">{a.event_count}</td>
                                        <td className={`px-4 py-2.5 ${STATUS_CLS[a.status]}`}>{STATUS_LABEL[a.status]}{a.incident_id ? ' · incident' : ''}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    )}
                </div>
                {data.total > data.items.length && <div className="text-[11px] text-slate-500">Showing {data.items.length} of {data.total}. Narrow the filters to see more.</div>}
            </div>
            {selected && (
                <div ref={showOnce} key={`at-${selected}`} className="xl:col-span-2">
                    <DetectionDetail key={selected} id={selected} can={can} showToast={showToast}
                        onChanged={() => { load(); onChanged(); }} onClose={() => setSelected(null)} />
                </div>
            )}
        </div>
    );
}

// ------------------------------------------------------------------ log search

function LogsTab({ refreshKey }) {
    const [q, setQ] = useState('');
    const [category, setCategory] = useState('');
    const [outcome, setOutcome] = useState('');
    const [hours, setHours] = useState(24);
    const [data, setData] = useState({ items: [], total: 0 });
    const [offset, setOffset] = useState(0);
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(false);
    const [raw, setRaw] = useState({});
    const [open, setOpen] = useState(null);
    const LIMIT = 50;

    const load = useCallback(async () => {
        setLoading(true);
        try {
            setData(await searchSiemLogs({ q: q.trim(), category, outcome, hours, limit: LIMIT, offset }));
            setError('');
        } catch (e) { setError(e.message); } finally { setLoading(false); }
    }, [q, category, outcome, hours, offset]);
    useEffect(() => { const t = setTimeout(load, q ? 300 : 0); return () => clearTimeout(t); }, [load, refreshKey, q]);
    useEffect(() => { setOffset(0); }, [q, category, outcome, hours]);

    const toggle = async (id) => {
        if (open === id) { setOpen(null); return; }
        setOpen(id);
        if (!raw[id]) {
            try { const e = await getSiemLog(id); setRaw((r) => ({ ...r, [id]: e.raw })); } catch (e) { setError(e.message); }
        }
    };

    return (
        <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                    <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-slate-500" />
                    <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search message, user, IP, host, domain…" aria-label="Search logs" className={`${input} pl-8 w-72`} />
                </div>
                <select value={category} aria-label="Category" onChange={(e) => setCategory(e.target.value)} className={input}>
                    <option value="">All categories</option>
                    {CATEGORIES.map((c) => <option key={c} value={c}>{c}</option>)}
                </select>
                <select value={outcome} aria-label="Outcome" onChange={(e) => setOutcome(e.target.value)} className={input}>
                    <option value="">Any outcome</option>
                    <option value="success">success</option><option value="failure">failure</option><option value="unknown">unknown</option>
                </select>
                <select value={hours} aria-label="Period" onChange={(e) => setHours(Number(e.target.value))} className={input}>
                    {[[1, 'Last hour'], [24, 'Last 24 hours'], [168, 'Last 7 days'], [720, 'Last 30 days'], [2160, 'Last 90 days']].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </select>
                <span className="text-[11px] text-slate-500 ml-auto">{loading ? 'Searching…' : `${data.total} events`}</span>
            </div>
            <Notice message={error} onClose={() => setError('')} />
            <div className={`${card} overflow-x-auto`}>
                {data.items.length === 0 ? (
                    <div className="p-8 text-center text-xs text-slate-500">{loading ? 'Loading…' : 'No events match. Connect a source in the Sources tab to start sending logs.'}</div>
                ) : (
                    <table className="w-full text-left text-xs">
                        <thead className="bg-[#111827] text-slate-400 uppercase font-mono text-[10px]">
                            <tr><th className="px-4 py-3">Time</th><th className="px-4 py-3">Category / action</th><th className="px-4 py-3">Outcome</th><th className="px-4 py-3">User</th><th className="px-4 py-3">Source IP</th><th className="px-4 py-3">Port</th><th className="px-4 py-3">Host</th><th className="px-4 py-3">Message</th></tr>
                        </thead>
                        <tbody className="divide-y divide-[#1E293B]">
                            {data.items.map((e) => (
                                <React.Fragment key={e.id}>
                                    <tr onClick={() => toggle(e.id)} className="hover:bg-slate-800/40 cursor-pointer">
                                        <td className="px-4 py-2 font-mono text-slate-400 whitespace-nowrap">{fmtTime(e.event_time)}</td>
                                        <td className="px-4 py-2 text-slate-200 whitespace-nowrap">{e.category} · {e.action}{e.is_demo && <span className="ml-2"><Demo /></span>}</td>
                                        <td className={`px-4 py-2 ${e.outcome === 'failure' ? 'text-red-300' : e.outcome === 'success' ? 'text-emerald-300' : 'text-slate-400'}`}>{e.outcome}</td>
                                        <td className="px-4 py-2 font-mono text-slate-200">{e.user_name || '—'}</td>
                                        <td className="px-4 py-2 font-mono text-cyan-400">{e.src_ip || '—'}</td>
                                        <td className="px-4 py-2 font-mono text-slate-300 whitespace-nowrap">{e.dst_port != null ? `${e.dst_port}${e.protocol ? `/${e.protocol}` : ''}` : (e.protocol || '—')}</td>
                                        <td className="px-4 py-2 font-mono text-slate-300">{e.host || '—'}</td>
                                        <td className="px-4 py-2 text-slate-400 truncate max-w-xs">{e.message}</td>
                                    </tr>
                                    {open === e.id && (
                                        <tr><td colSpan={8} className="px-4 py-2 bg-[#060A12]">
                                            <div className="text-[10px] text-slate-500 mb-1">Original record · {e.source_type}{e.source ? ` · ${e.source}` : ''} · received {fmtTime(e.received_at)}</div>
                                            <pre className="text-[10px] text-slate-300 whitespace-pre-wrap break-all">{raw[e.id] ?? 'Loading…'}</pre>
                                        </td></tr>
                                    )}
                                </React.Fragment>
                            ))}
                        </tbody>
                    </table>
                )}
            </div>
            {data.total > LIMIT && (
                <div className="flex items-center gap-2 text-xs">
                    <button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - LIMIT))} className={ghost}>Previous</button>
                    <button disabled={offset + LIMIT >= data.total} onClick={() => setOffset(offset + LIMIT)} className={ghost}>Next</button>
                    <span className="text-slate-500">{offset + 1}–{Math.min(offset + LIMIT, data.total)} of {data.total}</span>
                </div>
            )}
        </div>
    );
}

// ------------------------------------------------------------------ sources

function SourcesTab({ showToast, onChanged }) {
    const [keys, setKeys] = useState([]);
    const [name, setName] = useState('');
    const [created, setCreated] = useState(null);
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const [fmt, setFmt] = useState('linux_auth');

    const load = useCallback(async () => {
        try { setKeys(await listSiemSources()); setError(''); } catch (e) { setError(e.message); }
    }, []);
    useEffect(() => { load(); }, [load]);

    const create = async (e) => {
        e.preventDefault();
        if (!name.trim()) return;
        setBusy(true);
        try { setCreated(await createSiemSource(name.trim())); setName(''); await load(); onChanged(); } catch (err) { setError(err.message); } finally { setBusy(false); }
    };
    const revoke = async (k) => {
        if (!window.confirm(`Revoke "${k.name}"? Shippers using this key will be rejected immediately.`)) return;
        try { await revokeSiemSource(k.id); showToast?.('Key revoked'); await load(); onChanged(); } catch (err) { setError(err.message); }
    };
    const endpoint = `${window.location.origin}/api/v1/siem/ingest`;
    const keyText = created?.key || 'cgk_YOUR_KEY';
    const example = fmt === 'linux_auth'
        ? `tail -n 200 /var/log/auth.log | curl -sS -X POST "${endpoint}?format=linux_auth&source=$(hostname)" \\\n  -H "Authorization: Bearer ${keyText}" -H "Content-Type: text/plain" --data-binary @-`
        : fmt === 'firewall'
            ? `tail -n 200 /var/log/ufw.log | curl -sS -X POST "${endpoint}?format=firewall&source=$(hostname)" \\\n  -H "Authorization: Bearer ${keyText}" -H "Content-Type: text/plain" --data-binary @-`
            : `curl -sS -X POST "${endpoint}" \\\n  -H "Authorization: Bearer ${keyText}" -H "Content-Type: application/json" \\\n  -d '{"format": "${fmt}", "source": "my-source", "events": [ ... up to 500 records ... ]}'`;
    const copy = (text) => navigator.clipboard?.writeText(text).then(() => showToast?.('Copied'), () => setError('Copy failed — select the text and copy it manually.'));

    return (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="space-y-3">
                <form onSubmit={create} className={`${card} p-4 space-y-3`}>
                    <div className="text-sm font-semibold text-white flex items-center gap-2"><KeyRound className="w-4 h-4 text-cyan-400" />New ingest key</div>
                    <p className="text-[11px] text-slate-400">Each log source (a server, a cloud account, a collector) should get its own key so it can be revoked on its own. The key is shown once; only a hash is stored.</p>
                    <div className="flex gap-2">
                        <input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} placeholder="e.g. web servers (prod)" className={`${input} flex-1`} />
                        <button disabled={busy || !name.trim()} className={btn}>Create key</button>
                    </div>
                    {created && (
                        <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 space-y-2">
                            <div className="text-xs text-emerald-300 font-medium">Copy this key now — it will not be shown again.</div>
                            <div className="flex gap-2 items-center">
                                <code className="flex-1 text-[11px] text-white break-all font-mono">{created.key}</code>
                                <button type="button" onClick={() => copy(created.key)} className={ghost}><Copy className="w-3.5 h-3.5" />Copy</button>
                            </div>
                            <button type="button" onClick={() => setCreated(null)} className="text-[11px] text-slate-400 hover:text-white cursor-pointer">I have stored it</button>
                        </div>
                    )}
                </form>
                <Notice message={error} onClose={() => setError('')} />
                <div className={`${card} overflow-x-auto`}>
                    {keys.length === 0 ? <div className="p-6 text-center text-xs text-slate-500">No ingest keys yet.</div> : (
                        <table className="w-full text-left text-xs">
                            <thead className="bg-[#111827] text-slate-400 uppercase font-mono text-[10px]">
                                <tr><th className="px-4 py-3">Name</th><th className="px-4 py-3">Key</th><th className="px-4 py-3">Last used</th><th className="px-4 py-3" /></tr>
                            </thead>
                            <tbody className="divide-y divide-[#1E293B]">
                                {keys.map((k) => (
                                    <tr key={k.id} className={k.revoked_at ? 'opacity-50' : ''}>
                                        <td className="px-4 py-2.5 text-white">{k.name}</td>
                                        <td className="px-4 py-2.5 font-mono text-slate-400">cgk_{k.prefix}_…</td>
                                        <td className="px-4 py-2.5 text-slate-400">{k.revoked_at ? `Revoked ${fmtTime(k.revoked_at)}` : k.last_used_at ? fmtTime(k.last_used_at) : 'Never'}</td>
                                        <td className="px-4 py-2.5 text-right">
                                            {!k.revoked_at && <button onClick={() => revoke(k)} className="text-red-300 hover:text-red-200 cursor-pointer text-xs">Revoke</button>}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    )}
                </div>
            </div>
            <div className={`${card} p-4 space-y-3`}>
                <div className="text-sm font-semibold text-white">Send logs</div>
                <p className="text-[11px] text-slate-400">POST batches of up to 500 events (1 MB) to the ingest endpoint. The organization is taken from the key. Detection rules run on every batch.</p>
                <select value={fmt} aria-label="Log format" onChange={(e) => setFmt(e.target.value)} className={`${input} w-full`}>
                    {FORMATS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </select>
                <div className="relative">
                    <pre className="text-[10px] text-slate-300 bg-[#060A12] border border-[#1E293B] rounded-lg p-3 whitespace-pre-wrap break-all">{example}</pre>
                    <button onClick={() => copy(example)} className="absolute top-2 right-2 text-slate-500 hover:text-white cursor-pointer"><Copy className="w-3.5 h-3.5" /></button>
                </div>
                <p className="text-[11px] text-slate-500">For continuous shipping, run the command from cron or point a log forwarder (Fluent Bit / Vector HTTP output) at the endpoint with the same header. Responses report accepted and rejected records; HTTP 429 means the plan's daily limit or the per-key rate limit was reached — retry later.</p>
            </div>
        </div>
    );
}

// ------------------------------------------------------------------ rules

function RulesTab({ can, showToast, refreshKey }) {
    const [rules, setRules] = useState([]);
    const [error, setError] = useState('');
    const load = useCallback(async () => {
        try { setRules(await listSiemRules()); setError(''); } catch (e) { setError(e.message); }
    }, []);
    useEffect(() => { load(); }, [load, refreshKey]);
    const toggle = async (r) => {
        if (r.enabled && !window.confirm(`Disable "${r.name}"? It will stop raising alerts for your organization.`)) return;
        try { await setSiemRuleEnabled(r.id, !r.enabled); showToast?.(`${r.name} ${r.enabled ? 'disabled' : 'enabled'}`); await load(); } catch (e) { setError(e.message); }
    };
    return (
        <div className="space-y-3">
            <Notice message={error} onClose={() => setError('')} />
            <div className={`${card} overflow-x-auto`}>
                <table className="w-full text-left text-xs">
                    <thead className="bg-[#111827] text-slate-400 uppercase font-mono text-[10px]">
                        <tr><th className="px-4 py-3">Rule</th><th className="px-4 py-3">Severity</th><th className="px-4 py-3">MITRE</th><th className="px-4 py-3">Alerts (7d)</th><th className="px-4 py-3">Status</th></tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E293B]">
                        {rules.map((r) => (
                            <tr key={r.id}>
                                <td className="px-4 py-2.5"><div className="text-white">{r.name}</div><div className="text-[11px] text-slate-500">{r.description}</div></td>
                                <td className="px-4 py-2.5"><Sev s={r.severity} /></td>
                                <td className="px-4 py-2.5 font-mono text-slate-400">{r.mitre || '—'}</td>
                                <td className="px-4 py-2.5 text-slate-300">{r.alerts_7d}</td>
                                <td className="px-4 py-2.5">
                                    {can('siem:manage') ? (
                                        <button onClick={() => toggle(r)} className={`px-2.5 py-1 rounded border text-[11px] cursor-pointer ${r.enabled ? 'border-emerald-500/40 text-emerald-300' : 'border-slate-600 text-slate-400'}`}>{r.enabled ? 'Enabled' : 'Disabled'}</button>
                                    ) : <span className={r.enabled ? 'text-emerald-300' : 'text-slate-500'}>{r.enabled ? 'Enabled' : 'Disabled'}</span>}
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
            <p className="text-[11px] text-slate-500">Built-in rules are reviewed in code (backend/app/services/siem_rules.py). The malicious-indicator rule uses your organization's Threat Intelligence indicator list: active malicious or watchlisted indicators alert; allowlisted and expired ones never do.</p>
        </div>
    );
}

// ------------------------------------------------------------------ page

export default function SiemPage({ can, showToast, legacy, initialId = null }) {
    const [tab, setTab] = useState('detections');
    const [overview, setOverview] = useState(null);
    const [error, setError] = useState('');
    const [refreshKey, setRefreshKey] = useState(0);
    const [auto, setAuto] = useState(false);
    const [demoBusy, setDemoBusy] = useState(false);

    const loadOverview = useCallback(async () => {
        try { setOverview(await getSiemOverview()); setError(''); } catch (e) { setError(e.message); }
    }, []);
    useEffect(() => { loadOverview(); }, [loadOverview, refreshKey, tab]);
    useEffect(() => {
        if (!auto) return undefined;
        const t = setInterval(() => setRefreshKey((k) => k + 1), 30000);
        return () => clearInterval(t);
    }, [auto]);
    const refresh = () => setRefreshKey((k) => k + 1);

    const demo = async (load) => {
        if (!load && !window.confirm('Delete all DEMO DATA events and alerts for this organization?')) return;
        setDemoBusy(true);
        try {
            const r = load ? await seedSiemDemo() : await deleteSiemDemo();
            showToast?.(load ? `Demo data loaded: ${r.accepted} events, ${r.alerts_created} detections` : `Deleted ${r.events_deleted} demo events`);
            refresh();
        } catch (e) { setError(e.message); } finally { setDemoBusy(false); }
    };

    const sev = overview?.open_alerts_by_severity || {};
    const openTotal = Object.values(sev).reduce((a, b) => a + b, 0);
    const TABS = [
        ['detections', 'Detections', ShieldAlert],
        ['logs', 'Log search', Database],
        ...(can('siem:manage') ? [['sources', 'Sources', KeyRound]] : []),
        ['rules', 'Rules', ListChecks],
        ['signins', 'CyberGuard sign-ins', Activity],
    ];

    return (
        <div className="space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <PageHead page="siem">
                    <h1 className="text-xl font-semibold text-white">SIEM — Log Ingestion & Detection</h1>
                    <p className="text-xs text-slate-400">Send logs from your servers and cloud accounts; built-in rules raise detections you can triage and escalate to incidents.</p>
                </PageHead>
                <div className="flex items-center gap-2">
                    <button onClick={refresh} className={ghost}><RefreshCw className="w-3.5 h-3.5" />Refresh</button>
                    <button onClick={() => setAuto(!auto)} className={`${ghost} ${auto ? 'border-emerald-500/30 text-emerald-400' : ''}`}>
                        {auto ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}{auto ? 'Auto-refresh 30s' : 'Auto-refresh off'}
                    </button>
                </div>
            </div>
            <Notice message={error} onClose={() => setError('')} />

            {overview && (
                <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
                    <Tile label="Open detections" value={openTotal} tone={openTotal ? 'text-red-300' : 'text-white'}
                        sub={SEVERITIES.filter((s) => sev[s]).map((s) => `${sev[s]} ${s}`).join(' · ') || 'none'} />
                    <Tile label="Events (24h)" value={overview.events_24h.toLocaleString()}
                        sub={Object.entries(overview.events_24h_by_category).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([c, n]) => `${c} ${n}`).join(' · ') || 'no events'} />
                    <Tile label="Active sources" value={overview.active_sources} sub="ingest keys" />
                    <Tile label="Ingested today (UTC)" value={overview.events_today.toLocaleString()}
                        sub={overview.events_per_day_limit ? `of ${overview.events_per_day_limit.toLocaleString()} per day` : 'no plan limit'} />
                    <Tile label="Retention" value={overview.retention_days ? `${overview.retention_days} days` : 'Unlimited'} sub="raw events" />
                </div>
            )}

            {overview && (overview.has_demo_data || (overview.demo_allowed && can('siem:manage'))) && (
                <div className="flex flex-wrap items-center gap-3 px-4 py-3 rounded-xl border border-fuchsia-500/30 bg-fuchsia-500/5 text-xs">
                    <Demo />
                    <span className="text-fuchsia-200 flex-1">
                        {overview.has_demo_data
                            ? 'This organization contains generated demonstration events and detections. They are labelled DEMO DATA and are not real activity.'
                            : 'Load generated demonstration events to see the detection rules working. They are labelled DEMO DATA; not available in production.'}
                    </span>
                    {can('siem:manage') && overview.demo_allowed && !overview.has_demo_data && (
                        <button disabled={demoBusy} onClick={() => demo(true)} className={ghost}>Load demo data</button>
                    )}
                    {can('siem:manage') && overview.has_demo_data && (
                        <button disabled={demoBusy} onClick={() => demo(false)} className={ghost}><Trash2 className="w-3.5 h-3.5" />Delete demo data</button>
                    )}
                </div>
            )}

            <div className="flex flex-wrap gap-2 border-b border-[#1E293B] pb-3">
                {TABS.map(([id, label, Icon]) => (
                    <button key={id} onClick={() => { setTab(id); if (id !== 'detections') writeAddress('siem'); }} className={`${chip(tab === id)} flex items-center gap-1.5`}>
                        <Icon className="w-3.5 h-3.5" />{label}{id === 'detections' && openTotal > 0 ? ` (${openTotal})` : ''}
                    </button>
                ))}
            </div>

            {tab === 'detections' && <DetectionsTab initialId={initialId} can={can} showToast={showToast} refreshKey={refreshKey} onChanged={loadOverview} />}
            {tab === 'logs' && <LogsTab refreshKey={refreshKey} />}
            {tab === 'sources' && can('siem:manage') && <SourcesTab showToast={showToast} onChanged={loadOverview} />}
            {tab === 'rules' && <RulesTab can={can} showToast={showToast} refreshKey={refreshKey} />}
            {tab === 'signins' && (
                <div className="space-y-3">
                    <div className="flex items-center gap-2 text-[11px] text-slate-400"><CheckCircle2 className="w-3.5 h-3.5 text-cyan-400" />Sign-in attempts to CyberGuard itself by members of this organization, with built-in brute-force alerting.</div>
                    {legacy}
                </div>
            )}
        </div>
    );
}
