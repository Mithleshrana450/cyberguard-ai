import React, { useCallback, useEffect, useState } from 'react';
import {
    AlertTriangle, CheckCircle2, Download, ExternalLink, Eye, Plus, RefreshCw, Search, ShieldCheck, Star, Trash2, X,
} from 'lucide-react';
import {
    lookupIoc,
    getThreatHistory,
    getThreatProviders,
    listIocs,
    getIoc,
    getIocSummary,
    createIoc,
    importIocs,
    updateIoc,
    deleteIoc,
    recheckIoc,
    downloadIocsCsv,
} from '../../api';
import PageHead from '../PageHead';

const card = 'bg-[#0B1120] border border-[#1E293B] rounded-xl';
const input = 'px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500';
const btn = 'px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer disabled:opacity-50 flex items-center gap-1.5';
const ghost = 'px-3 py-2 rounded-lg border border-[#1E293B] text-xs text-slate-300 hover:text-white cursor-pointer flex items-center gap-1.5 disabled:opacity-50';
const chip = (on) => `px-3 py-1.5 rounded-lg text-xs font-medium border cursor-pointer ${on ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-400 hover:text-white'}`;

const VERDICT_CLS = {
    malicious: 'text-red-300 bg-red-500/15 border-red-500/30',
    suspicious: 'text-amber-300 bg-amber-500/15 border-amber-500/30',
    clean: 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30',
    unknown: 'text-slate-300 bg-slate-500/15 border-slate-500/30',
};
const VERDICT_LABEL = { malicious: 'Malicious', suspicious: 'Suspicious', clean: 'Clean / allowlisted', unknown: 'Unknown' };
const STATUS_LABEL = {
    ok: 'Answered', not_found: 'No record', not_configured: 'Not configured', rate_limited: 'Rate limited', error: 'Error',
};
const STATUS_CLS = {
    ok: 'text-cyan-300', not_found: 'text-slate-400', not_configured: 'text-slate-500', rate_limited: 'text-amber-300', error: 'text-red-300',
};
const PROVIDER_NAME = { virustotal: 'VirusTotal', abuseipdb: 'AbuseIPDB', otx: 'AlienVault OTX', urlhaus: 'URLhaus (abuse.ch)' };
const EXPIRY = [['', 'Default for type'], ['7', '7 days'], ['30', '30 days'], ['90', '90 days'], ['365', '1 year'], ['0', 'Never']];

const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString() : '—');
const fmtDate = (iso) => (iso ? new Date(iso).toLocaleDateString() : '—');
const Verdict = ({ v }) => <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase whitespace-nowrap ${VERDICT_CLS[v] || VERDICT_CLS.unknown}`}>{v === 'clean' ? 'clean' : v}</span>;
const safeHref = (url) => (/^https:\/\//i.test(url || '') ? url : null);

function detectType(value) {
    const v = value.trim().replace(/^hxxp/i, 'http').replace(/\[\.\]|\(\.\)/g, '.');
    if (/^https?:\/\//i.test(v)) return 'url';
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v) || (v.includes(':') && !v.includes('/'))) return 'ip';
    if (/^([a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(v)) return 'hash';
    return 'domain';
}

function Notice({ message, onClose, tone = 'error' }) {
    if (!message) return null;
    const cls = tone === 'error' ? 'border-red-500/30 bg-red-500/10 text-red-300' : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300';
    return (
        <div className={`flex items-start gap-2 px-3 py-2 rounded-lg border text-xs ${cls}`}>
            {tone === 'error' ? <AlertTriangle className="w-4 h-4 shrink-0" /> : <CheckCircle2 className="w-4 h-4 shrink-0" />}
            <span className="flex-1 whitespace-pre-wrap">{message}</span>
            {onClose && <button onClick={onClose} className="cursor-pointer"><X className="w-3.5 h-3.5" /></button>}
        </div>
    );
}

function ScoreBar({ score }) {
    const color = score >= 70 ? 'bg-red-500' : score >= 40 ? 'bg-amber-500' : 'bg-emerald-500';
    return (
        <div className="h-2 rounded-full bg-[#111827] overflow-hidden w-full">
            <div className={`h-full ${color}`} style={{ width: `${Math.max(2, Math.min(100, score))}%` }} />
        </div>
    );
}

// ------------------------------------------------------------------ lookup

function LookupResult({ result, canManage, onOpenIndicator }) {
    const providers = result.providers || [];
    return (
        <div className={`${card} p-5 space-y-4`}>
            <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                    <div className="text-[10px] uppercase font-mono text-slate-500">Indicator ({result.lookup_type}) · {fmtTime(result.created_at)}</div>
                    <div className="text-sm font-mono text-white break-all">{result.query_value}</div>
                </div>
                <div className="flex items-center gap-2"><Verdict v={result.verdict} />{result.confidence && <span className="text-[11px] text-slate-400">{result.confidence} confidence</span>}</div>
            </div>
            <div className="flex items-center gap-3">
                <span className="text-[11px] text-slate-400 w-20">Score {result.score ?? 0}/100</span>
                <ScoreBar score={result.score ?? 0} />
            </div>
            <div className="space-y-2">
                {providers.length === 0 && <p className="text-xs text-slate-400">{result.summary}</p>}
                {providers.map((p) => (
                    <div key={p.provider} className="border border-[#1E293B] rounded-lg px-3 py-2 flex flex-wrap items-start gap-x-3 gap-y-1">
                        <div className="w-36 shrink-0">
                            <div className="text-xs text-white">{PROVIDER_NAME[p.provider] || p.provider}</div>
                            <div className={`text-[10px] ${STATUS_CLS[p.status]}`}>{STATUS_LABEL[p.status] || p.status}</div>
                        </div>
                        <div className="flex-1 min-w-[12rem] text-[11px] text-slate-300">{p.summary}</div>
                        {p.status === 'ok' && <div className="flex items-center gap-2"><Verdict v={p.verdict} /><span className="text-[11px] font-mono text-slate-400">{p.score}</span></div>}
                        {safeHref(p.reference) && (
                            <a href={safeHref(p.reference)} target="_blank" rel="noopener noreferrer" className="text-[11px] text-cyan-400 hover:text-cyan-300 flex items-center gap-1">
                                View <ExternalLink className="w-3 h-3" />
                            </a>
                        )}
                    </div>
                ))}
            </div>
            <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                {['malicious', 'suspicious'].includes(result.verdict)
                    ? <>Tracked in your indicator list (unless it is full or carries your own verdict).</>
                    : <>Not added automatically: only malicious and suspicious results are tracked.</>}
                {canManage && <button onClick={() => onOpenIndicator(result.query_value, result.lookup_type)} className="text-cyan-400 hover:text-cyan-300 cursor-pointer">Open in Indicators →</button>}
            </div>
        </div>
    );
}

function LookupTab({ can, showToast, providers, onOpenIndicator }) {
    const [type, setType] = useState('auto');
    const [value, setValue] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [history, setHistory] = useState([]);
    const [selected, setSelected] = useState(null);

    const load = useCallback(async () => {
        try { const h = await getThreatHistory(50); setHistory(h); setSelected((s) => s || h[0] || null); } catch (e) { setError(e.message); }
    }, []);
    useEffect(() => { load(); }, [load]);

    const run = async (e) => {
        e?.preventDefault();
        const v = value.trim();
        if (!v || busy) return;
        setBusy(true); setError('');
        try {
            const r = await lookupIoc(type === 'auto' ? detectType(v) : type, v);
            setSelected(r);
            setHistory((h) => [r, ...h.filter((x) => x.id !== r.id)]);
            showToast?.(`Lookup complete: ${r.verdict}`);
        } catch (err) { setError(err.message); } finally { setBusy(false); }
    };

    const noneConfigured = providers && providers.every((p) => !p.configured);
    return (
        <div className="space-y-4">
            {noneConfigured && <Notice message="No reputation provider is configured, so lookups are unavailable. An administrator can add free API keys on the server (see the provider list above). Results are never guessed." />}
            <form onSubmit={run} className={`${card} p-4 flex flex-col sm:flex-row gap-2`}>
                <select value={type} aria-label="Type" onChange={(e) => setType(e.target.value)} className={input}>
                    <option value="auto">Auto-detect</option><option value="ip">IP</option><option value="domain">Domain</option><option value="url">URL</option><option value="hash">File hash</option>
                </select>
                <input value={value} onChange={(e) => setValue(e.target.value)} maxLength={2048} aria-label="Indicator to look up" placeholder="IP, domain, URL or MD5/SHA-1/SHA-256 hash (defanged hxxp://, [.] accepted)" className={`${input} flex-1 font-mono`} />
                <button disabled={busy || !value.trim() || !can('intel:query')} className={btn} title={can('intel:query') ? '' : 'Requires intel:query'}>
                    {busy && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}Look up
                </button>
            </form>
            <Notice message={error} onClose={() => setError('')} />
            <div className="grid grid-cols-1 xl:grid-cols-5 gap-4">
                <div className="xl:col-span-3">
                    {selected ? <LookupResult result={selected} canManage={can('intel:read')} onOpenIndicator={onOpenIndicator} />
                        : <div className={`${card} p-8 text-center text-xs text-slate-500`}>Look up an indicator to see what each provider knows about it.</div>}
                </div>
                <div className={`${card} xl:col-span-2 overflow-hidden`}>
                    <div className="px-4 py-3 text-[10px] uppercase font-mono text-slate-500 border-b border-[#1E293B]">Recent lookups</div>
                    <div className="max-h-[28rem] overflow-y-auto divide-y divide-[#1E293B]">
                        {history.length === 0 && <div className="p-4 text-xs text-slate-500">No lookups yet.</div>}
                        {history.map((h) => (
                            <button key={h.id} onClick={() => setSelected(h)} className={`w-full text-left px-4 py-2.5 flex items-center gap-2 cursor-pointer ${selected?.id === h.id ? 'bg-cyan-500/5' : 'hover:bg-slate-800/40'}`}>
                                <Verdict v={h.verdict} />
                                <span className="text-xs font-mono text-slate-200 truncate flex-1">{h.query_value}</span>
                                <span className="text-[10px] text-slate-500 whitespace-nowrap">{fmtDate(h.created_at)}</span>
                            </button>
                        ))}
                    </div>
                </div>
            </div>
        </div>
    );
}

// ------------------------------------------------------------------ indicators

function AddForm({ onDone, onCancel, initial }) {
    const [mode, setMode] = useState('single');
    const [value, setValue] = useState(initial?.value || '');
    const [text, setText] = useState('');
    const [verdict, setVerdict] = useState('malicious');
    const [tags, setTags] = useState('');
    const [description, setDescription] = useState('');
    const [watch, setWatch] = useState(false);
    const [expiry, setExpiry] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [result, setResult] = useState(null);

    const submit = async (e) => {
        e.preventDefault();
        setBusy(true); setError(''); setResult(null);
        const common = { verdict, tags, description, on_watchlist: watch, expires_in_days: expiry === '' ? null : Number(expiry) };
        try {
            if (mode === 'single') {
                await createIoc({ value: value.trim(), ioc_type: initial?.type || 'auto', ...common });
                onDone('Indicator added');
            } else {
                const r = await importIocs({ text, ioc_type: 'auto', ...common });
                setResult(r);
                if (r.created || r.updated) onDone(`Imported: ${r.created} new, ${r.updated} updated${r.invalid ? `, ${r.invalid} invalid` : ''}`, true);
            }
        } catch (err) { setError(err.message); } finally { setBusy(false); }
    };

    return (
        <form onSubmit={submit} className={`${card} p-4 space-y-3`}>
            <div className="flex items-center gap-2">
                <button type="button" onClick={() => setMode('single')} className={chip(mode === 'single')}>Single indicator</button>
                <button type="button" onClick={() => setMode('bulk')} className={chip(mode === 'bulk')}>Bulk import</button>
                <button type="button" onClick={onCancel} className="ml-auto text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            {mode === 'single' ? (
                <input value={value} onChange={(e) => setValue(e.target.value)} maxLength={2048} aria-label="Indicator to look up" required placeholder="e.g. 203.0.113.7, evil.example, hxxps://bad[.]example/x, a SHA-256…" className={`${input} w-full font-mono`} />
            ) : (
                <textarea value={text} onChange={(e) => setText(e.target.value)} rows={6} required placeholder={'One per line (commas/spaces also work, # starts a comment).\nDefanged values are accepted: hxxp://evil[.]example, 203.0.113[.]5\nUp to 1,000 per import.'} className={`${input} w-full font-mono`} />
            )}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <select value={verdict} aria-label="Verdict" onChange={(e) => setVerdict(e.target.value)} className={input}>
                    <option value="malicious">Malicious (alerts in SIEM)</option>
                    <option value="suspicious">Suspicious (alerts only if watchlisted)</option>
                    <option value="clean">Clean / allowlist (never alerts)</option>
                </select>
                <input value={tags} onChange={(e) => setTags(e.target.value)} maxLength={500} placeholder="Tags, comma separated" className={input} />
                <select value={expiry} aria-label="Expiry" onChange={(e) => setExpiry(e.target.value)} className={input}>
                    {EXPIRY.map(([v, l]) => <option key={v} value={v}>Expires: {l}</option>)}
                </select>
            </div>
            <input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={4000} placeholder="Description / source (optional)" className={`${input} w-full`} />
            <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer"><input type="checkbox" checked={watch} onChange={(e) => setWatch(e.target.checked)} />Add to watchlist (SIEM alerts on any sighting)</label>
            <Notice message={error} onClose={() => setError('')} />
            {result && (result.errors.length > 0) && (
                <Notice message={`${result.invalid} invalid:\n${result.errors.map((e) => `${e.value}: ${e.error}`).join('\n')}`} />
            )}
            <button disabled={busy} className={btn}>{busy && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}{mode === 'single' ? 'Add indicator' : 'Import'}</button>
        </form>
    );
}

function IocDetail({ id, can, showToast, onChanged, onClose }) {
    const [ioc, setIoc] = useState(null);
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const [form, setForm] = useState(null);

    useEffect(() => {
        let alive = true;
        getIoc(id).then((r) => {
            if (!alive) return;
            setIoc(r);
            setForm({ verdict: r.verdict, tags: r.tags.join(', '), description: r.description, expiry: '' });
        }).catch((e) => alive && setError(e.message));
        return () => { alive = false; };
    }, [id]);

    const save = async (changes, msg) => {
        setBusy(true); setError('');
        try { const r = await updateIoc(id, changes); setIoc(r); showToast?.(msg); onChanged(); } catch (e) { setError(e.message); } finally { setBusy(false); }
    };
    const recheck = async () => {
        setBusy(true); setError('');
        try {
            const r = await recheckIoc(id);
            showToast?.(`Rechecked: providers say ${r.verdict} (score ${r.score})`);
            setIoc(await getIoc(id)); onChanged();
        } catch (e) { setError(e.message); } finally { setBusy(false); }
    };
    const remove = async () => {
        if (!window.confirm(`Delete indicator ${ioc.value}? It will stop matching SIEM events.`)) return;
        setBusy(true);
        try { await deleteIoc(id); showToast?.('Indicator deleted'); onChanged(); onClose(); } catch (e) { setError(e.message); setBusy(false); }
    };

    const canManage = can('intel:manage');
    return (
        <div className={`${card} p-5 space-y-4`}>
            <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                    <div className="text-[10px] uppercase font-mono text-slate-500">{ioc?.ioc_type} · source: {ioc?.source}</div>
                    <div className="text-sm font-mono text-white break-all">{ioc?.value || 'Loading…'}</div>
                </div>
                <button onClick={onClose} className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
            </div>
            <Notice message={error} onClose={() => setError('')} />
            {ioc && (
                <>
                    <div className="flex flex-wrap items-center gap-2">
                        <Verdict v={ioc.verdict} />
                        {ioc.on_watchlist && <span className="text-[11px] text-amber-300 flex items-center gap-1"><Star className="w-3 h-3" />Watchlist</span>}
                        {ioc.expired && <span className="text-[11px] text-red-300">Expired</span>}
                    </div>
                    <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
                        <div><span className="text-slate-500">Provider score</span><div className="text-slate-200">{ioc.last_checked_at ? `${ioc.score}/100 (${ioc.confidence || '—'})` : 'Never checked'}</div></div>
                        <div><span className="text-slate-500">Last checked</span><div className="text-slate-200">{fmtTime(ioc.last_checked_at)}</div></div>
                        <div><span className="text-slate-500">SIEM sightings</span><div className="text-slate-200">{ioc.hit_count}{ioc.last_hit_at ? ` · last ${fmtTime(ioc.last_hit_at)}` : ''}</div></div>
                        <div><span className="text-slate-500">Expires</span><div className="text-slate-200">{ioc.expires_at ? fmtDate(ioc.expires_at) : 'Never'}</div></div>
                        <div><span className="text-slate-500">Added</span><div className="text-slate-200">{fmtDate(ioc.created_at)}</div></div>
                    </div>
                    {!canManage && ioc.description && <p className="text-xs text-slate-300">{ioc.description}</p>}
                    {canManage && form && (
                        <div className="space-y-2">
                            <div className="grid grid-cols-2 gap-2">
                                <select value={form.verdict} aria-label="Verdict" onChange={(e) => setForm({ ...form, verdict: e.target.value })} className={input}>
                                    {Object.entries(VERDICT_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                                </select>
                                <select value={form.expiry} aria-label="Expiry" onChange={(e) => setForm({ ...form, expiry: e.target.value })} className={input}>
                                    <option value="">Keep expiry</option>
                                    {EXPIRY.slice(1).map(([v, l]) => <option key={v} value={v}>Expires: {l}</option>)}
                                </select>
                            </div>
                            <input value={form.tags} onChange={(e) => setForm({ ...form, tags: e.target.value })} maxLength={500} placeholder="Tags" className={`${input} w-full`} />
                            <textarea value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} rows={2} maxLength={4000} placeholder="Description" className={`${input} w-full`} />
                            <div className="flex flex-wrap gap-2">
                                <button disabled={busy} className={btn} onClick={() => save({
                                    verdict: form.verdict, tags: form.tags, description: form.description,
                                    ...(form.expiry !== '' ? { expires_in_days: Number(form.expiry) } : {}),
                                }, 'Indicator saved')}>Save</button>
                                <button disabled={busy} className={ghost} onClick={() => save({ on_watchlist: !ioc.on_watchlist }, ioc.on_watchlist ? 'Removed from watchlist' : 'Added to watchlist')}>
                                    <Star className="w-3.5 h-3.5" />{ioc.on_watchlist ? 'Unwatch' : 'Watch'}
                                </button>
                                {can('intel:query') && <button disabled={busy} className={ghost} onClick={recheck}><RefreshCw className="w-3.5 h-3.5" />Recheck</button>}
                                <button disabled={busy} className={`${ghost} text-red-300`} onClick={remove}><Trash2 className="w-3.5 h-3.5" />Delete</button>
                            </div>
                            {ioc.source !== 'lookup' && <p className="text-[10px] text-slate-500">Your verdict is kept when providers are rechecked; only score and provider data refresh.</p>}
                        </div>
                    )}
                </>
            )}
        </div>
    );
}

function IndicatorsTab({ can, showToast, initialQuery, initialAdd }) {
    const [q, setQ] = useState(initialQuery || '');
    const [type, setType] = useState('');
    const [verdict, setVerdict] = useState('');
    const [watchOnly, setWatchOnly] = useState(false);
    const [state, setState] = useState('active');
    const [tag, setTag] = useState('');
    const [data, setData] = useState({ items: [], total: 0 });
    const [summary, setSummary] = useState(null);
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(false);
    const [selected, setSelected] = useState(null);
    const [adding, setAdding] = useState(initialAdd || null);
    const [offset, setOffset] = useState(0);
    const LIMIT = 50;

    const load = useCallback(async () => {
        setLoading(true);
        try {
            const [list, s] = await Promise.all([
                listIocs({ q: q.trim(), ioc_type: type, verdict, watchlist: watchOnly ? true : '', state, tag, limit: LIMIT, offset }),
                getIocSummary(),
            ]);
            setData(list); setSummary(s); setError('');
        } catch (e) { setError(e.message); } finally { setLoading(false); }
    }, [q, type, verdict, watchOnly, state, tag, offset]);
    useEffect(() => { const t = setTimeout(load, q ? 300 : 0); return () => clearTimeout(t); }, [load, q]);
    useEffect(() => { setOffset(0); }, [q, type, verdict, watchOnly, state, tag]);

    const exportCsv = async () => { try { await downloadIocsCsv(); } catch (e) { setError(e.message); } };
    const by = summary?.by_verdict || {};

    return (
        <div className="space-y-4">
            {summary && (
                <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-2">
                    {[['Indicators', summary.total, summary.limit ? `of ${summary.limit.toLocaleString()}` : 'no plan limit'],
                        ['Malicious', by.malicious || 0], ['Suspicious', by.suspicious || 0], ['Allowlisted', by.clean || 0],
                        ['Watchlist', summary.watchlist], ['Expired', summary.expired], ['Seen in SIEM (7d)', summary.hits_7d]].map(([l, v, sub]) => (
                        <div key={l} className={`${card} px-3 py-2.5`}>
                            <div className="text-[10px] uppercase font-mono text-slate-500">{l}</div>
                            <div className="text-lg font-semibold text-white">{v}</div>
                            {sub && <div className="text-[10px] text-slate-500">{sub}</div>}
                        </div>
                    ))}
                </div>
            )}
            <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                    <Search className="w-3.5 h-3.5 absolute left-2.5 top-2.5 text-slate-500" />
                    <input value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search indicators" placeholder="Search value, tag, description…" className={`${input} pl-8 w-64`} />
                </div>
                <select value={type} aria-label="Type" onChange={(e) => setType(e.target.value)} className={input}>
                    <option value="">All types</option><option value="ip">IP</option><option value="domain">Domain</option><option value="url">URL</option><option value="hash">Hash</option>
                </select>
                <select value={verdict} aria-label="Verdict" onChange={(e) => setVerdict(e.target.value)} className={input}>
                    <option value="">All verdicts</option>
                    {Object.entries(VERDICT_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </select>
                <select value={state} aria-label="State" onChange={(e) => setState(e.target.value)} className={input}>
                    <option value="active">Active</option><option value="expired">Expired</option><option value="">Active + expired</option>
                </select>
                <label className="flex items-center gap-1.5 text-xs text-slate-400 cursor-pointer"><input type="checkbox" checked={watchOnly} onChange={(e) => setWatchOnly(e.target.checked)} />Watchlist only</label>
                {tag && <button onClick={() => setTag('')} className={chip(true)}>tag: {tag} ×</button>}
                <div className="ml-auto flex gap-2">
                    {can('intel:manage') && <button onClick={() => setAdding({})} className={btn}><Plus className="w-3.5 h-3.5" />Add / import</button>}
                    <button onClick={exportCsv} className={ghost}><Download className="w-3.5 h-3.5" />CSV</button>
                </div>
            </div>
            {adding && (
                <AddForm initial={adding} onCancel={() => setAdding(null)} onDone={(msg, keepOpen) => { showToast?.(msg); if (!keepOpen) setAdding(null); load(); }} />
            )}
            <Notice message={error} onClose={() => setError('')} />
            <div className="grid grid-cols-1 xl:grid-cols-5 gap-4">
                <div className={`${selected ? 'xl:col-span-3' : 'xl:col-span-5'} space-y-2`}>
                    <div className={`${card} overflow-x-auto`}>
                        {data.items.length === 0 ? (
                            <div className="p-8 text-center text-xs text-slate-500">{loading ? 'Loading…' : 'No indicators match. Malicious lookups are added automatically; you can also add or import your own.'}</div>
                        ) : (
                            <table className="w-full text-left text-xs">
                                <thead className="bg-[#111827] text-slate-400 uppercase font-mono text-[10px]">
                                    <tr><th className="px-3 py-3">Indicator</th><th className="px-3 py-3">Verdict</th><th className="px-3 py-3">Score</th><th className="px-3 py-3">Tags</th><th className="px-3 py-3">Expires</th><th className="px-3 py-3">Sightings</th></tr>
                                </thead>
                                <tbody className="divide-y divide-[#1E293B]">
                                    {data.items.map((i) => (
                                        <tr key={i.id} onClick={() => setSelected(i.id)} className={`cursor-pointer ${selected === i.id ? 'bg-cyan-500/5' : 'hover:bg-slate-800/40'} ${i.expired ? 'opacity-60' : ''}`}>
                                            <td className="px-3 py-2.5">
                                                <div className="flex items-center gap-1.5">
                                                    {i.on_watchlist && <Star className="w-3 h-3 text-amber-300 shrink-0" />}
                                                    <span className="font-mono text-slate-100 truncate max-w-[18rem]">{i.value}</span>
                                                </div>
                                                <div className="text-[10px] text-slate-500">{i.ioc_type} · {i.source}</div>
                                            </td>
                                            <td className="px-3 py-2.5"><Verdict v={i.verdict} /></td>
                                            <td className="px-3 py-2.5 font-mono text-slate-300">{i.last_checked_at ? i.score : '—'}</td>
                                            <td className="px-3 py-2.5">
                                                <div className="flex flex-wrap gap-1">
                                                    {i.tags.slice(0, 3).map((t) => (
                                                        <button key={t} onClick={(e) => { e.stopPropagation(); setTag(t); }} className="px-1.5 py-0.5 rounded bg-slate-700/40 text-[10px] text-slate-300 hover:text-white cursor-pointer">{t}</button>
                                                    ))}
                                                    {i.tags.length > 3 && <span className="text-[10px] text-slate-500">+{i.tags.length - 3}</span>}
                                                </div>
                                            </td>
                                            <td className={`px-3 py-2.5 whitespace-nowrap ${i.expired ? 'text-red-300' : 'text-slate-400'}`}>{i.expired ? 'Expired' : i.expires_at ? fmtDate(i.expires_at) : 'Never'}</td>
                                            <td className="px-3 py-2.5 text-slate-300">{i.hit_count || '—'}</td>
                                        </tr>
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
                {selected && (
                    <div className="xl:col-span-2">
                        <IocDetail key={selected} id={selected} can={can} showToast={showToast} onChanged={load} onClose={() => setSelected(null)} />
                    </div>
                )}
            </div>
            <p className="text-[11px] text-slate-500 flex items-center gap-1.5"><ShieldCheck className="w-3.5 h-3.5" />The SIEM alerts when an active malicious or watchlisted indicator appears in ingested logs (domains also match their subdomains). Allowlisted and expired indicators never alert.</p>
        </div>
    );
}

// ------------------------------------------------------------------ page

export default function ThreatIntelPage({ can, showToast }) {
    const [tab, setTab] = useState('lookup');
    const [providers, setProviders] = useState(null);
    const [jump, setJump] = useState(null);

    useEffect(() => { getThreatProviders().then(setProviders).catch(() => setProviders([])); }, []);

    const openIndicator = (value) => { setJump({ q: value, n: Date.now() }); setTab('indicators'); };

    return (
        <div className="space-y-5">
            <PageHead page="threat-intel">
                <h1 className="text-xl font-semibold text-white">Threat Intelligence</h1>
                <p className="text-xs text-slate-400">Reputation from every configured provider, combined into one verdict, plus your organization's indicator list that feeds SIEM detection.</p>
            </PageHead>
            {providers && providers.length > 0 && (
                <div className="flex flex-wrap gap-2">
                    {providers.map((p) => (
                        <span key={p.id} title={p.configured ? `Configured · ${p.types.join(', ')}` : `Not configured: set ${p.env_var} on the server (free key: ${p.signup_url})`}
                            className={`px-2.5 py-1 rounded-lg border text-[11px] flex items-center gap-1.5 ${p.configured ? 'border-emerald-500/30 text-emerald-300' : 'border-[#1E293B] text-slate-500'}`}>
                            {p.configured ? <CheckCircle2 className="w-3 h-3" /> : <X className="w-3 h-3" />}{p.name}
                            <span className="text-slate-500">({p.types.join(', ')})</span>
                        </span>
                    ))}
                </div>
            )}
            <div className="flex flex-wrap gap-2 border-b border-[#1E293B] pb-3">
                <button onClick={() => setTab('lookup')} className={`${chip(tab === 'lookup')} flex items-center gap-1.5`}><Search className="w-3.5 h-3.5" />Lookup</button>
                <button onClick={() => setTab('indicators')} className={`${chip(tab === 'indicators')} flex items-center gap-1.5`}><Eye className="w-3.5 h-3.5" />Indicators</button>
            </div>
            {tab === 'lookup' && <LookupTab can={can} showToast={showToast} providers={providers} onOpenIndicator={openIndicator} />}
            {tab === 'indicators' && <IndicatorsTab key={jump?.n || 'list'} can={can} showToast={showToast} initialQuery={jump?.q} />}
        </div>
    );
}
