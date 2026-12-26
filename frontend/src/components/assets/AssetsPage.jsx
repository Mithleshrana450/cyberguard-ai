import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
    Check, CheckCircle2, Clock, Copy, Plus, RefreshCw, Search, ShieldAlert, ShieldCheck, Trash2, Upload, X,
} from 'lucide-react';
import {
    listAssets,
    createAsset,
    updateAsset,
    deleteAsset,
    getAssetHistory,
    getAssetVerification,
    startAssetVerification,
    checkAssetVerification,
    revokeAssetVerification,
    importAssetsCsv,
} from '../../api';
import PageHead from '../PageHead';

const card = 'bg-[#0B1120] border border-[#1E293B] rounded-xl';
const input = 'px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500';
const btn = 'px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer disabled:opacity-50 flex items-center gap-1.5';
const ghost = 'px-3 py-2 rounded-lg border border-[#1E293B] text-xs text-slate-300 hover:text-white cursor-pointer flex items-center gap-1.5 disabled:opacity-50';

export const ASSET_TYPES = [
    ['domain', 'Domain'], ['subdomain', 'Subdomain'], ['web_application', 'Web application'], ['api', 'API'],
    ['ip_address', 'IP address'], ['ip_range', 'IP range'], ['server', 'Server'], ['endpoint', 'Endpoint'],
    ['network_device', 'Network device'], ['database', 'Database'], ['cloud_account', 'Cloud account'],
    ['mobile_app', 'Mobile app'], ['other', 'Other'],
];
const typeLabel = (t) => ASSET_TYPES.find(([id]) => id === t)?.[1] || t;
const ENVIRONMENTS = ['production', 'staging', 'development', 'test'];
const STATUSES = ['active', 'inactive', 'decommissioned'];
const VERIFIABLE = new Set(['domain', 'subdomain', 'web_application', 'api', 'ip_address']);
const HOSTNAME_TYPES = new Set(['domain', 'subdomain', 'web_application', 'api']);

const fmt = (iso) => (iso ? new Date(iso).toLocaleString() : '—');

function Notice({ text, tone = 'error' }) {
    if (!text) return null;
    const cls = tone === 'error' ? 'border-red-500/30 bg-red-500/10 text-red-300'
        : tone === 'ok' ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
            : 'border-cyan-500/30 bg-cyan-500/10 text-cyan-200';
    return <div className={`rounded-lg border px-3 py-2 text-xs ${cls}`}>{text}</div>;
}

function VerificationBadge({ asset }) {
    if (asset.verification_status === 'verified' && asset.verification_current) {
        return <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono uppercase text-emerald-300 bg-emerald-500/10"><ShieldCheck className="w-3 h-3" />verified</span>;
    }
    if (asset.verification_status === 'verified') {
        return <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono uppercase text-amber-300 bg-amber-500/10"><Clock className="w-3 h-3" />re-verify</span>;
    }
    if (asset.verification_status === 'pending') {
        return <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono uppercase text-amber-300 bg-amber-500/10"><Clock className="w-3 h-3" />pending</span>;
    }
    if (!VERIFIABLE.has(asset.asset_type)) {
        return <span className="px-2 py-0.5 rounded text-[10px] font-mono uppercase text-slate-500 bg-slate-500/10">inventory only</span>;
    }
    return <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono uppercase text-slate-400 bg-slate-500/10"><ShieldAlert className="w-3 h-3" />unverified</span>;
}

function RiskCell({ asset }) {
    if (asset.risk_score == null) return <span className="text-slate-500" title="No completed scan yet">unknown</span>;
    const s = asset.risk_score;
    const cls = s >= 70 ? 'text-red-400' : s >= 40 ? 'text-amber-300' : 'text-emerald-300';
    return <span className={`font-mono font-semibold ${cls}`}>{s}</span>;
}

function CopyField({ label, value }) {
    const [copied, setCopied] = useState(false);
    return (
        <label className="block text-[11px] text-slate-400">{label}
            <div className="flex gap-2 mt-1">
                <input readOnly value={value} onFocus={(e) => e.target.select()} className={`${input} flex-1 font-mono`} aria-label={label} />
                <button type="button" className={ghost} onClick={async () => {
                    try { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1200); } catch { /* user can copy manually */ }
                }}>{copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}</button>
            </div>
        </label>
    );
}

function AddAssetForm({ departments, onCreated, onCancel }) {
    const [form, setForm] = useState({ asset_type: 'domain', identifier: '', name: '', environment: 'production', criticality: 3, tags: '', department_id: '', description: '' });
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }));
    const submit = async (e) => {
        e.preventDefault();
        setBusy(true);
        setError('');
        try {
            const created = await createAsset({
                ...form,
                criticality: Number(form.criticality),
                name: form.name.trim() || null,
                department_id: form.department_id || null,
            });
            onCreated(created);
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };
    const placeholder = form.asset_type === 'ip_address' ? '203.0.113.10'
        : form.asset_type === 'ip_range' ? '203.0.113.0/24'
            : HOSTNAME_TYPES.has(form.asset_type) ? (form.asset_type === 'domain' ? 'example.com' : 'https://app.example.com')
                : 'Identifier (e.g. account id, hostname)';
    return (
        <form onSubmit={submit} className={`${card} p-4 space-y-3`}>
            <div className="flex items-center justify-between"><div className="text-sm font-semibold text-white">Add asset</div><button type="button" onClick={onCancel} aria-label="Close" className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button></div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                <select value={form.asset_type} onChange={set('asset_type')} aria-label="Asset type" className={input}>{ASSET_TYPES.map(([id, l]) => <option key={id} value={id}>{l}</option>)}</select>
                <input required value={form.identifier} onChange={set('identifier')} placeholder={placeholder} aria-label="Identifier" className={`${input} md:col-span-2 font-mono`} />
                <input value={form.name} onChange={set('name')} placeholder="Display name (optional)" aria-label="Name" maxLength={255} className={input} />
                <select value={form.environment} onChange={set('environment')} aria-label="Environment" className={input}>{ENVIRONMENTS.map((e) => <option key={e} value={e}>{e}</option>)}</select>
                <select value={form.criticality} onChange={set('criticality')} aria-label="Criticality" className={input}>{[5, 4, 3, 2, 1].map((c) => <option key={c} value={c}>Criticality {c}{c === 5 ? ' (critical)' : c === 1 ? ' (low)' : ''}</option>)}</select>
                <input value={form.tags} onChange={set('tags')} placeholder="Tags, comma separated" aria-label="Tags" className={input} />
                <select value={form.department_id} onChange={set('department_id')} aria-label="Department" className={input}><option value="">No department</option>{departments.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}</select>
                <input value={form.description} onChange={set('description')} placeholder="Description (optional)" aria-label="Description" maxLength={5000} className={input} />
            </div>
            {!VERIFIABLE.has(form.asset_type) && <Notice tone="info" text="This asset type is tracked in the inventory only. Ownership verification and active scanning are available for domains, subdomains, web applications, APIs and public IP addresses." />}
            <Notice text={error} />
            <button type="submit" disabled={busy} className={btn}><Plus className="w-3.5 h-3.5" />{busy ? 'Adding…' : 'Add asset'}</button>
        </form>
    );
}

function ImportPanel({ onDone, onCancel }) {
    const fileRef = useRef(null);
    const [file, setFile] = useState(null);
    const [preview, setPreview] = useState(null);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const run = async (dryRun) => {
        if (!file) return;
        setBusy(true);
        setError('');
        try {
            const res = await importAssetsCsv(file, dryRun);
            if (dryRun) setPreview(res); else onDone(res);
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };
    return (
        <div className={`${card} p-4 space-y-3`}>
            <div className="flex items-center justify-between"><div className="text-sm font-semibold text-white">Import assets from CSV</div><button onClick={onCancel} aria-label="Close" className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button></div>
            <p className="text-[11px] text-slate-400">Columns: <span className="font-mono">asset_type, identifier</span> (required), <span className="font-mono">name, environment, criticality, tags, description</span>. UTF-8, max 500 rows / 256 KB. Preview first: nothing is saved until you import.</p>
            <div className="flex flex-wrap gap-2 items-center">
                <input ref={fileRef} type="file" accept=".csv,text/csv" className="hidden" onChange={(e) => { setFile(e.target.files?.[0] || null); setPreview(null); }} />
                <button className={ghost} onClick={() => fileRef.current?.click()}><Upload className="w-3.5 h-3.5" />{file ? file.name : 'Choose CSV file'}</button>
                <button className={ghost} disabled={!file || busy} onClick={() => run(true)}>Preview</button>
                <button className={btn} disabled={!preview || busy || preview.created === 0} onClick={() => run(false)}>Import {preview ? preview.created : ''} asset(s)</button>
            </div>
            <Notice text={error} />
            {preview && (
                <div className="text-xs space-y-2">
                    <Notice tone={preview.errors.length ? 'info' : 'ok'} text={`${preview.created} row(s) valid, ${preview.errors.length} row(s) with errors.`} />
                    {preview.errors.length > 0 && (
                        <ul className="max-h-40 overflow-y-auto space-y-1 font-mono text-[11px] text-red-300">
                            {preview.errors.map((e) => <li key={e.row}>Row {e.row}: {e.error}</li>)}
                        </ul>
                    )}
                </div>
            )}
        </div>
    );
}

function AssetDetail({ asset, canManage, departments, onChanged, onDeleted, onClose, onScan, canScan, showToast }) {
    const [verif, setVerif] = useState(null);
    const [history, setHistory] = useState([]);
    const [method, setMethod] = useState(HOSTNAME_TYPES.has(asset.asset_type) ? 'dns_txt' : 'http_file');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [result, setResult] = useState('');

    const load = useCallback(async () => {
        setError('');
        try {
            const [v, h] = await Promise.all([getAssetVerification(asset.id), getAssetHistory(asset.id)]);
            setVerif(v);
            setHistory(h);
        } catch (err) {
            setError(err.message);
        }
    }, [asset.id]);

    useEffect(() => { load(); setResult(''); }, [load]);

    const act = async (fn, okMsg) => {
        setBusy(true);
        setError('');
        try {
            const out = await fn();
            if (okMsg) showToast(okMsg);
            await onChanged();
            await load();
            return out;
        } catch (err) {
            setError(err.message);
            return null;
        } finally {
            setBusy(false);
        }
    };

    const start = () => act(() => startAssetVerification(asset.id, method), 'Verification challenge created');
    const check = async () => {
        setResult('');
        const out = await act(() => checkAssetVerification(asset.id));
        if (out) setResult(out.verified ? 'ok' : 'fail');
        if (out?.verified) showToast(`${asset.identifier} verified`);
    };
    const challenge = verif?.challenge;
    const ins = challenge?.instructions || {};

    return (
        <div className={`${card} p-4 space-y-4`}>
            <div className="flex items-start justify-between gap-3">
                <div>
                    <div className="text-sm font-semibold text-white">{asset.name}</div>
                    <div className="text-[11px] font-mono text-slate-400">{typeLabel(asset.asset_type)} · {asset.identifier}</div>
                </div>
                <div className="flex items-center gap-2">
                    <VerificationBadge asset={asset} />
                    <button onClick={onClose} aria-label="Close details" className="text-slate-400 hover:text-white cursor-pointer"><X className="w-4 h-4" /></button>
                </div>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-[11px]">
                <div><div className="text-slate-500">Risk</div><RiskCell asset={asset} /></div>
                <div><div className="text-slate-500">Last scanned</div><div className="text-slate-300">{fmt(asset.last_scanned_at)}</div></div>
                <div><div className="text-slate-500">Verified</div><div className="text-slate-300">{fmt(asset.verified_at)}{asset.verification_method ? ` (${asset.verification_method === 'dns_txt' ? 'DNS' : 'file'})` : ''}</div></div>
                <div><div className="text-slate-500">Tags</div><div className="text-slate-300">{asset.tags.length ? asset.tags.join(', ') : '—'}</div></div>
            </div>

            {canManage && (
                <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
                    <select value={asset.environment} onChange={(e) => act(() => updateAsset(asset.id, { environment: e.target.value }), 'Environment updated')} aria-label="Environment" className={input}>{ENVIRONMENTS.map((x) => <option key={x} value={x}>{x}</option>)}</select>
                    <select value={asset.criticality} onChange={(e) => act(() => updateAsset(asset.id, { criticality: Number(e.target.value) }), 'Criticality updated')} aria-label="Criticality" className={input}>{[5, 4, 3, 2, 1].map((c) => <option key={c} value={c}>Criticality {c}</option>)}</select>
                    <select value={asset.status} onChange={(e) => act(() => updateAsset(asset.id, { status: e.target.value }), 'Status updated')} aria-label="Status" className={input}>{STATUSES.map((x) => <option key={x} value={x}>{x}</option>)}</select>
                    <select value={asset.department_id || ''} onChange={(e) => act(() => updateAsset(asset.id, e.target.value ? { department_id: e.target.value } : { clear_department: true }), 'Department updated')} aria-label="Department" className={input}><option value="">No department</option>{departments.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}</select>
                </div>
            )}

            {/* Ownership verification */}
            {VERIFIABLE.has(asset.asset_type) ? (
                <div className="border-t border-[#1E293B] pt-3 space-y-3">
                    <div className="text-xs font-semibold text-white">Ownership verification</div>
                    {asset.verification_status === 'verified' && asset.verification_current && !challenge && (
                        <Notice tone="ok" text={`Ownership verified ${fmt(asset.verified_at)}. Valid for 90 days; re-verify before it expires to keep scanning.`} />
                    )}
                    {asset.verification_status === 'verified' && !asset.verification_current && (
                        <Notice tone="info" text="Verification is older than 90 days. Re-verify to scan this asset again." />
                    )}
                    {challenge ? (
                        <div className="space-y-2">
                            {challenge.method === 'dns_txt' ? (
                                <>
                                    <p className="text-[11px] text-slate-400">Add this <span className="text-white">TXT</span> record at your DNS provider, then click Check. Covers: {ins.covers}.</p>
                                    <CopyField label="Record name" value={ins.record_name || ''} />
                                    <CopyField label="Record value" value={ins.record_value || ''} />
                                </>
                            ) : (
                                <>
                                    <p className="text-[11px] text-slate-400">Publish a text file at the URL below containing the value, then click Check. Covers: {ins.covers}. {ins.note}</p>
                                    <CopyField label="File URL" value={ins.file_url || ''} />
                                    <CopyField label="File contents" value={ins.file_contents || ''} />
                                </>
                            )}
                            <div className="text-[11px] text-slate-500">Checks: {challenge.attempts} · expires {fmt(challenge.expires_at)}</div>
                            {result === 'fail' && challenge.last_error && <Notice text={challenge.last_error} />}
                            {canManage && (
                                <div className="flex gap-2">
                                    <button className={btn} disabled={busy} onClick={check}><RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />Check now</button>
                                    <button className={ghost} disabled={busy} onClick={start}>New challenge</button>
                                </div>
                            )}
                        </div>
                    ) : canManage && (
                        <div className="flex flex-wrap gap-2 items-center">
                            <select value={method} onChange={(e) => setMethod(e.target.value)} aria-label="Verification method" className={input}>
                                {HOSTNAME_TYPES.has(asset.asset_type) && <option value="dns_txt">DNS TXT record{asset.asset_type === 'domain' ? ' (covers subdomains)' : ''}</option>}
                                <option value="http_file">HTTP file (.well-known)</option>
                            </select>
                            <button className={btn} disabled={busy} onClick={start}>{asset.verification_status === 'verified' ? 'Re-verify' : 'Start verification'}</button>
                            {asset.verification_status === 'verified' && (
                                <button className={ghost} disabled={busy} onClick={() => window.confirm('Revoke verification? Scans of this asset will be blocked until it is verified again.') && act(() => revokeAssetVerification(asset.id), 'Verification revoked')}>Revoke</button>
                            )}
                        </div>
                    )}
                    {result === 'ok' && <Notice tone="ok" text="Ownership verified. This asset can now be scanned." />}
                    {asset.scannable && canScan && (
                        <button className={ghost} onClick={() => onScan(asset)}><CheckCircle2 className="w-3.5 h-3.5" />Scan this asset</button>
                    )}
                </div>
            ) : (
                <Notice tone="info" text="Inventory-only asset type: not verifiable or scannable from CyberGuard." />
            )}

            <Notice text={error} />

            <div className="border-t border-[#1E293B] pt-3">
                <div className="text-xs font-semibold text-white mb-2">History</div>
                <ul className="max-h-48 overflow-y-auto space-y-1 text-[11px]">
                    {history.map((h) => (
                        <li key={h.id} className="flex gap-2"><span className="text-slate-500 whitespace-nowrap">{fmt(h.created_at)}</span><span className="font-mono text-cyan-300">{h.event}</span><span className="text-slate-400 truncate">{h.details}</span></li>
                    ))}
                </ul>
            </div>

            {canManage && (
                <button className="text-[11px] text-red-300 hover:text-red-200 cursor-pointer flex items-center gap-1" onClick={async () => {
                    if (!window.confirm(`Delete asset ${asset.identifier}? Its history is removed; past scans are kept.`)) return;
                    try { await deleteAsset(asset.id); showToast('Asset deleted'); onDeleted(); } catch (err) { setError(err.message); }
                }}><Trash2 className="w-3.5 h-3.5" />Delete asset</button>
            )}
        </div>
    );
}

/**
 * Asset Intelligence page for the current organization.
 * Server-side permissions decide everything; `can()` only hides controls.
 */
export default function AssetsPage({ can, departments = [], onScanAsset, showToast }) {
    const [assets, setAssets] = useState([]);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');
    const [filters, setFilters] = useState({ q: '', asset_type: '', verification: '' });
    const [panel, setPanel] = useState(null); // 'add' | 'import' | null
    const [selectedId, setSelectedId] = useState(null);
    const canManage = can('assets:manage');
    const canScan = can('scans:run');

    const load = useCallback(async () => {
        setLoading(true);
        setError('');
        try {
            setAssets(await listAssets(filters));
        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    }, [filters]);

    useEffect(() => {
        const t = setTimeout(load, 250);
        return () => clearTimeout(t);
    }, [load]);

    const selected = assets.find((a) => a.id === selectedId) || null;
    const verifiedCount = assets.filter((a) => a.scannable).length;

    return (
        <div className="space-y-5">
            <div className="flex flex-wrap items-end justify-between gap-3">
                <PageHead page="assets">
                    <h1 className="text-xl font-semibold text-white">Asset Intelligence</h1>
                    <p className="text-xs text-slate-400">Inventory of what your organization owns. Only verified assets can be scanned. {assets.length} asset(s), {verifiedCount} scannable.</p>
                </PageHead>
                <div className="flex gap-2">
                    <button className={ghost} onClick={load} disabled={loading}><RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />Refresh</button>
                    {canManage && <button className={ghost} onClick={() => setPanel(panel === 'import' ? null : 'import')}><Upload className="w-3.5 h-3.5" />Import CSV</button>}
                    {canManage && <button className={btn} onClick={() => setPanel(panel === 'add' ? null : 'add')}><Plus className="w-3.5 h-3.5" />Add asset</button>}
                </div>
            </div>

            {panel === 'add' && <AddAssetForm departments={departments} onCancel={() => setPanel(null)} onCreated={(a) => { setPanel(null); showToast(`Asset ${a.identifier} added`); load(); setSelectedId(a.id); }} />}
            {panel === 'import' && <ImportPanel onCancel={() => setPanel(null)} onDone={(res) => { setPanel(null); showToast(`Imported ${res.created} asset(s)${res.errors.length ? `, ${res.errors.length} row(s) skipped` : ''}`); load(); }} />}

            <div className="flex flex-wrap gap-2">
                <div className="relative flex-1 min-w-[200px]">
                    <Search className="w-3.5 h-3.5 absolute left-3 top-2.5 text-slate-500" />
                    <input value={filters.q} onChange={(e) => setFilters((f) => ({ ...f, q: e.target.value }))} placeholder="Search name, identifier, tag" aria-label="Search assets" className={`${input} w-full pl-8`} />
                </div>
                <select value={filters.asset_type} onChange={(e) => setFilters((f) => ({ ...f, asset_type: e.target.value }))} aria-label="Filter by type" className={input}><option value="">All types</option>{ASSET_TYPES.map(([id, l]) => <option key={id} value={id}>{l}</option>)}</select>
                <select value={filters.verification} onChange={(e) => setFilters((f) => ({ ...f, verification: e.target.value }))} aria-label="Filter by verification" className={input}><option value="">Any verification</option><option value="verified">Verified</option><option value="pending">Pending</option><option value="unverified">Unverified</option></select>
            </div>

            <Notice text={error} />

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
                <div className={`${card} overflow-x-auto ${selected ? 'xl:col-span-7' : 'xl:col-span-12'}`}>
                    <table className="w-full text-xs">
                        <thead className="text-[10px] uppercase font-mono text-slate-500 border-b border-[#1E293B]">
                            <tr><th className="text-left p-3">Asset</th><th className="text-left p-3">Type</th><th className="text-left p-3">Env</th><th className="text-left p-3">Crit.</th><th className="text-left p-3">Verification</th><th className="text-left p-3">Risk</th></tr>
                        </thead>
                        <tbody className="divide-y divide-[#1E293B]">
                            {!loading && assets.length === 0 && (
                                <tr><td colSpan={6} className="p-6 text-center text-slate-500">No assets yet.{canManage ? ' Add your domains and applications, then verify ownership to enable scanning.' : ''}</td></tr>
                            )}
                            {assets.map((a) => (
                                <tr key={a.id} onClick={() => setSelectedId(a.id)} className={`cursor-pointer hover:bg-slate-800/30 ${a.id === selectedId ? 'bg-cyan-500/5' : ''}`}>
                                    <td className="p-3"><div className="text-white">{a.name}</div><div className="text-slate-500 font-mono text-[10px]">{a.identifier}</div></td>
                                    <td className="p-3 text-slate-300">{typeLabel(a.asset_type)}</td>
                                    <td className="p-3 text-slate-300">{a.environment}{a.status !== 'active' && <span className="text-slate-500"> · {a.status}</span>}</td>
                                    <td className="p-3 font-mono text-slate-300">{a.criticality}</td>
                                    <td className="p-3"><VerificationBadge asset={a} /></td>
                                    <td className="p-3"><RiskCell asset={a} /></td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
                {selected && (
                    <div className="xl:col-span-5">
                        <AssetDetail
                            key={selected.id}
                            asset={selected}
                            canManage={canManage}
                            canScan={canScan}
                            departments={departments}
                            onChanged={load}
                            onDeleted={() => { setSelectedId(null); load(); }}
                            onClose={() => setSelectedId(null)}
                            onScan={onScanAsset}
                            showToast={showToast}
                        />
                    </div>
                )}
            </div>
        </div>
    );
}
