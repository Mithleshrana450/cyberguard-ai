import React, { useCallback, useEffect, useState } from 'react';
import {
    AlertTriangle, CheckCircle2, Clock, Download, Flame, MessageSquare, Plus, RefreshCw, Search, ShieldAlert, User, X,
} from 'lucide-react';
import {
    listVulnerabilities,
    getVulnerabilitySummary,
    getVulnerability,
    createVulnerability,
    updateVulnerability,
    changeVulnerabilityStatus,
    commentOnVulnerability,
    listVulnerabilityEvents,
    retestVulnerability,
    downloadVulnerabilitiesCsv,
    waitForJob,
    listMembers,
} from '../../api';
import { showOnce } from '../network/ui';
import PageHead from '../PageHead';
import { useRecordAddress } from '../../pageAddress';

const card = 'bg-[#0B1120] border border-[#1E293B] rounded-xl';
const input = 'px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500';
const btn = 'px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer disabled:opacity-50 flex items-center gap-1.5';
const ghost = 'px-3 py-2 rounded-lg border border-[#1E293B] text-xs text-slate-300 hover:text-white cursor-pointer flex items-center gap-1.5 disabled:opacity-50';

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const SEV_CLS = {
    critical: 'text-red-300 bg-red-500/15 border-red-500/30',
    high: 'text-orange-300 bg-orange-500/15 border-orange-500/30',
    medium: 'text-amber-300 bg-amber-500/15 border-amber-500/30',
    low: 'text-sky-300 bg-sky-500/15 border-sky-500/30',
    info: 'text-slate-300 bg-slate-500/15 border-slate-500/30',
};
const STATUS_LABEL = {
    open: 'Open', in_progress: 'In progress', fixed: 'Fixed (awaiting verification)', verified: 'Verified fixed',
    accepted_risk: 'Accepted risk', false_positive: 'False positive',
};
const STATUS_CLS = {
    open: 'text-red-300', in_progress: 'text-amber-300', fixed: 'text-cyan-300', verified: 'text-emerald-300',
    accepted_risk: 'text-violet-300', false_positive: 'text-slate-400',
};
// Mirrors ALLOWED_TRANSITIONS in backend/app/services/vuln_service.py (the backend enforces it).
const NEXT = {
    open: ['in_progress', 'fixed', 'accepted_risk', 'false_positive'],
    in_progress: ['open', 'fixed', 'accepted_risk', 'false_positive'],
    fixed: ['open', 'verified'],
    verified: ['open'],
    accepted_risk: ['open'],
    false_positive: ['open'],
};
const ACTION_LABEL = {
    open: 'Reopen', in_progress: 'Start work', fixed: 'Mark fixed', verified: 'Mark verified',
    accepted_risk: 'Accept risk', false_positive: 'False positive',
};
const VIEWS = [
    ['active', 'Active'], ['fixed', 'Awaiting verification'], ['verified,accepted_risk,false_positive', 'Closed'], ['', 'All'],
];

const fmt = (iso) => (iso ? new Date(iso).toLocaleDateString() : '—');
const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString() : '—');

function Notice({ text, tone = 'error' }) {
    if (!text) return null;
    const cls = tone === 'error' ? 'border-red-500/30 bg-red-500/10 text-red-300'
        : tone === 'ok' ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
            : 'border-cyan-500/30 bg-cyan-500/10 text-cyan-200';
    return <div className={`rounded-lg border px-3 py-2 text-xs ${cls}`}>{text}</div>;
}

function Sev({ level }) {
    return <span className={`px-2 py-0.5 rounded border text-[10px] font-mono uppercase ${SEV_CLS[level] || SEV_CLS.info}`}>{level}</span>;
}

function Tile({ label, value, tone = 'text-white', icon: Icon }) {
    return (
        <div className={`${card} cg-lift p-4`}>
            <div className="flex items-center justify-between text-[11px] text-slate-400">{label}{Icon && <Icon className="w-3.5 h-3.5" />}</div>
            <div className={`mt-1 text-2xl font-semibold font-mono ${tone}`}>{value ?? '—'}</div>
        </div>
    );
}

function ReportForm({ onClose, onCreated, showToast }) {
    const [form, setForm] = useState({ title: '', severity: 'medium', cve_ids: '', cwe: '', cvss_score: '', description: '', recommendation: '' });
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
    const submit = async (e) => {
        e.preventDefault();
        setBusy(true);
        setError('');
        try {
            const created = await createVulnerability({
                title: form.title,
                severity: form.severity,
                description: form.description,
                recommendation: form.recommendation,
                cwe: form.cwe.trim(),
                cvss_score: form.cvss_score === '' ? null : Number(form.cvss_score),
                cve_ids: form.cve_ids.split(/[\s,;]+/).filter(Boolean),
            });
            showToast('Vulnerability recorded');
            onCreated(created);
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };
    return (
        <form onSubmit={submit} className={`${card} p-4 space-y-3`}>
            <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-white">Report a vulnerability</h2>
                <button type="button" onClick={onClose} className="text-slate-400 hover:text-white cursor-pointer" aria-label="Close"><X className="w-4 h-4" /></button>
            </div>
            <p className="text-[11px] text-slate-400">For issues found outside the scanner, e.g. a penetration test or a vendor advisory. CVE ids are checked against the CISA Known Exploited Vulnerabilities catalog.</p>
            <Notice text={error} />
            <div className="grid grid-cols-1 md:grid-cols-4 gap-2">
                <input required minLength={3} value={form.title} onChange={set('title')} placeholder="Title" className={`${input} md:col-span-2`} aria-label="Title" />
                <select value={form.severity} onChange={set('severity')} className={input} aria-label="Severity">
                    {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
                </select>
                <input value={form.cvss_score} onChange={set('cvss_score')} type="number" min="0" max="10" step="0.1" placeholder="CVSS (optional)" className={input} aria-label="CVSS score" />
                <input value={form.cve_ids} onChange={set('cve_ids')} placeholder="CVE ids, e.g. CVE-2021-44228" className={`${input} md:col-span-3`} aria-label="CVE ids" />
                <input value={form.cwe} onChange={set('cwe')} placeholder="CWE-79" className={input} aria-label="CWE" />
                <textarea value={form.description} onChange={set('description')} placeholder="Description" rows={3} className={`${input} md:col-span-2`} aria-label="Description" />
                <textarea value={form.recommendation} onChange={set('recommendation')} placeholder="Recommended fix" rows={3} className={`${input} md:col-span-2`} aria-label="Recommendation" />
            </div>
            <button type="submit" disabled={busy} className={btn}><Plus className="w-3.5 h-3.5" />{busy ? 'Saving...' : 'Save vulnerability'}</button>
        </form>
    );
}

function Detail({ vulnId, can, members, onChanged, onClose, showToast }) {
    const [vuln, setVuln] = useState(null);
    const [events, setEvents] = useState([]);
    const [error, setError] = useState('');
    const [pending, setPending] = useState(null); // status awaiting a reason
    const [reason, setReason] = useState('');
    const [until, setUntil] = useState('');
    const [comment, setComment] = useState('');
    const [busy, setBusy] = useState(false);
    const [retestAuth, setRetestAuth] = useState(false);
    const [retestJob, setRetestJob] = useState(null);
    const canManage = can('vulns:manage');

    const load = useCallback(async () => {
        try {
            const [v, ev] = await Promise.all([getVulnerability(vulnId), listVulnerabilityEvents(vulnId)]);
            setVuln(v);
            setEvents(ev);
            setError('');
        } catch (err) {
            setError(err.message);
        }
    }, [vulnId]);
    useEffect(() => { setVuln(null); setPending(null); setRetestJob(null); setRetestAuth(false); load(); }, [load]);

    const run = async (fn, msg) => {
        setBusy(true);
        setError('');
        try {
            await fn();
            if (msg) showToast(msg);
            await load();
            onChanged();
            return true;
        } catch (err) {
            setError(err.message);
            return false;
        } finally {
            setBusy(false);
        }
    };

    const chooseStatus = (to) => {
        if (to === 'accepted_risk' || to === 'false_positive') {
            setPending(to);
            setReason('');
            setUntil('');
            return;
        }
        run(() => changeVulnerabilityStatus(vulnId, to), `Status: ${STATUS_LABEL[to]}`);
    };

    const confirmStatus = async () => {
        const acceptedUntil = pending === 'accepted_risk' && until ? new Date(`${until}T23:59:59`).toISOString() : null;
        if (await run(() => changeVulnerabilityStatus(vulnId, pending, reason, acceptedUntil), `Status: ${STATUS_LABEL[pending]}`)) {
            setPending(null);
        }
    };

    const retest = async () => {
        setBusy(true);
        setError('');
        try {
            const job = await retestVulnerability(vulnId, retestAuth);
            setRetestJob(job);
            const done = await waitForJob(job.id, setRetestJob);
            if (done.status === 'succeeded') showToast('Retest finished');
            else setError(done.error || 'Retest failed.');
            setRetestAuth(false);
            await load();
            onChanged();
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };

    if (!vuln) {
        return <div className={`${card} p-4 text-xs text-slate-400`}>{error ? <Notice text={error} /> : 'Loading...'}</div>;
    }
    const activeMembers = members.filter((m) => m.status === 'active');
    const retesting = retestJob && (retestJob.status === 'queued' || retestJob.status === 'running');

    return (
        <div className={`${card} p-4 space-y-4`}>
            <div className="flex items-start justify-between gap-3">
                <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                        <Sev level={vuln.severity} />
                        {vuln.known_exploited && <span className="px-2 py-0.5 rounded border border-red-500/40 bg-red-500/15 text-[10px] font-mono uppercase text-red-300 flex items-center gap-1"><Flame className="w-3 h-3" />Known exploited (CISA KEV)</span>}
                        <span className={`text-xs font-medium ${STATUS_CLS[vuln.status]}`}>{STATUS_LABEL[vuln.status]}</span>
                        {vuln.overdue && <span className="text-[10px] font-mono uppercase text-red-300">overdue</span>}
                    </div>
                    <h2 className="text-sm font-semibold text-white break-words">{vuln.title}</h2>
                    <div className="text-[11px] font-mono text-slate-400 break-all">
                        {vuln.location || vuln.asset_identifier || 'No asset'} · {vuln.source === 'scanner' ? vuln.check_id : 'reported manually'}
                        {vuln.cwe ? ` · ${vuln.cwe}` : ''}{vuln.cvss_score != null ? ` · CVSS ${vuln.cvss_score}` : ''}
                    </div>
                    {vuln.cve_ids.length > 0 && <div className="text-[11px] font-mono text-cyan-300">{vuln.cve_ids.join(', ')}</div>}
                </div>
                <button onClick={onClose} className="text-slate-400 hover:text-white cursor-pointer shrink-0" aria-label="Close details"><X className="w-4 h-4" /></button>
            </div>

            <Notice text={error} />

            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-[11px]">
                <div><div className="text-slate-500">First seen</div><div className="text-slate-200">{fmt(vuln.first_seen_at)}</div></div>
                <div><div className="text-slate-500">Last seen</div><div className="text-slate-200">{fmt(vuln.last_seen_at)} ({vuln.occurrences}×)</div></div>
                <div><div className="text-slate-500">Due</div><div className={vuln.overdue ? 'text-red-300' : 'text-slate-200'}>{fmt(vuln.due_at)}</div></div>
                <div><div className="text-slate-500">Resolved</div><div className="text-slate-200">{fmt(vuln.resolved_at)}</div></div>
            </div>

            {vuln.description && <p className="text-xs text-slate-300 whitespace-pre-wrap">{vuln.description}</p>}
            {vuln.recommendation && <div className="bg-[#060A12] border border-[#1E293B] rounded-lg p-3 text-xs font-mono text-cyan-300 whitespace-pre-wrap">{vuln.recommendation}</div>}
            {vuln.status_reason && (vuln.status === 'accepted_risk' || vuln.status === 'false_positive') && (
                <Notice tone="info" text={`Reason: ${vuln.status_reason}${vuln.accepted_until ? ` (accepted until ${fmt(vuln.accepted_until)})` : ''}`} />
            )}

            {canManage && (
                <div className="space-y-3 border-t border-[#1E293B] pt-3">
                    <div className="flex flex-wrap gap-2">
                        {NEXT[vuln.status].map((to) => (
                            <button key={to} disabled={busy} onClick={() => chooseStatus(to)} className={to === 'fixed' || to === 'verified' ? btn : ghost}>{ACTION_LABEL[to]}</button>
                        ))}
                    </div>
                    {pending && (
                        <div className="rounded-lg border border-[#1E293B] p-3 space-y-2">
                            <div className="text-xs text-white">{pending === 'accepted_risk' ? 'Why is this risk accepted?' : 'Why is this a false positive?'}</div>
                            <textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={2} className={`${input} w-full`} placeholder="Reason (required, recorded in the history)" aria-label="Reason" />
                            {pending === 'accepted_risk' && (
                                <label className="flex items-center gap-2 text-[11px] text-slate-400">Accepted until (optional, max 1 year)
                                    <input type="date" value={until} onChange={(e) => setUntil(e.target.value)} className={input} aria-label="Accepted until" />
                                </label>
                            )}
                            <div className="flex gap-2">
                                <button disabled={busy || reason.trim().length < 5} onClick={confirmStatus} className={btn}>Confirm</button>
                                <button onClick={() => setPending(null)} className={ghost}>Cancel</button>
                            </div>
                        </div>
                    )}
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                        <label className="text-[11px] text-slate-400 space-y-1">
                            <span className="flex items-center gap-1"><User className="w-3 h-3" />Assignee</span>
                            <select value={vuln.assignee_member_id || ''} disabled={busy} onChange={(e) => run(() => updateVulnerability(vulnId, { assignee_member_id: e.target.value || null }), 'Assignee updated')} className={`${input} w-full`} aria-label="Assignee">
                                <option value="">Unassigned</option>
                                {activeMembers.map((m) => <option key={m.id} value={m.id}>{m.full_name || m.email} ({m.email})</option>)}
                            </select>
                        </label>
                        <label className="text-[11px] text-slate-400 space-y-1">
                            <span className="flex items-center gap-1"><Clock className="w-3 h-3" />Due date</span>
                            <input type="date" disabled={busy} value={vuln.due_at ? vuln.due_at.slice(0, 10) : ''} onChange={(e) => run(() => updateVulnerability(vulnId, { due_at: e.target.value ? new Date(`${e.target.value}T23:59:59`).toISOString() : null }), 'Due date updated')} className={`${input} w-full`} aria-label="Due date" />
                        </label>
                    </div>
                    {vuln.source === 'scanner' && can('scans:run') && vuln.status !== 'false_positive' && (
                        <div className="rounded-lg border border-[#1E293B] p-3 space-y-2">
                            <div className="text-xs text-white">Retest</div>
                            <p className="text-[11px] text-slate-400">Runs a new scan of the asset. If the issue is no longer detected it is marked verified fixed; if it is still there it stays open.</p>
                            <label className="flex items-start gap-2 text-[11px] text-slate-400 cursor-pointer">
                                <input type="checkbox" checked={retestAuth} onChange={(e) => setRetestAuth(e.target.checked)} className="mt-0.5 accent-cyan-500" />
                                <span>I confirm I am authorized to run a non-destructive security scan of this asset (recorded in the audit log).</span>
                            </label>
                            <button disabled={busy || !retestAuth} onClick={retest} className={btn}><RefreshCw className={`w-3.5 h-3.5 ${retesting ? 'animate-spin' : ''}`} />{retesting ? `${retestJob.progress}% ${retestJob.message}` : 'Retest now'}</button>
                        </div>
                    )}
                    <form onSubmit={async (e) => { e.preventDefault(); if (await run(() => commentOnVulnerability(vulnId, comment), 'Comment added')) setComment(''); }} className="flex gap-2">
                        <input value={comment} onChange={(e) => setComment(e.target.value)} maxLength={4000} placeholder="Add a comment" className={`${input} flex-1`} aria-label="Comment" />
                        <button type="submit" disabled={busy || !comment.trim()} className={ghost}><MessageSquare className="w-3.5 h-3.5" />Comment</button>
                    </form>
                </div>
            )}

            <div className="border-t border-[#1E293B] pt-3">
                <h3 className="text-xs font-semibold text-white mb-2">History</h3>
                <ol className="space-y-2 max-h-72 overflow-y-auto">
                    {events.map((ev) => (
                        <li key={ev.id} className="text-[11px]">
                            <div className="text-slate-500">{fmtTime(ev.created_at)} · {ev.actor_email || 'scanner'}</div>
                            <div className="text-slate-200">
                                <span className="font-mono text-cyan-300">{ev.event.replace('_', ' ')}</span>
                                {ev.to_status && ` → ${STATUS_LABEL[ev.to_status] || ev.to_status}`}
                                {ev.note && <span className="text-slate-400"> — {ev.note}</span>}
                            </div>
                        </li>
                    ))}
                </ol>
            </div>
        </div>
    );
}

export default function VulnerabilitiesPage({ can, showToast, initialId = null }) {
    const [summary, setSummary] = useState(null);
    const [rows, setRows] = useState([]);
    const [total, setTotal] = useState(0);
    const [view, setView] = useState('active');
    const [severity, setSeverity] = useState('');
    const [flags, setFlags] = useState({ overdue: false, kev: false, mine: false });
    const [q, setQ] = useState('');
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const [selected, setSelected] = useState(initialId);
    useRecordAddress('vulnerabilities', selected);
    const [reporting, setReporting] = useState(false);
    const [members, setMembers] = useState([]);

    const load = useCallback(async () => {
        setLoading(true);
        try {
            const [list, sum] = await Promise.all([
                listVulnerabilities({
                    status: view, severity, overdue: flags.overdue, kev: flags.kev,
                    assignee: flags.mine ? 'me' : '', q: q.trim(), limit: 200,
                }),
                getVulnerabilitySummary(),
            ]);
            setRows(list.items);
            setTotal(list.total);
            setSummary(sum);
            setError('');
        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    }, [view, severity, flags, q]);

    useEffect(() => { load(); }, [load]);
    useEffect(() => {
        if (can('vulns:manage')) listMembers().then(setMembers).catch(() => setMembers([]));
    }, [can]);

    const toggle = (k) => setFlags((f) => ({ ...f, [k]: !f[k] }));
    const chip = (on) => `px-3 py-1.5 rounded-lg text-xs font-medium border cursor-pointer ${on ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-400 hover:text-white'}`;
    const kev = summary?.kev_catalog;

    return (
        <div className="space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <PageHead page="vulnerabilities">
                    <h1 className="text-xl font-semibold text-white">Vulnerabilities</h1>
                    <p className="text-xs text-slate-400">Issues found by scans of your verified assets, deduplicated and tracked until a rescan verifies the fix.</p>
                </PageHead>
                <div className="flex gap-2">
                    <button onClick={load} className={ghost}><RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />Refresh</button>
                    <button onClick={() => downloadVulnerabilitiesCsv().catch((err) => setError(err.message))} className={ghost}><Download className="w-3.5 h-3.5" />CSV</button>
                    {can('vulns:manage') && <button onClick={() => setReporting(true)} className={btn}><Plus className="w-3.5 h-3.5" />Report</button>}
                </div>
            </div>

            <Notice text={error} />

            <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
                <Tile label="Active" value={summary?.active_total} icon={ShieldAlert} />
                <Tile label="Critical / high" value={summary ? summary.active_by_severity.critical + summary.active_by_severity.high : null} tone="text-red-300" icon={AlertTriangle} />
                <Tile label="Overdue" value={summary?.overdue} tone={summary?.overdue ? 'text-red-300' : 'text-white'} icon={Clock} />
                <Tile label="Known exploited" value={summary?.known_exploited_active} tone={summary?.known_exploited_active ? 'text-red-300' : 'text-white'} icon={Flame} />
                <Tile label="Awaiting verification" value={summary?.awaiting_verification} tone="text-cyan-300" icon={RefreshCw} />
                <Tile label="Avg days to verified fix (90d)" value={summary?.mean_days_to_verify_90d ?? '—'} tone="text-emerald-300" icon={CheckCircle2} />
            </div>
            {kev && (
                <p className="text-[11px] text-slate-500">
                    CISA KEV catalog: {kev.entries ? `${kev.entries} entries, last synced ${fmtTime(kev.last_synced_at)}` : 'not downloaded yet (synced daily by the scheduled maintenance job)'}.
                </p>
            )}

            {reporting && <ReportForm showToast={showToast} onClose={() => setReporting(false)} onCreated={(v) => { setReporting(false); setSelected(v.id); load(); }} />}

            <div className="flex flex-wrap items-center gap-2">
                {VIEWS.map(([id, label]) => <button key={label} onClick={() => setView(id)} className={chip(view === id)}>{label}</button>)}
                <span className="w-px h-5 bg-[#1E293B] mx-1" />
                <select value={severity} onChange={(e) => setSeverity(e.target.value)} className={input} aria-label="Severity filter">
                    <option value="">All severities</option>
                    {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
                </select>
                <button onClick={() => toggle('overdue')} className={chip(flags.overdue)}>Overdue</button>
                <button onClick={() => toggle('kev')} className={chip(flags.kev)}>Known exploited</button>
                <button onClick={() => toggle('mine')} className={chip(flags.mine)}>Assigned to me</button>
                <div className="relative ml-auto">
                    <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
                    <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search title, CVE, check" className={`${input} pl-8 w-56`} aria-label="Search vulnerabilities" />
                </div>
            </div>

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
                <div className={`${selected ? 'xl:col-span-7' : 'xl:col-span-12'} ${card} overflow-x-auto`}>
                    <table className="w-full text-xs">
                        <thead className="text-slate-500 text-left">
                            <tr className="border-b border-[#1E293B]">
                                <th className="p-3 font-medium">Severity</th>
                                <th className="p-3 font-medium">Vulnerability</th>
                                <th className="p-3 font-medium">Asset</th>
                                <th className="p-3 font-medium">Status</th>
                                <th className="p-3 font-medium">Assignee</th>
                                <th className="p-3 font-medium">Due</th>
                            </tr>
                        </thead>
                        <tbody>
                            {rows.length === 0 ? (
                                <tr><td colSpan={6} className="p-6 text-center text-slate-400">
                                    {loading ? 'Loading...' : view === 'active' && !severity && !q && !flags.overdue && !flags.kev && !flags.mine
                                        ? 'No active vulnerabilities. Scan a verified asset to find issues.'
                                        : 'No vulnerabilities match these filters.'}
                                </td></tr>
                            ) : rows.map((v) => (
                                <tr key={v.id} onClick={() => setSelected(v.id)} className={`border-b border-[#1E293B] last:border-0 cursor-pointer hover:bg-slate-800/40 ${selected === v.id ? 'bg-cyan-500/10' : ''}`}>
                                    <td className="p-3"><Sev level={v.severity} /></td>
                                    <td className="p-3 text-white">
                                        <div className="flex items-center gap-1.5">{v.known_exploited && <Flame className="w-3.5 h-3.5 text-red-400 shrink-0" title="Known exploited (CISA KEV)" />}<span>{v.title}</span></div>
                                        {v.cve_ids.length > 0 && <div className="text-[10px] font-mono text-cyan-300">{v.cve_ids.join(', ')}</div>}
                                    </td>
                                    <td className="p-3 font-mono text-slate-300">{v.location || v.asset_identifier || '—'}</td>
                                    <td className={`p-3 ${STATUS_CLS[v.status]}`}>{STATUS_LABEL[v.status]}</td>
                                    <td className="p-3 text-slate-300">{v.assignee_email || <span className="text-slate-500">—</span>}</td>
                                    <td className={`p-3 font-mono ${v.overdue ? 'text-red-300' : 'text-slate-300'}`}>{fmt(v.due_at)}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                    {total > rows.length && <div className="p-3 text-[11px] text-slate-500">Showing {rows.length} of {total}. Narrow the filters or export CSV for all.</div>}
                </div>
                {selected && (
                    <div className="xl:col-span-5" ref={showOnce}>
                        <Detail vulnId={selected} can={can} members={members} showToast={showToast} onChanged={load} onClose={() => setSelected(null)} />
                    </div>
                )}
            </div>
        </div>
    );
}
