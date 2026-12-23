import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
    ArrowLeft, CheckCircle2, Download, FileText, FolderLock, History, Lock, Pencil, Plus, RefreshCw, ShieldCheck, Unlock, Users, X,
} from 'lucide-react';
import {
    addExistingEvidence, addForensicMember, addForensicNote, checkForensicEvidence, closeForensicCase, downloadCaseReport,
    getCustodyLog, getForensicCase, listForensicAssignees, listForensicsAnalyses, removeForensicMember, reopenForensicCase,
    transferForensicEvidence, updateForensicCase, uploadForensicEvidence, verifyCustodyLog, viewForensicEvidence,
} from '../../api';
import { Notice, btn, card, chip, fmtTime, ghost, input } from '../network/ui';
import { CaseStatus, CheckResult, Field, Hash, MAX_FILE, ReasonButton, area, parseMeta, size } from './shared';

const ACTIONS = {
    'case.created': 'Case opened', 'case.viewed': 'Case viewed', 'case.updated': 'Case changed', 'case.closed': 'Case closed',
    'case.reopened': 'Case reopened', 'member.added': 'Member added', 'member.removed': 'Member removed',
    'evidence.added': 'Evidence added', 'evidence.viewed': 'Evidence viewed', 'evidence.checked': 'Copy checked',
    'evidence.transferred': 'Evidence transferred', 'note.added': 'Note added', 'report.exported': 'Report exported',
};
const localNow = () => new Date(Date.now() - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16);

function Panel({ icon: Icon, title, aside, children }) {
    return (
        <section className={card}>
            <div className="px-4 py-3 border-b border-[#1E293B] flex items-center gap-2 flex-wrap">
                <Icon className="w-4 h-4 text-cyan-400" /><h3 className="text-sm font-semibold text-white">{title}</h3>
                <div className="ml-auto">{aside}</div>
            </div>
            <div className="p-4 space-y-3">{children}</div>
        </section>
    );
}

function AddEvidence({ data, busy, act, onDone }) {
    const [mode, setMode] = useState('upload');
    const [file, setFile] = useState(null);
    const [records, setRecords] = useState([]);
    const [recordId, setRecordId] = useState('');
    const [form, setForm] = useState({ source: '', collected_by: '', collected_at: localNow(), description: '' });
    const [error, setError] = useState('');
    const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
    useEffect(() => {
        if (mode !== 'existing') return;
        const used = new Set(data.evidence.map((e) => e.record.id));
        listForensicsAnalyses(100).then((r) => setRecords(r.filter((x) => !used.has(x.id)))).catch((err) => setError(err.message));
    }, [mode, data.evidence]);
    const submit = async (e) => {
        e.preventDefault();
        if (mode === 'upload' && file.size > MAX_FILE) {
            setError('The file is larger than 25 MB.');
            return;
        }
        const fields = { ...form, collected_at: new Date(form.collected_at).toISOString() };
        const ok = await act(() => (mode === 'upload' ? uploadForensicEvidence(data.id, file, fields) : addExistingEvidence(data.id, { ...fields, record_id: recordId })), 'Evidence added');
        if (ok) onDone();
    };
    return (
        <form onSubmit={submit} className="p-3 rounded-lg border border-cyan-500/30 bg-[#060A12] space-y-3">
            <div className="flex gap-2">
                <button type="button" onClick={() => setMode('upload')} className={chip(mode === 'upload')}>Upload a file</button>
                <button type="button" onClick={() => setMode('existing')} className={chip(mode === 'existing')}>Use an analyzed file</button>
            </div>
            <Notice message={error} onClose={() => setError('')} />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {mode === 'upload'
                    ? <Field label="File (up to 25 MB; its fingerprint is kept, not the file)" className="sm:col-span-2"><input required type="file" onChange={(e) => setFile(e.target.files?.[0] || null)} className={`${input} w-full`} /></Field>
                    : (
                        <Field label="Analyzed file" className="sm:col-span-2">
                            <select required value={recordId} onChange={(e) => setRecordId(e.target.value)} className={`${input} w-full`}>
                                <option value="">{records.length ? 'Choose a file' : 'No other analyzed files'}</option>
                                {records.map((r) => <option key={r.id} value={r.id}>{r.filename} ({fmtTime(r.created_at)})</option>)}
                            </select>
                        </Field>
                    )}
                <Field label="Where it was collected"><input required maxLength={300} placeholder="Laptop LT-14, C:\Logs" value={form.source} onChange={set('source')} className={`${input} w-full`} /></Field>
                <Field label="Collected by"><input required maxLength={200} value={form.collected_by} onChange={set('collected_by')} className={`${input} w-full`} /></Field>
                <Field label="Collected at (your local time)"><input required type="datetime-local" max={localNow()} value={form.collected_at} onChange={set('collected_at')} className={`${input} w-full`} /></Field>
                <Field label="Description (optional)"><input maxLength={2000} value={form.description} onChange={set('description')} className={`${input} w-full`} /></Field>
            </div>
            <p className="text-[11px] text-slate-500">These details cannot be edited later. Add a note to correct a mistake.</p>
            <div className="flex gap-2">
                <button disabled={busy || (mode === 'upload' ? !file : !recordId)} className={btn}>{busy && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}Add evidence</button>
                <button type="button" onClick={onDone} className={ghost}>Cancel</button>
            </div>
        </form>
    );
}

function Evidence({ item, data, closed, busy, act, onLogged }) {
    const [meta, setMeta] = useState(null);
    const [result, setResult] = useState(null);
    const [moving, setMoving] = useState(false);
    const [to, setTo] = useState('');
    const [reason, setReason] = useState('');
    const [error, setError] = useState('');
    const fileRef = useRef(null);
    const others = data.members.filter((m) => m.user_id !== item.custodian.user_id);
    const run = async (fn) => {
        setError('');
        try {
            await fn();
            onLogged();
        } catch (err) {
            setError(err.message);
        }
    };
    const check = (e) => {
        const file = e.target.files?.[0];
        e.target.value = '';
        if (!file) return;
        setResult(null);
        if (file.size > MAX_FILE) {
            setError('The file is larger than 25 MB.');
            return;
        }
        run(async () => setResult(await checkForensicEvidence(data.id, item.id, file)));
    };
    const move = async (e) => {
        e.preventDefault();
        if (await act(() => transferForensicEvidence(data.id, item.id, to, reason), 'Evidence transferred')) {
            setMoving(false);
            setReason('');
        }
    };
    return (
        <div className="p-3 rounded-lg bg-[#060A12] border border-[#1E293B] space-y-2 min-w-0">
            <div className="flex flex-wrap items-baseline gap-x-2 text-xs">
                <span className="font-mono text-cyan-300">E-{item.number}</span><span className="text-white font-medium break-all">{item.record.filename}</span>
                <span className="text-slate-500">{size(item.record.file_size_bytes)}</span>
            </div>
            {item.description && <p className="text-xs text-slate-300 break-words">{item.description}</p>}
            <div className="text-[11px] text-slate-400 break-words">Collected by {item.collected_by} from {item.source}, {fmtTime(item.collected_at)}. Held by <span className="text-slate-200">{item.custodian.name}</span>.</div>
            <Hash name="SHA-256" value={item.record.sha256_hash} />
            <div className="flex flex-wrap gap-2">
                <button onClick={() => (meta ? setMeta(null) : run(async () => setMeta(await viewForensicEvidence(data.id, item.id))))} className={ghost}><FileText className="w-3.5 h-3.5" />{meta ? 'Hide details' : 'Details'}</button>
                <input ref={fileRef} type="file" aria-label={`Copy of E-${item.number} to check`} className="hidden" onChange={check} />
                <button onClick={() => fileRef.current?.click()} className={ghost}><ShieldCheck className="w-3.5 h-3.5" />Check a copy</button>
                {data.can_write && !closed && <button onClick={() => setMoving(!moving)} className={ghost}>Transfer</button>}
            </div>
            <Notice message={error} onClose={() => setError('')} />
            {result && <CheckResult ok={result.is_match} expected={result.expected_sha256} actual={result.uploaded_sha256} />}
            {moving && (others.length === 0
                ? <p className="text-xs text-slate-400">Add another member to the case first.</p>
                : (
                    <form onSubmit={move} className="flex flex-col sm:flex-row gap-2">
                        <select required aria-label="New custodian" value={to} onChange={(e) => setTo(e.target.value)} className={input}>
                            <option value="">Transfer to</option>{others.map((m) => <option key={m.user_id} value={m.user_id}>{m.name} ({m.email})</option>)}
                        </select>
                        <input required maxLength={1000} aria-label="Reason for the transfer" placeholder="Reason" value={reason} onChange={(e) => setReason(e.target.value)} className={`${input} flex-1`} />
                        <button disabled={busy} className={btn}>Transfer</button>
                    </form>
                ))}
            {meta && (
                <div className="space-y-1 pt-1">
                    <Hash name="SHA-1" value={meta.record.sha1_hash} /><Hash name="MD5" value={meta.record.md5_hash} />
                    <div className="text-[11px] text-slate-400">Added by {meta.added_by.name}, {fmtTime(meta.added_at)} · {meta.record.mime_type}{meta.record.threat_verdict ? ` · Threat intel: ${meta.record.threat_verdict}` : ''}</div>
                    {Object.keys(parseMeta(meta.record.metadata_json)).length > 0
                        ? <pre className="border border-[#1E293B] rounded-lg p-3 font-mono text-[11px] text-slate-300 overflow-x-auto">{JSON.stringify(parseMeta(meta.record.metadata_json), null, 2)}</pre>
                        : <p className="text-[11px] text-slate-500">No hidden details were found in this file.</p>}
                </div>
            )}
        </div>
    );
}

function Timeline({ data, closed, busy, act }) {
    const [text, setText] = useState('');
    const [dated, setDated] = useState(false);
    const [when, setWhen] = useState(localNow());
    const submit = async (e) => {
        e.preventDefault();
        if (await act(() => addForensicNote(data.id, { content: text, event_time: dated ? new Date(when).toISOString() : null }), 'Added to the timeline')) setText('');
    };
    return (
        <Panel icon={History} title="Timeline">
            {data.can_write && !closed && (
                <form onSubmit={submit} className="space-y-2">
                    <textarea required rows={2} maxLength={5000} aria-label="Note" placeholder="Write a note. Notes cannot be edited or deleted." value={text} onChange={(e) => setText(e.target.value)} className={area} />
                    <div className="flex flex-wrap items-center gap-3">
                        <label className="flex items-center gap-2 text-xs text-slate-400 cursor-pointer"><input type="checkbox" checked={dated} onChange={(e) => setDated(e.target.checked)} />This describes an event at a certain time</label>
                        {dated && <input required type="datetime-local" aria-label="Event time" max={localNow()} value={when} onChange={(e) => setWhen(e.target.value)} className={input} />}
                        <button disabled={busy || !text.trim()} className={`${btn} ml-auto`}><Plus className="w-3.5 h-3.5" />{dated ? 'Add event' : 'Add note'}</button>
                    </div>
                </form>
            )}
            <ol className="space-y-3">
                {data.timeline.map((t, i) => (
                    <li key={i} className={`pl-3 border-l-2 text-xs ${t.kind === 'log' ? 'border-[#1E293B]' : t.kind === 'event' ? 'border-amber-500/60' : 'border-cyan-500/60'}`}>
                        <div className="text-[11px] text-slate-500 break-words">{fmtTime(t.time)} · {t.actor}</div>
                        <div className="text-slate-200">{t.kind === 'log' ? ACTIONS[t.action] || t.action : t.kind === 'event' ? 'Event' : 'Note'}{t.evidence_number ? ` (E-${t.evidence_number})` : ''}</div>
                        {t.text && <div className="text-slate-400 break-words whitespace-pre-wrap">{t.text}</div>}
                    </li>
                ))}
            </ol>
            {data.timeline_truncated && <p className="text-[11px] text-slate-500">Only the newest 500 items are shown. The report contains all of them.</p>}
        </Panel>
    );
}

function CustodyLog({ caseId, refresh }) {
    const [page, setPage] = useState(null);
    const [check, setCheck] = useState(null);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    useEffect(() => {
        let live = true;
        setCheck(null);
        getCustodyLog(caseId).then((p) => live && setPage(p)).catch((err) => live && setError(err.message));
        return () => { live = false; };
    }, [caseId, refresh]);
    const run = async (fn) => {
        setBusy(true);
        setError('');
        try {
            await fn();
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };
    const more = () => run(async () => {
        const next = await getCustodyLog(caseId, page.entries.length);
        const seen = new Set(page.entries.map((e) => e.seq));
        setPage({ total: next.total, entries: [...page.entries, ...next.entries.filter((e) => !seen.has(e.seq))] });
    });
    return (
        <Panel icon={FolderLock} title={`Custody log${page ? ` (${page.total})` : ''}`} aside={<button disabled={busy} onClick={() => run(async () => setCheck(await verifyCustodyLog(caseId)))} className={ghost}><ShieldCheck className="w-3.5 h-3.5" />Verify log</button>}>
            <Notice message={error} onClose={() => setError('')} />
            {check && (
                <div role="status" className={`p-3 rounded-lg border text-xs space-y-1 ${check.ok ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300' : 'bg-red-500/10 border-red-500/30 text-red-300'}`}>
                    <div>{check.ok ? `All ${check.entries} entries, the evidence details and the notes are unchanged.` : 'The log or the data it protects was changed:'}</div>
                    {check.problems.map((p) => <div key={p}>{p}</div>)}
                    <div className="font-mono text-[10px] break-all opacity-80">Last hash {check.head}</div>
                </div>
            )}
            <div className="space-y-2">
                {(page?.entries || []).map((e) => (
                    <div key={e.seq} className="text-xs flex gap-3">
                        <span className="font-mono text-slate-500 w-7 shrink-0 text-right">{e.seq}</span>
                        <div className="min-w-0">
                            <div className="text-slate-200">{ACTIONS[e.action] || e.action}{e.evidence_number ? ` (E-${e.evidence_number})` : ''}{e.action === 'evidence.checked' ? (e.details.match ? ': match' : ': no match') : ''}</div>
                            <div className="text-[11px] text-slate-500 break-words">{fmtTime(e.occurred_at)} · {e.actor}</div>
                            <div className="font-mono text-[10px] text-slate-600 truncate" title={e.entry_hash}>{e.entry_hash}</div>
                        </div>
                    </div>
                ))}
            </div>
            {page && page.entries.length < page.total && <button disabled={busy} onClick={more} className={ghost}>Show older entries</button>}
            <p className="text-[11px] text-slate-500">Each entry is linked to the one before it, so a change is noticed. Keep exported reports: they record the last hash outside this system.</p>
        </Panel>
    );
}

function People({ data, closed, busy, act, assignees }) {
    const [add, setAdd] = useState('');
    const free = assignees.filter((a) => !data.members.some((m) => m.user_id === a.user_id));
    const edit = data.can_manage && !closed;
    return (
        <Panel icon={Users} title="People">
            {data.members.map((m) => (
                <div key={m.user_id} className="flex items-center gap-2 text-xs">
                    <div className="min-w-0 flex-1"><div className="text-slate-200">{m.name}{m.user_id === data.lead.user_id && <span className="text-cyan-300"> · Lead</span>}</div><div className="text-[11px] text-slate-500 truncate">{m.email}</div></div>
                    {edit && m.user_id !== data.lead.user_id && (
                        <>
                            <button disabled={busy} onClick={() => act(() => updateForensicCase(data.id, { lead_user_id: m.user_id }), 'Case lead changed')} className={ghost}>Make lead</button>
                            <button disabled={busy} aria-label={`Remove ${m.name}`} onClick={() => act(() => removeForensicMember(data.id, m.user_id), 'Member removed')} className={ghost}><X className="w-3.5 h-3.5" /></button>
                        </>
                    )}
                </div>
            ))}
            {edit && free.length > 0 && (
                <form className="flex gap-2" onSubmit={async (e) => { e.preventDefault(); if (await act(() => addForensicMember(data.id, add), 'Member added')) setAdd(''); }}>
                    <select required aria-label="Person to add" value={add} onChange={(e) => setAdd(e.target.value)} className={`${input} flex-1 min-w-0`}>
                        <option value="">Add a person</option>{free.map((a) => <option key={a.user_id} value={a.user_id}>{a.name} ({a.email})</option>)}
                    </select>
                    <button disabled={busy || !add} className={btn}>Add</button>
                </form>
            )}
            <p className="text-[11px] text-slate-500">Owners, admins, SOC managers and auditors can also open this case.</p>
        </Panel>
    );
}

export default function CaseView({ caseId, can, onBack, showToast }) {
    const [data, setData] = useState(null);
    const [assignees, setAssignees] = useState([]);
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const [adding, setAdding] = useState(false);
    const [editing, setEditing] = useState(null);
    const [logged, setLogged] = useState(0);
    const bump = () => setLogged((n) => n + 1);

    const load = useCallback(() => getForensicCase(caseId).then(setData), [caseId]);
    useEffect(() => { load().catch((err) => setError(err.message)); }, [load]);
    const canWrite = can('forensics:write');
    useEffect(() => {
        if (canWrite) listForensicAssignees().then(setAssignees).catch((err) => setError(err.message));
    }, [canWrite]);

    // Runs a change, then shows the case it returns. Resolves to true when it worked.
    const act = async (fn, done) => {
        setBusy(true);
        setError('');
        try {
            const next = await fn();
            if (next) setData(next); else await load();
            bump();
            showToast(done);
            return true;
        } catch (err) {
            setError(err.message);
            return false;
        } finally {
            setBusy(false);
        }
    };
    const exportReport = async () => {
        setBusy(true);
        setError('');
        try {
            await downloadCaseReport(data.id, data.number);
            await load();
            bump();
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };
    const refresh = () => {
        bump();
        load().catch((err) => setError(err.message));
    };

    const back = <button onClick={onBack} className={ghost}><ArrowLeft className="w-3.5 h-3.5" />All cases</button>;
    if (!data) return <div className="space-y-4">{back}<Notice message={error} />{!error && <div className={`${card} p-8 text-center text-xs text-slate-500`}>Loading case...</div>}</div>;
    const closed = data.status === 'closed';
    return (
        <div className="space-y-4">
            {back}
            <div className={`${card} p-4 space-y-3`}>
                <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs text-slate-500">#{data.number}</span><h2 className="text-base font-semibold text-white break-words min-w-0">{data.title}</h2><CaseStatus status={data.status} />
                </div>
                <div className="text-[11px] text-slate-500">Lead: {data.lead.name} · Opened {fmtTime(data.created_at)}{data.closed_at ? ` · Closed ${fmtTime(data.closed_at)}` : ''}{data.incident ? ` · Incident: ${data.incident.title}` : ''}</div>
                {editing ? (
                    <form className="space-y-2" onSubmit={async (e) => { e.preventDefault(); if (await act(() => updateForensicCase(data.id, editing), 'Case changed')) setEditing(null); }}>
                        <Field label="Title"><input required maxLength={200} value={editing.title} onChange={(e) => setEditing({ ...editing, title: e.target.value })} className={`${input} w-full`} /></Field>
                        <Field label="Summary"><textarea rows={4} maxLength={5000} value={editing.description} onChange={(e) => setEditing({ ...editing, description: e.target.value })} className={area} /></Field>
                        <div className="flex gap-2"><button disabled={busy} className={btn}>Save</button><button type="button" onClick={() => setEditing(null)} className={ghost}>Cancel</button></div>
                    </form>
                ) : data.description && <p className="text-xs text-slate-300 whitespace-pre-wrap break-words">{data.description}</p>}
                {data.closing_summary && <div className="p-3 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-slate-300 whitespace-pre-wrap break-words"><span className="text-slate-500">Conclusion: </span>{data.closing_summary}</div>}
                <div className="flex flex-wrap gap-2">
                    {can('reports:export') && <button disabled={busy} onClick={exportReport} className={ghost}><Download className="w-3.5 h-3.5" />Export report</button>}
                    {data.can_manage && !closed && !editing && <button onClick={() => setEditing({ title: data.title, description: data.description })} className={ghost}><Pencil className="w-3.5 h-3.5" />Edit</button>}
                    {data.can_manage && !closed && <button disabled={busy} onClick={() => act(() => updateForensicCase(data.id, { status: data.status === 'open' ? 'on_hold' : 'open' }), 'Status changed')} className={ghost}>{data.status === 'open' ? 'Put on hold' : 'Resume'}</button>}
                    {data.can_manage && !closed && <ReasonButton key="close" busy={busy} icon={Lock} label="Close case" prompt="Conclusion of the investigation" confirm="Close case" onSubmit={(t) => act(() => closeForensicCase(data.id, t), 'Case closed')} />}
                    {data.can_manage && closed && <ReasonButton key="reopen" busy={busy} icon={Unlock} label="Reopen" prompt="Why is it reopened?" confirm="Reopen case" onSubmit={(t) => act(() => reopenForensicCase(data.id, t), 'Case reopened')} />}
                </div>
                {closed && <p className="text-[11px] text-slate-500 flex items-center gap-1.5"><CheckCircle2 className="w-3.5 h-3.5" />Closed cases are read-only.</p>}
            </div>
            <Notice message={error} onClose={() => setError('')} />
            <div className="grid grid-cols-1 xl:grid-cols-3 gap-4 items-start">
                <div className="xl:col-span-2 space-y-4 min-w-0">
                    <Panel icon={FileText} title={`Evidence (${data.evidence.length})`} aside={data.can_write && !closed && !adding && <button onClick={() => setAdding(true)} className={btn}><Plus className="w-3.5 h-3.5" />Add evidence</button>}>
                        {adding && !closed && <AddEvidence data={data} busy={busy} act={act} onDone={() => setAdding(false)} />}
                        {data.evidence.length === 0 && !adding && <p className="text-xs text-slate-500">No evidence yet.</p>}
                        {data.evidence.map((e) => <Evidence key={e.id} item={e} data={data} closed={closed} busy={busy} act={act} onLogged={refresh} />)}
                    </Panel>
                    <Timeline data={data} closed={closed} busy={busy} act={act} />
                </div>
                <div className="space-y-4 min-w-0">
                    <People data={data} closed={closed} busy={busy} act={act} assignees={assignees} />
                    <CustodyLog caseId={data.id} refresh={logged} />
                </div>
            </div>
        </div>
    );
}
