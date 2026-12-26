import React, { useCallback, useEffect, useState } from 'react';
import { FileSearch, FolderLock, Plus } from 'lucide-react';
import { createForensicCase, listForensicAssignees, listForensicCases, listIncidents } from '../../api';
import { Notice, btn, card, chip, fmtTime, ghost, input } from '../network/ui';
import CaseView from './CaseView';
import FilesTab from './FilesTab';
import { CaseStatus, Field, area } from './shared';
import PageHead from '../PageHead';

const PAGE = 50;
const FILTERS = [['active', 'Active'], ['closed', 'Closed'], ['', 'All']];

function NewCase({ can, onCreated, onCancel }) {
    const [form, setForm] = useState({ title: '', description: '', lead_user_id: '', incident_id: '' });
    const [people, setPeople] = useState([]);
    const [incidents, setIncidents] = useState([]);
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const canIncidents = can('incidents:read');
    useEffect(() => {
        listForensicAssignees().then(setPeople).catch((err) => setError(err.message));
        if (canIncidents) listIncidents().then(setIncidents).catch((err) => setError(err.message));
    }, [canIncidents]);
    const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
    const submit = async (e) => {
        e.preventDefault();
        setBusy(true);
        setError('');
        try {
            onCreated(await createForensicCase({ ...form, lead_user_id: form.lead_user_id || null, incident_id: form.incident_id || null }));
        } catch (err) {
            setError(err.message);
            setBusy(false);
        }
    };
    return (
        <form onSubmit={submit} className={`${card} p-4 space-y-3`}>
            <h2 className="text-sm font-semibold text-white">New case</h2>
            <Notice message={error} onClose={() => setError('')} />
            <Field label="Title"><input autoFocus required maxLength={200} value={form.title} onChange={set('title')} className={`${input} w-full`} /></Field>
            <Field label="What happened (optional)"><textarea rows={3} maxLength={5000} value={form.description} onChange={set('description')} className={area} /></Field>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Field label="Case lead"><select value={form.lead_user_id} onChange={set('lead_user_id')} className={`${input} w-full`}><option value="">Me</option>{people.map((p) => <option key={p.user_id} value={p.user_id}>{p.name} ({p.email})</option>)}</select></Field>
                {canIncidents && <Field label="Linked incident (optional)"><select value={form.incident_id} onChange={set('incident_id')} className={`${input} w-full`}><option value="">None</option>{incidents.map((i) => <option key={i.id} value={i.id}>{i.title}</option>)}</select></Field>}
            </div>
            <div className="flex gap-2"><button disabled={busy || !form.title.trim()} className={btn}>Open case</button><button type="button" onClick={onCancel} className={ghost}>Cancel</button></div>
        </form>
    );
}

function Cases({ can, onOpen }) {
    const [cases, setCases] = useState(null);
    const [more, setMore] = useState(false);
    const [filter, setFilter] = useState('active');
    const [q, setQ] = useState('');
    const [creating, setCreating] = useState(false);
    const [error, setError] = useState('');
    const fetchPage = useCallback((offset) => listForensicCases({ status: filter, q: q.trim(), limit: PAGE, offset }), [filter, q]);
    useEffect(() => {
        let live = true;
        const timer = setTimeout(() => {
            fetchPage(0).then((rows) => {
                if (!live) return;
                setCases(rows);
                setMore(rows.length === PAGE);
                setError('');
            }).catch((err) => live && setError(err.message));
        }, 250);
        return () => { live = false; clearTimeout(timer); };
    }, [fetchPage]);
    const loadMore = async () => {
        try {
            const rows = await fetchPage(cases.length);
            setCases([...cases, ...rows]);
            setMore(rows.length === PAGE);
        } catch (err) {
            setError(err.message);
        }
    };
    return (
        <div className="space-y-4">
            {creating ? <NewCase can={can} onCreated={(c) => onOpen(c.id)} onCancel={() => setCreating(false)} /> : (
                <div className="flex flex-wrap items-center gap-2">
                    {FILTERS.map(([id, label]) => <button key={id} onClick={() => setFilter(id)} className={chip(filter === id)}>{label}</button>)}
                    <input type="search" maxLength={100} aria-label="Search cases" placeholder="Title or number" value={q} onChange={(e) => setQ(e.target.value)} className={input} />
                    {can('forensics:write') && <button onClick={() => setCreating(true)} className={`${btn} sm:ml-auto`}><Plus className="w-3.5 h-3.5" />New case</button>}
                </div>
            )}
            <Notice message={error} onClose={() => setError('')} />
            {!cases && !error && <div className={`${card} p-8 text-center text-xs text-slate-500`}>Loading cases...</div>}
            {cases && cases.length === 0 && <div className={`${card} p-8 text-center text-xs text-slate-500`}>{q || filter !== 'active' ? 'No cases match.' : 'No active cases that you can open.'}</div>}
            <div className="space-y-2">
                {(cases || []).map((c) => (
                    <button key={c.id} onClick={() => onOpen(c.id)} className={`${card} w-full text-left p-4 cursor-pointer hover:border-slate-600`}>
                        <div className="flex flex-wrap items-center gap-2"><span className="font-mono text-xs text-slate-500">#{c.number}</span><span className="text-sm font-medium text-white break-words min-w-0">{c.title}</span><CaseStatus status={c.status} /></div>
                        <div className="mt-1 text-[11px] text-slate-500">Lead: {c.lead.name} · {c.evidence_count} evidence · Changed {fmtTime(c.updated_at)}</div>
                    </button>
                ))}
            </div>
            {more && <button onClick={loadMore} className={ghost}>Show more</button>}
        </div>
    );
}

export default function ForensicsPage({ can, showToast }) {
    const [tab, setTab] = useState('cases');
    const [caseId, setCaseId] = useState(null);
    const go = (next) => { setTab(next); setCaseId(null); };
    return (
        <div className="space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <PageHead page="forensics">
                    <h1 className="text-xl font-semibold text-white">Digital Forensics</h1>
                    <p className="text-xs text-slate-400">Investigations with evidence, a timeline and a custody log that shows tampering.</p>
                </PageHead>
                <div className="flex gap-2">
                    <button onClick={() => go('cases')} className={chip(tab === 'cases')}><FolderLock className="w-3.5 h-3.5" />Cases</button>
                    <button onClick={() => go('files')} className={chip(tab === 'files')}><FileSearch className="w-3.5 h-3.5" />Files</button>
                </div>
            </div>
            {tab === 'files' ? <FilesTab canWrite={can('forensics:write')} showToast={showToast} />
                : caseId ? <CaseView key={caseId} caseId={caseId} can={can} onBack={() => setCaseId(null)} showToast={showToast} />
                    : <Cases can={can} onOpen={setCaseId} />}
        </div>
    );
}
