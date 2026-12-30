import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, BookOpen, Plus } from 'lucide-react';
import { createIncident, searchIncidents } from '../../api';
import { Notice, btn, card, chip, fmtTime, ghost, input } from '../network/ui';
import { Field, area } from '../forensics/shared';
import IncidentView from './IncidentView';
import Playbooks from './Playbooks';
import { DUE_DAYS, Overdue, SEVERITIES, STAGES, Severity, Stage, Waiting, cap } from './shared';
import PageHead from '../PageHead';
import { useRecordAddress } from '../../pageAddress';

const PAGE = 50;
const VIEWS = [
    ['active', 'Active', { active: true }], ['mine', 'Mine', { active: true, assigned: 'me' }],
    ['nobody', 'Unassigned', { active: true, assigned: 'nobody' }], ['overdue', 'Overdue', { overdue: true }],
    ['approval', 'Waiting for approval', { awaiting_approval: true }], ['all', 'All', {}],
];

function NewIncident({ onCreated, onCancel }) {
    const [form, setForm] = useState({ title: '', description: '', severity: 'medium' });
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
    const submit = async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
            onCreated(await createIncident({ ...form, title: form.title.trim(), description: form.description.trim() }));
        } catch (err) {
            setError(err.message);
            setBusy(false);
        }
    };
    const days = DUE_DAYS[form.severity];
    return (
        <form onSubmit={submit} className={`${card} p-4 space-y-3`}>
            <h2 className="text-sm font-semibold text-white">Report an incident</h2>
            <Notice message={error} onClose={() => setError('')} />
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3">
                <Field label="Title" className="sm:col-span-3"><input autoFocus required maxLength={255} value={form.title} onChange={set('title')} className={`${input} w-full`} /></Field>
                <Field label={`Severity (due in ${days} day${days === 1 ? '' : 's'})`}><select value={form.severity} onChange={set('severity')} className={`${input} w-full`}>{SEVERITIES.map((s) => <option key={s} value={s}>{cap(s)}</option>)}</select></Field>
            </div>
            <Field label="What happened"><textarea required rows={3} maxLength={10000} value={form.description} onChange={set('description')} className={area} /></Field>
            <div className="flex gap-2"><button disabled={busy || !form.title.trim() || !form.description.trim()} className={btn}>Report incident</button><button type="button" onClick={onCancel} className={ghost}>Cancel</button></div>
        </form>
    );
}

function IncidentList({ can, onOpen }) {
    const [rows, setRows] = useState(null);
    const [more, setMore] = useState(false);
    const [view, setView] = useState('active');
    const [severity, setSeverity] = useState('');
    const [stage, setStage] = useState('');
    const [q, setQ] = useState('');
    const [creating, setCreating] = useState(false);
    const [error, setError] = useState('');
    const fetchPage = useCallback((offset) => searchIncidents({
        ...VIEWS.find(([id]) => id === view)[2], severity, status_filter: stage, q: q.trim(), limit: PAGE, offset,
    }), [view, severity, stage, q]);
    useEffect(() => {
        let live = true;
        const timer = setTimeout(() => {
            fetchPage(0).then((r) => {
                if (!live) return;
                setRows(r);
                setMore(r.length === PAGE);
                setError('');
            }).catch((err) => live && setError(err.message));
        }, 250);
        return () => { live = false; clearTimeout(timer); };
    }, [fetchPage]);
    const loadMore = async () => {
        try {
            const next = await fetchPage(rows.length);
            setRows([...rows, ...next]);
            setMore(next.length === PAGE);
        } catch (err) {
            setError(err.message);
        }
    };
    if (creating) return <NewIncident onCreated={(i) => onOpen(i.id)} onCancel={() => setCreating(false)} />;
    return (
        <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
                {VIEWS.map(([id, label]) => <button key={id} onClick={() => setView(id)} className={chip(view === id)}>{label}</button>)}
                {can('incidents:create') && <button onClick={() => setCreating(true)} className={`${btn} sm:ml-auto`}><Plus className="w-3.5 h-3.5" />Report incident</button>}
            </div>
            <div className="flex flex-wrap gap-2">
                <select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)} className={input}><option value="">Any severity</option>{SEVERITIES.map((s) => <option key={s} value={s}>{cap(s)}</option>)}</select>
                <select aria-label="Stage" value={stage} onChange={(e) => setStage(e.target.value)} className={input}><option value="">Any stage</option>{STAGES.map((s) => <option key={s} value={s}>{cap(s)}</option>)}</select>
                <input type="search" maxLength={100} aria-label="Search incidents" placeholder="Search titles" value={q} onChange={(e) => setQ(e.target.value)} className={input} />
            </div>
            <Notice message={error} onClose={() => setError('')} />
            {!rows && !error && <div className={`${card} p-8 text-center text-xs text-slate-500`}>Loading incidents...</div>}
            {rows && rows.length === 0 && <div className={`${card} p-8 text-center text-xs text-slate-500`}>{view === 'active' && !severity && !stage && !q ? 'No active incidents.' : 'No incidents match.'}</div>}
            <div className="space-y-2">
                {(rows || []).map((i) => (
                    <button key={i.id} onClick={() => onOpen(i.id)} className={`${card} w-full text-left p-4 cursor-pointer hover:border-slate-600`}>
                        <div className="flex flex-wrap items-center gap-2"><span className="text-sm font-medium text-white break-words min-w-0">{i.title}</span><Severity level={i.severity} /><Stage status={i.status} />{i.overdue && <Overdue />}{i.awaiting_approval && <Waiting />}</div>
                        <div className="mt-1 text-[11px] text-slate-500">{i.assignee ? `Assigned to ${i.assignee.name}` : 'Unassigned'} · Reported {fmtTime(i.created_at)}{i.due_at && i.status !== 'closed' && ` · Due ${fmtTime(i.due_at)}`}{i.open_tasks > 0 && ` · ${i.open_tasks} open task${i.open_tasks === 1 ? '' : 's'}`}</div>
                    </button>
                ))}
            </div>
            {more && <button onClick={loadMore} className={ghost}>Show more</button>}
        </div>
    );
}

export default function IncidentsPage({ can, showToast, initialId = null }) {
    const [tab, setTab] = useState('incidents');
    const [openId, setOpenId] = useState(initialId);
    useRecordAddress('incidents', openId);
    const go = (next) => { setTab(next); setOpenId(null); };
    return (
        <div className="space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <PageHead page="incidents">
                    <h1 className="text-xl font-semibold text-white">Incidents</h1>
                    <p className="text-xs text-slate-400">Track each incident from the first report to the lessons learned.</p>
                </PageHead>
                <div className="flex gap-2">
                    <button onClick={() => go('incidents')} className={chip(tab === 'incidents')}><AlertTriangle className="w-3.5 h-3.5" />Incidents</button>
                    <button onClick={() => go('playbooks')} className={chip(tab === 'playbooks')}><BookOpen className="w-3.5 h-3.5" />Playbooks</button>
                </div>
            </div>
            {tab === 'playbooks' ? <Playbooks canEdit={can('incidents:approve')} showToast={showToast} />
                : openId ? <IncidentView key={openId} incidentId={openId} can={can} onBack={() => setOpenId(null)} showToast={showToast} />
                    : <IncidentList can={can} onOpen={setOpenId} />}
        </div>
    );
}
