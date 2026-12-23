import React, { useCallback, useEffect, useState } from 'react';
import { ArrowLeft, CheckCircle2, Download, History, Link2, ListChecks, Lock, Plus, RotateCcw, SkipForward, Unlock, X } from 'lucide-react';
import {
    addIncidentLink, addIncidentNote, addIncidentTask, applyPlaybook, approveIncidentClose, closeIncident,
    downloadIncidentReport, getIncident, listIncidentAssignees, listIncidentLinkOptions, listPlaybooks,
    rejectIncidentClose, removeIncidentLink, updateIncident, updateIncidentTask,
} from '../../api';
import { Notice, btn, card, fmtTime, ghost, input } from '../network/ui';
import { Field, ReasonButton, area } from '../forensics/shared';
import ResponseActions from './ResponseActions';
import { Overdue, SEVERITIES, STAGES, Severity, Stage, Waiting, cap } from './shared';

const ACTIONS = {
    created: 'Reported', status_changed: 'Status changed', severity_changed: 'Severity changed', assigned: 'Assigned to',
    unassigned: 'Assignment removed', due_changed: 'Due date changed', note: 'Note', task_added: 'Task added',
    task_done: 'Task done', task_skipped: 'Task skipped', task_reopened: 'Task reopened', task_assigned: 'Task assigned',
    playbook_added: 'Playbook added', link_added: 'Link added', link_removed: 'Link removed',
    close_requested: 'Asked to close', close_rejected: 'Closing rejected', close_withdrawn: 'Closing request withdrawn',
    closed: 'Closed', reopened: 'Reopened', action_requested: 'Response action requested',
    action_approved: 'Response action approved', action_done: 'Response action done', action_failed: 'Response action failed',
    action_rejected: 'Response action rejected', action_withdrawn: 'Response action withdrawn', action_not_done: 'Response action not done',
};
const KINDS = [
    ['alert', 'SIEM alert', 'siem:read'], ['device', 'Device', 'endpoints:read'], ['vulnerability', 'Vulnerability', 'vulns:read'],
    ['phishing', 'Phishing analysis', 'phishing:read'], ['case', 'Forensic case', 'forensics:read'],
];
const KIND_LABEL = Object.fromEntries(KINDS);
const toLocal = (iso) => {
    if (!iso) return '';
    const d = new Date(iso);
    return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
};

function Panel({ icon: Icon, title, children }) {
    return (
        <section className={`${card} min-w-0`}>
            <div className="px-4 py-3 border-b border-[#1E293B] flex items-center gap-2"><Icon className="w-4 h-4 text-cyan-400" /><h3 className="text-sm font-semibold text-white">{title}</h3></div>
            <div className="p-4 space-y-3">{children}</div>
        </section>
    );
}

function Stepper({ status }) {
    return (
        <ol className="flex flex-wrap gap-1.5" aria-label="Stage">
            {STAGES.map((s) => (
                <li key={s} aria-current={s === status ? 'step' : undefined} className={`px-2 py-1 rounded text-[10px] font-medium ${s === status ? 'bg-cyan-500 text-[#060A12]' : 'bg-[#111827] text-slate-500'}`}>{cap(s)}</li>
            ))}
        </ol>
    );
}

function Tasks({ inc, editable, people, act, busy, onError }) {
    const [title, setTitle] = useState('');
    const [playbooks, setPlaybooks] = useState([]);
    const [chosen, setChosen] = useState('');
    useEffect(() => {
        if (editable) listPlaybooks().then(setPlaybooks).catch((err) => onError(err.message));
    }, [editable, onError]);
    const used = new Set(inc.tasks.map((t) => t.playbook));
    const change = (t, body) => act(() => updateIncidentTask(inc.id, t.id, body));
    const add = async (e) => {
        e.preventDefault();
        if (await act(() => addIncidentTask(inc.id, { title }), 'Task added')) setTitle('');
    };
    const apply = async (e) => {
        e.preventDefault();
        if (await act(() => applyPlaybook(inc.id, chosen), 'Playbook added')) setChosen('');
    };
    const finished = inc.tasks.length - inc.open_tasks;
    return (
        <Panel icon={ListChecks} title={`Tasks (${finished} of ${inc.tasks.length} finished)`}>
            {inc.tasks.length === 0 && <p className="text-xs text-slate-500">No tasks yet.</p>}
            {inc.tasks.map((t) => (
                <div key={t.id} className="p-3 rounded-lg bg-[#060A12] border border-[#1E293B] space-y-2">
                    <div className={`text-xs break-words ${t.status === 'open' ? 'text-white' : 'text-slate-500'}`}>
                        {t.status !== 'open' && <span className="font-semibold">{t.status === 'done' ? 'Done: ' : 'Skipped: '}</span>}{t.title}
                    </div>
                    {t.details && t.status === 'open' && <div className="text-[11px] text-slate-400 break-words whitespace-pre-wrap">{t.details}</div>}
                    {t.skip_reason && <div className="text-[11px] text-slate-400 break-words">Reason: {t.skip_reason}</div>}
                    {t.finished_by && <div className="text-[10px] text-slate-500">{t.finished_by.name}, {fmtTime(t.finished_at)}</div>}
                    {editable && (
                        <div className="flex flex-wrap gap-2">
                            {t.status === 'open' ? (
                                <>
                                    <button disabled={busy} onClick={() => change(t, { status: 'done' })} className={ghost}><CheckCircle2 className="w-3.5 h-3.5" />Done</button>
                                    <ReasonButton label="Skip" icon={SkipForward} prompt="Why is this task skipped?" confirm="Skip task" busy={busy} onSubmit={(reason) => change(t, { status: 'skipped', skip_reason: reason })} />
                                    <select aria-label={`Assign task: ${t.title}`} disabled={busy} value={t.assignee?.user_id || ''} onChange={(e) => change(t, { assigned_to: e.target.value || null })} className={`${input} max-w-full`}>
                                        <option value="">Nobody</option><People people={people} current={t.assignee} />
                                    </select>
                                </>
                            ) : <button disabled={busy} onClick={() => change(t, { status: 'open' })} className={ghost}><RotateCcw className="w-3.5 h-3.5" />Reopen</button>}
                        </div>
                    )}
                    {!editable && t.assignee && <div className="text-[11px] text-slate-400">Assigned to {t.assignee.name}</div>}
                </div>
            ))}
            {editable && (
                <>
                    <form onSubmit={add} className="flex gap-2">
                        <input required maxLength={200} aria-label="New task" placeholder="New task" value={title} onChange={(e) => setTitle(e.target.value)} className={`${input} flex-1 min-w-0`} />
                        <button disabled={busy || !title.trim()} className={btn}><Plus className="w-3.5 h-3.5" />Add</button>
                    </form>
                    <form onSubmit={apply} className="flex gap-2">
                        <select required aria-label="Playbook" value={chosen} onChange={(e) => setChosen(e.target.value)} className={`${input} flex-1 min-w-0`}>
                            <option value="">Add tasks from a playbook</option>
                            {playbooks.filter((p) => !used.has(p.name)).map((p) => <option key={p.id} value={p.id}>{p.name} ({p.steps.length} steps)</option>)}
                        </select>
                        <button disabled={busy || !chosen} className={ghost}>Add</button>
                    </form>
                </>
            )}
        </Panel>
    );
}

// Keeps the current person in the list even if they can no longer be chosen.
function People({ people, current }) {
    const all = current && !people.some((p) => p.user_id === current.user_id) ? [current, ...people] : people;
    return all.map((p) => <option key={p.user_id} value={p.user_id}>{p.name} ({p.email})</option>);
}

function Links({ inc, editable, can, act, busy, onError }) {
    const kinds = KINDS.filter(([, , perm]) => can(perm));
    const [kind, setKind] = useState('');
    const [q, setQ] = useState('');
    const [options, setOptions] = useState(null);
    const linked = new Set(inc.links.map((l) => l.target_id));
    useEffect(() => {
        if (!kind) return undefined;
        let live = true;
        const timer = setTimeout(() => {
            listIncidentLinkOptions(kind, q).then((rows) => live && setOptions(rows)).catch((err) => live && onError(err.message));
        }, 250);
        return () => { live = false; clearTimeout(timer); };
    }, [kind, q, onError]);
    const shown = (options || []).filter((o) => !linked.has(o.id));
    return (
        <Panel icon={Link2} title="Linked records">
            {inc.links.length === 0 && inc.hidden_links === 0 && <p className="text-xs text-slate-500">Nothing linked yet.</p>}
            {inc.links.map((l) => (
                <div key={l.kind + l.target_id} className="flex items-center gap-2 text-xs">
                    <div className="flex-1 min-w-0"><span className="text-slate-500">{KIND_LABEL[l.kind]}</span> <span className="text-slate-200 break-words">{l.label}</span>{l.deleted && <span className="text-slate-500"> (deleted)</span>}</div>
                    {editable && l.removable && <button disabled={busy} aria-label={`Remove link: ${l.label}`} onClick={() => act(() => removeIncidentLink(inc.id, l.kind, l.target_id), 'Link removed')} className={ghost}><X className="w-3.5 h-3.5" /></button>}
                </div>
            ))}
            {inc.hidden_links > 0 && <p className="text-[11px] text-slate-500">{inc.hidden_links} more that you do not have access to.</p>}
            {editable && kinds.length > 0 && (
                <div className="space-y-2">
                    <div className="flex flex-col sm:flex-row gap-2">
                        <select aria-label="Kind of record" value={kind} onChange={(e) => { setKind(e.target.value); setOptions(null); }} className={input}>
                            <option value="">Link a record</option>{kinds.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
                        </select>
                        {kind && <input type="search" maxLength={100} aria-label="Search records" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} className={`${input} flex-1 min-w-0`} />}
                    </div>
                    {kind && options && shown.length === 0 && <p className="text-xs text-slate-500">Nothing to link.</p>}
                    {kind && shown.map((o) => (
                        <button key={o.id} disabled={busy} onClick={() => act(() => addIncidentLink(inc.id, kind, o.id), 'Record linked')} className={`${ghost} w-full text-left`}><Plus className="w-3.5 h-3.5 shrink-0" /><span className="break-all">{o.label}</span></button>
                    ))}
                </div>
            )}
        </Panel>
    );
}

function CloseForm({ inc, act, busy, onDone }) {
    const [form, setForm] = useState({ root_cause: inc.root_cause, summary: inc.closing_summary, lessons_learned: inc.lessons_learned });
    const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
    const needLessons = ['critical', 'high'].includes(inc.severity);
    const approval = inc.close_needs_approval;
    const submit = async (e) => {
        e.preventDefault();
        if (await act(() => closeIncident(inc.id, form), (r) => (r.status === 'closed' ? 'Incident closed' : 'Sent for approval'))) onDone();
    };
    return (
        <form onSubmit={submit} className={`${card} p-4 space-y-3`}>
            <h3 className="text-sm font-semibold text-white">Close incident</h3>
            {approval && <p className="text-xs text-amber-300">This incident is or was critical, so another owner, admin or SOC manager must approve closing it.</p>}
            <Field label="Root cause"><textarea autoFocus required rows={2} maxLength={5000} value={form.root_cause} onChange={set('root_cause')} className={area} /></Field>
            <Field label="Summary of what was done"><textarea required rows={3} maxLength={5000} value={form.summary} onChange={set('summary')} className={area} /></Field>
            <Field label={`Lessons learned${needLessons ? '' : ' (optional)'}`}><textarea required={needLessons} rows={2} maxLength={5000} value={form.lessons_learned} onChange={set('lessons_learned')} className={area} /></Field>
            <div className="flex gap-2"><button disabled={busy} className={btn}>{approval ? 'Continue' : 'Close incident'}</button><button type="button" onClick={onDone} className={ghost}>Cancel</button></div>
        </form>
    );
}

export default function IncidentView({ incidentId, can, onBack, showToast }) {
    const [inc, setInc] = useState(null);
    const [people, setPeople] = useState([]);
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const [closing, setClosing] = useState(false);
    const [note, setNote] = useState('');
    const [due, setDue] = useState('');
    const manage = can('incidents:manage');

    const show = useCallback((data) => { setInc(data); setDue(toLocal(data.due_at)); }, []);
    useEffect(() => {
        getIncident(incidentId).then(show).catch((err) => setError(err.message));
        if (manage) listIncidentAssignees().then(setPeople).catch((err) => setError(err.message));
    }, [incidentId, manage, show]);

    // Runs a change that returns the incident; true when it worked.
    const act = async (fn, message) => {
        setBusy(true);
        setError('');
        try {
            const data = await fn();
            show(data);
            if (message) showToast(typeof message === 'function' ? message(data) : message);
            return true;
        } catch (err) {
            setError(err.message);
            window.scrollTo({ top: 0, behavior: 'smooth' });
            return false;
        } finally {
            setBusy(false);
        }
    };
    const update = (body, message) => act(() => updateIncident(incidentId, body), message);
    const addNote = async (e) => {
        e.preventDefault();
        if (await act(async () => { await addIncidentNote(incidentId, note.trim()); return getIncident(incidentId); }, 'Note added')) setNote('');
    };
    const report = async () => {
        setError('');
        try {
            await downloadIncidentReport(incidentId);
        } catch (err) {
            setError(err.message);
        }
    };

    const back = <button onClick={onBack} className={ghost}><ArrowLeft className="w-3.5 h-3.5" />All incidents</button>;
    if (!inc) return <div className="space-y-3">{back}<Notice message={error} />{!error && <div className={`${card} p-8 text-center text-xs text-slate-500`}>Loading incident...</div>}</div>;

    const closed = inc.status === 'closed';
    const editable = manage && !closed;
    const pending = inc.pending_close;
    return (
        <div className="space-y-4">
            <div className="flex flex-wrap gap-2">
                {back}
                {can('reports:export') && <button onClick={report} className={`${ghost} ml-auto`}><Download className="w-3.5 h-3.5" />PDF report</button>}
            </div>
            <Notice message={error} onClose={() => setError('')} />
            <div className={`${card} p-4 space-y-3`}>
                <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-base font-semibold text-white break-words min-w-0">{inc.title}</h2>
                    <Severity level={inc.severity} /><Stage status={inc.status} />{inc.overdue && <Overdue />}{inc.awaiting_approval && <Waiting />}
                </div>
                <Stepper status={inc.status} />
                <p className="text-xs text-slate-300 whitespace-pre-wrap break-words">{inc.description}</p>
                <div className="text-[11px] text-slate-500">Reported by {inc.reporter.name}, {fmtTime(inc.created_at)}{inc.closed_at && `. Closed ${fmtTime(inc.closed_at)}`}</div>
                {editable ? (
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                        <Field label="Move to">
                            <select disabled={busy} value="" onChange={(e) => update({ status: e.target.value }, 'Status changed')} className={`${input} w-full`}>
                                <option value="">{cap(inc.status)} (now)</option>{inc.next_statuses.map((s) => <option key={s} value={s}>{cap(s)}</option>)}
                            </select>
                        </Field>
                        <Field label="Assigned to">
                            <select disabled={busy} value={inc.assigned_to || ''} onChange={(e) => update({ assigned_to: e.target.value || null }, 'Assignment changed')} className={`${input} w-full`}>
                                <option value="">Nobody</option><People people={people} current={inc.assignee} />
                            </select>
                        </Field>
                        <Field label="Severity">
                            <select disabled={busy} value={inc.severity} onChange={(e) => update({ severity: e.target.value }, 'Severity changed')} className={`${input} w-full`}>
                                {SEVERITIES.map((s) => <option key={s} value={s}>{cap(s)}</option>)}
                            </select>
                        </Field>
                        <Field label="Due (your local time)">
                            <div className="flex gap-2">
                                <input type="datetime-local" value={due} onChange={(e) => setDue(e.target.value)} className={`${input} flex-1 min-w-0`} />
                                {due !== toLocal(inc.due_at) && <button type="button" disabled={busy} onClick={() => update({ due_at: due ? new Date(due).toISOString() : null }, 'Due date changed')} className={ghost}>Save</button>}
                            </div>
                        </Field>
                    </div>
                ) : <div className="text-xs text-slate-400">Assigned to {inc.assignee?.name || 'nobody'}. Due {fmtTime(inc.due_at)}.</div>}
                {editable && !pending && !closing && inc.status === 'resolved' && <button onClick={() => setClosing(true)} className={btn}><Lock className="w-3.5 h-3.5" />Close incident</button>}
                {manage && closed && <button disabled={busy} onClick={() => update({ status: 'open' }, 'Incident reopened')} className={ghost}><Unlock className="w-3.5 h-3.5" />Reopen</button>}
            </div>

            {closing && editable && inc.status === 'resolved' && !pending && <CloseForm inc={inc} act={act} busy={busy} onDone={() => setClosing(false)} />}
            {(pending || closed) && (
                <div className={`${card} p-4 space-y-2 text-xs`}>
                    {pending && <p className="text-amber-300">{pending.requested_by.name} asked to close this incident, {fmtTime(pending.requested_at)}. {pending.can_decide ? 'Check the conclusion, then decide.' : 'Another owner, admin or SOC manager must decide.'}</p>}
                    {[['Root cause', inc.root_cause], ['Summary', inc.closing_summary], ['Lessons learned', inc.lessons_learned]].filter(([, v]) => v).map(([label, value]) => (
                        <div key={label}><div className="text-slate-500">{label}</div><div className="text-slate-200 whitespace-pre-wrap break-words">{value}</div></div>
                    ))}
                    {pending?.can_decide && (
                        <div className="flex flex-wrap gap-2 pt-1">
                            <button disabled={busy} onClick={() => act(() => approveIncidentClose(inc.id), 'Incident closed')} className={btn}><CheckCircle2 className="w-3.5 h-3.5" />Approve and close</button>
                            <ReasonButton label="Reject" icon={X} prompt="What is missing?" confirm="Reject" busy={busy} onSubmit={(reason) => act(() => rejectIncidentClose(inc.id, reason), 'Request rejected')} />
                        </div>
                    )}
                </div>
            )}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
                <div className="space-y-4 min-w-0">
                    <ResponseActions inc={inc} editable={editable} can={can} act={act} busy={busy} onError={setError} />
                    <Tasks inc={inc} editable={editable} people={people} act={act} busy={busy} onError={setError} />
                </div>
                <div className="space-y-4 min-w-0">
                    <Links inc={inc} editable={editable} can={can} act={act} busy={busy} onError={setError} />
                    <Panel icon={History} title="Timeline">
                        {can('incidents:comment') && !closed && (
                            <form onSubmit={addNote} className="space-y-2">
                                <textarea required rows={2} maxLength={4000} aria-label="New note" placeholder="Write a note. Notes cannot be edited later." value={note} onChange={(e) => setNote(e.target.value)} className={area} />
                                <button disabled={busy || !note.trim()} className={btn}>Add note</button>
                            </form>
                        )}
                        <ul className="space-y-3">
                            {inc.timeline.map((t, i) => (
                                <li key={i} className="text-xs border-l-2 border-[#1E293B] pl-3">
                                    <div className="text-slate-300 font-medium">{ACTIONS[t.action] || t.action}</div>
                                    {t.text && <div className="text-slate-200 whitespace-pre-wrap break-words">{t.text}</div>}
                                    <div className="text-[10px] text-slate-500">{t.actor.name}, {fmtTime(t.time)}</div>
                                </li>
                            ))}
                        </ul>
                    </Panel>
                </div>
            </div>
        </div>
    );
}
