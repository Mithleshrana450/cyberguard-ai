import React, { useEffect, useState } from 'react';
import { Pencil, Plus, Trash2, X } from 'lucide-react';
import { deletePlaybook, listPlaybooks, savePlaybook } from '../../api';
import { Notice, btn, card, ghost, input } from '../network/ui';
import { Field } from '../forensics/shared';

const emptyStep = () => ({ key: crypto.randomUUID(), title: '', details: '' });

function Editor({ playbook, onSaved, onCancel }) {
    const [name, setName] = useState(playbook?.name || '');
    const [description, setDescription] = useState(playbook?.description || '');
    const [steps, setSteps] = useState(() => (playbook ? playbook.steps.map((s) => ({ ...emptyStep(), ...s })) : [emptyStep()]));
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const setStep = (key, k) => (e) => setSteps(steps.map((s) => (s.key === key ? { ...s, [k]: e.target.value } : s)));
    const submit = async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
            await savePlaybook({ name, description, steps: steps.map(({ title, details }) => ({ title, details })) }, playbook?.id);
            onSaved();
        } catch (err) {
            setError(err.message);
            setBusy(false);
        }
    };
    return (
        <form onSubmit={submit} className={`${card} p-4 space-y-3`}>
            <h2 className="text-sm font-semibold text-white">{playbook ? 'Edit playbook' : 'New playbook'}</h2>
            <Notice message={error} onClose={() => setError('')} />
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Field label="Name"><input autoFocus required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} className={`${input} w-full`} /></Field>
                <Field label="When to use it (optional)"><input maxLength={1000} value={description} onChange={(e) => setDescription(e.target.value)} className={`${input} w-full`} /></Field>
            </div>
            {steps.map((s, i) => (
                <div key={s.key} className="flex flex-wrap sm:flex-nowrap items-center gap-2">
                    <span className="text-xs text-slate-500 w-5 shrink-0">{i + 1}.</span>
                    <input required maxLength={200} aria-label={`Step ${i + 1}`} placeholder="Step" value={s.title} onChange={setStep(s.key, 'title')} className={`${input} flex-1 min-w-0`} />
                    <button type="button" aria-label={`Remove step ${i + 1}`} disabled={steps.length === 1} onClick={() => setSteps(steps.filter((x) => x.key !== s.key))} className={`${ghost} sm:order-last`}><X className="w-3.5 h-3.5" /></button>
                    <input maxLength={2000} aria-label={`Details of step ${i + 1}`} placeholder="Details (optional)" value={s.details} onChange={setStep(s.key, 'details')} className={`${input} w-full sm:w-auto sm:flex-1 min-w-0`} />
                </div>
            ))}
            <div className="flex flex-wrap gap-2">
                <button type="button" disabled={steps.length >= 50} onClick={() => setSteps([...steps, emptyStep()])} className={ghost}><Plus className="w-3.5 h-3.5" />Add step</button>
                <button disabled={busy} className={btn}>Save playbook</button>
                <button type="button" onClick={onCancel} className={ghost}>Cancel</button>
            </div>
        </form>
    );
}

export default function Playbooks({ canEdit, showToast }) {
    const [items, setItems] = useState(null);
    const [editing, setEditing] = useState(null); // null, 'new' or a playbook
    const [error, setError] = useState('');
    const load = () => listPlaybooks().then(setItems).catch((err) => setError(err.message));
    useEffect(() => { load(); }, []);
    const remove = async (p) => {
        if (!window.confirm(`Delete the playbook "${p.name}"? Tasks already added to incidents stay.`)) return;
        try {
            await deletePlaybook(p.id);
            showToast('Playbook deleted');
            load();
        } catch (err) {
            setError(err.message);
        }
    };
    if (editing) {
        return <Editor playbook={editing === 'new' ? null : editing} onCancel={() => setEditing(null)} onSaved={() => { setEditing(null); showToast('Playbook saved'); load(); }} />;
    }
    return (
        <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2">
                <p className="text-xs text-slate-400 flex-1 min-w-[12rem]">Checklists you can add to an incident. Every step is done by a person; nothing runs by itself.</p>
                {canEdit && <button onClick={() => setEditing('new')} className={btn}><Plus className="w-3.5 h-3.5" />New playbook</button>}
            </div>
            <Notice message={error} onClose={() => setError('')} />
            {!items && !error && <div className={`${card} p-8 text-center text-xs text-slate-500`}>Loading playbooks...</div>}
            {(items || []).map((p) => (
                <details key={p.id} className={`${card} p-4`}>
                    <summary className="cursor-pointer text-sm text-white">{p.name} <span className="text-[11px] text-slate-500">{p.steps.length} steps · {p.built_in ? 'Built in' : 'Yours'}</span></summary>
                    {p.description && <p className="mt-2 text-xs text-slate-400 break-words">{p.description}</p>}
                    <ol className="mt-2 list-decimal pl-5 space-y-1 text-xs text-slate-200">
                        {p.steps.map((s, i) => <li key={i} className="break-words">{s.title}{s.details && <div className="text-slate-500">{s.details}</div>}</li>)}
                    </ol>
                    {canEdit && !p.built_in && (
                        <div className="mt-3 flex gap-2">
                            <button onClick={() => setEditing(p)} className={ghost}><Pencil className="w-3.5 h-3.5" />Edit</button>
                            <button onClick={() => remove(p)} className={ghost}><Trash2 className="w-3.5 h-3.5" />Delete</button>
                        </div>
                    )}
                </details>
            ))}
        </div>
    );
}
