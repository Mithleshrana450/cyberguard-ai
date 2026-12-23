import React, { useState } from 'react';
import { ghost, input } from '../network/ui';

export const MAX_FILE = 25 * 1024 * 1024;
export const area = `${input} w-full resize-y`;
export const size = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
export function parseMeta(json) {
    try {
        return JSON.parse(json) || {};
    } catch {
        return {};
    }
}

const CASE_STATUS = {
    open: ['Open', 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30'],
    on_hold: ['On hold', 'text-amber-300 bg-amber-500/15 border-amber-500/30'],
    closed: ['Closed', 'text-slate-300 bg-slate-500/15 border-slate-500/30'],
};
export const CaseStatus = ({ status }) => {
    const [label, cls] = CASE_STATUS[status];
    return <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase whitespace-nowrap ${cls}`}>{label}</span>;
};

export const Field = ({ label, children, className = '' }) => (
    <label className={`block text-[11px] text-slate-400 space-y-1 ${className}`}><span>{label}</span>{children}</label>
);

export const Hash = ({ name, value }) => (
    <div className="font-mono text-[10px] text-slate-400 break-all"><span className="text-slate-500">{name}</span> {value}</div>
);

export function CheckResult({ ok, expected, actual }) {
    return (
        <div role="status" className={`p-3 rounded-lg border text-xs break-all ${ok ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300' : 'bg-red-500/10 border-red-500/30 text-red-300'}`}>
            {ok ? 'Match: this copy is identical to the original file.' : `No match: this copy differs from the original. Expected SHA-256 ${expected}, got ${actual}.`}
        </div>
    );
}

// A button that turns into a one-field form, for actions that need a written reason.
export function ReasonButton({ label, icon: Icon, prompt, confirm, onSubmit, busy }) {
    const [open, setOpen] = useState(false);
    const [text, setText] = useState('');
    if (!open) return <button onClick={() => setOpen(true)} className={ghost}><Icon className="w-3.5 h-3.5" />{label}</button>;
    return (
        <form className="w-full flex flex-col sm:flex-row gap-2" onSubmit={async (e) => { e.preventDefault(); if (await onSubmit(text)) { setOpen(false); setText(''); } }}>
            <input autoFocus required maxLength={1000} aria-label={prompt} placeholder={prompt} value={text} onChange={(e) => setText(e.target.value)} className={`${input} flex-1`} />
            <div className="flex gap-2">
                <button disabled={busy || !text.trim()} className={ghost}>{confirm}</button>
                <button type="button" onClick={() => setOpen(false)} className={ghost}>Cancel</button>
            </div>
        </form>
    );
}
