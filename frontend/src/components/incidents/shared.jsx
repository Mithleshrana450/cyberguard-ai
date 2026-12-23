import React from 'react';

export const STAGES = ['new', 'open', 'investigating', 'contained', 'eradication', 'recovery', 'resolved', 'closed'];
export const SEVERITIES = ['critical', 'high', 'medium', 'low'];
export const DUE_DAYS = { critical: 1, high: 3, medium: 7, low: 30 };
export const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

const SEVERITY_CLS = {
    critical: 'text-red-300 bg-red-500/15 border-red-500/30',
    high: 'text-orange-300 bg-orange-500/15 border-orange-500/30',
    medium: 'text-amber-300 bg-amber-500/15 border-amber-500/30',
    low: 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30',
};
const stageCls = (s) => (s === 'closed' ? 'text-slate-300 bg-slate-500/15 border-slate-500/30'
    : s === 'resolved' ? 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30' : 'text-cyan-300 bg-cyan-500/15 border-cyan-500/30');

const Pill = ({ cls, children }) => (
    <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase whitespace-nowrap ${cls}`}>{children}</span>
);
export const Severity = ({ level }) => <Pill cls={SEVERITY_CLS[level]}>{level}</Pill>;
export const Stage = ({ status }) => <Pill cls={stageCls(status)}>{status}</Pill>;
export const Overdue = () => <Pill cls="text-red-300 bg-red-500/15 border-red-500/30">Overdue</Pill>;
export const Waiting = () => <Pill cls="text-amber-300 bg-amber-500/15 border-amber-500/30">Waiting for approval</Pill>;
