import React from 'react';
import { AlertTriangle, X } from 'lucide-react';

// Shared styles and small pieces for the network pages.

export const card = 'bg-[#0B1120] border border-[#1E293B] rounded-xl';
export const input = 'px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500';
export const btn = 'px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer disabled:opacity-50 flex items-center gap-1.5';
export const ghost = 'px-3 py-2 rounded-lg border border-[#1E293B] text-xs text-slate-300 hover:text-white cursor-pointer flex items-center gap-1.5 disabled:opacity-50';
export const chip = (on) => `px-3 py-1.5 rounded-lg text-xs font-medium border cursor-pointer flex items-center gap-1.5 ${on ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-400 hover:text-white'}`;

export const STATUS = {
    up: ['Up', 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30'],
    degraded: ['Degraded', 'text-amber-300 bg-amber-500/15 border-amber-500/30'],
    down: ['Down', 'text-red-300 bg-red-500/15 border-red-500/30'],
    stale: ['No data', 'text-slate-300 bg-slate-500/15 border-slate-500/30'],
    pending: ['Waiting', 'text-slate-400 bg-slate-500/10 border-slate-500/20'],
    paused: ['Paused', 'text-slate-500 bg-slate-500/10 border-slate-500/20'],
    no_collector: ['No collector', 'text-amber-300 bg-amber-500/10 border-amber-500/20'],
    online: ['Online', 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30'],
    offline: ['Offline', 'text-amber-300 bg-amber-500/15 border-amber-500/30'],
    completed: ['Completed', 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30'],
    running: ['Running', 'text-cyan-300 bg-cyan-500/15 border-cyan-500/30'],
    failed: ['Failed', 'text-red-300 bg-red-500/15 border-red-500/30'],
};
export const STATUS_HELP = {
    stale: 'No result from the collector recently: the state is unknown, not up.',
    pending: 'Waiting for the first result from the collector.',
    no_collector: 'The assigned collector was removed or its collector mode is off.',
};

export const Badge = ({ s }) => {
    const [label, cls] = STATUS[s] || [s, STATUS.pending[1]];
    return <span title={STATUS_HELP[s] || ''} className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase whitespace-nowrap ${cls}`}>{label}</span>;
};
// For the details of a chosen record: on small screens they are far below the list.
export const showOnce = (el) => {
    if (el && !el.dataset.shown) {
        el.dataset.shown = '1';
        if (el.getBoundingClientRect().top > window.innerHeight * 0.8) el.scrollIntoView({ block: 'center' });
    }
};
export const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString() : '—');
export function ago(iso) {
    if (!iso) return 'never';
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 60) return `${Math.round(s)} s ago`;
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
}

export function Notice({ message, onClose }) {
    if (!message) return null;
    return (
        <div className="flex items-start gap-2 px-3 py-2 rounded-lg border border-red-500/30 bg-red-500/10 text-red-300 text-xs">
            <AlertTriangle className="w-4 h-4 shrink-0" /><span className="flex-1">{message}</span>
            {onClose && <button onClick={onClose} className="cursor-pointer"><X className="w-3.5 h-3.5" /></button>}
        </div>
    );
}

export function Tile({ label, value, sub, tone = 'text-white' }) {
    return (
        <div className={`${card} cg-lift p-4`}>
            <div className="text-[10px] font-mono uppercase text-slate-500">{label}</div>
            <div className={`text-2xl font-semibold mt-1 ${tone}`}>{value}</div>
            {sub && <div className="text-[10px] text-slate-500 mt-0.5">{sub}</div>}
        </div>
    );
}
