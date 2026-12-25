import React, { useState } from 'react';
import { SERIES } from '../network/NetworkCharts';

const ROWS = [['alerts', 'Alerts', SERIES.in], ['incidents', 'Incidents', SERIES.out], ['vulnerabilities', 'Vulnerabilities', SERIES.internal]];
const clock = (t) => new Date(t).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
const day = (t) => new Date(t).toLocaleDateString([], { month: 'short', day: 'numeric' });

/**
 * New records per step: one row of bars per kind, on the same timeline, so equal values never hide each other.
 * Each row has its own height scale; its highest value is written next to it. `shown` leaves out what the role may not see.
 */
export default function TrendChart({ trend, stepHours, shown }) {
    const [hover, setHover] = useState(null);
    const [asTable, setAsTable] = useState(false);
    const rows = ROWS.filter(([key]) => shown.includes(key));
    if (!trend.some((p) => rows.some(([key]) => p[key]))) {
        return <div className="py-10 text-center text-xs text-slate-400">Nothing new in this period.</div>;
    }
    const from = (p) => new Date(p.start).getTime();
    const period = (p) => `${clock(from(p))} to ${clock(from(p) + stepHours * 3600 * 1000)}`;
    const active = hover != null ? trend[hover] : null;
    const toggle = <button onClick={() => setAsTable(!asTable)} className="text-[11px] text-cyan-400 cursor-pointer whitespace-nowrap">{asTable ? 'Show chart' : 'Show as table'}</button>;

    if (asTable) {
        return (
            <div>
                <div className="flex justify-end mb-1">{toggle}</div>
                <div className="max-h-64 overflow-auto border border-[#1E293B] rounded-lg">
                    <table className="w-full text-[11px] font-mono">
                        <thead className="bg-[#111827] text-slate-400 sticky top-0"><tr>{['Period', ...rows.map(([, text]) => text)].map((h) => <th key={h} className="px-2 py-1.5 text-left">{h}</th>)}</tr></thead>
                        <tbody className="divide-y divide-[#1E293B] text-slate-300">
                            {trend.map((p) => <tr key={p.start}><td className="px-2 py-1">{period(p)}</td>{rows.map(([key]) => <td key={key} className="px-2 py-1">{p[key]}</td>)}</tr>)}
                        </tbody>
                    </table>
                </div>
            </div>
        );
    }
    const onMove = (e) => {
        const box = e.currentTarget.getBoundingClientRect();
        setHover(Math.min(trend.length - 1, Math.max(0, Math.floor(((e.clientX - box.left) / box.width) * trend.length))));
    };
    return (
        <div>
            <div className="flex items-start justify-between gap-3 mb-2 text-[11px] text-slate-400">
                <span>{active ? period(active) : 'Point at a bar to see its period.'}</span>{toggle}
            </div>
            <div className="relative space-y-3" onPointerMove={onMove} onPointerDown={onMove} onPointerLeave={() => setHover(null)}>
                {rows.map(([key, text, colour]) => {
                    const max = Math.max(...trend.map((p) => p[key]));
                    return (
                        <div key={key} role="img" aria-label={`${text}: ${trend.reduce((sum, p) => sum + p[key], 0)} in this period, at most ${max} per step`}>
                            <div className="flex justify-between text-[11px] text-slate-300 mb-1">
                                <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-sm" style={{ background: colour }} />{text}</span>
                                <span className="font-mono text-slate-400">{active ? active[key] : `highest ${max}`}</span>
                            </div>
                            <div className="h-12 flex items-end border-b border-[#1E293B]">
                                {trend.map((p, i) => (
                                    <div key={p.start} className={`flex-1 h-full flex items-end justify-center ${i === hover ? 'bg-slate-500/20' : ''}`} style={{ padding: '0 1px' }}>
                                        {p[key] > 0 && <div className="w-full rounded-t" style={{ height: `${(p[key] / max) * 100}%`, minHeight: 2, maxWidth: 24, background: colour }} />}
                                    </div>
                                ))}
                            </div>
                        </div>
                    );
                })}
            </div>
            <div className="flex justify-between text-[11px] text-slate-400 mt-1.5">
                {[trend[0], trend[Math.floor(trend.length / 2)], trend[trend.length - 1]].map((p) => <span key={p.start}>{stepHours < 24 ? clock(from(p)) : day(from(p))}</span>)}
            </div>
        </div>
    );
}
