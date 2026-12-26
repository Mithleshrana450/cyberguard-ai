import React, { useMemo, useState } from 'react';

// The colours are in index.css (--series-1 to 4). Each set there passes the palette checks on its card colour:
// colour blindness (worst adjacent CVD ΔE 11 or more), normal vision (ΔE 21 or more) and contrast (3:1 or more).
export const SERIES = { in: 'var(--series-1)', out: 'var(--series-2)', internal: 'var(--series-3)', external: 'var(--series-4)' };
const CRITICAL = '#dc3c3d';
const W = 640;
const H = 170;
const PAD = { l: 64, r: 56, t: 12, b: 24 };

const fmtClock = (d) => d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });

export function fmtBps(v) {
    if (v == null) return '—';
    const units = ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps'];
    let i = 0;
    let n = v;
    while (n >= 1000 && i < units.length - 1) { n /= 1000; i += 1; }
    return `${n >= 100 ? n.toFixed(0) : n.toFixed(1)} ${units[i]}`;
}

function niceMax(v) {
    if (!v || v <= 0) return 1;
    const p = 10 ** Math.floor(Math.log10(v));
    return [1, 2, 2.5, 5, 10].map((m) => m * p).find((m) => m >= v);
}

/** Direct end labels, nudged apart so lines ending at similar values stay readable. */
function endLabels(series, last, y) {
    const labels = series.filter((s) => last[s.key] != null).map((s) => ({ key: s.key, label: s.label, y: y(last[s.key]) }))
        .sort((a, b) => a.y - b.y);
    for (let i = 1; i < labels.length; i += 1) {
        if (labels[i].y - labels[i - 1].y < 11) labels[i].y = labels[i - 1].y + 11;
    }
    const overflow = labels.length ? labels[labels.length - 1].y - (H - PAD.b) : 0;
    if (overflow > 0) labels.forEach((l) => { l.y -= overflow; });
    return labels;
}

/** Shared frame: recessive grid, one y-axis, hover crosshair + tooltip, optional table view. */
function Frame({ points, series, yFmt, start, end, tooltip, extra, label, tableRows }) {
    const [hover, setHover] = useState(null);
    const [asTable, setAsTable] = useState(false);
    const t0 = start.getTime();
    const span = Math.max(1, end.getTime() - t0);
    const max = niceMax(Math.max(0, ...points.flatMap((p) => series.map((s) => p[s.key] ?? 0))));
    const x = (t) => PAD.l + ((t - t0) / span) * (W - PAD.l - PAD.r);
    const y = (v) => H - PAD.b - (v / max) * (H - PAD.t - PAD.b);
    const paths = series.map((s) => {
        let d = '';
        let prev = false;
        const lone = [];
        points.forEach((p, i) => {
            const v = p[s.key];
            if (v == null) { prev = false; return; }
            d += `${prev ? 'L' : 'M'}${x(p.t).toFixed(1)},${y(v).toFixed(1)}`;
            // A value with no neighbour on either side draws no line segment: mark it with a dot.
            if (!prev && points[i + 1]?.[s.key] == null) lone.push(p);
            prev = true;
        });
        return { ...s, d, lone };
    });
    const onMove = (e) => {
        const rect = e.currentTarget.getBoundingClientRect();
        const px = ((e.clientX - rect.left) / rect.width) * W;
        let best = null;
        points.forEach((p) => { if (!best || Math.abs(x(p.t) - px) < Math.abs(x(best.t) - px)) best = p; });
        setHover(best);
    };
    const last = points[points.length - 1];

    if (asTable) {
        return (
            <div>
                <div className="flex justify-end mb-1"><button onClick={() => setAsTable(false)} className="text-[10px] text-cyan-400 cursor-pointer">Show chart</button></div>
                <div className="max-h-56 overflow-y-auto border border-[#1E293B] rounded-lg">
                    <table className="w-full text-[11px] font-mono">
                        <thead className="bg-[#111827] text-slate-400 sticky top-0"><tr>{tableRows.head.map((h) => <th key={h} className="px-2 py-1.5 text-left">{h}</th>)}</tr></thead>
                        <tbody className="divide-y divide-[#1E293B] text-slate-300">
                            {points.map((p) => <tr key={p.t}>{tableRows.row(p).map((c, i) => <td key={i} className="px-2 py-1">{c}</td>)}</tr>)}
                        </tbody>
                    </table>
                </div>
            </div>
        );
    }
    return (
        <div>
            <div className="flex items-center justify-between mb-1 text-[10px] text-slate-400">
                <div className="flex items-center gap-3">
                    {series.length > 1 && series.map((s) => (
                        <span key={s.key} className="flex items-center gap-1"><span className="w-3 h-0.5 rounded" style={{ background: s.color }} />{s.label}</span>
                    ))}
                    {extra?.legend}
                </div>
                <button onClick={() => setAsTable(true)} className="text-cyan-400 cursor-pointer">Show as table</button>
            </div>
            <div className="relative">
                <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto" role="img" aria-label={label} onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
                    {[0, 0.5, 1].map((f) => (
                        <g key={f}>
                            <line x1={PAD.l} x2={W - PAD.r} y1={y(max * f)} y2={y(max * f)} stroke="var(--chart-grid)" strokeWidth="1" />
                            <text x={PAD.l - 6} y={y(max * f) + 3} textAnchor="end" fontSize="10" fill="var(--chart-label)">{yFmt(max * f)}</text>
                        </g>
                    ))}
                    <text x={PAD.l} y={H - 6} fontSize="10" fill="var(--chart-label)">{fmtClock(start)}</text>
                    <text x={W - PAD.r} y={H - 6} fontSize="10" fill="var(--chart-label)" textAnchor="end">{fmtClock(end)}</text>
                    {extra?.marks?.(x, y, H - PAD.b)}
                    {paths.map((s) => <path key={s.key} d={s.d} fill="none" stroke={s.color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" />)}
                    {paths.flatMap((s) => s.lone.map((p) => <circle key={`${s.key}-${p.t}`} cx={x(p.t)} cy={y(p[s.key])} r="4" fill={s.color} stroke="var(--bg-surface)" strokeWidth="2" />))}
                    {series.length > 1 && last && endLabels(series, last, y).map((l) => (
                        <text key={l.key} x={x(last.t) + 6} y={l.y + 3} fontSize="10" fill="var(--text-secondary)">{l.label}</text>
                    ))}
                    {hover && (
                        <g>
                            <line x1={x(hover.t)} x2={x(hover.t)} y1={PAD.t} y2={H - PAD.b} stroke="var(--chart-label)" strokeWidth="1" strokeDasharray="3 3" />
                            {series.map((s) => hover[s.key] != null && (
                                <circle key={s.key} cx={x(hover.t)} cy={y(hover[s.key])} r="4" fill={s.color} stroke="var(--bg-surface)" strokeWidth="2" />
                            ))}
                        </g>
                    )}
                </svg>
                {hover && (
                    <div className="absolute top-1 pointer-events-none px-2 py-1.5 rounded border border-[#1E293B] bg-[#060A12]/95 text-[10px] text-slate-200 font-mono whitespace-nowrap"
                        style={{ left: `${Math.min(70, Math.max(2, (x(hover.t) / W) * 100))}%` }}>
                        <div className="text-slate-400">{fmtClock(new Date(hover.t))}</div>
                        {tooltip(hover)}
                    </div>
                )}
            </div>
        </div>
    );
}

export function LatencyChart({ history }) {
    const end = useMemo(() => new Date(), [history]);
    const start = new Date(end.getTime() - history.hours * 3600 * 1000);
    const points = history.points.map((p) => ({ ...p, t: new Date(p.at).getTime() }));
    if (!points.length) return <div className="py-10 text-center text-xs text-slate-500">No results collected in this period.</div>;
    const anyFail = points.some((p) => p.failures);
    return (
        <Frame
            label="Latency over time"
            points={points}
            start={start}
            end={end}
            series={[{ key: 'latency_ms', label: 'Latency', color: SERIES.in }]}
            yFmt={(v) => `${v >= 10 ? v.toFixed(0) : v.toFixed(1)} ms`}
            extra={{
                legend: anyFail && <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm" style={{ background: CRITICAL }} />Failed checks</span>,
                marks: (x, _y, base) => points.filter((p) => p.failures).map((p) => (
                    <rect key={p.t} x={x(p.t) - 2} y={base - 8} width="4" height="8" rx="1" fill={CRITICAL} />
                )),
            }}
            tooltip={(p) => (
                <>
                    <div>Latency {p.latency_ms != null ? `${p.latency_ms} ms` : '—'}{p.max_latency_ms != null && ` (max ${p.max_latency_ms})`}</div>
                    {p.loss_pct != null && <div>Loss {p.loss_pct}%</div>}
                    <div>{p.checks} checks{p.failures ? `, ${p.failures} failed` : ''}</div>
                </>
            )}
            tableRows={{ head: ['Time', 'Checks', 'Failed', 'Latency ms', 'Loss %'], row: (p) => [fmtClock(new Date(p.t)), p.checks, p.failures, p.latency_ms ?? '—', p.loss_pct ?? '—'] }}
        />
    );
}

export function BandwidthChart({ samples, hours }) {
    const end = useMemo(() => new Date(), [samples]);
    const start = new Date(end.getTime() - hours * 3600 * 1000);
    const points = samples.map((p) => ({ ...p, t: new Date(p.at).getTime() }));
    if (!points.length) return <div className="py-6 text-center text-xs text-slate-500">No traffic samples yet (rates need two polls).</div>;
    return (
        <Frame
            label="Interface traffic over time"
            points={points}
            start={start}
            end={end}
            series={[{ key: 'in_bps', label: 'In', color: SERIES.in }, { key: 'out_bps', label: 'Out', color: SERIES.out }]}
            yFmt={fmtBps}
            tooltip={(p) => (<><div>In {fmtBps(p.in_bps)}</div><div>Out {fmtBps(p.out_bps)}</div></>)}
            tableRows={{ head: ['Time', 'In', 'Out'], row: (p) => [fmtClock(new Date(p.t)), fmtBps(p.in_bps), fmtBps(p.out_bps)] }}
        />
    );
}

const TRAFFIC_SERIES = [
    { key: 'bytes_in', label: 'Inbound', color: SERIES.in },
    { key: 'bytes_out', label: 'Outbound', color: SERIES.out },
    { key: 'bytes_internal', label: 'Internal', color: SERIES.internal },
    { key: 'bytes_external', label: 'Transit', color: SERIES.external },
];

/** Average bit rate per period, by direction (from flow exporters). */
export function TrafficChart({ traffic }) {
    const end = useMemo(() => new Date(), [traffic]);
    const start = new Date(end.getTime() - traffic.hours * 3600 * 1000);
    const points = traffic.timeline.map((p) => ({ ...p, t: new Date(p.at).getTime() }));
    if (!points.length) return <div className="py-10 text-center text-xs text-slate-500">No flow data received in this period.</div>;
    // Transit (external to external) is shown only when an exporter actually reports it.
    const series = TRAFFIC_SERIES.filter((s) => s.key !== 'bytes_external' || points.some((p) => p.bytes_external > 0));
    return (
        <Frame
            label="Traffic by direction"
            points={points}
            start={start}
            end={end}
            series={series}
            yFmt={fmtBps}
            tooltip={(p) => series.map((s) => <div key={s.key}>{s.label} {fmtBps(p[s.key])}</div>)}
            tableRows={{ head: ['Time', ...series.map((s) => s.label)], row: (p) => [fmtClock(new Date(p.t)), ...series.map((s) => fmtBps(p[s.key]))] }}
        />
    );
}
