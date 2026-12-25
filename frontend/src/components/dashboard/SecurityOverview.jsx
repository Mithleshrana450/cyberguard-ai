import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowRight, CheckCircle2, RefreshCw } from 'lucide-react';
import { getDashboardSummary } from '../../api';
import TrendChart from './TrendChart';
import { Notice, ago, card, chip } from '../network/ui';

const RANGES = [['24h', '24 hours'], ['7d', '7 days'], ['30d', '30 days'], ['90d', '90 days']];
const COUNTS = [
    ['alerts', 'New alerts', 'siem'], ['incidents', 'New incidents', 'incidents'],
    ['vulnerabilities', 'New vulnerabilities', 'vulnerabilities'], ['fixed', 'Vulnerabilities fixed', 'vulnerabilities'],
    ['scans', 'Scans completed', 'scanner'],
];
const GROUPS = {
    critical_vulnerabilities: ['Critical or actively exploited vulnerabilities', 'found'],
    serious_alerts: ['Open critical and high alerts', 'raised'],
    overdue_incidents: ['Overdue incidents', 'due'],
    approvals: ['Waiting for your approval', 'asked'],
    offline_devices: ['Offline devices', 'last seen'],
};
const LEVELS = [['critical', 'bg-rose-500'], ['high', 'bg-orange-500'], ['medium', 'bg-amber-500'], ['low', 'bg-cyan-500'], ['info', 'bg-slate-500']];
const OPEN = [['vulnerabilities', 'Vulnerabilities'], ['alerts', 'Alerts'], ['incidents', 'Incidents']];

function versus(count, label) {
    const diff = count.now - count.before;
    if (!diff) return `Same as the ${label} before`;
    return `${Math.abs(diff)} ${diff > 0 ? 'more' : 'fewer'} than the ${label} before`;
}

function Score({ score, label, onOpenScan, Gauge }) {
    if (score.value == null) {
        return (
            <div className="text-center">
                <div className="text-sm font-semibold text-white">No scans yet</div>
                <p className="text-xs text-slate-400 mt-1">Scan one of your sites to get a score.</p>
            </div>
        );
    }
    return (
        <>
            <Gauge score={score.value} label="Site score" />
            <p className="text-xs text-slate-400 mt-3 text-center">
                Latest scan of {score.sites === 1 ? 'your scanned site' : `each of ${score.sites} sites, averaged`}
                {score.change != null && <span className="block">{score.change === 0 ? `No change in ${label}` : `${Math.abs(score.change)} ${score.change > 0 ? 'better' : 'worse'} than ${label} ago`}</span>}
            </p>
            {score.sites > 1 && (
                <button onClick={() => onOpenScan(score.lowest.id)} className="mt-2 max-w-full text-[11px] text-cyan-400 cursor-pointer break-all">
                    Lowest: {score.lowest.target_url} ({score.lowest.score})
                </button>
            )}
        </>
    );
}

/** The numbers of the current organization. Parts the person's role may not see are left out by the server (null). */
export default function SecurityOverview({ can, canOpen, onOpen, onOpenScan, Gauge }) {
    const [range, setRange] = useState('7d');
    const [data, setData] = useState(null);
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(true);
    const latest = useRef(0);

    const load = useCallback(async () => {
        const mine = ++latest.current;
        setLoading(true);
        try {
            const result = await getDashboardSummary(range);
            if (mine !== latest.current) return; // another range was chosen meanwhile
            setData(result);
            setError('');
        } catch (err) {
            if (mine === latest.current) setError(err.message);
        } finally {
            if (mine === latest.current) setLoading(false);
        }
    }, [range]);
    useEffect(() => {
        load();
        return () => { latest.current += 1; };
    }, [load]);

    const label = RANGES.find(([key]) => key === (data?.range || range))[1];
    const counts = COUNTS.filter(([key]) => data?.counts[key]);
    const open = OPEN.filter(([key]) => data?.open[key]);
    const lines = OPEN.filter(([key]) => data?.counts[key]);

    return (
        <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
                {RANGES.map(([key, text]) => (
                    <button key={key} onClick={() => setRange(key)} aria-pressed={range === key} className={chip(range === key)}>{text}</button>
                ))}
                <button onClick={load} disabled={loading} className={`${chip(false)} ml-auto`}>
                    <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin' : ''}`} />Refresh
                </button>
            </div>
            <Notice message={error} />
            {!data && !error && <div className={`${card} p-10 text-center text-xs text-slate-400`}>Loading...</div>}
            {data && (
                <>
                    <section className={`${card} p-5`} aria-label="Needs attention">
                        <h2 className="text-sm font-semibold text-white">Needs attention now</h2>
                        {data.attention.length === 0 ? (
                            <p className="mt-3 text-xs text-slate-300 flex items-center gap-2"><CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />Nothing in the areas your role can see.</p>
                        ) : (
                            <div className="mt-3 grid grid-cols-1 lg:grid-cols-2 gap-x-8 gap-y-5">
                                {data.attention.map((group) => {
                                    const [title, when] = GROUPS[group.kind] || [group.kind, ''];
                                    return (
                                        <div key={group.kind} className="min-w-0">
                                            <div className="flex items-center justify-between gap-2 text-xs">
                                                <span className="text-slate-200 font-medium"><span className="font-mono text-white text-sm mr-1.5">{group.count}</span>{title}</span>
                                                {group.count > group.items.length && canOpen(group.page) && (
                                                    <button onClick={() => onOpen(group.page, null)} className="text-cyan-400 cursor-pointer whitespace-nowrap">Show all</button>
                                                )}
                                            </div>
                                            <ul className="mt-1.5 divide-y divide-[#1E293B] border-t border-[#1E293B]">
                                                {group.items.map((item) => (
                                                    <li key={`${item.id}-${item.title}-${item.time}`}>
                                                        <button onClick={() => onOpen(group.page, item.id)} disabled={!canOpen(group.page)} className="w-full py-2 flex items-center gap-2 text-left text-xs cursor-pointer hover:bg-slate-800/30 disabled:cursor-default">
                                                            <span className="flex-1 min-w-0">
                                                                <span className="block truncate text-slate-200" title={item.title}>{item.title}</span>
                                                                <span className="text-[11px] text-slate-400">{item.severity && `${item.severity} · `}{when} {ago(item.time)}</span>
                                                            </span>
                                                            <ArrowRight className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                                                        </button>
                                                    </li>
                                                ))}
                                            </ul>
                                        </div>
                                    );
                                })}
                            </div>
                        )}
                    </section>

                    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                        {data.score && (
                            <div className={`${card} lg:col-span-3 p-5 flex flex-col items-center justify-center`}>
                                <Score score={data.score} label={label} onOpenScan={onOpenScan} Gauge={Gauge} />
                            </div>
                        )}
                        <div className={`${data.score ? 'lg:col-span-9' : 'lg:col-span-12'} grid grid-cols-2 xl:grid-cols-3 gap-4`}>
                            {counts.map(([key, text, page]) => (
                                <button key={key} onClick={() => onOpen(page, null)} disabled={!canOpen(page)} className={`${card} p-4 text-left cursor-pointer hover:border-slate-600 disabled:cursor-default`}>
                                    <div className="text-xs text-slate-400">{text}</div>
                                    <div className="text-2xl font-bold text-white font-mono mt-2">{data.counts[key].now}</div>
                                    <div className="text-[11px] text-slate-400 mt-1">{versus(data.counts[key], label)}</div>
                                </button>
                            ))}
                        </div>
                    </div>

                    <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                        {lines.length > 0 && (
                            <div className={`${card} lg:col-span-8 p-5 min-w-0`}>
                                <h2 className="text-sm font-semibold text-white mb-3">New records, last {label}</h2>
                                <TrendChart trend={data.trend} stepHours={data.step_hours} shown={lines.map(([key]) => key)} />
                            </div>
                        )}
                        {open.length > 0 && (
                            <div className={`${card} lg:col-span-4 p-5 space-y-5`}>
                                <h2 className="text-sm font-semibold text-white">Open now, by severity</h2>
                                {open.map(([key, text]) => {
                                    const levels = data.open[key];
                                    const total = LEVELS.reduce((sum, [level]) => sum + levels[level], 0);
                                    return (
                                        <div key={key} className="text-xs">
                                            <div className="flex justify-between text-slate-300"><span>{text}</span><span className="font-mono text-white">{total}</span></div>
                                            {total > 0 && (
                                                <>
                                                    <div className="mt-1.5 h-2 flex gap-0.5 rounded-full overflow-hidden" aria-hidden="true">
                                                        {LEVELS.filter(([level]) => levels[level]).map(([level, colour]) => <div key={level} className={colour} style={{ flexGrow: levels[level] }} />)}
                                                    </div>
                                                    <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-slate-400">
                                                        {LEVELS.filter(([level]) => levels[level]).map(([level, colour]) => (
                                                            <span key={level} className="flex items-center gap-1"><span className={`w-2 h-2 rounded-sm ${colour}`} />{levels[level]} {level}</span>
                                                        ))}
                                                    </div>
                                                </>
                                            )}
                                        </div>
                                    );
                                })}
                            </div>
                        )}
                    </div>
                    {!can('siem:read') && <p className="text-[11px] text-slate-500">Areas your role cannot open are left out of this page.</p>}
                </>
            )}
        </div>
    );
}
