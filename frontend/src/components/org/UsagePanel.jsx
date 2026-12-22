import React, { useEffect, useState } from 'react';
import { getOrgUsage } from '../../api';

const card = 'bg-[#0B1120] border border-[#1E293B] rounded-xl';

function Meter({ label, used, limit, hint }) {
    const unlimited = limit == null;
    const pct = unlimited ? 0 : Math.min(100, Math.round((used / Math.max(limit, 1)) * 100));
    const bar = pct >= 100 ? 'bg-red-500' : pct >= 80 ? 'bg-amber-400' : 'bg-cyan-400';
    return (
        <div className={`${card} p-4 space-y-2`}>
            <div className="flex items-baseline justify-between text-xs">
                <span className="text-slate-300">{label}</span>
                <span className="font-mono text-white">{used}{unlimited ? '' : ` / ${limit}`}</span>
            </div>
            {unlimited ? (
                <div className="text-[11px] text-emerald-300">No plan limit</div>
            ) : (
                <div className="h-1.5 rounded bg-[#1E293B] overflow-hidden" role="progressbar" aria-label={label} aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
                    <div className={`h-full ${bar}`} style={{ width: `${pct}%` }} />
                </div>
            )}
            {hint && <div className="text-[11px] text-slate-500">{hint}</div>}
        </div>
    );
}

/** Plan and real usage of the current organization (GET /organizations/current/usage). */
export default function UsagePanel() {
    const [data, setData] = useState(null);
    const [error, setError] = useState('');

    useEffect(() => {
        getOrgUsage().then(setData).catch((err) => setError(err.message));
    }, []);

    if (error) return <div className="rounded-lg border border-red-500/30 bg-red-500/10 text-red-300 px-3 py-2 text-xs">{error}</div>;
    if (!data) return <div className="text-xs text-slate-500">Loading usage…</div>;

    const { plan, limits, usage, period_start: periodStart } = data;
    return (
        <div className="space-y-4">
            <div className={`${card} p-4 text-xs flex flex-wrap items-center justify-between gap-2`}>
                <div>
                    <div className="text-slate-400">Current plan</div>
                    <div className="text-lg font-semibold text-white">{plan.name}</div>
                </div>
                <div className="text-slate-500 max-w-md">Plans are assigned by your platform administrator. Online billing is not available yet. When a limit is reached, the action is refused with a message; nothing is deleted.</div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <Meter label="Scans this month" used={usage.scans_this_month} limit={limits.scans_per_month} hint={`Since ${new Date(periodStart).toLocaleDateString()} (UTC month)`} />
                <Meter label="Assets" used={usage.assets} limit={limits.assets} />
                <Meter label="Seats" used={usage.seats} limit={limits.seats} hint={`${usage.active_members} active member(s) + ${usage.pending_invitations} pending invitation(s)`} />
                <Meter label="Teams" used={usage.teams} limit={limits.teams} />
            </div>
        </div>
    );
}
