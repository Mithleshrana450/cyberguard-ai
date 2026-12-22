import React, { useCallback, useEffect, useState } from 'react';
import { adminListOrganizations, adminAssignPlan } from '../../api';

const PLAN_OPTIONS = [
    { id: 'free', label: 'Free' },
    { id: 'pro', label: 'Pro' },
    { id: 'enterprise', label: 'Enterprise' },
];

/** Platform super-admin: organizations and their plans. There is no payment integration; changes are audit-logged. */
export default function AdminPlansPanel({ showToast }) {
    const [orgs, setOrgs] = useState([]);
    const [error, setError] = useState('');
    const [busyId, setBusyId] = useState(null);

    const load = useCallback(async () => {
        try {
            setOrgs(await adminListOrganizations());
        } catch (err) {
            setError(err.message);
        }
    }, []);

    useEffect(() => { load(); }, [load]);

    const change = async (org, plan) => {
        if (!window.confirm(`Change ${org.name} from ${org.plan} to ${plan}? Limits apply immediately.`)) return;
        setBusyId(org.id);
        setError('');
        try {
            const updated = await adminAssignPlan(org.id, plan);
            setOrgs((prev) => prev.map((o) => (o.id === updated.id ? updated : o)));
            showToast(`${org.name} is now on ${plan}`);
        } catch (err) {
            setError(err.message);
        } finally {
            setBusyId(null);
        }
    };

    return (
        <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
            <div className="p-4 border-b border-[#1E293B] text-sm font-semibold text-white">Organizations &amp; plans ({orgs.length})</div>
            {error && <div className="m-4 rounded-lg border border-red-500/30 bg-red-500/10 text-red-300 px-3 py-2 text-xs">{error}</div>}
            <div className="overflow-x-auto">
                <table className="w-full text-xs">
                    <thead className="text-[10px] uppercase font-mono text-slate-500 border-b border-[#1E293B]">
                        <tr><th className="text-left p-3">Organization</th><th className="text-left p-3">Members</th><th className="text-left p-3">Created</th><th className="text-left p-3">Plan</th></tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E293B]">
                        {orgs.map((o) => (
                            <tr key={o.id}>
                                <td className="p-3"><div className="text-white">{o.name}</div><div className="text-slate-500 font-mono text-[10px]">{o.slug}</div></td>
                                <td className="p-3 text-slate-300">{o.members}</td>
                                <td className="p-3 text-slate-400">{new Date(o.created_at).toLocaleDateString()}</td>
                                <td className="p-3">
                                    <select value={o.plan} disabled={busyId === o.id} onChange={(e) => change(o, e.target.value)} aria-label={`Plan for ${o.name}`} className="px-2 py-1.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white">
                                        {PLAN_OPTIONS.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
                                    </select>
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        </div>
    );
}
