import React, { useCallback, useEffect, useState } from 'react';
import { Plus, Trash2, UserMinus, Users } from 'lucide-react';
import { listTeams, createTeam, updateTeam, deleteTeam, addTeamMember, removeTeamMember } from '../../api';

const card = 'bg-[#0B1120] border border-[#1E293B] rounded-xl';
const input = 'px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500';
const btn = 'px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer disabled:opacity-50 flex items-center gap-1.5';

/** Teams of the current organization. `members`/`departments` come from the Team page. */
export default function TeamsPanel({ members, departments, canManage, showToast }) {
    const [teams, setTeams] = useState([]);
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const [form, setForm] = useState({ name: '', department_id: '' });
    const [picker, setPicker] = useState({});

    const load = useCallback(async () => {
        try {
            setTeams(await listTeams());
        } catch (err) {
            setError(err.message);
        }
    }, []);

    useEffect(() => { load(); }, [load]);

    const run = async (fn, msg) => {
        setBusy(true);
        setError('');
        try {
            await fn();
            if (msg) showToast(msg);
            await load();
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };

    const memberById = (id) => members.find((m) => m.id === id);
    const deptName = (id) => departments.find((d) => d.id === id)?.name;

    return (
        <div className="space-y-4">
            {canManage && (
                <form onSubmit={(e) => {
                    e.preventDefault();
                    if (!form.name.trim()) return;
                    run(async () => {
                        await createTeam({ name: form.name.trim(), department_id: form.department_id || null });
                        setForm({ name: '', department_id: '' });
                    }, 'Team created');
                }} className={`${card} p-4 flex flex-col sm:flex-row gap-2`}>
                    <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} maxLength={120} placeholder="e.g. Blue Team, Web AppSec" aria-label="Team name" className={`${input} flex-1`} />
                    <select value={form.department_id} onChange={(e) => setForm({ ...form, department_id: e.target.value })} aria-label="Team department" className={input}>
                        <option value="">No department</option>
                        {departments.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
                    </select>
                    <button type="submit" disabled={busy || !form.name.trim()} className={btn}><Plus className="w-3.5 h-3.5" />Add team</button>
                </form>
            )}

            {error && <div className="rounded-lg border border-red-500/30 bg-red-500/10 text-red-300 px-3 py-2 text-xs">{error}</div>}

            {teams.length === 0 && <div className={`${card} p-4 text-center text-xs text-slate-500`}>No teams yet.{canManage ? ' Teams group members who work together, e.g. Blue Team or Incident Response.' : ''}</div>}

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
                {teams.map((t) => {
                    const available = members.filter((m) => !t.member_ids.includes(m.id));
                    return (
                        <div key={t.id} className={`${card} p-4 space-y-3 text-xs`}>
                            <div className="flex items-start justify-between gap-2">
                                <div>
                                    <div className="text-sm text-white flex items-center gap-1.5"><Users className="w-3.5 h-3.5 text-cyan-400" />{t.name}</div>
                                    <div className="text-slate-500">{t.member_ids.length} member(s){deptName(t.department_id) ? ` · ${deptName(t.department_id)}` : ''}</div>
                                </div>
                                {canManage && (
                                    <div className="flex items-center gap-2">
                                        <select value={t.department_id || ''} onChange={(e) => run(() => updateTeam(t.id, e.target.value ? { department_id: e.target.value } : { clear_department: true }), 'Team updated')} aria-label={`Department for ${t.name}`} className={input}>
                                            <option value="">No department</option>
                                            {departments.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
                                        </select>
                                        <button aria-label={`Delete team ${t.name}`} onClick={() => window.confirm(`Delete team ${t.name}? Members stay in the organization.`) && run(() => deleteTeam(t.id), 'Team deleted')} className="text-red-300 hover:text-red-200 cursor-pointer"><Trash2 className="w-3.5 h-3.5" /></button>
                                    </div>
                                )}
                            </div>
                            <ul className="space-y-1">
                                {t.member_ids.map((mid) => {
                                    const m = memberById(mid);
                                    return (
                                        <li key={mid} className="flex items-center justify-between">
                                            <span className="text-slate-300">{m ? `${m.full_name} · ${m.email}` : 'Former member'}</span>
                                            {canManage && <button aria-label="Remove from team" onClick={() => run(() => removeTeamMember(t.id, mid), 'Removed from team')} className="text-slate-500 hover:text-red-300 cursor-pointer"><UserMinus className="w-3.5 h-3.5" /></button>}
                                        </li>
                                    );
                                })}
                            </ul>
                            {canManage && available.length > 0 && (
                                <div className="flex gap-2">
                                    <select value={picker[t.id] || ''} onChange={(e) => setPicker({ ...picker, [t.id]: e.target.value })} aria-label={`Add member to ${t.name}`} className={`${input} flex-1`}>
                                        <option value="">Add a member…</option>
                                        {available.map((m) => <option key={m.id} value={m.id}>{m.full_name} ({m.email})</option>)}
                                    </select>
                                    <button disabled={busy || !picker[t.id]} onClick={() => run(async () => { await addTeamMember(t.id, picker[t.id]); setPicker({ ...picker, [t.id]: '' }); }, 'Added to team')} className={btn}>Add</button>
                                </div>
                            )}
                        </div>
                    );
                })}
            </div>
        </div>
    );
}
