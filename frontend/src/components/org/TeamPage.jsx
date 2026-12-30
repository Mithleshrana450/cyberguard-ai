import React, { useCallback, useEffect, useState } from 'react';
import { Building2, Copy, Check, Mail, RefreshCw, Trash2, UserPlus, Users, FolderTree, ScrollText, LogOut, UsersRound, Gauge } from 'lucide-react';
import {
    listMembers,
    updateMember,
    removeMember,
    listInvitations,
    createInvitation,
    revokeInvitation,
    listDepartments,
    createDepartment,
    deleteDepartment,
    getOrgAuditLogs,
    updateCurrentOrganization,
    leaveCurrentOrganization,
} from '../../api';
import { ORG_ROLES, assignableRoles, roleLabel } from './roles';
import TeamsPanel from './TeamsPanel';
import UsagePanel from './UsagePanel';
import { COMPANY_SIZES, INDUSTRIES } from '../onboarding/OnboardingWizard';
import PageHead from '../PageHead';

const card = 'bg-[#0B1120] border border-[#1E293B] rounded-xl';
const input = 'px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500';
const btn = 'px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer disabled:opacity-50 flex items-center gap-1.5';

function fmt(iso) {
    return iso ? new Date(iso).toLocaleString() : '—';
}

function Notice({ text, tone = 'error' }) {
    if (!text) return null;
    const cls = tone === 'error' ? 'border-red-500/30 bg-red-500/10 text-red-300' : 'border-cyan-500/30 bg-cyan-500/10 text-cyan-200';
    return <div className={`rounded-lg border px-3 py-2 text-xs ${cls}`}>{text}</div>;
}

const STATUS_CLS = {
    pending: 'text-amber-300 bg-amber-500/10',
    accepted: 'text-emerald-300 bg-emerald-500/10',
    revoked: 'text-slate-400 bg-slate-500/10',
    expired: 'text-slate-400 bg-slate-500/10',
    active: 'text-emerald-300 bg-emerald-500/10',
    suspended: 'text-red-300 bg-red-500/10',
};

function Pill({ value }) {
    return <span className={`px-2 py-0.5 rounded text-[10px] font-mono uppercase ${STATUS_CLS[value] || 'text-slate-300 bg-slate-500/10'}`}>{value}</span>;
}

/**
 * Team & Organization management for the CURRENT organization.
 * `org` is GET /organizations/current; `can(permission)` checks its permissions.
 * Every action is re-authorized by the backend; this page only hides controls
 * the role cannot use.
 */
export default function TeamPage({ org, currentUserId, can, onOrgChanged, onLeft, showToast }) {
    const [tab, setTab] = useState('members');
    const [members, setMembers] = useState([]);
    const [invites, setInvites] = useState([]);
    const [departments, setDepartments] = useState([]);
    const [logs, setLogs] = useState([]);
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');

    const [inviteEmail, setInviteEmail] = useState('');
    const [inviteRole, setInviteRole] = useState('viewer');
    const [inviting, setInviting] = useState(false);
    const [lastInvite, setLastInvite] = useState(null);
    const [copied, setCopied] = useState(false);

    const [deptName, setDeptName] = useState('');
    const [orgName, setOrgName] = useState(org?.organization?.name || '');
    const [industry, setIndustry] = useState(org?.organization?.industry || '');
    const [companySize, setCompanySize] = useState(org?.organization?.company_size || '');
    const [country, setCountry] = useState(org?.organization?.country || '');
    const [website, setWebsite] = useState(org?.organization?.website || '');

    const canManageMembers = can('members:manage');
    const canManageOrg = can('org:manage');
    const canReadAudit = can('audit:read');
    const myRole = org?.role;

    const load = useCallback(async () => {
        setLoading(true);
        setError('');
        try {
            const [m, d] = await Promise.all([listMembers(), listDepartments()]);
            setMembers(m);
            setDepartments(d);
            if (canManageMembers) setInvites(await listInvitations());
            if (canReadAudit) setLogs(await getOrgAuditLogs());
        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    }, [canManageMembers, canReadAudit]);

    useEffect(() => {
        if (can('members:read')) load();
    }, [load, can]);

    useEffect(() => {
        setOrgName(org?.organization?.name || '');
        setIndustry(org?.organization?.industry || '');
    }, [org]);

    const run = async (fn, successMsg) => {
        setError('');
        try {
            await fn();
            if (successMsg) showToast(successMsg);
            await load();
        } catch (err) {
            setError(err.message);
        }
    };

    const handleInvite = async (e) => {
        e.preventDefault();
        if (!inviteEmail.trim() || inviting) return;
        setInviting(true);
        setError('');
        setLastInvite(null);
        try {
            const inv = await createInvitation(inviteEmail.trim(), inviteRole);
            setLastInvite(inv);
            setInviteEmail('');
            showToast(inv.email_sent ? `Invitation emailed to ${inv.email}` : 'Invitation created. Share the link below.');
            await load();
        } catch (err) {
            setError(err.message);
        } finally {
            setInviting(false);
        }
    };

    const copyLink = async () => {
        if (!lastInvite) return;
        try {
            await navigator.clipboard.writeText(lastInvite.invite_url);
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
        } catch {
            setError('Could not copy to the clipboard. Select the link and copy it manually.');
        }
    };

    const saveOrg = (e) => {
        e.preventDefault();
        run(async () => {
            const changes = { name: orgName.trim() };
            if (industry.trim()) changes.industry = industry.trim();
            if (companySize) changes.company_size = companySize;
            if (country.trim()) changes.country = country.trim();
            if (website.trim()) changes.website = website.trim();
            await updateCurrentOrganization(changes);
            await onOrgChanged();
        }, 'Organization updated');
    };

    const handleLeave = async () => {
        if (!window.confirm(`Leave ${org.organization.name}? You will lose access to its data until invited again.`)) return;
        setError('');
        try {
            await leaveCurrentOrganization();
            showToast(`You left ${org.organization.name}`);
            onLeft();
        } catch (err) {
            setError(err.message);
        }
    };

    if (!org) return null;

    if (!can('members:read')) {
        return (
            <div className="space-y-4">
                <PageHead page="team"><h1 className="text-xl font-semibold text-white">Team &amp; Organization</h1></PageHead>
                <Notice tone="info" text={`You are a ${roleLabel(myRole)} in ${org.organization.name}. Your role cannot view the member list.`} />
                {!org.via_platform_admin && (
                    <button onClick={handleLeave} className="px-3 py-2 rounded-lg border border-red-500/30 text-red-300 text-xs cursor-pointer flex items-center gap-1.5"><LogOut className="w-3.5 h-3.5" />Leave organization</button>
                )}
                <Notice text={error} />
            </div>
        );
    }

    const tabs = [
        { id: 'members', label: `Members (${members.length})`, icon: Users },
        ...(canManageMembers ? [{ id: 'invites', label: 'Invitations', icon: Mail }] : []),
        { id: 'departments', label: 'Departments', icon: FolderTree },
        { id: 'teams', label: 'Teams', icon: UsersRound },
        { id: 'usage', label: 'Plan & usage', icon: Gauge },
        ...(canReadAudit ? [{ id: 'audit', label: 'Audit log', icon: ScrollText }] : []),
        { id: 'org', label: 'Organization', icon: Building2 },
    ];
    const deptName_ = (id) => departments.find((d) => d.id === id)?.name || '—';
    const memberEmail = (uid) => members.find((m) => m.user_id === uid)?.email || (uid ? `${uid.slice(0, 8)}…` : 'system');

    return (
        <div className="space-y-5">
            <div className="flex flex-wrap items-end justify-between gap-3">
                <PageHead page="team">
                    <h1 className="text-xl font-semibold text-white">Team &amp; Organization</h1>
                    <p className="text-xs text-slate-400">
                        {org.organization.name} · your role: <span className="text-cyan-300">{org.via_platform_admin ? 'Platform admin (owner access)' : roleLabel(myRole)}</span>
                    </p>
                </PageHead>
                <button onClick={load} disabled={loading} className="px-3 py-2 rounded-lg border border-[#1E293B] text-xs text-slate-300 hover:text-white cursor-pointer flex items-center gap-1.5">
                    <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />Refresh
                </button>
            </div>

            <div className="flex flex-wrap gap-1 border-b border-[#1E293B]">
                {tabs.map((t) => (
                    <button key={t.id} onClick={() => setTab(t.id)} className={`px-3 py-2 text-xs flex items-center gap-1.5 border-b-2 -mb-px cursor-pointer ${tab === t.id ? 'border-cyan-400 text-cyan-300' : 'border-transparent text-slate-400 hover:text-white'}`}>
                        <t.icon className="w-3.5 h-3.5" />{t.label}
                    </button>
                ))}
            </div>

            <Notice text={error} />

            {tab === 'members' && (
                <div className={`${card} overflow-x-auto`}>
                    <table className="w-full text-xs">
                        <thead className="text-[10px] uppercase font-mono text-slate-500 border-b border-[#1E293B]">
                            <tr><th className="text-left p-3">Member</th><th className="text-left p-3">Role</th><th className="text-left p-3">Department</th><th className="text-left p-3">Status</th><th className="text-left p-3">Joined</th>{canManageMembers && <th className="p-3" />}</tr>
                        </thead>
                        <tbody className="divide-y divide-[#1E293B]">
                            {members.map((m) => {
                                const isSelf = m.user_id === currentUserId;
                                const ownerLocked = m.role === 'owner' && myRole !== 'owner';
                                const editable = canManageMembers && !ownerLocked;
                                return (
                                    <tr key={m.id}>
                                        <td className="p-3"><div className="text-white">{m.full_name}{isSelf && <span className="text-slate-500"> (you)</span>}</div><div className="text-slate-500 font-mono text-[10px]">{m.email}</div></td>
                                        <td className="p-3">
                                            {editable ? (
                                                <select aria-label={`Role for ${m.email}`} value={m.role} onChange={(e) => run(() => updateMember(m.id, { role: e.target.value }), 'Role updated')} className={input}>
                                                    {(assignableRoles(myRole).some((r) => r.id === m.role) ? assignableRoles(myRole) : ORG_ROLES).map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
                                                </select>
                                            ) : roleLabel(m.role)}
                                        </td>
                                        <td className="p-3">
                                            {editable ? (
                                                <select aria-label={`Department for ${m.email}`} value={m.department_id || ''} onChange={(e) => run(() => updateMember(m.id, e.target.value ? { department_id: e.target.value } : { clear_department: true }), 'Department updated')} className={input}>
                                                    <option value="">—</option>
                                                    {departments.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
                                                </select>
                                            ) : deptName_(m.department_id)}
                                        </td>
                                        <td className="p-3"><Pill value={m.status} /></td>
                                        <td className="p-3 text-slate-400">{fmt(m.joined_at)}</td>
                                        {canManageMembers && (
                                            <td className="p-3 text-right whitespace-nowrap">
                                                {editable && !isSelf && (
                                                    <>
                                                        <button onClick={() => run(() => updateMember(m.id, { status: m.status === 'active' ? 'suspended' : 'active' }), m.status === 'active' ? 'Member suspended' : 'Member reactivated')} className="px-2 py-1 rounded text-[11px] text-slate-300 hover:text-white cursor-pointer">
                                                            {m.status === 'active' ? 'Suspend' : 'Reactivate'}
                                                        </button>
                                                        <button aria-label={`Remove ${m.email}`} onClick={() => window.confirm(`Remove ${m.email} from ${org.organization.name}?`) && run(() => removeMember(m.id), 'Member removed')} className="px-2 py-1 rounded text-red-300 hover:text-red-200 cursor-pointer"><Trash2 className="w-3.5 h-3.5 inline" /></button>
                                                    </>
                                                )}
                                            </td>
                                        )}
                                    </tr>
                                );
                            })}
                        </tbody>
                    </table>
                </div>
            )}

            {tab === 'invites' && canManageMembers && (
                <div className="space-y-4">
                    <form onSubmit={handleInvite} className={`${card} p-4 flex flex-col sm:flex-row gap-2`}>
                        <input type="email" required value={inviteEmail} onChange={(e) => setInviteEmail(e.target.value)} placeholder="colleague@company.com" aria-label="Email to invite" className={`${input} flex-1`} />
                        <select value={inviteRole} onChange={(e) => setInviteRole(e.target.value)} aria-label="Role" className={input}>
                            {assignableRoles(myRole).map((r) => <option key={r.id} value={r.id} title={r.hint}>{r.label}</option>)}
                        </select>
                        <button type="submit" disabled={inviting} className={btn}><UserPlus className="w-3.5 h-3.5" />{inviting ? 'Inviting…' : 'Send invitation'}</button>
                    </form>

                    {lastInvite && (
                        <div className={`${card} p-4 space-y-2`}>
                            <div className="text-xs text-slate-300">
                                {lastInvite.email_sent
                                    ? <>Invitation emailed to <span className="text-white">{lastInvite.email}</span>. You can also share this link:</>
                                    : <>Email delivery is not configured on the server. Send this one-time link to <span className="text-white">{lastInvite.email}</span> yourself. It is shown only once and expires in 7 days.</>}
                            </div>
                            <div className="flex gap-2">
                                <input readOnly value={lastInvite.invite_url} onFocus={(e) => e.target.select()} aria-label="Invitation link" className={`${input} flex-1 font-mono`} />
                                <button type="button" onClick={copyLink} className={btn}>{copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}{copied ? 'Copied' : 'Copy'}</button>
                            </div>
                        </div>
                    )}

                    <div className={`${card} overflow-x-auto`}>
                        <table className="w-full text-xs">
                            <thead className="text-[10px] uppercase font-mono text-slate-500 border-b border-[#1E293B]">
                                <tr><th className="text-left p-3">Email</th><th className="text-left p-3">Role</th><th className="text-left p-3">Status</th><th className="text-left p-3">Expires</th><th className="p-3" /></tr>
                            </thead>
                            <tbody className="divide-y divide-[#1E293B]">
                                {invites.length === 0 && <tr><td colSpan={5} className="p-4 text-center text-slate-500">No invitations yet.</td></tr>}
                                {invites.map((i) => (
                                    <tr key={i.id}>
                                        <td className="p-3 text-white">{i.email}</td>
                                        <td className="p-3">{roleLabel(i.role)}</td>
                                        <td className="p-3"><Pill value={i.status} /></td>
                                        <td className="p-3 text-slate-400">{fmt(i.expires_at)}</td>
                                        <td className="p-3 text-right">{i.status === 'pending' && <button onClick={() => run(() => revokeInvitation(i.id), 'Invitation revoked')} className="text-[11px] text-red-300 hover:text-red-200 cursor-pointer">Revoke</button>}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </div>
            )}

            {tab === 'departments' && (
                <div className="space-y-4">
                    {canManageMembers && (
                        <form onSubmit={(e) => { e.preventDefault(); if (deptName.trim()) run(async () => { await createDepartment(deptName.trim()); setDeptName(''); }, 'Department created'); }} className={`${card} p-4 flex gap-2`}>
                            <input value={deptName} onChange={(e) => setDeptName(e.target.value)} maxLength={120} placeholder="e.g. SOC, IT Operations, Finance" aria-label="Department name" className={`${input} flex-1`} />
                            <button type="submit" className={btn}>Add department</button>
                        </form>
                    )}
                    <div className={`${card} divide-y divide-[#1E293B]`}>
                        {departments.length === 0 && <div className="p-4 text-center text-xs text-slate-500">No departments yet.</div>}
                        {departments.map((d) => (
                            <div key={d.id} className="p-3 flex items-center justify-between text-xs">
                                <div><div className="text-white">{d.name}</div><div className="text-slate-500">{members.filter((m) => m.department_id === d.id).length} member(s)</div></div>
                                {canManageMembers && <button aria-label={`Delete ${d.name}`} onClick={() => window.confirm(`Delete department ${d.name}? Members stay in the organization.`) && run(() => deleteDepartment(d.id), 'Department deleted')} className="text-red-300 hover:text-red-200 cursor-pointer"><Trash2 className="w-3.5 h-3.5" /></button>}
                            </div>
                        ))}
                    </div>
                </div>
            )}

            {tab === 'teams' && (
                <TeamsPanel members={members} departments={departments} canManage={canManageMembers} showToast={showToast} />
            )}

            {tab === 'usage' && <UsagePanel />}

            {tab === 'audit' && canReadAudit && (
                <div className={`${card} overflow-x-auto`}>
                    <table className="w-full text-xs">
                        <thead className="text-[10px] uppercase font-mono text-slate-500 border-b border-[#1E293B]">
                            <tr><th className="text-left p-3">When</th><th className="text-left p-3">Actor</th><th className="text-left p-3">Action</th><th className="text-left p-3">Details</th></tr>
                        </thead>
                        <tbody className="divide-y divide-[#1E293B]">
                            {logs.length === 0 && <tr><td colSpan={4} className="p-4 text-center text-slate-500">No audit events yet.</td></tr>}
                            {logs.map((l) => (
                                <tr key={l.id}>
                                    <td className="p-3 text-slate-400 whitespace-nowrap">{fmt(l.created_at)}</td>
                                    <td className="p-3 text-slate-300">{l.actor_id ? memberEmail(l.actor_id) : 'System'}</td>
                                    <td className="p-3 font-mono text-cyan-300">{l.action}</td>
                                    <td className="p-3 text-slate-300">{l.details}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}

            {tab === 'org' && (
                <div className="space-y-4">
                    <form onSubmit={saveOrg} className={`${card} p-4 space-y-3 max-w-lg`}>
                        <label className="block text-xs text-slate-400">Organization name
                            <input value={orgName} onChange={(e) => setOrgName(e.target.value)} disabled={!canManageOrg} minLength={2} maxLength={255} className={`${input} w-full mt-1 disabled:opacity-60`} />
                        </label>
                        <label className="block text-xs text-slate-400">Industry
                            <select value={industry} onChange={(e) => setIndustry(e.target.value)} disabled={!canManageOrg} className={`${input} w-full mt-1 disabled:opacity-60`}>
                                <option value="">—</option>
                                {[...new Set([...INDUSTRIES, ...(industry ? [industry] : [])])].map((i) => <option key={i} value={i}>{i}</option>)}
                            </select>
                        </label>
                        <div className="grid grid-cols-2 gap-2">
                            <label className="block text-xs text-slate-400">Company size
                                <select value={companySize} onChange={(e) => setCompanySize(e.target.value)} disabled={!canManageOrg} className={`${input} w-full mt-1 disabled:opacity-60`}>
                                    <option value="">—</option>
                                    {COMPANY_SIZES.map((sz) => <option key={sz} value={sz}>{sz}</option>)}
                                </select>
                            </label>
                            <label className="block text-xs text-slate-400">Country
                                <input value={country} onChange={(e) => setCountry(e.target.value)} disabled={!canManageOrg} maxLength={64} className={`${input} w-full mt-1 disabled:opacity-60`} />
                            </label>
                        </div>
                        <label className="block text-xs text-slate-400">Website
                            <input value={website} onChange={(e) => setWebsite(e.target.value)} disabled={!canManageOrg} maxLength={255} placeholder="https://example.com" className={`${input} w-full mt-1 disabled:opacity-60`} />
                        </label>
                        <div className="text-[11px] text-slate-500">Plan: <span className="text-slate-300">{org.organization.plan}</span> · ID: <span className="font-mono">{org.organization.id}</span></div>
                        {canManageOrg && <button type="submit" className={btn}>Save changes</button>}
                    </form>
                    <div className={`${card} p-4 space-y-2`}>
                        <label className="flex items-center gap-2 text-xs text-white">
                            <input type="checkbox" checked={org.organization.two_person_actions} disabled={myRole !== 'owner'} onChange={(e) => {
                                const on = e.target.checked;
                                if (!on && !window.confirm('Turn off the two-person rule? People who can approve response actions will be able to approve their own requests.')) return;
                                run(async () => { await updateCurrentOrganization({ two_person_actions: on }); await onOrgChanged(); }, `Two-person rule turned ${on ? 'on' : 'off'}`);
                            }} />
                            Two-person rule for response actions
                        </label>
                        <p className="text-[11px] text-slate-500">When on, nobody can approve their own request, for example to suspend a member or revoke a device. Only an owner can change this, and the audit log records it.</p>
                    </div>
                    <div className={`${card} p-4 space-y-2`}>
                        <label className="flex items-center gap-2 text-xs text-white">
                            <input type="checkbox" checked={org.organization.ai_enabled} disabled={myRole !== 'owner'} onChange={(e) => {
                                const on = e.target.checked;
                                run(async () => { await updateCurrentOrganization({ ai_enabled: on }); await onOrgChanged(); }, `AI turned ${on ? 'on' : 'off'}`);
                            }} />
                            AI assistant and AI explanations
                        </label>
                        <p className="text-[11px] text-slate-500">When on, questions and the records needed to answer them are sent to Groq, a company in the USA. IP addresses, email addresses, user names and device names are replaced first. When off, nothing is sent. Only an owner can change this, and the audit log records it.</p>
                    </div>
                    {canManageOrg && org.organization.onboarding_completed && (
                        <button onClick={() => run(async () => { await updateCurrentOrganization({ onboarding_completed: false }); sessionStorage.removeItem('cg_onboarding_hidden'); await onOrgChanged(); }, 'Setup guide reopened on Overview')} className="px-3 py-2 rounded-lg border border-[#1E293B] text-xs text-slate-300 hover:text-white cursor-pointer">Reopen setup guide</button>
                    )}
                    {!org.via_platform_admin && (
                        <button onClick={handleLeave} className="px-3 py-2 rounded-lg border border-red-500/30 text-red-300 hover:bg-red-500/10 text-xs cursor-pointer flex items-center gap-1.5"><LogOut className="w-3.5 h-3.5" />Leave organization</button>
                    )}
                </div>
            )}
        </div>
    );
}
