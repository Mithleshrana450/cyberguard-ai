import React, { useCallback, useEffect, useState } from 'react';
import { Building2, Check, CheckCircle2, Circle, FolderTree, Mail, Radar, Server, ShieldCheck, X } from 'lucide-react';
import {
    getOnboardingStatus,
    updateCurrentOrganization,
    createDepartment,
    createAsset,
    createInvitation,
} from '../../api';
import { assignableRoles } from '../org/roles';

const card = 'bg-[#0B1120] border border-[#1E293B] rounded-xl';
const input = 'px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500';
const btn = 'px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer disabled:opacity-50 flex items-center gap-1.5';
const ghost = 'px-3 py-2 rounded-lg border border-[#1E293B] text-xs text-slate-300 hover:text-white cursor-pointer flex items-center gap-1.5 disabled:opacity-50';

export const INDUSTRIES = ['Technology', 'Finance', 'Healthcare', 'Retail & E-commerce', 'Manufacturing', 'Education', 'Government', 'Energy & Utilities', 'Media', 'Other'];
export const COMPANY_SIZES = ['1-10', '11-50', '51-200', '201-1000', '1001-5000', '5000+'];

const STEPS = [
    { id: 'profile', label: 'Company profile', icon: Building2 },
    { id: 'department', label: 'First department', icon: FolderTree },
    { id: 'asset', label: 'Add an asset', icon: Server },
    { id: 'verified_asset', label: 'Verify ownership', icon: ShieldCheck },
    { id: 'scan', label: 'Run a first scan', icon: Radar },
    { id: 'team_invited', label: 'Invite your team', icon: Mail },
];

// "Hide for now" lasts for this browser session only; "Finish" is stored on the organization.
const HIDE_KEY = 'cg_onboarding_hidden';

function Notice({ text, tone = 'error' }) {
    if (!text) return null;
    const cls = tone === 'error' ? 'border-red-500/30 bg-red-500/10 text-red-300' : tone === 'ok' ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300' : 'border-cyan-500/30 bg-cyan-500/10 text-cyan-200';
    return <div className={`rounded-lg border px-3 py-2 text-xs ${cls}`}>{text}</div>;
}

/**
 * Guided setup for a new organization. Shown on Overview to members who can
 * manage the organization until it is finished. Every step's state comes
 * from GET /organizations/current/onboarding (real data), never from local flags.
 */
export default function OnboardingWizard({ org, myRole, onNavigate, onOrgChanged, showToast }) {
    const orgId = org.id;
    const [status, setStatus] = useState(null);
    const [active, setActive] = useState('profile');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [hidden, setHidden] = useState(() => sessionStorage.getItem(HIDE_KEY) === orgId);

    const [profile, setProfile] = useState({
        name: org.name || '', industry: org.industry || '', company_size: org.company_size || '',
        country: org.country || '', website: org.website || '',
    });
    const [dept, setDept] = useState('');
    const [asset, setAsset] = useState({ asset_type: 'domain', identifier: '' });
    const [invite, setInvite] = useState({ email: '', role: 'security_analyst' });
    const [inviteLink, setInviteLink] = useState('');

    const refresh = useCallback(async (moveOn = false) => {
        try {
            const s = await getOnboardingStatus();
            setStatus(s);
            if (moveOn) {
                const next = STEPS.find((st) => !s.steps[st.id]);
                if (next) setActive(next.id);
            }
            return s;
        } catch (err) {
            setError(err.message);
            return null;
        }
    }, []);

    useEffect(() => { refresh(true); }, [refresh, orgId]);

    if (hidden || !status || status.completed || !status.can_manage) return null;

    const run = async (fn, okMsg, advance = true) => {
        setBusy(true);
        setError('');
        try {
            await fn();
            if (okMsg) showToast(okMsg);
            await refresh(advance);
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };

    const finish = () => run(async () => {
        await updateCurrentOrganization({ onboarding_completed: true });
        await onOrgChanged();
    }, 'Setup finished');

    const hideForNow = () => {
        sessionStorage.setItem(HIDE_KEY, orgId);
        setHidden(true);
    };

    const pct = Math.round((status.done / status.total) * 100);

    return (
        <section className={`${card} p-5 space-y-4`} aria-label="Organization setup">
            <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                    <h2 className="text-sm font-semibold text-white">Set up {org.name}</h2>
                    <p className="text-[11px] text-slate-400">{status.done} of {status.total} steps done. Progress is read from your real data, so steps tick off as you complete them anywhere in the app.</p>
                </div>
                <div className="flex gap-2">
                    <button className={ghost} onClick={hideForNow}><X className="w-3.5 h-3.5" />Hide for now</button>
                    <button className={btn} onClick={finish} disabled={busy}><Check className="w-3.5 h-3.5" />Finish setup</button>
                </div>
            </div>
            <div className="h-1.5 rounded bg-[#1E293B] overflow-hidden" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
                <div className="h-full bg-cyan-400 transition-all" style={{ width: `${pct}%` }} />
            </div>

            <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
                <ol className="md:col-span-4 space-y-1">
                    {STEPS.map((s) => {
                        const done = status.steps[s.id];
                        return (
                            <li key={s.id}>
                                <button onClick={() => { setActive(s.id); setError(''); }} className={`w-full text-left px-3 py-2 rounded-lg text-xs flex items-center gap-2 cursor-pointer ${active === s.id ? 'bg-cyan-500/10 text-cyan-200' : 'text-slate-300 hover:bg-slate-800/40'}`}>
                                    {done ? <CheckCircle2 className="w-4 h-4 text-emerald-400" /> : <Circle className="w-4 h-4 text-slate-600" />}
                                    <s.icon className="w-3.5 h-3.5 text-slate-500" />
                                    <span className={done ? 'line-through decoration-slate-600' : ''}>{s.label}</span>
                                </button>
                            </li>
                        );
                    })}
                </ol>

                <div className="md:col-span-8 space-y-3 text-xs">
                    {active === 'profile' && (
                        <form className="space-y-2" onSubmit={(e) => {
                            e.preventDefault();
                            const changes = Object.fromEntries(Object.entries(profile).map(([k, v]) => [k, v.trim() || null]).filter(([, v]) => v !== null));
                            run(async () => { await updateCurrentOrganization(changes); await onOrgChanged(); }, 'Company profile saved');
                        }}>
                            <p className="text-slate-400">Tell us about your company. Industry, size and country complete this step; the website is optional.</p>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                                <input required minLength={2} maxLength={255} value={profile.name} onChange={(e) => setProfile({ ...profile, name: e.target.value })} placeholder="Organization name" aria-label="Organization name" className={input} />
                                <select required value={profile.industry} onChange={(e) => setProfile({ ...profile, industry: e.target.value })} aria-label="Industry" className={input}>
                                    <option value="">Industry…</option>
                                    {[...new Set([...INDUSTRIES, ...(profile.industry ? [profile.industry] : [])])].map((i) => <option key={i} value={i}>{i}</option>)}
                                </select>
                                <select required value={profile.company_size} onChange={(e) => setProfile({ ...profile, company_size: e.target.value })} aria-label="Company size" className={input}>
                                    <option value="">Company size…</option>
                                    {COMPANY_SIZES.map((s) => <option key={s} value={s}>{s} employees</option>)}
                                </select>
                                <input required maxLength={64} value={profile.country} onChange={(e) => setProfile({ ...profile, country: e.target.value })} placeholder="Country" aria-label="Country" className={input} />
                                <input maxLength={255} value={profile.website} onChange={(e) => setProfile({ ...profile, website: e.target.value })} placeholder="Website (optional), e.g. example.com" aria-label="Website" className={`${input} sm:col-span-2`} />
                            </div>
                            <button type="submit" disabled={busy} className={btn}>Save and continue</button>
                        </form>
                    )}

                    {active === 'department' && (
                        <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); if (dept.trim()) run(async () => { await createDepartment(dept.trim()); setDept(''); }, 'Department created'); }}>
                            <p className="text-slate-400">Departments group people and assets, e.g. SOC, IT Operations, Engineering. You can add more on the Team page.</p>
                            <div className="flex gap-2">
                                <input value={dept} onChange={(e) => setDept(e.target.value)} maxLength={120} placeholder="e.g. IT Operations" aria-label="Department name" className={`${input} flex-1`} />
                                <button type="submit" disabled={busy || !dept.trim()} className={btn}>Create department</button>
                            </div>
                        </form>
                    )}

                    {active === 'asset' && (
                        <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); if (asset.identifier.trim()) run(async () => { await createAsset({ ...asset, identifier: asset.identifier.trim(), criticality: 4 }); setAsset({ ...asset, identifier: '' }); }, 'Asset added'); }}>
                            <p className="text-slate-400">Add your main domain or web application. Scans only run against assets you own and verify.</p>
                            <div className="flex flex-col sm:flex-row gap-2">
                                <select value={asset.asset_type} onChange={(e) => setAsset({ ...asset, asset_type: e.target.value })} aria-label="Asset type" className={input}>
                                    <option value="domain">Domain</option>
                                    <option value="web_application">Web application</option>
                                    <option value="api">API</option>
                                </select>
                                <input value={asset.identifier} onChange={(e) => setAsset({ ...asset, identifier: e.target.value })} placeholder={asset.asset_type === 'domain' ? 'example.com' : 'https://app.example.com'} aria-label="Asset identifier" className={`${input} flex-1 font-mono`} />
                                <button type="submit" disabled={busy || !asset.identifier.trim()} className={btn}>Add asset</button>
                            </div>
                        </form>
                    )}

                    {active === 'verified_asset' && (
                        <div className="space-y-2">
                            <p className="text-slate-400">Prove you own the asset so CyberGuard is allowed to scan it. Open it on the Assets page and choose:</p>
                            <ul className="list-disc pl-5 text-slate-300 space-y-1">
                                <li><span className="text-white">DNS TXT record</span>: add a record at your DNS provider (covers all subdomains of a domain).</li>
                                <li><span className="text-white">HTTP file</span>: publish a small text file at <span className="font-mono">/.well-known/cyberguard-verification.txt</span>.</li>
                            </ul>
                            <p className="text-slate-500">DNS changes can take a few minutes to propagate. Verification is valid for 90 days.</p>
                            <div className="flex gap-2">
                                <button className={btn} onClick={() => onNavigate('assets')}><Server className="w-3.5 h-3.5" />Open Assets</button>
                                <button className={ghost} disabled={busy} onClick={() => run(async () => {}, null)}>Refresh progress</button>
                            </div>
                        </div>
                    )}

                    {active === 'scan' && (
                        <div className="space-y-2">
                            <p className="text-slate-400">Run a passive scan of your verified asset: security headers, TLS certificate and robots.txt exposure. It is non-destructive.</p>
                            {!status.steps.verified_asset && <Notice tone="info" text="Verify an asset first; the scanner only accepts verified assets." />}
                            <div className="flex gap-2">
                                <button className={btn} onClick={() => onNavigate('scanner')}><Radar className="w-3.5 h-3.5" />Open Security Scanner</button>
                                <button className={ghost} disabled={busy} onClick={() => run(async () => {}, null)}>Refresh progress</button>
                            </div>
                        </div>
                    )}

                    {active === 'team_invited' && (
                        <form className="space-y-2" onSubmit={(e) => {
                            e.preventDefault();
                            if (!invite.email.trim()) return;
                            run(async () => {
                                const res = await createInvitation(invite.email.trim(), invite.role);
                                setInviteLink(res.email_sent ? '' : res.invite_url);
                                setInvite({ ...invite, email: '' });
                            }, 'Invitation created', false); // stay here so a one-time link stays visible
                        }}>
                            <p className="text-slate-400">Invite a colleague. They join with the role you choose; you can change it later.</p>
                            <div className="flex flex-col sm:flex-row gap-2">
                                <input type="email" value={invite.email} onChange={(e) => setInvite({ ...invite, email: e.target.value })} placeholder="colleague@company.com" aria-label="Invite email" className={`${input} flex-1`} />
                                <select value={invite.role} onChange={(e) => setInvite({ ...invite, role: e.target.value })} aria-label="Invite role" className={input}>
                                    {assignableRoles(myRole).map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
                                </select>
                                <button type="submit" disabled={busy || !invite.email.trim()} className={btn}>Send invite</button>
                            </div>
                            {inviteLink && (
                                <Notice tone="info" text={`Email delivery is not configured, so share this one-time link with them yourself: ${inviteLink}`} />
                            )}
                        </form>
                    )}

                    <Notice text={error} />
                    {status.done === status.total && <Notice tone="ok" text="All steps done. Click Finish setup to close this guide." />}
                </div>
            </div>
        </section>
    );
}
