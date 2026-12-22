import React, { useEffect, useRef, useState } from 'react';
import { Building2, Check, ChevronDown, Plus } from 'lucide-react';
import { roleLabel } from './roles';

/**
 * Organization switcher. `orgs` comes from GET /organizations (the caller's
 * own active memberships), so the list can only contain tenants the backend
 * already confirmed the user belongs to.
 */
export default function OrgSwitcher({ orgs, current, onSwitch, onCreate, collapsed = false }) {
    const [open, setOpen] = useState(false);
    const [creating, setCreating] = useState(false);
    const [name, setName] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const ref = useRef(null);

    useEffect(() => {
        const close = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
        document.addEventListener('mousedown', close);
        return () => document.removeEventListener('mousedown', close);
    }, []);

    if (!current) return null;

    const submit = async (e) => {
        e.preventDefault();
        if (name.trim().length < 2 || busy) return;
        setBusy(true);
        setError('');
        try {
            await onCreate(name.trim());
            setName('');
            setCreating(false);
            setOpen(false);
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };

    return (
        <div ref={ref} className="relative">
            <button
                type="button"
                onClick={() => setOpen((v) => !v)}
                title={current.organization.name}
                aria-haspopup="listbox"
                aria-expanded={open}
                className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] hover:border-cyan-500/40 text-left cursor-pointer transition"
            >
                <Building2 className="w-4 h-4 text-cyan-400 shrink-0" />
                {!collapsed && (
                    <>
                        <span className="flex-1 min-w-0">
                            <span className="block text-xs font-semibold text-white truncate">{current.organization.name}</span>
                            <span className="block text-[10px] font-mono text-slate-500 truncate">
                                {current.via_platform_admin ? 'platform admin access' : roleLabel(current.role)}
                            </span>
                        </span>
                        <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
                    </>
                )}
            </button>

            {open && (
                <div role="listbox" className="absolute z-50 mt-1 left-0 w-64 bg-[#0B1120] border border-[#1E293B] rounded-xl shadow-2xl p-1.5">
                    <div className="px-2 py-1 text-[10px] font-mono uppercase text-slate-500">Your organizations</div>
                    <div className="max-h-60 overflow-y-auto">
                        {orgs.map((m) => {
                            const active = m.organization.id === current.organization.id;
                            return (
                                <button
                                    key={m.organization.id}
                                    role="option"
                                    aria-selected={active}
                                    onClick={() => { setOpen(false); if (!active) onSwitch(m.organization.id); }}
                                    className={`w-full flex items-center gap-2 px-2 py-1.5 rounded-lg text-left cursor-pointer ${active ? 'bg-cyan-500/10' : 'hover:bg-slate-800'}`}
                                >
                                    <span className="flex-1 min-w-0">
                                        <span className="block text-xs text-white truncate">{m.organization.name}</span>
                                        <span className="block text-[10px] text-slate-500">{roleLabel(m.role)}</span>
                                    </span>
                                    {active && <Check className="w-3.5 h-3.5 text-cyan-400" />}
                                </button>
                            );
                        })}
                    </div>
                    <div className="border-t border-[#1E293B] mt-1 pt-1">
                        {creating ? (
                            <form onSubmit={submit} className="p-1.5 space-y-1.5">
                                <input
                                    autoFocus
                                    value={name}
                                    onChange={(e) => setName(e.target.value)}
                                    maxLength={255}
                                    placeholder="Organization name"
                                    className="w-full px-2.5 py-1.5 rounded-md bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500"
                                />
                                {error && <div className="text-[10px] text-red-400">{error}</div>}
                                <div className="flex gap-1.5">
                                    <button type="submit" disabled={busy || name.trim().length < 2} className="flex-1 px-2 py-1 rounded-md bg-cyan-500 text-[#060A12] text-xs font-semibold disabled:opacity-50 cursor-pointer">
                                        {busy ? 'Creating…' : 'Create'}
                                    </button>
                                    <button type="button" onClick={() => { setCreating(false); setError(''); }} className="px-2 py-1 rounded-md text-xs text-slate-400 hover:text-white cursor-pointer">Cancel</button>
                                </div>
                            </form>
                        ) : (
                            <button onClick={() => setCreating(true)} className="w-full flex items-center gap-2 px-2 py-1.5 rounded-lg text-xs text-slate-300 hover:bg-slate-800 cursor-pointer">
                                <Plus className="w-3.5 h-3.5" /> New organization
                            </button>
                        )}
                    </div>
                </div>
            )}
        </div>
    );
}
