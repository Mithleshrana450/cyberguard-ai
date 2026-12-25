import React, { useState } from 'react';
import { deleteAccount, getAccountDeletion } from '../../api';
import { Notice, card, ghost, input } from '../network/ui';

const danger = 'px-3 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed';
const Names = ({ items }) => <strong className="text-white break-words">{items.map((o) => o.name).join(', ')}</strong>;

export default function DeleteAccount({ onDeleted }) {
    const [plan, setPlan] = useState(null);
    const [password, setPassword] = useState('');
    const [code, setCode] = useState('');
    const [sure, setSure] = useState(false);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');

    const close = () => { setPlan(null); setPassword(''); setCode(''); setSure(false); setError(''); };
    const open = async () => {
        setBusy(true);
        setError('');
        try {
            setPlan(await getAccountDeletion());
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };
    const submit = async (e) => {
        e.preventDefault();
        setBusy(true);
        setError('');
        try {
            await deleteAccount(password, code, plan.organizations_deleted.map((o) => o.id));
            onDeleted();
        } catch (err) {
            setError(err.message);
            setBusy(false);
        }
    };
    const blocked = plan && (plan.last_platform_admin || plan.organizations_blocking.length > 0);

    return (
        <section className={`${card} p-5 space-y-4 text-xs`}>
            <div>
                <h2 className="text-sm font-semibold text-white">Delete my account</h2>
                <p className="text-slate-400">Removes your personal data and signs you out everywhere. This cannot be undone.</p>
            </div>
            <Notice message={error} onClose={() => setError('')} />
            {!plan && <button type="button" disabled={busy} onClick={open} className={ghost}>{busy ? 'Checking...' : 'Delete my account'}</button>}

            {blocked && (
                <div className="space-y-3">
                    <div role="status" className="p-3 rounded-lg border border-amber-500/30 bg-amber-500/10 text-amber-200 space-y-2">
                        <p>You cannot delete your account yet.</p>
                        {plan.organizations_blocking.length > 0 && <p>You are the only owner of <Names items={plan.organizations_blocking} />. Under Team &amp; Organization, make another member an owner, or remove the other members if the organization should be deleted too.</p>}
                        {plan.last_platform_admin && <p>You are the only platform administrator. Under Platform Admin, give someone else the admin role first.</p>}
                    </div>
                    <button type="button" onClick={close} className={ghost}>Close</button>
                </div>
            )}

            {plan && !blocked && (
                <form onSubmit={submit} className="space-y-3">
                    <ul className="list-disc pl-5 space-y-1.5 text-slate-300">
                        <li>Deleted: your name, email address, password, sign-in records, AI chats and notifications.</li>
                        {plan.organizations_deleted.length > 0 && (
                            <li className="text-rose-300">Deleted with everything in it, because you are the only member: <Names items={plan.organizations_deleted} />. This includes assets, scans, alerts, incidents and reports{plan.forensic_cases_deleted > 0 && <>, and <strong className="text-white">{plan.forensic_cases_deleted} forensic case{plan.forensic_cases_deleted > 1 && 's'}</strong> with evidence records and custody log</>}. Export what you need first.</li>
                        )}
                        {plan.organizations_left.length > 0 && (
                            <li>You leave <Names items={plan.organizations_left} />. Your work there stays with the team and shows &quot;Deleted user&quot;. Custody logs of forensic cases keep your name and email, because changing them would break the evidence record. Free text that people typed is not changed. Your scheduled scans there are turned off.</li>
                        )}
                    </ul>
                    <label className="block text-slate-400">Your password
                        <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} className={`${input} block mt-1 w-full sm:w-64`} />
                    </label>
                    {plan.two_factor && (
                        <label className="block text-slate-400">Code from your authenticator app, or a backup code
                            <input required autoComplete="one-time-code" minLength={6} maxLength={20} value={code} onChange={(e) => setCode(e.target.value)} className={`${input} block mt-1 w-full sm:w-64 font-mono`} />
                        </label>
                    )}
                    <label className="flex items-start gap-2 text-slate-200"><input type="checkbox" checked={sure} onChange={(e) => setSure(e.target.checked)} className="mt-0.5" />I understand that this cannot be undone</label>
                    <div className="flex gap-2">
                        <button type="submit" disabled={busy || !sure} className={danger}>{busy ? 'Deleting...' : 'Delete my account permanently'}</button>
                        <button type="button" disabled={busy} onClick={close} className={ghost}>Cancel</button>
                    </div>
                </form>
            )}
        </section>
    );
}
