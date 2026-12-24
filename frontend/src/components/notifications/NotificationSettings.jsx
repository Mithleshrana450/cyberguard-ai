import React, { useEffect, useState } from 'react';
import { Mail } from 'lucide-react';
import { getNotificationSettings, saveNotificationSettings, sendTestEmail, updateCurrentOrganization } from '../../api';
import { Notice, card, ghost, input } from '../network/ui';

const LEVELS = [['critical', 'Critical only'], ['high', 'High and critical'], ['medium', 'Medium and above'], ['low', 'Low and above']];

export default function NotificationSettings({ canManageOrg, showToast }) {
    const [data, setData] = useState(null);
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    useEffect(() => { getNotificationSettings().then(setData).catch((err) => setError(err.message)); }, []);

    const run = async (work, message) => {
        setBusy(true);
        setError('');
        try {
            await work();
            showToast(message);
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };
    return (
        <section className={`${card} p-5 space-y-4 text-xs`}>
            <div>
                <h2 className="text-sm font-semibold text-white">Notifications</h2>
                <p className="text-slate-400">The bell at the top always shows these. Choose which ones you also get by email.</p>
            </div>
            <Notice message={error} onClose={() => setError('')} />
            {!data && !error && <div className="text-slate-500">Loading...</div>}
            {data && (
                <>
                    {!data.email_available && <p role="status" className="p-3 rounded-lg border border-amber-500/30 bg-amber-500/10 text-amber-200">Email is not set up on the server, so notifications only appear in the app.</p>}
                    <fieldset disabled={busy} className="space-y-2">
                        <legend className="text-slate-400 mb-2">Email to {data.email_address}</legend>
                        {data.kinds.map((k) => (
                            <label key={k.kind} className="flex items-center gap-2 text-slate-200">
                                <input type="checkbox" checked={k.email} onChange={(e) => {
                                    const on = e.target.checked;
                                    run(async () => setData(await saveNotificationSettings({ [k.kind]: on })), 'Saved');
                                }} />
                                {k.label}
                            </label>
                        ))}
                        {data.kinds.length === 0 && <p className="text-slate-400">Your role does not get notifications.</p>}
                    </fieldset>
                    <p className="text-[11px] text-slate-500">Emails contain no names, addresses or incident titles. You get at most {data.max_emails_per_hour} an hour; the rest are combined and sent later.</p>
                    {data.email_available && <button disabled={busy} onClick={() => run(sendTestEmail, `Test email sent to ${data.email_address}`)} className={ghost}><Mail className="w-3.5 h-3.5" />Send me a test email</button>}
                    <label className="block pt-3 border-t border-[#1E293B] text-slate-400">SIEM alerts that notify people in this organization
                        <select value={data.min_severity} disabled={busy || !canManageOrg} onChange={(e) => {
                            const level = e.target.value;
                            run(async () => { await updateCurrentOrganization({ notify_min_severity: level }); setData({ ...data, min_severity: level }); }, 'Saved for the whole organization');
                        }} className={`${input} block mt-1 w-full sm:w-64 disabled:opacity-60`}>
                            {LEVELS.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
                        </select>
                        {!canManageOrg && <span className="block mt-1 text-[11px] text-slate-500">Only an owner or admin can change this.</span>}
                    </label>
                </>
            )}
        </section>
    );
}
