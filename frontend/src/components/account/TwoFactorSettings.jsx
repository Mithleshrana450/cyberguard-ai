import React, { useEffect, useState } from 'react';
import { Copy, Download, ShieldCheck } from 'lucide-react';
import { beginTwoFactor, disableTwoFactor, enableTwoFactor, getTwoFactor, newBackupCodes } from '../../api';
import { Notice, btn, card, ghost, input } from '../network/ui';

function QrCode({ rows }) {
    const size = rows.length + 8; // four empty modules on each side, or phones cannot read it
    const path = rows.flatMap((row, y) => [...row].map((on, x) => (on === '1' ? `M${x + 4} ${y + 4}h1v1h-1z` : ''))).join('');
    return (
        <svg viewBox={`0 0 ${size} ${size}`} role="img" aria-label="QR code for your authenticator app" shapeRendering="crispEdges" className="w-52 h-52 rounded-lg shrink-0">
            <rect width={size} height={size} fill="#ffffff" />
            <path d={path} fill="#000000" />
        </svg>
    );
}

function BackupCodes({ codes, onDone, showToast }) {
    const [saved, setSaved] = useState(false);
    const text = codes.join('\n');
    const download = () => {
        const url = URL.createObjectURL(new Blob([`CyberGuard AI backup codes\nEach code works once.\n\n${text}\n`], { type: 'text/plain' }));
        const a = document.createElement('a');
        a.href = url;
        a.download = 'cyberguard-backup-codes.txt';
        a.click();
        URL.revokeObjectURL(url);
    };
    const copy = async () => {
        try {
            await navigator.clipboard.writeText(text);
            showToast('Backup codes copied');
        } catch {
            showToast('Copying is blocked by your browser. Use Download instead.');
        }
    };
    return (
        <div className="space-y-3">
            <p className="text-slate-200">Save these backup codes now. They are shown only this once. If you lose your phone, each one lets you sign in one time.</p>
            <ul className="grid grid-cols-2 gap-2 max-w-sm font-mono text-sm text-cyan-300">
                {codes.map((c) => <li key={c} className="px-3 py-1.5 rounded bg-[#060A12] border border-[#1E293B] text-center">{c}</li>)}
            </ul>
            <div className="flex flex-wrap gap-2">
                <button type="button" onClick={copy} className={ghost}><Copy className="w-3.5 h-3.5" />Copy</button>
                <button type="button" onClick={download} className={ghost}><Download className="w-3.5 h-3.5" />Download</button>
            </div>
            <label className="flex items-center gap-2 text-slate-200"><input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />I saved the codes in a safe place</label>
            <button type="button" disabled={!saved} onClick={onDone} className={btn}>Done</button>
        </div>
    );
}

export default function TwoFactorSettings({ showToast }) {
    const [status, setStatus] = useState(null);
    const [step, setStep] = useState(''); // '' | password | scan | codes | renew | off
    const [setup, setSetup] = useState(null);
    const [codes, setCodes] = useState([]);
    const [password, setPassword] = useState('');
    const [code, setCode] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');

    const load = () => getTwoFactor().then(setStatus).catch((err) => setError(err.message));
    useEffect(() => { load(); }, []);

    const go = (next) => {
        setStep(next);
        setPassword('');
        setCode('');
        setError('');
        if (next !== 'scan') setSetup(null);
        if (next !== 'codes') setCodes([]);
    };
    const submit = async (e) => {
        e.preventDefault();
        setBusy(true);
        setError('');
        try {
            if (step === 'password') {
                const data = await beginTwoFactor(password);
                go('scan');
                setSetup(data);
            } else if (step === 'off') {
                await disableTwoFactor(password, code);
                go('');
                showToast('Two-factor sign-in is off');
                await load();
            } else {
                const data = step === 'scan' ? await enableTwoFactor(code) : await newBackupCodes(password, code);
                go('codes');
                setCodes(data.backup_codes);
                await load();
            }
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };

    const passwordField = (
        <label className="block text-slate-400">Your password
            <input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} className={`${input} block mt-1 w-full sm:w-64`} />
        </label>
    );
    const codeField = (label, backup) => (
        <label className="block text-slate-400">{label}
            <input required autoComplete="one-time-code" inputMode={backup ? 'text' : 'numeric'} minLength={6} maxLength={backup ? 20 : 7} value={code} onChange={(e) => setCode(e.target.value)} className={`${input} block mt-1 w-full sm:w-64 font-mono`} />
        </label>
    );
    const buttons = (label) => (
        <div className="flex gap-2">
            <button type="submit" disabled={busy} className={btn}>{busy ? 'Please wait...' : label}</button>
            <button type="button" disabled={busy} onClick={() => go('')} className={ghost}>Cancel</button>
        </div>
    );

    return (
        <section className={`${card} p-5 space-y-4 text-xs`}>
            <div>
                <h2 className="text-sm font-semibold text-white flex items-center gap-2"><ShieldCheck className="w-4 h-4 text-cyan-400" />Two-factor sign-in</h2>
                <p className="text-slate-400">After your password, sign-in also asks for a code from an app on your phone. A stolen password alone is then not enough.</p>
            </div>
            <Notice message={error} onClose={() => setError('')} />
            {!status && !error && <div className="text-slate-500">Loading...</div>}

            {status && step === '' && !status.enabled && (
                <button type="button" onClick={() => go('password')} className={btn}>Turn on two-factor sign-in</button>
            )}
            {status && step === '' && status.enabled && (
                <>
                    <p className="text-emerald-300">On since {new Date(status.enabled_at).toLocaleDateString()}. {status.backup_codes_left} backup codes left.</p>
                    {status.backup_codes_left < 3 && <p role="status" className="p-3 rounded-lg border border-amber-500/30 bg-amber-500/10 text-amber-200">You have few backup codes left. Create new ones, so you can still sign in if you lose your phone.</p>}
                    <div className="flex flex-wrap gap-2">
                        <button type="button" onClick={() => go('renew')} className={ghost}>Create new backup codes</button>
                        <button type="button" onClick={() => go('off')} className={ghost}>Turn off</button>
                    </div>
                </>
            )}

            {step === 'password' && <form onSubmit={submit} className="space-y-3">{passwordField}{buttons('Continue')}</form>}
            {step === 'scan' && setup && (
                <form onSubmit={submit} className="space-y-3">
                    <p className="text-slate-200">Scan this with an authenticator app, for example Google Authenticator or Microsoft Authenticator. Then enter the 6-digit code it shows.</p>
                    <div className="flex flex-col sm:flex-row gap-4">
                        <QrCode rows={setup.qr} />
                        <div className="space-y-3 min-w-0">
                            <div className="text-slate-400">Cannot scan it? Enter this key in the app:
                                <div className="mt-1 font-mono text-slate-200 break-all select-all">{setup.secret.match(/.{1,4}/g).join(' ')}</div>
                            </div>
                            {codeField('Code from the app', false)}
                            {buttons('Turn on')}
                        </div>
                    </div>
                    <p className="text-[11px] text-slate-500">Your other devices will be signed out.</p>
                </form>
            )}
            {step === 'codes' && codes.length > 0 && <BackupCodes codes={codes} showToast={showToast} onDone={() => go('')} />}
            {(step === 'renew' || step === 'off') && (
                <form onSubmit={submit} className="space-y-3">
                    <p className="text-slate-200">{step === 'off' ? 'Your account will be protected by the password only.' : 'Your old backup codes stop working.'}</p>
                    {passwordField}
                    {codeField('Code from the app, or a backup code', true)}
                    {buttons(step === 'off' ? 'Turn off' : 'Create new codes')}
                </form>
            )}
        </section>
    );
}
