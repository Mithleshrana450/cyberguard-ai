import React, { useEffect, useState } from 'react';
import { Copy, KeyRound, Pencil, Plus, Send, Trash2 } from 'lucide-react';
import { createAlertChannel, deleteAlertChannel, listAlertChannels, newAlertChannelSecret, testAlertChannel, updateAlertChannel } from '../../api';
import { Notice, ago, btn, card, chip, ghost, input } from '../network/ui';

const TYPES = {
    slack: {
        label: 'Slack', placeholder: 'https://hooks.slack.com/services/...',
        steps: ['On api.slack.com/apps, create an app for your workspace and open Incoming Webhooks.', 'Turn it on, choose Add New Webhook and pick the Slack channel.', 'Copy the webhook link and paste it here.'],
    },
    teams: {
        label: 'Microsoft Teams', placeholder: 'https://...api.powerplatform.com/...',
        steps: ['In Teams, open the menu (...) next to the channel and choose Workflows.', 'Pick the template "Send webhook alerts to a channel" and save it. If it asks who may send, choose Anyone.', 'Copy the link it shows and paste it here.'],
    },
    webhook: {
        label: 'Webhook', placeholder: 'https://example.com/alerts',
        steps: ['For your own tools. Each alert is sent as signed JSON to a public https address.', 'After saving you get a signing secret, so your tool can check that a message really comes from here (standardwebhooks.com).'],
    },
};
const STATE = { pending: ['Waiting', 'text-amber-300'], sent: ['Sent', 'text-emerald-300'], failed: ['Not delivered', 'text-red-300'], skipped: ['Not sent', 'text-slate-400'] };

function ChannelForm({ channel, kinds, busy, onSave, onCancel }) {
    const [type, setType] = useState(channel?.type || 'slack');
    const [name, setName] = useState(channel?.name || '');
    const [url, setUrl] = useState('');
    const [chosen, setChosen] = useState(channel?.kinds || kinds.map((k) => k.kind));
    const submit = (e) => {
        e.preventDefault();
        onSave(channel ? { name, kinds: chosen, ...(url.trim() ? { url } : {}) } : { type, name, url, kinds: chosen });
    };
    return (
        <form onSubmit={submit} className="p-4 space-y-3 rounded-lg border border-[#1E293B]">
            {!channel && (
                <div role="group" aria-label="Kind of channel" className="flex flex-wrap gap-2">
                    {Object.entries(TYPES).map(([id, t]) => <button key={id} type="button" aria-pressed={type === id} onClick={() => setType(id)} className={chip(type === id)}>{t.label}</button>)}
                </div>
            )}
            <ol className="list-decimal pl-4 space-y-1 text-slate-300">{TYPES[type].steps.map((s) => <li key={s}>{s}</li>)}</ol>
            <label className="block text-slate-400">Name
                <input required maxLength={80} value={name} onChange={(e) => setName(e.target.value)} placeholder="Security team" className={`${input} block w-full mt-1`} />
            </label>
            <label className="block text-slate-400">{channel ? 'New link (leave empty to keep the current one)' : 'Link'}
                <input required={!channel} type="url" autoComplete="off" spellCheck={false} maxLength={2000} value={url} onChange={(e) => setUrl(e.target.value)} placeholder={TYPES[type].placeholder} className={`${input} block w-full mt-1 font-mono`} />
                <span className="block mt-1 text-[11px] text-slate-500">Anyone with this link can post to your channel. It is stored encrypted and not shown again.</span>
            </label>
            <fieldset className="space-y-2">
                <legend className="text-slate-400 mb-2">Send these</legend>
                {kinds.map((k) => (
                    <label key={k.kind} className="flex items-center gap-2 text-slate-200">
                        <input type="checkbox" checked={chosen.includes(k.kind)} onChange={(e) => setChosen(e.target.checked ? [...chosen, k.kind] : chosen.filter((c) => c !== k.kind))} />{k.label}
                    </label>
                ))}
            </fieldset>
            <div className="flex gap-2">
                <button disabled={busy || chosen.length === 0} className={btn}>Save</button>
                <button type="button" onClick={onCancel} className={ghost}>Cancel</button>
            </div>
        </form>
    );
}

function Secret({ value, onDone, showToast }) {
    const copy = async () => {
        try {
            await navigator.clipboard.writeText(value);
            showToast('Signing secret copied');
        } catch {
            showToast('Copying is blocked by your browser. Select the text instead.');
        }
    };
    return (
        <div role="status" className="p-4 space-y-3 rounded-lg border border-cyan-500/30 bg-cyan-500/10">
            <p className="text-slate-200">Signing secret. Copy it into your tool now: it is shown only this once.</p>
            <code className="block p-2 rounded bg-[#060A12] border border-[#1E293B] text-cyan-300 break-all select-all">{value}</code>
            <div className="flex gap-2">
                <button type="button" onClick={copy} className={ghost}><Copy className="w-3.5 h-3.5" />Copy</button>
                <button type="button" onClick={onDone} className={ghost}>I saved it</button>
            </div>
        </div>
    );
}

export default function AlertChannels({ showToast }) {
    const [data, setData] = useState(null);
    const [form, setForm] = useState(null); // 'new' or the id of the channel being edited
    const [confirm, setConfirm] = useState(null); // { id, what: 'delete' | 'secret' }
    const [secret, setSecret] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');

    const load = () => listAlertChannels().then(setData);
    useEffect(() => { load().catch((err) => setError(err.message)); }, []);

    const run = async (work) => {
        setBusy(true);
        setError('');
        try {
            const message = await work();
            await load();
            if (message) showToast(message);
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };
    const save = (body) => run(async () => {
        const made = form === 'new' ? await createAlertChannel(body) : await updateAlertChannel(form, body);
        setForm(null);
        if (made.secret) setSecret(made.secret);
        return form === 'new' ? 'Channel added. Send a test to check it.' : 'Saved';
    });
    const test = (id) => run(async () => {
        const r = await testAlertChannel(id);
        if (r.sent) return r.detail;
        await load();
        throw new Error(`The test was not delivered. ${r.detail}`);
    });
    const confirmed = () => run(async () => {
        const { id, what } = confirm;
        setConfirm(null);
        if (what === 'delete') {
            await deleteAlertChannel(id);
            return 'Channel deleted';
        }
        setSecret((await newAlertChannelSecret(id)).secret);
        return 'The old secret no longer works';
    });

    return (
        <section aria-label="Alert channels" className={`${card} p-5 space-y-4 text-xs`}>
            <div>
                <h2 className="text-sm font-semibold text-white">Alerts in Slack, Teams and other tools</h2>
                <p className="text-slate-400">For the whole organization. Messages contain no names, addresses or incident titles, only what happened and a link to it here.</p>
            </div>
            <Notice message={error} onClose={() => setError('')} />
            {!data && !error && <div className="text-slate-500">Loading...</div>}
            {secret && <Secret value={secret} onDone={() => setSecret('')} showToast={showToast} />}
            {data?.items.map((c) => (form === c.id ? <ChannelForm key={c.id} channel={c} kinds={data.kinds} busy={busy} onSave={save} onCancel={() => setForm(null)} /> : (
                <div key={c.id} className="p-4 space-y-3 rounded-lg border border-[#1E293B]">
                    <div className="flex flex-wrap items-start gap-x-3 gap-y-1">
                        <div className="min-w-0 flex-1">
                            <div className="font-semibold text-white break-words">{c.name}</div>
                            <div className="text-slate-400 break-all">{TYPES[c.type].label} · {c.host}</div>
                        </div>
                        <label className="flex items-center gap-2 text-slate-200"><input type="checkbox" checked={c.enabled} disabled={busy} onChange={(e) => { const on = e.target.checked; run(async () => { await updateAlertChannel(c.id, { enabled: on }); return on ? 'Channel is on' : 'Channel is off'; }); }} />On</label>
                    </div>
                    {c.last_error ? <p className="text-red-300">{c.enabled ? '' : 'Turned off. '}{c.last_error}</p> : <p className="text-slate-400">{c.enabled ? '' : 'Off: nothing is sent. '}{c.last_sent_at ? `Last message delivered ${ago(c.last_sent_at)}` : 'Nothing sent yet'}</p>}
                    <p className="text-slate-400">Sends: {data.kinds.filter((k) => c.kinds.includes(k.kind)).map((k) => k.label).join(', ')}</p>
                    {c.recent.length > 0 && (
                        <details>
                            <summary className="cursor-pointer text-cyan-400">Latest messages</summary>
                            <ul className="mt-2 space-y-1">
                                {c.recent.map((d, i) => <li key={i} className="text-slate-300"><span className={STATE[d.status][1]}>{STATE[d.status][0]}</span> · {d.text}{d.count > 1 ? ` (${d.count} times)` : ''} · <span className="text-slate-500">{ago(d.time)}</span></li>)}
                            </ul>
                        </details>
                    )}
                    {confirm?.id === c.id ? (
                        <div className="flex flex-wrap items-center gap-2">
                            <span className="text-slate-200">{confirm.what === 'delete' ? 'Delete this channel?' : 'Make a new secret? The current one stops working at once.'}</span>
                            <button disabled={busy} onClick={confirmed} className={`${ghost} !text-red-300`}>{confirm.what === 'delete' ? 'Delete' : 'Make a new secret'}</button>
                            <button onClick={() => setConfirm(null)} className={ghost}>Cancel</button>
                        </div>
                    ) : (
                        <div className="flex flex-wrap gap-2">
                            <button disabled={busy} onClick={() => test(c.id)} className={ghost}><Send className="w-3.5 h-3.5" />Send a test</button>
                            <button disabled={busy} onClick={() => setForm(c.id)} className={ghost}><Pencil className="w-3.5 h-3.5" />Edit</button>
                            {c.type === 'webhook' && <button disabled={busy} onClick={() => setConfirm({ id: c.id, what: 'secret' })} className={ghost}><KeyRound className="w-3.5 h-3.5" />New secret</button>}
                            <button disabled={busy} onClick={() => setConfirm({ id: c.id, what: 'delete' })} className={ghost}><Trash2 className="w-3.5 h-3.5" />Delete</button>
                        </div>
                    )}
                </div>
            )))}
            {data && form === 'new' && <ChannelForm kinds={data.kinds} busy={busy} onSave={save} onCancel={() => setForm(null)} />}
            {data && !form && (data.items.length < data.max_channels
                ? <button disabled={busy} onClick={() => setForm('new')} className={btn}><Plus className="w-3.5 h-3.5" />Add a channel</button>
                : <p className="text-slate-400">You have the maximum of {data.max_channels} channels.</p>)}
        </section>
    );
}
