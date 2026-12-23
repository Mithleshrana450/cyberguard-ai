import React, { useEffect, useState } from 'react';
import { CheckCircle2, Plus, ShieldAlert, Undo2, X } from 'lucide-react';
import { approveAction, finishAction, listActionOptions, rejectAction, requestAction, withdrawAction } from '../../api';
import { btn, card, fmtTime, ghost, input } from '../network/ui';
import { Field, ReasonButton } from '../forensics/shared';

// id, label, permission needed to ask, what happens on approval, manual
const KINDS = [
    ['revoke_device', "Revoke a device's agent access", 'endpoints:read', 'The device stops sending data to CyberGuard AI. It is not cut off from the network. To undo this, enrol the device again.'],
    ['revoke_key', 'Revoke a log source key', 'siem:manage', 'Logs sent with this key are refused. To undo this, create a new key.'],
    ['suspend_member', 'Suspend a member', 'members:read', 'The person can no longer open this organization. An owner or admin can reactivate them.'],
    ['add_indicator', 'Add a malicious indicator', 'intel:read', 'Matching log events raise SIEM alerts. Traffic is not blocked.'],
    ['firewall_block', 'Block on the firewall', null, null],
    ['isolate_device', 'Isolate a device', null, null],
    ['reset_password', 'Reset a password', null, null],
    ['other', 'Other action', null, null],
];
const BY_ID = Object.fromEntries(KINDS.map((k) => [k[0], k]));
const MANUAL_NOTE = 'CyberGuard AI does not do this for you. After approval, someone does it by hand and records the result here.';
const PLACEHOLDER = { add_indicator: 'IP address, domain, link or file hash', firewall_block: 'Block 203.0.113.7 on the office firewall', isolate_device: 'Device and how to isolate it', reset_password: 'Account (never write a password here)', other: 'What should be done' };
const STATUS = {
    pending: ['Waiting for approval', 'text-amber-300 bg-amber-500/15 border-amber-500/30'],
    approved: ['Approved, to be done', 'text-cyan-300 bg-cyan-500/15 border-cyan-500/30'],
    done: ['Done', 'text-emerald-300 bg-emerald-500/15 border-emerald-500/30'],
    rejected: ['Rejected', 'text-red-300 bg-red-500/15 border-red-500/30'],
    cancelled: ['Not done', 'text-slate-300 bg-slate-500/15 border-slate-500/30'],
};

function RequestForm({ inc, can, act, busy, onError, onDone }) {
    const [kind, setKind] = useState('');
    const [target, setTarget] = useState('');
    const [reason, setReason] = useState('');
    const [q, setQ] = useState('');
    const [options, setOptions] = useState(null);
    const effect = BY_ID[kind]?.[3];
    const pick = ['revoke_device', 'revoke_key', 'suspend_member'].includes(kind);
    useEffect(() => {
        if (!pick) return undefined;
        let live = true;
        const timer = setTimeout(() => {
            listActionOptions(kind, q).then((rows) => live && setOptions(rows)).catch((err) => live && onError(err.message));
        }, 250);
        return () => { live = false; clearTimeout(timer); };
    }, [pick, kind, q, onError]);
    const choose = (e) => { setKind(e.target.value); setTarget(''); setQ(''); setOptions(null); };
    const submit = async (e) => {
        e.preventDefault();
        if (await act(() => requestAction(inc.id, { kind, reason, ...(pick ? { target_id: target } : { target }) }), 'Sent for approval')) onDone();
    };
    return (
        <form onSubmit={submit} className="p-3 rounded-lg border border-cyan-500/30 bg-[#060A12] space-y-3">
            <Field label="Action">
                <select required autoFocus value={kind} onChange={choose} className={`${input} w-full`}>
                    <option value="">Choose an action</option>
                    <optgroup label="Done by CyberGuard AI after approval">{KINDS.filter((k) => k[3] && can(k[2])).map(([id, label]) => <option key={id} value={id}>{label}</option>)}</optgroup>
                    <optgroup label="Done by hand after approval">{KINDS.filter((k) => !k[3]).map(([id, label]) => <option key={id} value={id}>{label}</option>)}</optgroup>
                </select>
            </Field>
            {kind && <p className="text-[11px] text-slate-400">{effect || MANUAL_NOTE}</p>}
            {pick && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <Field label="Search"><input type="search" maxLength={100} value={q} onChange={(e) => { setQ(e.target.value); setTarget(''); }} className={`${input} w-full`} /></Field>
                    <Field label="Apply to">
                        <select required value={target} onChange={(e) => setTarget(e.target.value)} className={`${input} w-full`}>
                            <option value="">{options && options.length === 0 ? 'Nothing found' : 'Choose'}</option>
                            {(options || []).map((o) => <option key={o.id} value={o.id}>{o.label}</option>)}
                        </select>
                    </Field>
                </div>
            )}
            {kind && !pick && <Field label={kind === 'add_indicator' ? 'Indicator' : 'What should be done'}><input required maxLength={2048} placeholder={PLACEHOLDER[kind]} value={target} onChange={(e) => setTarget(e.target.value)} className={`${input} w-full`} /></Field>}
            <Field label="Reason"><input required maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} className={`${input} w-full`} /></Field>
            <div className="flex gap-2"><button disabled={busy || !kind || !target.trim() || !reason.trim()} className={btn}>Ask for approval</button><button type="button" onClick={onDone} className={ghost}>Cancel</button></div>
        </form>
    );
}

function Action({ inc, a, act, busy }) {
    const [confirming, setConfirming] = useState(false);
    const [status, cls] = STATUS[a.status];
    const [, label, , effect] = BY_ID[a.kind];
    return (
        <div className="p-3 rounded-lg bg-[#060A12] border border-[#1E293B] space-y-2 text-xs">
            <div className="flex flex-wrap items-center gap-2"><span className="text-white font-medium">{label}</span><span className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase whitespace-nowrap ${cls}`}>{status}</span></div>
            <div className="text-slate-200 break-words">{a.target === null ? <span className="text-slate-500">Your role cannot see the target.</span> : a.target}</div>
            <div className="text-slate-400 break-words">Reason: {a.reason}</div>
            {a.result && <div className="text-slate-200 break-words">{a.status === 'rejected' ? 'Rejected because' : 'Result'}: {a.result}</div>}
            <div className="text-[10px] text-slate-500">
                Asked by {a.requested_by.name}, {fmtTime(a.requested_at)}
                {a.decided_by && <><br />{a.status === 'rejected' ? 'Rejected' : 'Approved'} by {a.decided_by.name}, {fmtTime(a.decided_at)}</>}
                {a.finished_by && (a.manual || a.status === 'cancelled') && <><br />{a.status === 'done' ? 'Done' : a.decided_by ? 'Marked as not done' : 'Withdrawn'} by {a.finished_by.name}, {fmtTime(a.finished_at)}</>}
            </div>
            {confirming && a.can_approve && (
                <div role="alert" className="p-3 rounded-lg border border-amber-500/30 bg-amber-500/10 space-y-2">
                    <p className="text-amber-200 break-words">{effect ? `This happens as soon as you approve. ${effect}` : MANUAL_NOTE}</p>
                    <div className="flex gap-2">
                        <button disabled={busy} onClick={async () => { await act(() => approveAction(inc.id, a.id), effect ? 'Action done' : 'Action approved'); setConfirming(false); }} className={btn}>{effect ? 'Approve and run' : 'Approve'}</button>
                        <button onClick={() => setConfirming(false)} className={ghost}>Cancel</button>
                    </div>
                </div>
            )}
            {!confirming && (
                <div className="flex flex-wrap gap-2">
                    {a.can_approve && <button disabled={busy} onClick={() => setConfirming(true)} className={btn}><CheckCircle2 className="w-3.5 h-3.5" />Approve...</button>}
                    {a.can_reject && <ReasonButton label="Reject" icon={X} prompt="Why is it rejected?" confirm="Reject" busy={busy} onSubmit={(reason) => act(() => rejectAction(inc.id, a.id, reason), 'Action rejected')} />}
                    {a.can_withdraw && <button disabled={busy} onClick={() => act(() => withdrawAction(inc.id, a.id), 'Request withdrawn')} className={ghost}><Undo2 className="w-3.5 h-3.5" />Withdraw</button>}
                    {a.can_finish && (
                        <>
                            <ReasonButton label="Mark as done" icon={CheckCircle2} prompt="What was done?" confirm="Save" busy={busy} onSubmit={(note) => act(() => finishAction(inc.id, a.id, true, note), 'Result saved')} />
                            <ReasonButton label="Not done" icon={X} prompt="Why was it not done?" confirm="Save" busy={busy} onSubmit={(note) => act(() => finishAction(inc.id, a.id, false, note), 'Result saved')} />
                        </>
                    )}
                </div>
            )}
        </div>
    );
}

export default function ResponseActions({ inc, editable, can, act, busy, onError }) {
    const [asking, setAsking] = useState(false);
    if (!editable && inc.actions.length === 0) return null;
    return (
        <section className={`${card} min-w-0`}>
            <div className="px-4 py-3 border-b border-[#1E293B] flex flex-wrap items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-cyan-400" /><h3 className="text-sm font-semibold text-white">Response actions</h3>
                {editable && !asking && <button onClick={() => setAsking(true)} className={`${ghost} ml-auto`}><Plus className="w-3.5 h-3.5" />Ask for an action</button>}
            </div>
            <div className="p-4 space-y-3">
                <p className="text-[11px] text-slate-500">Nothing runs until {inc.two_person_actions ? 'another owner, admin or SOC manager' : 'an owner, admin or SOC manager'} approves it.{!inc.two_person_actions && ' The two-person rule is off, so they can approve their own requests.'}</p>
                {asking && editable && <RequestForm inc={inc} can={can} act={act} busy={busy} onError={onError} onDone={() => setAsking(false)} />}
                {inc.actions.map((a) => <Action key={a.id} inc={inc} a={a} act={act} busy={busy} />)}
            </div>
        </section>
    );
}
