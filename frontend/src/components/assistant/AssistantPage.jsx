import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Check, Copy, ExternalLink, RefreshCw, Send, Sparkles, Trash2 } from 'lucide-react';
import { clearAssistantHistory, getAssistantHistory, getAssistantState, sendAssistantChat } from '../../api';
import { Notice, card } from '../network/ui';

const EXAMPLES = ['What should I fix first?', 'Summarize my open SIEM alerts', 'Which incidents are overdue?'];
const PAGE_NAMES = {
    vulnerabilities: 'Vulnerability', siem: 'Alert', incidents: 'Incident', endpoints: 'Device', scanner: 'Scan',
    'threat-intel': 'Threat Intelligence', phishing: 'Phishing', network: 'Network',
};

/** Splits text into plain text and ``` blocks. Everything is shown as text, never as HTML or links. */
function blocksOf(content = '') {
    const parts = [];
    const regex = /```(?:[a-zA-Z0-9_-]*)\n?([\s\S]*?)```/g;
    let last = 0;
    for (let match = regex.exec(content); match; match = regex.exec(content)) {
        parts.push({ text: content.slice(last, match.index).trim() }, { code: match[1].trim() });
        last = regex.lastIndex;
    }
    parts.push({ text: content.slice(last).trim() });
    return parts.filter((p) => p.text || p.code);
}

function Code({ value }) {
    const [copied, setCopied] = useState(false);
    const copy = async () => {
        try {
            await navigator.clipboard.writeText(value);
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
        } catch { /* the browser refused: the text can still be selected */ }
    };
    return (
        <div>
            <div className="relative bg-[#060A12] border border-[#1E293B] rounded-lg p-3 pr-9 font-mono text-cyan-300 overflow-x-auto whitespace-pre">
                <button onClick={copy} aria-label="Copy" className="absolute top-2 right-2 text-slate-400 hover:text-white cursor-pointer">
                    {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                </button>
                {value}
            </div>
            <p className="text-[11px] text-slate-400 mt-1">Written by AI. Check it before you run it.</p>
        </div>
    );
}

const Text = ({ content }) => blocksOf(content).map((b, i) => (
    b.code ? <Code key={i} value={b.code} /> : <p key={i} className="whitespace-pre-wrap leading-relaxed break-words">{b.text}</p>
));

function Answer({ parts, canOpen, onOpen }) {
    return parts.map((part, i) => (
        <div key={i} className="space-y-1.5">
            <Text content={part.text} />
            {part.sources.length === 0 ? (
                <span className="inline-block px-2 py-0.5 rounded border border-[#1E293B] text-[11px] text-slate-400">General advice, not from your records</span>
            ) : (
                <div className="flex flex-wrap gap-1.5">
                    {part.sources.map((s) => (
                        <button key={s.ref} onClick={() => onOpen(s.page, s.id)} disabled={!canOpen(s.page)} title={s.title} className="max-w-full px-2 py-0.5 rounded border border-cyan-500/30 bg-cyan-500/10 text-[11px] text-cyan-400 cursor-pointer flex items-center gap-1 disabled:cursor-default">
                            <span className="truncate">{s.id && PAGE_NAMES[s.page] && s.page !== 'scanner' ? `${PAGE_NAMES[s.page]}: ` : ''}{s.title}</span><ExternalLink className="w-3 h-3 shrink-0" />
                        </button>
                    ))}
                </div>
            )}
        </div>
    ));
}

export default function AssistantPage({ isOwner, canOpen, onOpen, onOpenSettings, showToast }) {
    const [messages, setMessages] = useState([]);
    const [state, setState] = useState(null);
    const [input, setInput] = useState('');
    const [loading, setLoading] = useState(true);
    const [sending, setSending] = useState('');
    const [error, setError] = useState('');
    const end = useRef(null);
    const alive = useRef(true);

    const refreshState = useCallback(() => getAssistantState().then((s) => alive.current && setState(s)).catch(() => {}), []);
    useEffect(() => {
        alive.current = true;
        Promise.all([getAssistantHistory(), getAssistantState()])
            .then(([history, current]) => { if (alive.current) { setMessages(history); setState(current); } })
            .catch((err) => alive.current && setError(err.message))
            .finally(() => alive.current && setLoading(false));
        return () => { alive.current = false; };
    }, []);
    useEffect(() => { end.current?.scrollIntoView({ block: 'nearest' }); }, [messages, sending]);

    const off = state && (!state.enabled || !state.configured);
    const left = state ? Math.max(0, state.daily_limit - state.used_today) : null;

    const ask = async (example) => {
        const text = (example ?? input).trim();
        if (!text || sending || off) return;
        setSending(text);
        setError('');
        if (!example) setInput('');
        try {
            const reply = await sendAssistantChat(text);
            if (alive.current) setMessages((old) => [...old, reply.user_message, reply.assistant_message]);
        } catch (err) {
            if (alive.current) {
                setError(err.message);
                setInput((now) => now || text); // nothing typed is lost
            }
        } finally {
            if (alive.current) {
                setSending('');
                refreshState();
            }
        }
    };
    const clear = async () => {
        setError('');
        try {
            await clearAssistantHistory();
            setMessages([]);
            showToast('Assistant conversation cleared');
        } catch (err) {
            setError(err.message);
        }
    };

    const bubble = (mine) => `max-w-[85%] min-w-0 rounded-xl p-3.5 text-xs space-y-3 ${mine ? 'bg-cyan-500/20 border border-cyan-500/30 text-white' : 'bg-[#111827] border border-[#1E293B] text-slate-200'}`;
    return (
        <div className={`${card} flex flex-col h-[calc(100vh-140px)] min-h-[520px] overflow-hidden`}>
            <div className="p-4 border-b border-[#1E293B] flex items-center justify-between gap-3">
                <div className="min-w-0">
                    <h1 className="flex items-center gap-2 text-sm font-semibold text-white"><Sparkles className="w-4 h-4 text-cyan-400 shrink-0" />AI Security Assistant</h1>
                    <p className="text-[11px] text-slate-400 mt-1">Answers from the records your role can open. It cannot change anything. AI can be wrong: open the sources.</p>
                </div>
                <button onClick={clear} disabled={!messages.length || Boolean(sending)} className="text-xs text-slate-400 hover:text-rose-400 flex items-center gap-1 cursor-pointer disabled:opacity-50 disabled:cursor-default"><Trash2 className="w-3.5 h-3.5" />Clear</button>
            </div>
            <div className="flex-1 overflow-y-auto p-4 space-y-4" aria-live="polite">
                {loading && <p className="text-xs text-slate-400 text-center py-8">Loading conversation...</p>}
                {!loading && !messages.length && !sending && <p className="text-xs text-slate-400 text-center py-8">Ask about your vulnerabilities, alerts, incidents, devices or scans.</p>}
                {messages.map((m) => (
                    <div key={m.id} className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                        <div className={bubble(m.role === 'user')}>
                            {m.parts ? <Answer parts={m.parts} canOpen={canOpen} onOpen={onOpen} /> : <Text content={m.content} />}
                        </div>
                    </div>
                ))}
                {sending && (
                    <>
                        <div className="flex justify-end"><div className={bubble(true)}><Text content={sending} /></div></div>
                        <p className="text-xs text-slate-400 flex items-center gap-2"><RefreshCw className="w-3.5 h-3.5 animate-spin" />Reading your records...</p>
                    </>
                )}
                <div ref={end} />
            </div>
            <div className="p-3 border-t border-[#1E293B] space-y-2.5">
                <Notice message={error} onClose={() => setError('')} />
                {off ? (
                    <p className="text-xs text-slate-300">
                        {!state.enabled ? 'AI is turned off for your organization. ' : 'The AI assistant is not set up on this server yet.'}
                        {!state.enabled && (isOwner ? <button onClick={onOpenSettings} className="text-cyan-400 cursor-pointer">Turn it on under Team &amp; Organization, Organization</button> : 'An owner can turn it on.')}
                    </p>
                ) : (
                    <>
                        <div className="flex flex-wrap gap-1.5">
                            {EXAMPLES.map((text) => (
                                <button key={text} onClick={() => ask(text)} disabled={Boolean(sending) || left === 0} className="px-2.5 py-1 rounded-full bg-[#111827] border border-[#1E293B] hover:border-cyan-500/40 text-[11px] text-slate-300 cursor-pointer disabled:opacity-50">{text}</button>
                            ))}
                        </div>
                        <form onSubmit={(e) => { e.preventDefault(); ask(); }} className="flex gap-2">
                            <input value={input} onChange={(e) => setInput(e.target.value)} maxLength={2000} aria-label="Your question" placeholder="Ask about your security records..." className="flex-1 min-w-0 px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500" />
                            <button type="submit" aria-label="Send" disabled={Boolean(sending) || !input.trim() || left === 0} className="px-4 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] cursor-pointer disabled:opacity-60"><Send className="w-4 h-4" /></button>
                        </form>
                        {left != null && <p className="text-[11px] text-slate-400">{left === 0 ? 'Your organization has used its AI requests for today. The count starts again at midnight UTC.' : `${left} of ${state.daily_limit} AI requests left today for your organization.`} Do not enter passwords or other secrets.</p>}
                    </>
                )}
            </div>
        </div>
    );
}
