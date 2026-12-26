import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
    AlertTriangle, CheckCircle2, FileText, HelpCircle, Link2, Mail, Paperclip, RefreshCw, Upload, XCircle,
} from 'lucide-react';
import {
    analyzePhishingEmail, analyzePhishingFile, analyzePhishingUrl, getPhishingAnalysis, getPhishingHistory,
} from '../../api';
import { Notice, btn, card, chip, fmtTime, ghost, input } from '../network/ui';
import PageHead from '../PageHead';

const MAX_FILE = 10 * 1024 * 1024;
const LEVEL = {
    critical: ['Critical risk', 'text-red-300 bg-red-500/15 border-red-500/30'],
    high: ['High risk', 'text-orange-300 bg-orange-500/15 border-orange-500/30'],
    medium: ['Medium risk', 'text-amber-300 bg-amber-500/15 border-amber-500/30'],
    low: ['Low risk', 'text-slate-300 bg-slate-500/15 border-slate-500/30'],
};
const CATEGORY = {
    intel: 'Threat intel', authentication: 'Authentication', sender: 'Sender', link: 'Links',
    attachment: 'Attachments', content: 'Content',
};
const MODES = [['email', 'Email', Mail], ['url', 'Link', Link2]];

const Level = ({ level, short }) => {
    const [label, cls] = LEVEL[level] || LEVEL.low;
    return <span className={`px-2 py-0.5 rounded border text-[10px] font-semibold uppercase whitespace-nowrap ${cls}`}>{short ? level : label}</span>;
};
const size = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
function parseFindings(json) {
    try {
        return JSON.parse(json) || [];
    } catch {
        return [];
    }
}

function Section({ icon: Icon, title, aside, children }) {
    return (
        <div className={card}>
            <div className="px-4 py-3 border-b border-[#1E293B] flex items-center gap-2 flex-wrap">
                <Icon className="w-4 h-4 text-cyan-400" />
                <h3 className="text-sm font-semibold text-white">{title}</h3>
                {aside && <span className="ml-auto text-[11px] text-slate-500">{aside}</span>}
            </div>
            <div className="p-4">{children}</div>
        </div>
    );
}

const Row = ({ label, children }) => (
    <div className="flex gap-3 text-xs py-1">
        <span className="w-24 shrink-0 text-slate-500">{label}</span>
        <span className="text-slate-200 break-all min-w-0">{children || '—'}</span>
    </div>
);

const TONE = {
    good: ['text-emerald-300', CheckCircle2], bad: ['text-red-300', XCircle], unknown: ['text-slate-400', HelpCircle],
};

function AuthTile({ name, tone, result, detail }) {
    const [cls, Icon] = TONE[tone];
    return (
        <div className="p-3 rounded-lg bg-[#060A12] border border-[#1E293B] min-w-0">
            <div className="text-[10px] font-mono uppercase text-slate-500">{name}</div>
            <div className={`mt-1 text-sm font-semibold flex items-center gap-1.5 ${cls}`}><Icon className="w-4 h-4 shrink-0" />{result}</div>
            <div className="mt-1 text-[11px] text-slate-400 break-words">{detail}</div>
        </div>
    );
}

function reported(entry, name) {
    if (!entry) return { name, tone: 'unknown', result: 'Not reported', detail: 'No result in the headers.' };
    const tone = entry.result === 'pass' ? (entry.aligned ? 'good' : 'unknown') : ['fail', 'softfail'].includes(entry.result) ? 'bad' : 'unknown';
    const detail = !entry.domain ? '' : entry.aligned ? `For ${entry.domain}` : `For ${entry.domain}, not the sender's domain`;
    return { name, tone, result: entry.result, detail };
}

function Authentication({ auth, hasFrom, exact }) {
    if (!hasFrom || !auth) {
        return <p className="text-xs text-slate-400">No sender header was found, so the sender could not be checked. Paste the full message source or upload the .eml file.</p>;
    }
    const own = auth.dkim_check;
    const ownView = {
        pass: { tone: own.aligned ? 'good' : 'unknown', result: 'Valid', detail: own.aligned ? `Signed by ${own.domain}` : `Signed by ${own.domain}, not the sender's domain` },
        fail: { tone: exact ? 'bad' : 'unknown', result: exact ? 'Not valid' : 'Not confirmed', detail: exact ? own.reason : 'Pasted text often changes slightly. Upload the .eml file for a reliable check.' },
        none: { tone: 'unknown', result: 'Not signed', detail: own.reason },
        unknown: { tone: 'unknown', result: 'Could not check', detail: own.reason },
    }[own.status];
    const policy = auth.policy;
    return (
        <div className="space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
                <AuthTile {...reported(auth.spf, 'SPF (reported)')} />
                <AuthTile {...reported(auth.dkim, 'DKIM (reported)')} />
                <AuthTile {...reported(auth.dmarc, 'DMARC (reported)')} />
                <AuthTile name="DKIM (checked by us)" {...ownView} />
            </div>
            <p className="text-[11px] text-slate-500">
                {auth.source
                    ? `Reported results come from the ${auth.source} header${auth.server ? ` written by ${auth.server}` : ''}. Trust them only if that is your own mail provider, because a sender can fake headers.`
                    : 'The headers contain no results from a receiving mail server.'}
            </p>
            {policy && (
                <p className="text-[11px] text-slate-400">
                    {policy.status !== 'ok'
                        ? 'The sender domain’s DNS did not answer, so its current policy is unknown.'
                        : `The sender’s domain currently publishes ${policy.spf ? 'an SPF record' : 'no SPF record'} and ${policy.dmarc ? `a DMARC policy (${policy.dmarc_policy || 'unreadable'})` : 'no DMARC policy'}.`}
                </p>
            )}
        </div>
    );
}

const RESOLVE = {
    ok: 'Final page reached', blocked: 'Stopped: address not allowed', bad_certificate: 'Stopped: invalid certificate', error: 'Stopped',
};

// Suspicious addresses are shown as text on purpose: never as clickable links.
function Links({ details }) {
    return (
        <div className="space-y-2">
            {details.links.map((l, i) => (
                <div key={i} className="p-3 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs">
                    <div className="font-mono text-slate-200 break-all">{l.url}</div>
                    <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-500">
                        {l.text && <span className="break-all">Shown as: <span className="text-slate-300">{l.text}</span></span>}
                        {l.kind === 'form' && <span>Form destination</span>}
                        {l.wrapper && <span>Unwrapped from {l.wrapper}</span>}
                    </div>
                    {l.redirects && (
                        <div className="mt-2 pl-3 border-l border-[#1E293B] space-y-1">
                            {l.redirects.hops.map((h, j) => (
                                <div key={j} className="font-mono text-[11px] text-slate-400 break-all"><span className="text-cyan-300">{h.status}</span> {h.url}</div>
                            ))}
                            <div className="text-[11px] text-slate-300 break-all">{RESOLVE[l.redirects.status]}{l.redirects.error ? ` (${l.redirects.error})` : ''}: <span className="font-mono">{l.redirects.final_url}</span></div>
                            {l.redirects.certificate && (
                                <div className="text-[11px] text-slate-500">Certificate from {l.redirects.certificate.issuer}, issued {new Date(l.redirects.certificate.valid_from).toLocaleDateString()}</div>
                            )}
                        </div>
                    )}
                </div>
            ))}
            {details.links_total > details.links.length && (
                <p className="text-[11px] text-slate-500">Only the first {details.links.length} of {details.links_total} links were checked.</p>
            )}
        </div>
    );
}

function Attachments({ details }) {
    return (
        <div className="space-y-2">
            {details.attachments.map((a, i) => (
                <div key={i} className="p-3 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs">
                    <div className="text-slate-200 break-all">{a.name}</div>
                    <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-slate-500">
                        <span>{size(a.size)}</span>
                        <span>Real type: <span className="text-slate-300">{a.detected_type}</span></span>
                        <span>Claims: {a.declared_type}</span>
                        {a.archive && <span>{plural(a.archive.count, 'file')} inside{a.archive.encrypted ? ', password-protected' : ''}</span>}
                        {a.macros && <span className="text-amber-300">Contains macros</span>}
                    </div>
                    <div className="mt-1 font-mono text-[10px] text-slate-500 break-all">SHA-256 {a.sha256}</div>
                </div>
            ))}
            {details.attachments_total > details.attachments.length && (
                <p className="text-[11px] text-slate-500">Only the first {details.attachments.length} of {details.attachments_total} attachments were checked.</p>
            )}
        </div>
    );
}

function Result({ result }) {
    const findings = parseFindings(result.findings_json);
    const d = result.details;
    const isEmail = result.analysis_type === 'email';
    return (
        <div className="space-y-4">
            <div className={`${card} p-4`}>
                <div className="flex items-center gap-3 flex-wrap">
                    <Level level={result.risk_level} />
                    <span className="text-sm text-white font-semibold">{result.risk_score}/100</span>
                    <span className="text-[11px] text-slate-500 ml-auto">{fmtTime(result.created_at)}</span>
                </div>
                <div className="mt-2 text-xs text-slate-300 break-all">{result.input_preview}</div>
                {result.ai_explanation && (
                    <div className="mt-3 p-3 rounded-lg bg-[#111827] border border-[#1E293B] text-xs text-slate-200">
                        <div className="text-[10px] font-mono uppercase text-slate-500 mb-1">AI summary of the findings below</div>
                        {result.ai_explanation}
                    </div>
                )}
                {findings.length === 0 && (
                    <p className="mt-3 text-xs text-slate-300">None of our checks found a warning sign. That does not prove it is safe: if you did not expect it, confirm with the sender another way.</p>
                )}
            </div>

            {findings.length > 0 && (
                <Section icon={AlertTriangle} title="Warning signs" aside={`${findings.length} found`}>
                    <div className="space-y-2">
                        {findings.map((f) => (
                            <div key={f.title} className="p-3 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs">
                                <div className="flex items-center gap-2 flex-wrap">
                                    <Level level={f.severity} short />
                                    <span className="font-semibold text-white">{f.title}</span>
                                    {f.category && <span className="ml-auto text-[10px] text-slate-500">{CATEGORY[f.category] || f.category}</span>}
                                </div>
                                <p className="mt-1.5 text-slate-300 break-words">{f.description}</p>
                            </div>
                        ))}
                    </div>
                </Section>
            )}

            {!d && <p className="text-xs text-slate-500">This analysis was made before detailed results were stored. Run it again to see authentication, links and attachments.</p>}
            {d && isEmail && (
                <>
                    <Section icon={Mail} title="Sender">
                        <Row label="From">{[d.headers.from_name, d.headers.from_address && `<${d.headers.from_address}>`].filter(Boolean).join(' ')}</Row>
                        <Row label="Reply-To">{d.headers.reply_to}</Row>
                        <Row label="Return-Path">{d.headers.return_path}</Row>
                        <Row label="Subject">{d.headers.subject}</Row>
                        <Row label="Date">{d.headers.date}</Row>
                        {d.hops.length > 0 && (
                            <details className="mt-2 text-xs">
                                <summary className="cursor-pointer text-slate-400 hover:text-white">Delivery path ({plural(d.hops.length, 'server')}, newest first)</summary>
                                <div className="mt-2 space-y-1">
                                    {d.hops.map((h, i) => (
                                        <div key={i} className="font-mono text-[11px] text-slate-400 break-all">{h.from || 'unknown'}{h.ip ? ` [${h.ip}]` : ''} → {h.by || 'unknown'}</div>
                                    ))}
                                </div>
                            </details>
                        )}
                    </Section>
                    <Section icon={CheckCircle2} title="Is the sender real?">
                        <Authentication auth={d.authentication} hasFrom={Boolean(d.headers.from_address)} exact={d.exact_copy} />
                    </Section>
                </>
            )}
            {d && d.links.length > 0 && (
                <Section icon={Link2} title="Links" aside={d.links_followed ? 'Redirects followed for up to 5 links' : 'Not opened'}>
                    <Links details={d} />
                </Section>
            )}
            {d && d.attachments?.length > 0 && (
                <Section icon={Paperclip} title="Attachments" aside="Never opened or stored">
                    <Attachments details={d} />
                </Section>
            )}
            {d && d.protected_domains === 0 && (
                <p className="text-[11px] text-slate-500">Verify your domain under Assets to also detect addresses that imitate it.</p>
            )}
        </div>
    );
}

export default function PhishingPage({ can, showToast }) {
    const [mode, setMode] = useState('email');
    const [url, setUrl] = useState('');
    const [raw, setRaw] = useState('');
    const [file, setFile] = useState(null);
    const [follow, setFollow] = useState(false);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [result, setResult] = useState(null);
    const [history, setHistory] = useState(null);
    const fileRef = useRef(null);
    const resultRef = useRef(null);

    const load = useCallback(async () => {
        try {
            setHistory(await getPhishingHistory(50));
        } catch (err) {
            setHistory((h) => h || []);
            setError(err.message);
        }
    }, []);
    useEffect(() => { load(); }, [load]);

    const show = (r) => {
        setResult(r);
        requestAnimationFrame(() => resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }));
    };
    const pick = (e) => {
        const chosen = e.target.files?.[0];
        e.target.value = '';
        if (!chosen) return;
        setError(chosen.size > MAX_FILE ? 'The email file is larger than 10 MB.' : '');
        setFile(chosen.size > MAX_FILE ? null : chosen);
    };
    const ready = mode === 'url' ? url.trim().length >= 4 : Boolean(file || raw.trim());
    const submit = async (e) => {
        e.preventDefault();
        if (!ready || busy) return;
        setBusy(true);
        setError('');
        try {
            const r = mode === 'url' ? await analyzePhishingUrl(url.trim(), follow)
                : file ? await analyzePhishingFile(file, follow) : await analyzePhishingEmail(raw, follow);
            show(r);
            showToast(`Analysis finished: ${LEVEL[r.risk_level][0].toLowerCase()}`);
            load();
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };
    const open = async (id) => {
        setError('');
        try {
            show(await getPhishingAnalysis(id));
        } catch (err) {
            setError(err.message);
        }
    };

    return (
        <div className="space-y-6">
            <PageHead page="phishing">
                <h1 className="text-xl font-semibold text-white">Phishing Detection</h1>
                <p className="text-xs text-slate-400">Check a suspicious email or link: who really sent it, where its links go, and what is attached.</p>
            </PageHead>
            <Notice message={error} onClose={() => setError('')} />

            {can('phishing:analyze') ? (
                <form onSubmit={submit} className={`${card} p-4 space-y-3`}>
                    <div className="flex gap-2">
                        {MODES.map(([id, label, Icon]) => (
                            <button type="button" key={id} onClick={() => setMode(id)} className={chip(mode === id)}><Icon className="w-3.5 h-3.5" />{label}</button>
                        ))}
                    </div>
                    {mode === 'url' ? (
                        <input value={url} onChange={(e) => setUrl(e.target.value)} maxLength={2048} aria-label="Suspicious link" placeholder="https://… (hxxp:// and [.] also work)" className={`${input} w-full font-mono`} />
                    ) : (
                        <>
                            <div className="flex items-center gap-2 flex-wrap">
                                <button type="button" onClick={() => fileRef.current?.click()} className={ghost}><Upload className="w-3.5 h-3.5" />Choose .eml file</button>
                                <input ref={fileRef} type="file" accept=".eml,message/rfc822" onChange={pick} className="hidden" aria-label="Email file" />
                                {file ? (
                                    <span className="text-xs text-slate-300 flex items-center gap-2 min-w-0">
                                        <FileText className="w-3.5 h-3.5 shrink-0" /><span className="break-all">{file.name} ({size(file.size)})</span>
                                        <button type="button" onClick={() => setFile(null)} className="text-slate-500 hover:text-white cursor-pointer">Remove</button>
                                    </span>
                                ) : <span className="text-[11px] text-slate-500">Best option: the original file gives the most reliable result.</span>}
                            </div>
                            {!file && (
                                <textarea rows={6} value={raw} onChange={(e) => setRaw(e.target.value)} aria-label="Raw email source" placeholder="Or paste the full message source. In Gmail: open the email → ⋮ → Show original → Copy to clipboard." className={`${input} w-full font-mono`} />
                            )}
                        </>
                    )}
                    <label className="flex items-start gap-2 text-xs text-slate-300 cursor-pointer">
                        <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} className="mt-0.5" />
                        <span>Follow redirects to see where links really end
                            <span className="block text-[11px] text-slate-500">Our server requests up to 5 links without loading the pages. The link's owner can see that someone followed it, and one-time links may be used up.</span>
                        </span>
                    </label>
                    <button type="submit" disabled={!ready || busy} className={btn}>
                        {busy && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}{busy ? 'Analyzing…' : 'Analyze'}
                    </button>
                </form>
            ) : <p className="text-xs text-slate-500">Your role can view past analyses but not run new ones.</p>}

            <div ref={resultRef} className="scroll-mt-20">{result && <Result key={result.id} result={result} />}</div>

            <div className={`${card} overflow-hidden`}>
                <div className="px-4 py-3 border-b border-[#1E293B] text-sm font-semibold text-white">Recent analyses</div>
                {history === null ? <p className="p-4 text-xs text-slate-500">Loading…</p>
                    : history.length === 0 ? <p className="p-4 text-xs text-slate-500">No analyses yet.</p> : (
                        <div className="divide-y divide-[#1E293B]">
                            {history.map((h) => (
                                <button key={h.id} onClick={() => open(h.id)} className={`w-full px-4 py-3 text-left hover:bg-slate-800/30 flex items-center gap-3 cursor-pointer text-xs ${result?.id === h.id ? 'bg-slate-800/40' : ''}`}>
                                    {h.analysis_type === 'email' ? <Mail className="w-3.5 h-3.5 text-slate-500 shrink-0" /> : <Link2 className="w-3.5 h-3.5 text-slate-500 shrink-0" />}
                                    <span className="min-w-0 flex-1">
                                        <span className="block text-slate-200 truncate">{h.input_preview}</span>
                                        <span className="block text-[11px] text-slate-500">{fmtTime(h.created_at)}</span>
                                    </span>
                                    <span className="text-slate-400">{h.risk_score}</span><Level level={h.risk_level} short />
                                </button>
                            ))}
                        </div>
                    )}
            </div>
        </div>
    );
}
