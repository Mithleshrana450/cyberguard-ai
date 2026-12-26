import React, { useEffect, useRef, useState } from 'react';
import { Download, RefreshCw } from 'lucide-react';
import { downloadSecurityReport, getReportKinds, previewReport } from '../../api';
import { Notice, btn, card, chip, ghost, input } from '../network/ui';
import PageHead from '../PageHead';

const day = (date) => date.toISOString().slice(0, 10); // reports count in UTC
const lastMonth = () => {
    const now = new Date();
    return [day(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1))),
        day(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 0)))];
};
const PERIODS = [['7d', '7 days'], ['30d', '30 days'], ['90d', '90 days'], ['month', 'Last month'], ['custom', 'Choose days']];
const FORMATS = [['pdf', 'PDF', 'to read and share'], ['csv', 'CSV', 'for a spreadsheet'], ['json', 'JSON', 'for other programs']];

function shown(value) {
    if (value === true) return 'yes';
    if (value === false) return 'no';
    if (value == null || value === '') return '—';
    return typeof value === 'string' && /^\d{4}-\d\d-\d\dT/.test(value) ? new Date(value).toLocaleDateString() : String(value);
}
const utcDay = (iso, less = 0) => new Date(new Date(iso).getTime() - less).toLocaleDateString(undefined, { timeZone: 'UTC', dateStyle: 'medium' });
const amount = (value, unit) => (value == null ? 'No data' : `${value} ${unit}`.trim());

function Section({ section, canOpen, onOpen, more }) {
    const open = canOpen(section.page);
    return (
        <section className={`${card} p-4 space-y-3`}>
            <div>
                <h2 className="text-sm font-semibold text-white">{section.title} ({section.total})</h2>
                {section.note && <p className="text-xs text-slate-400 mt-0.5">{section.note}</p>}
            </div>
            {section.rows.length === 0 ? <p className="text-xs text-slate-400">None.</p> : (
                <div className="overflow-x-auto">
                    <table className="w-full text-xs text-left">
                        <thead><tr className="text-slate-400 border-b border-[#1E293B]">{section.columns.map((c) => <th key={c.key} className="py-2 pr-4 font-medium whitespace-nowrap">{c.label}</th>)}</tr></thead>
                        <tbody>
                            {section.rows.map((row) => (
                                <tr key={row.id} className="border-b border-[#1E293B]/60 align-top text-slate-300">
                                    {section.columns.map((c) => (
                                        <td key={c.key} className="py-2 pr-4 max-w-[320px] break-words">
                                            {open && ['title', 'site', 'device'].includes(c.key)
                                                ? <button onClick={() => onOpen(section.page, row.id)} className="text-left text-cyan-400 cursor-pointer break-words">{shown(row[c.key])}</button>
                                                : <span className="line-clamp-3">{shown(row[c.key])}</span>}
                                        </td>
                                    ))}
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
            {section.shown < section.total && <p className="text-[11px] text-slate-400">First {section.shown} of {section.total}. {more}</p>}
        </section>
    );
}

export default function ReportsPage({ canExport, canOpen, onOpen, showToast }) {
    const [kinds, setKinds] = useState([]);
    const [kind, setKind] = useState('executive');
    const [period, setPeriod] = useState('30d');
    const [days, setDays] = useState(lastMonth);
    const [severity, setSeverity] = useState('');
    const [show, setShow] = useState('open');
    const [report, setReport] = useState(null);
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(true);
    const [busy, setBusy] = useState('');
    const latest = useRef(0);

    const filters = kinds.find((k) => k.kind === kind)?.filters;
    const [first, last] = period === 'month' ? lastMonth() : days;
    const custom = period === 'month' || period === 'custom';
    const options = {
        period: custom ? 'custom' : period, ...(custom ? { first_day: first, last_day: last } : {}),
        ...(filters ? { severity, show } : {}),
    };
    const key = JSON.stringify([kind, options]);

    useEffect(() => { getReportKinds().then(setKinds).catch((err) => setError(err.message)); }, []);
    useEffect(() => {
        const run = ++latest.current;
        const [wanted, chosen] = JSON.parse(key);
        setLoading(true);
        // A short wait, so that typing a date does not send a request per key.
        const timer = setTimeout(() => {
            previewReport(wanted, chosen)
                .then((data) => { if (run === latest.current) { setReport(data); setError(''); } })
                .catch((err) => { if (run === latest.current) { setReport(null); setError(err.message); } })
                .finally(() => { if (run === latest.current) setLoading(false); });
        }, 250);
        return () => clearTimeout(timer);
    }, [key]);

    const download = async (format) => {
        setBusy(format);
        try {
            await downloadSecurityReport(kind, format, options, report.filename);
            showToast(`Downloaded ${report.title} (${format.toUpperCase()})`);
        } catch (err) {
            showToast(err.message, 'error');
        } finally {
            setBusy('');
        }
    };
    const ready = report && !loading && report.kind === kind;
    const cut = ready && report.sections[0]?.total > 300 && kind !== 'executive';

    return (
        <div className="space-y-5">
            <PageHead page="reports">
                <h1 className="text-xl font-semibold text-white">Security Reports</h1>
                <p className="text-xs text-slate-400">Choose a report and a period, check it here, then download it.</p>
            </PageHead>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
                {kinds.map((k) => (
                    <button key={k.kind} onClick={() => setKind(k.kind)} aria-pressed={kind === k.kind} className={`text-left rounded-xl border p-3.5 cursor-pointer ${kind === k.kind ? 'bg-cyan-500/15 border-cyan-500/40' : 'bg-[#0B1120] border-[#1E293B] hover:border-cyan-500/40'}`}>
                        <span className="block text-sm font-semibold text-white">{k.title}</span>
                        <span className="block text-xs text-slate-400 mt-0.5">{k.about}</span>
                    </button>
                ))}
            </div>
            <div className={`${card} p-4 flex flex-wrap items-center gap-2`}>
                {PERIODS.map(([id, label]) => <button key={id} onClick={() => setPeriod(id)} aria-pressed={period === id} className={chip(period === id)}>{label}</button>)}
                {period === 'custom' && (
                    <span className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                        <input type="date" aria-label="First day" value={days[0]} max={day(new Date())} onChange={(e) => setDays([e.target.value, days[1]])} className={input} />
                        to
                        <input type="date" aria-label="Last day" value={days[1]} max={day(new Date())} onChange={(e) => setDays([days[0], e.target.value])} className={input} />
                    </span>
                )}
                {filters && (
                    <>
                        <select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)} className={input}>
                            <option value="">Any severity</option>
                            <option value="critical">Critical only</option>
                            <option value="high">High and above</option>
                            <option value="medium">Medium and above</option>
                            <option value="low">Low and above</option>
                        </select>
                        <select aria-label="List" value={show} onChange={(e) => setShow(e.target.value)} className={input}>
                            <option value="open">List what is open now</option>
                            <option value="period">List what is new in the period</option>
                        </select>
                    </>
                )}
            </div>
            <Notice message={error} />
            {loading && !ready && <p className="text-xs text-slate-400 flex items-center gap-2"><RefreshCw className="w-3.5 h-3.5 animate-spin" />Creating the report...</p>}
            {ready && (
                <>
                    <div className={`${card} p-4 space-y-3`}>
                        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                            <div className="min-w-0">
                                <h2 className="text-base font-semibold text-white">{report.title}</h2>
                                <p className="text-xs text-slate-400 break-words">{report.organization}, {utcDay(report.start)} to {utcDay(report.end, 1000)} (UTC)</p>
                            </div>
                            {canExport ? (
                                <div className="flex flex-wrap gap-2">
                                    {FORMATS.map(([id, label, hint]) => (
                                        <button key={id} title={hint} onClick={() => download(id)} disabled={Boolean(busy)} className={id === 'pdf' ? btn : ghost}><Download className="w-3.5 h-3.5" />{busy === id ? 'Creating...' : label}</button>
                                    ))}
                                </div>
                            ) : <p className="text-xs text-slate-400">Your role can read reports but not download them.</p>}
                        </div>
                        {canExport && cut && <p className="text-xs text-slate-400">The PDF lists the first 300 of each list. CSV and JSON list up to 10,000.</p>}
                        {report.summary.map((line) => <p key={line} className="text-sm text-slate-200">{line}</p>)}
                        {report.not_included.length > 0 && <p className="text-xs text-amber-300">Not included, because your role cannot read it: {report.not_included.join(', ')}.</p>}
                        <div className="overflow-x-auto">
                            <table className="w-full text-xs text-left">
                                <thead><tr className="text-slate-400 border-b border-[#1E293B]"><th className="py-2 pr-4 font-medium">Figure</th><th className="py-2 pr-4 font-medium">Value</th><th className="py-2 font-medium">Period before</th></tr></thead>
                                <tbody>
                                    {report.figures.map((f) => (
                                        <tr key={f.label} className="border-b border-[#1E293B]/60 text-slate-300">
                                            <td className="py-2 pr-4">{f.label}</td>
                                            <td className="py-2 pr-4 text-white font-semibold">{amount(f.value, f.unit)}</td>
                                            <td className="py-2">{f.before == null ? '—' : amount(f.before, f.unit)}</td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    </div>
                    {report.sections.map((s) => <Section key={s.title} section={s} canOpen={canOpen} onOpen={onOpen} more={report.kind === 'executive' ? 'The separate report has the full list.' : 'A download contains more.'} />)}
                    <div className="text-[11px] text-slate-400 space-y-1">{report.how.map((line) => <p key={line}>{line}</p>)}</div>
                </>
            )}
        </div>
    );
}
