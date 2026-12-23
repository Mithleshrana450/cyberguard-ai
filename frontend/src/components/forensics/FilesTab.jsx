import React, { useCallback, useEffect, useRef, useState } from 'react';
import { RefreshCw, ShieldCheck, Upload } from 'lucide-react';
import { analyzeForensicsFile, listForensicsAnalyses, verifyForensicsFile } from '../../api';
import { Notice, btn, card, fmtTime, ghost } from '../network/ui';
import { CheckResult, Hash, MAX_FILE, parseMeta, size } from './shared';

export default function FilesTab({ canWrite, showToast }) {
    const [records, setRecords] = useState(null);
    const [selected, setSelected] = useState(null);
    const [result, setResult] = useState(null);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const uploadRef = useRef(null);
    const verifyRef = useRef(null);

    const load = useCallback(async () => {
        try {
            const rows = await listForensicsAnalyses(100);
            setRecords(rows);
            setSelected((prev) => prev || rows[0] || null);
        } catch (err) {
            setError(err.message);
        }
    }, []);
    useEffect(() => { load(); }, [load]);

    const withFile = (action) => async (e) => {
        const file = e.target.files?.[0];
        e.target.value = '';
        if (!file) return;
        if (file.size > MAX_FILE) {
            setError('The file is larger than 25 MB.');
            return;
        }
        setBusy(true);
        setError('');
        setResult(null);
        try {
            await action(file);
        } catch (err) {
            setError(err.message);
        } finally {
            setBusy(false);
        }
    };
    const onUpload = withFile(async (file) => {
        const record = await analyzeForensicsFile(file);
        setRecords((prev) => [record, ...(prev || [])]);
        setSelected(record);
        showToast(`Analyzed ${record.filename}`);
    });
    const onVerify = withFile(async (file) => setResult(await verifyForensicsFile(selected.id, file)));

    return (
        <div className="space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <p className="text-xs text-slate-400">Fingerprints and hidden details of single files, up to 25 MB. The files themselves are not stored. Everyone with forensics access sees files that are not in a case.</p>
                {canWrite && (
                    <div className="shrink-0">
                        <input ref={uploadRef} type="file" aria-label="File to analyze" className="hidden" onChange={onUpload} />
                        <button onClick={() => uploadRef.current?.click()} disabled={busy} className={btn}>
                            {busy ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Upload className="w-4 h-4" />}Analyze file
                        </button>
                    </div>
                )}
            </div>
            <Notice message={error} onClose={() => setError('')} />
            {records && records.length === 0 && <div className={`${card} p-8 text-center text-xs text-slate-500`}>No files analyzed yet.</div>}
            {!records && !error && <div className={`${card} p-8 text-center text-xs text-slate-500`}>Loading files...</div>}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
                <div className="space-y-2">
                    {(records || []).map((r) => (
                        <button key={r.id} onClick={() => { setSelected(r); setResult(null); }} className={`${card} w-full text-left p-3 cursor-pointer ${selected?.id === r.id ? 'border-cyan-500/60' : 'hover:border-slate-600'}`}>
                            <div className="flex justify-between gap-2 text-xs"><span className="text-white font-medium truncate">{r.filename}</span><span className="text-slate-500 whitespace-nowrap">{size(r.file_size_bytes)}</span></div>
                            <div className="mt-1 text-[11px] text-slate-500">{fmtTime(r.created_at)}{r.threat_verdict ? ` · Threat intel: ${r.threat_verdict}` : ''}</div>
                        </button>
                    ))}
                </div>
                {selected && (
                    <div className={`${card} p-4 space-y-3 min-w-0`}>
                        <h3 className="text-sm font-semibold text-white break-all">{selected.filename}</h3>
                        <div className="text-[11px] text-slate-400">{selected.mime_type} · {size(selected.file_size_bytes)}</div>
                        <Hash name="SHA-256" value={selected.sha256_hash} /><Hash name="SHA-1" value={selected.sha1_hash} /><Hash name="MD5" value={selected.md5_hash} />
                        {selected.has_gps_data && <p className="text-xs text-amber-300">This image contains the location where it was taken.</p>}
                        {canWrite && (
                            <>
                                <input ref={verifyRef} type="file" aria-label="Copy to check" className="hidden" onChange={onVerify} />
                                <button onClick={() => verifyRef.current?.click()} disabled={busy} className={ghost}><ShieldCheck className="w-3.5 h-3.5" />Check a copy</button>
                            </>
                        )}
                        {result && <CheckResult ok={result.is_match} expected={result.original_sha256} actual={result.uploaded_sha256} />}
                        {Object.keys(parseMeta(selected.metadata_json)).length > 0 && (
                            <pre className="bg-[#060A12] border border-[#1E293B] rounded-lg p-3 font-mono text-[11px] text-slate-300 overflow-x-auto">{JSON.stringify(parseMeta(selected.metadata_json), null, 2)}</pre>
                        )}
                    </div>
                )}
            </div>
        </div>
    );
}
