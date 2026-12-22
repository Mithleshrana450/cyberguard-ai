import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import {
    Shield, LayoutDashboard, Radar, Activity, Globe, Fingerprint, MailWarning,
    Network, Bot, AlertTriangle, FileText, BarChart3, Users, Settings,
    Search, Bell, ChevronLeft, ChevronRight, Menu, X, Lock, Eye, EyeOff,
    CheckCircle2, AlertCircle, Download, Copy, Check, Send, Trash2,
    Play, Pause, RefreshCw, ArrowUpRight, LogOut, Sparkles,
    ChevronDown, ChevronUp, ShieldAlert, Upload, Plus, ShieldCheck, Building2, Server, Bug, CalendarClock
} from 'lucide-react';
import {
    loginUser,
    registerUser,
    verifyEmail,
    resendVerification,
    forgotPassword,
    resetPassword,
    fetchCurrentUser,
    logoutUser,
    restoreSession,
    clearAuthTokens,
    getDashboardSummary,
    createScanJob,
    waitForJob,
    getScanDiff,
    listScanSchedules,
    createScanSchedule,
    updateScanSchedule,
    deleteScanSchedule,
    listScans,
    getScan,
    listSiemEvents,
    listSiemAlerts,
    lookupIoc,
    getThreatHistory,
    analyzeForensicsFile,
    listForensicsAnalyses,
    verifyForensicsFile,
    analyzePhishingUrl,
    analyzePhishingEmail,
    getPhishingHistory,
    runNetworkScan,
    listNetworkScans,
    getNetworkScan,
    sendAssistantChat,
    getAssistantHistory,
    clearAssistantHistory,
    listIncidents,
    getIncident,
    createIncident,
    updateIncident,
    addIncidentNote,
    getReportSummary,
    downloadReportPdf,
    downloadReportCsv,
    getAnalyticsSummary,
    listAdminUsers,
    updateAdminUser,
    listAdminAuditLogs,
    listAdminSettings,
    updateAdminSetting,
    listMyOrganizations,
    getCurrentOrganization,
    createOrganization,
    acceptInvitation,
    getActiveOrgId,
    setActiveOrgId,
    listAssets,
    listDepartments,
} from './api';
import { ThemeDropdown, AppearanceSettings } from './components/ThemeSwitcher';
import OrgSwitcher from './components/org/OrgSwitcher';
import TeamPage from './components/org/TeamPage';
import AssetsPage from './components/assets/AssetsPage';
import VulnerabilitiesPage from './components/vulns/VulnerabilitiesPage';
import OnboardingWizard from './components/onboarding/OnboardingWizard';
import AdminPlansPanel from './components/org/AdminPlansPanel';

// Invitation links look like https://app/?invite=<token>. The token is moved
// to sessionStorage and removed from the address bar immediately so it does
// not linger in history or leak through the Referer header.
const INVITE_KEY = 'cyberguard_pending_invite';
if (typeof window !== 'undefined') {
    const params = new URLSearchParams(window.location.search);
    const inviteToken = params.get('invite');
    if (inviteToken) {
        sessionStorage.setItem(INVITE_KEY, inviteToken);
        params.delete('invite');
        const qs = params.toString();
        window.history.replaceState(null, '', window.location.pathname + (qs ? `?${qs}` : '') + window.location.hash);
    }
}

// ============================================================================
// HELPERS & CONSTANTS
// ============================================================================

const INCIDENT_TRANSITIONS = {
    open: ['investigating', 'resolved'],
    investigating: ['open', 'resolved'],
    resolved: ['closed', 'open', 'investigating'],
    closed: ['open'],
};

const REPORT_CSV_TYPES = [
    { id: 'scans', label: 'Website Scans CSV' },
    { id: 'alerts', label: 'SIEM Alerts CSV' },
    { id: 'threat-intel', label: 'Threat Intel CSV' },
    { id: 'phishing', label: 'Phishing Analyses CSV' },
    { id: 'network', label: 'Network Scans CSV' },
    { id: 'incidents', label: 'Incidents CSV' },
];

// Default scan URL for a verified asset.
function assetUrl(asset) {
    if (!asset) return '';
    return asset.identifier.startsWith('http') ? asset.identifier : `https://${asset.hostname || asset.identifier}`;
}

function formatDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, {
        year: 'numeric',
        month: 'short',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
    });
}

function formatBytes(bytes) {
    if (bytes == null) return '—';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function safeJsonParse(str, fallback) {
    if (!str) return fallback;
    try {
        return JSON.parse(str);
    } catch {
        return fallback;
    }
}

function detectLookupType(value) {
    const v = value.trim();
    if (/^https?:\/\//i.test(v)) return 'url';
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v) || v.includes(':')) return 'ip';
    if (/^[a-f0-9]{32}$/i.test(v) || /^[a-f0-9]{40}$/i.test(v) || /^[a-f0-9]{64}$/i.test(v)) return 'hash';
    return 'domain';
}

function parseMessageBlocks(content = '') {
    const parts = [];
    const regex = /```(?:[a-zA-Z0-9_-]*)\n?([\s\S]*?)```/g;
    let lastIndex = 0;
    let match;
    while ((match = regex.exec(content)) !== null) {
        if (match.index > lastIndex) {
            parts.push({ type: 'text', value: content.slice(lastIndex, match.index).trim() });
        }
        parts.push({ type: 'code', value: match[1].trim() });
        lastIndex = regex.lastIndex;
    }
    if (lastIndex < content.length) {
        const rest = content.slice(lastIndex).trim();
        if (rest) parts.push({ type: 'text', value: rest });
    }
    return parts.length > 0 ? parts : [{ type: 'text', value: content }];
}

// ============================================================================
// UTILITY COMPONENTS
// ============================================================================

function SeverityBadge({ level }) {
    const key = String(level || 'info').toLowerCase();
    const styles = {
        critical: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
        malicious: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
        failed: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
        disabled: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
        open: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
        high: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
        suspicious: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
        warning: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
        medium: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
        investigating: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
        running: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
        low: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
        analyst: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
        admin: 'bg-purple-500/15 text-purple-300 border-purple-500/30',
        viewer: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
        info: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
        unknown: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
        closed: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
        completed: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
        resolved: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
        clean: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
        success: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
        active: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
        online: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    };
    return (
        <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium border font-mono tracking-tight capitalize ${styles[key] || styles.info}`}>
            {String(level || 'info')}
        </span>
    );
}

function PanelNotice({ type = 'error', message }) {
    if (!message) return null;
    const isWarn = type === 'warning';
    return (
        <div className={`p-3.5 rounded-xl border text-xs flex items-center gap-2.5 ${isWarn ? 'bg-amber-500/10 border-amber-500/30 text-amber-300' : 'bg-rose-500/10 border-rose-500/30 text-rose-300'}`}>
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{message}</span>
        </div>
    );
}

function EmptyPanel({ text }) {
    return (
        <div className="p-8 text-center text-xs text-slate-400 font-mono">
            {text}
        </div>
    );
}

function RadialGauge({ score = 0, label = 'Security Score', color = 'var(--accent)', size = 148 }) {
    const safeScore = Math.max(0, Math.min(100, Number(score) || 0));
    const stroke = 10;
    const r = (size - stroke) / 2;
    const circ = 2 * Math.PI * r;
    const offset = circ - (safeScore / 100) * circ;
    return (
        <div className="relative flex flex-col items-center justify-center" style={{ width: size, height: size }}>
            <svg width={size} height={size} className="-rotate-90">
                <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--border-subtle)" strokeWidth={stroke} />
                <circle
                    cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={stroke}
                    strokeDasharray={circ} strokeDashoffset={offset} strokeLinecap="round"
                    className="transition-all duration-700 ease-out"
                />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className="text-3xl font-bold text-white font-mono cg-metric">{safeScore}</span>
                <span className="text-[11px] text-slate-400 uppercase tracking-wider mt-0.5">{label}</span>
            </div>
        </div>
    );
}

function AreaLineChart({ labels = [], primary = [], secondary = [], height = 200 }) {
    if (!labels.length || !primary.length) {
        return <EmptyPanel text="No time-series data recorded yet." />;
    }
    const maxVal = Math.max(...primary, ...(secondary.length ? secondary : [0]), 5) * 1.15;
    const w = 600;
    const h = height;
    const padX = 28;
    const padY = 20;
    const stepX = (w - padX * 2) / Math.max(labels.length - 1, 1);

    const toPoints = (arr) =>
        arr.map((v, i) => ({
            x: labels.length === 1 ? w / 2 : padX + i * stepX,
            y: h - padY - (v / maxVal) * (h - padY * 2),
        }));

    const tPts = toPoints(primary);
    const bPts = secondary.length === primary.length ? toPoints(secondary) : [];

    const linePath = (pts) => pts.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x} ${p.y}`).join(' ');
    const areaPath = (pts) =>
        pts.length > 1
            ? `${linePath(pts)} L ${pts[pts.length - 1].x} ${h - padY} L ${pts[0].x} ${h - padY} Z`
            : '';

    const labelStep = Math.max(1, Math.ceil(labels.length / 7));

    return (
        <div className="w-full overflow-hidden">
            <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-auto">
                <defs>
                    <linearGradient id="cgThreatGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" style={{ stopColor: 'var(--accent)', stopOpacity: 0.32 }} />
                        <stop offset="100%" style={{ stopColor: 'var(--accent)', stopOpacity: 0 }} />
                    </linearGradient>
                    <linearGradient id="cgBlockGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" style={{ stopColor: 'var(--status-safe)', stopOpacity: 0.22 }} />
                        <stop offset="100%" style={{ stopColor: 'var(--status-safe)', stopOpacity: 0 }} />
                    </linearGradient>
                </defs>
                {[0.25, 0.5, 0.75].map((pct) => (
                    <line key={pct} x1={padX} x2={w - padX} y1={padY + (h - padY * 2) * pct} y2={padY + (h - padY * 2) * pct} style={{ stroke: 'var(--chart-grid)' }} strokeDasharray="4 4" />
                ))}
                {tPts.length > 1 && <path d={areaPath(tPts)} fill="url(#cgThreatGrad)" />}
                {tPts.length > 1 && <path d={linePath(tPts)} fill="none" style={{ stroke: 'var(--accent)' }} strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />}
                {bPts.length > 1 && <path d={areaPath(bPts)} fill="url(#cgBlockGrad)" />}
                {bPts.length > 1 && <path d={linePath(bPts)} fill="none" style={{ stroke: 'var(--status-safe)' }} strokeWidth="2" strokeDasharray="5 3" strokeLinecap="round" strokeLinejoin="round" />}
                {tPts.map((p, i) => (
                    <g key={i}>
                        <circle cx={p.x} cy={p.y} r="3.5" style={{ fill: 'var(--bg-base)', stroke: 'var(--accent)' }} strokeWidth="2" />
                        {(i % labelStep === 0 || i === tPts.length - 1) && (
                            <text x={p.x} y={h - 4} textAnchor="middle" style={{ fill: 'var(--chart-label)' }} fontSize="10" fontFamily="monospace">
                                {labels[i]}
                            </text>
                        )}
                    </g>
                ))}
            </svg>
        </div>
    );
}

// ============================================================================
// AUTHENTICATION VIEW WITH ANIMATED NETWORK NODE CANVAS
// ============================================================================

const TURNSTILE_SITE_KEY = (import.meta.env.VITE_TURNSTILE_SITE_KEY || '').trim();

function TurnstileWidget({ siteKey, resetTrigger, onToken }) {
    const containerRef = useRef(null);
    const widgetIdRef = useRef(null);
    const onTokenRef = useRef(onToken);

    useEffect(() => {
        onTokenRef.current = onToken;
    }, [onToken]);

    useEffect(() => {
        if (!siteKey) return undefined;
        let cancelled = false;

        const renderWidget = () => {
            if (cancelled || !containerRef.current || !window.turnstile) return;
            if (widgetIdRef.current !== null) {
                try {
                    window.turnstile.remove(widgetIdRef.current);
                } catch {
                    // Ignore cleanup error if already unmounted
                }
                widgetIdRef.current = null;
            }
            widgetIdRef.current = window.turnstile.render(containerRef.current, {
                sitekey: siteKey,
                theme: 'dark',
                callback: (token) => onTokenRef.current(token || ''),
                'expired-callback': () => onTokenRef.current(''),
                'error-callback': () => onTokenRef.current(''),
            });
        };

        if (window.turnstile) {
            renderWidget();
        } else {
            const existingScript = document.querySelector('script[data-turnstile-script="true"]');
            if (existingScript) {
                existingScript.addEventListener('load', renderWidget);
            } else {
                const script = document.createElement('script');
                script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
                script.async = true;
                script.defer = true;
                script.dataset.turnstileScript = 'true';
                script.addEventListener('load', renderWidget);
                document.head.appendChild(script);
            }
        }

        return () => {
            cancelled = true;
            if (widgetIdRef.current !== null && window.turnstile) {
                try {
                    window.turnstile.remove(widgetIdRef.current);
                } catch {
                    // Ignore cleanup error
                }
                widgetIdRef.current = null;
            }
        };
    }, [siteKey]);

    useEffect(() => {
        if (!siteKey || resetTrigger === 0) return;
        if (widgetIdRef.current !== null && window.turnstile) {
            try {
                window.turnstile.reset(widgetIdRef.current);
            } catch {
                // Ignore reset error
            }
        }
    }, [siteKey, resetTrigger]);

    if (!siteKey) return null;
    return <div ref={containerRef} className="flex justify-center pt-1 min-h-[65px]" />;
}

function AuthView({ onLoginSuccess }) {
    const canvasRef = useRef(null);
    const [mode, setMode] = useState('login'); // login | register | verify | forgot | reset
    const [showPass, setShowPass] = useState(false);
    const [loading, setLoading] = useState(false);
    const [resending, setResending] = useState(false);
    const [resendCooldown, setResendCooldown] = useState(0);
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [confirmPassword, setConfirmPassword] = useState('');
    const [name, setName] = useState('');
    const [orgName, setOrgName] = useState('');
    const hasPendingInvite = typeof window !== 'undefined' && Boolean(sessionStorage.getItem(INVITE_KEY));
    const [verifyCode, setVerifyCode] = useState('');
    const [resetCode, setResetCode] = useState('');
    const [turnstileToken, setTurnstileToken] = useState('');
    const [turnstileReset, setTurnstileReset] = useState(0);
    const [showVerifyLink, setShowVerifyLink] = useState(false);
    const [msg, setMsg] = useState('');
    const [err, setErr] = useState('');

    useEffect(() => {
        if (resendCooldown <= 0) return undefined;
        const timer = setTimeout(() => setResendCooldown((c) => Math.max(0, c - 1)), 1000);
        return () => clearTimeout(timer);
    }, [resendCooldown]);

    const resetCaptcha = () => {
        setTurnstileToken('');
        setTurnstileReset((k) => k + 1);
    };

    const switchMode = (nextMode) => {
        setMode(nextMode);
        setErr('');
        setMsg('');
        setShowVerifyLink(false);
        resetCaptcha();
    };

    useEffect(() => {
        const canvas = canvasRef.current;
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        let animId;
        let width = (canvas.width = window.innerWidth);
        let height = (canvas.height = window.innerHeight);

        const nodes = Array.from({ length: 48 }, () => ({
            x: Math.random() * width,
            y: Math.random() * height,
            vx: (Math.random() - 0.5) * 0.45,
            vy: (Math.random() - 0.5) * 0.45,
            r: Math.random() * 1.8 + 1,
        }));

        const handleResize = () => {
            width = canvas.width = window.innerWidth;
            height = canvas.height = window.innerHeight;
        };
        window.addEventListener('resize', handleResize);

        const draw = () => {
            ctx.clearRect(0, 0, width, height);
            const accent = getComputedStyle(document.documentElement).getPropertyValue('--accent').trim() || '#64FFDA';
            for (let i = 0; i < nodes.length; i++) {
                const n = nodes[i];
                n.x += n.vx;
                n.y += n.vy;
                if (n.x < 0 || n.x > width) n.vx *= -1;
                if (n.y < 0 || n.y > height) n.vy *= -1;

                ctx.beginPath();
                ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
                ctx.globalAlpha = 0.55;
                ctx.fillStyle = accent;
                ctx.fill();

                for (let j = i + 1; j < nodes.length; j++) {
                    const m = nodes[j];
                    const dx = n.x - m.x;
                    const dy = n.y - m.y;
                    const dist = Math.sqrt(dx * dx + dy * dy);
                    if (dist < 140) {
                        ctx.beginPath();
                        ctx.moveTo(n.x, n.y);
                        ctx.lineTo(m.x, m.y);
                        ctx.globalAlpha = 0.16 * (1 - dist / 140);
                        ctx.strokeStyle = accent;
                        ctx.lineWidth = 1;
                        ctx.stroke();
                    }
                }
            }
            ctx.globalAlpha = 1;
            animId = requestAnimationFrame(draw);
        };
        draw();
        return () => {
            cancelAnimationFrame(animId);
            window.removeEventListener('resize', handleResize);
        };
    }, []);

    const handleSubmit = async (e) => {
        e.preventDefault();
        setErr('');
        setMsg('');
        setShowVerifyLink(false);

        const trimmedEmail = email.trim();
        if (!trimmedEmail || !trimmedEmail.includes('@')) {
            setErr('Please enter a valid enterprise email address.');
            return;
        }

        if (mode === 'forgot') {
            setLoading(true);
            try {
                const res = await forgotPassword(trimmedEmail);
                setResetCode('');
                setPassword('');
                setConfirmPassword('');
                setMode('reset');
                setMsg(res?.message || 'If an account exists for that email, a reset code has been sent.');
            } catch (error) {
                setErr(error?.message || 'Unable to request a password reset code. Please try again.');
            } finally {
                setLoading(false);
            }
            return;
        }

        if (mode === 'reset') {
            const cleanCode = resetCode.trim();
            if (!/^\d{6}$/.test(cleanCode)) {
                setErr('Please enter the 6-digit recovery code from your email.');
                return;
            }
            if (password.length < 8) {
                setErr('New password must be at least 8 characters long.');
                return;
            }
            if (password !== confirmPassword) {
                setErr('New password and confirmation do not match.');
                return;
            }
            setLoading(true);
            try {
                const res = await resetPassword(trimmedEmail, cleanCode, password);
                setResetCode('');
                setPassword('');
                setConfirmPassword('');
                setShowPass(false);
                resetCaptcha();
                setMode('login');
                setMsg(res?.message || 'Password updated successfully. You may now sign in.');
            } catch (error) {
                setErr(error?.message || 'Failed to reset password. Please check the code and try again.');
            } finally {
                setLoading(false);
            }
            return;
        }

        if (mode === 'verify') {
            const cleanCode = verifyCode.trim();
            if (!/^\d{6}$/.test(cleanCode)) {
                setErr('Please enter the 6-digit verification code from your email.');
                return;
            }
            setLoading(true);
            try {
                await verifyEmail(trimmedEmail, cleanCode);
                setVerifyCode('');
                setMode('login');
                resetCaptcha();
                setMsg('Email verified! You can now sign in to your SOC Workspace.');
            } catch (error) {
                setErr(error?.message || 'Verification failed. Please check the code and try again.');
            } finally {
                setLoading(false);
            }
            return;
        }

        if (mode === 'register') {
            if (!name.trim()) {
                setErr('Please enter your full name.');
                return;
            }
            if (password.length < 8) {
                setErr('Password must be at least 8 characters long.');
                return;
            }
        }

        if (!password) {
            setErr('Please enter your password.');
            return;
        }

        if (TURNSTILE_SITE_KEY && !turnstileToken) {
            setErr('Please complete the Cloudflare security verification.');
            return;
        }

        setLoading(true);
        try {
            if (mode === 'register') {
                await registerUser(name.trim(), trimmedEmail, password, turnstileToken, orgName);
                setPassword('');
                setVerifyCode('');
                resetCaptcha();
                setMode('verify');
                setResendCooldown(60);
                setMsg(`A 6-digit verification code has been sent to ${trimmedEmail}.`);
            } else {
                const user = await loginUser(trimmedEmail, password, turnstileToken);
                onLoginSuccess(user);
            }
        } catch (error) {
            const message = error?.message || 'Authentication failed. Please check your credentials.';
            setErr(message);
            if (error?.status === 403 && message.toLowerCase().includes('verify your email')) {
                setShowVerifyLink(true);
            }
            resetCaptcha();
        } finally {
            setLoading(false);
        }
    };

    const handleResendCode = async () => {
        const trimmedEmail = email.trim();
        if (!trimmedEmail || resending || resendCooldown > 0) return;
        setErr('');
        setMsg('');
        setResending(true);
        try {
            await resendVerification(trimmedEmail);
            setResendCooldown(60);
            setMsg(`A new 6-digit verification code has been sent to ${trimmedEmail}.`);
        } catch (error) {
            setErr(error?.message || 'Unable to resend verification code.');
        } finally {
            setResending(false);
        }
    };

    const captchaPending = Boolean(TURNSTILE_SITE_KEY) && !turnstileToken;

    const platformSpecs = [
        {
            icon: Radar,
            title: 'Security Scanner',
            desc: 'Automated web vulnerability & CVE analysis',
        },
        {
            icon: Activity,
            title: 'Mini SIEM',
            desc: 'Real-time event stream & log investigation',
        },
        {
            icon: Globe,
            title: 'Threat Intelligence',
            desc: 'IP, domain & hash IOC lookups via VirusTotal',
        },
        {
            icon: MailWarning,
            title: 'Phishing Detection',
            desc: 'Risk scoring & URL/email red-flag analysis',
        },
        {
            icon: Fingerprint,
            title: 'Digital Forensics',
            desc: 'Evidence tracking & incident timelines',
        },
        {
            icon: Bot,
            title: 'AI Security Assistant',
            desc: 'Instant triage & remediation powered by Groq',
        },
    ];

    const trustBadges = [
        'JWT + Zero-Trust Auth',
        'Cloudflare Turnstile',
        'PostgreSQL & Redis',
        'FastAPI Backend',
    ];

    return (
        <div className="relative min-h-screen w-full bg-[#060A12] text-slate-100 flex items-center justify-center px-4 py-16 sm:px-6 lg:px-10 lg:py-10 overflow-x-hidden">
            <canvas ref={canvasRef} className="absolute inset-0 pointer-events-none" />
            <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_var(--accent-soft),_transparent_55%)] pointer-events-none" />
            <div className="fixed sm:absolute top-4 right-4 z-30">
                <ThemeDropdown />
            </div>

            <div className="relative z-10 w-full max-w-6xl mx-auto flex flex-col lg:flex-row items-center lg:items-center justify-between gap-10 lg:gap-12">
                {/* Left Side: Platform Specifications & Hero Showcase */}
                <section className="order-2 lg:order-1 w-full lg:w-[55%] space-y-7">
                    <div className="space-y-4">
                        <div className="inline-flex items-center gap-3">
                            <div
                                className="w-10 h-10 rounded-xl flex items-center justify-center border"
                                style={{
                                    backgroundColor: 'var(--accent-soft)',
                                    borderColor: 'var(--border-strong)',
                                }}
                            >
                                <Shield className="w-5 h-5" style={{ color: 'var(--accent)' }} />
                            </div>
                            <span className="text-sm font-semibold tracking-tight text-white">CyberGuard AI</span>
                            <span
                                className="hidden sm:inline-flex items-center px-2.5 py-0.5 rounded-full text-[10px] font-mono uppercase tracking-wider border"
                                style={{
                                    color: 'var(--accent)',
                                    backgroundColor: 'var(--accent-soft)',
                                    borderColor: 'var(--border-subtle)',
                                }}
                            >
                                SOC Platform
                            </span>
                        </div>

                        <h1 className="text-3xl sm:text-4xl lg:text-[2.6rem] font-bold tracking-tight leading-[1.15] text-white">
                            Real-Time Threat Intelligence for Modern Security Teams
                        </h1>
                        <p className="text-sm sm:text-base text-slate-400 leading-relaxed max-w-xl">
                            Unified SOC workspace combining vulnerability scanning, SIEM telemetry, forensics, and AI-assisted triage.
                        </p>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                        {platformSpecs.map(({ icon: Icon, title, desc }) => (
                            <div
                                key={title}
                                className="group rounded-xl p-4 backdrop-blur-md transition-colors duration-200 border"
                                style={{
                                    backgroundColor: 'color-mix(in srgb, var(--bg-surface) 78%, transparent)',
                                    borderColor: 'var(--border-subtle)',
                                }}
                            >
                                <div className="flex items-start gap-3">
                                    <div
                                        className="w-9 h-9 rounded-lg flex items-center justify-center shrink-0 border transition-colors"
                                        style={{
                                            backgroundColor: 'var(--accent-soft)',
                                            borderColor: 'var(--border-subtle)',
                                        }}
                                    >
                                        <Icon className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                                    </div>
                                    <div className="min-w-0">
                                        <h3 className="text-sm font-semibold text-white leading-snug">{title}</h3>
                                        <p className="text-xs text-slate-400 leading-relaxed mt-0.5">{desc}</p>
                                    </div>
                                </div>
                            </div>
                        ))}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                        {trustBadges.map((badge) => (
                            <span
                                key={badge}
                                className="inline-flex items-center px-3 py-1 rounded-full text-[11px] font-mono text-slate-300 border backdrop-blur-sm"
                                style={{
                                    backgroundColor: 'color-mix(in srgb, var(--bg-surface) 65%, transparent)',
                                    borderColor: 'var(--border-subtle)',
                                }}
                            >
                                {badge}
                            </span>
                        ))}
                    </div>
                </section>

                {/* Right Side: Authentication Card */}
                <div className="order-1 lg:order-2 w-full max-w-md lg:w-[45%] flex justify-center lg:justify-end">
                    <div className="w-full max-w-md bg-[#0B1120]/90 backdrop-blur-xl border border-[#1E293B] rounded-2xl p-6 sm:p-8 shadow-2xl">
                        <div className="flex items-center gap-3 mb-6">
                            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-500/20 to-emerald-500/20 border border-cyan-500/30 flex items-center justify-center">
                                <Shield className="w-5 h-5 text-cyan-400" />
                            </div>
                            <div>
                                <h2 className="text-lg font-semibold tracking-tight text-white">CyberGuard AI</h2>
                                <p className="text-xs text-slate-400 font-mono">Enterprise Threat Intelligence</p>
                            </div>
                        </div>

                        <h3 className="text-xl font-semibold text-white mb-1">
                            {mode === 'login' && 'Sign in to SOC Workspace'}
                            {mode === 'register' && 'Create Analyst Account'}
                            {mode === 'verify' && 'Verify Your Email'}
                            {mode === 'forgot' && 'Reset your password'}
                            {mode === 'reset' && 'Enter Reset Code'}
                        </h3>
                        <p className="text-xs text-slate-400 mb-6">
                            {mode === 'login' && 'Zero-trust SSO & JWT authentication protected.'}
                            {mode === 'register' && 'Request access to your organization security tenant.'}
                            {mode === 'verify' && 'Enter the 6-digit security code sent to your inbox.'}
                            {mode === 'forgot' && 'Enter your work email to receive a 6-digit recovery code.'}
                            {mode === 'reset' && 'Enter your 6-digit recovery code and choose a new password.'}
                        </p>

                        {err && (
                            <div className="mb-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs space-y-2">
                                <div className="flex items-center gap-2"><AlertCircle className="w-4 h-4 shrink-0" /><span>{err}</span></div>
                                {showVerifyLink && (
                                    <button type="button" onClick={() => switchMode('verify')} className="text-cyan-400 hover:text-cyan-300 font-medium underline cursor-pointer">
                                        Enter verification code →
                                    </button>
                                )}
                            </div>
                        )}
                        {msg && <div className="mb-4 p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs flex items-center gap-2"><CheckCircle2 className="w-4 h-4 shrink-0" />{msg}</div>}

                        <form onSubmit={handleSubmit} className="space-y-4">
                            {mode === 'register' && (
                                <div>
                                    <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
                                    <input value={name} onChange={(e) => setName(e.target.value)} required placeholder="Mithlesh Rana" className="w-full px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition" />
                                </div>
                            )}
                            {mode === 'register' && (
                                <div>
                                    <label className="block text-xs font-medium text-slate-300 mb-1.5">Organization Name <span className="text-slate-500 font-normal">(optional)</span></label>
                                    <input value={orgName} onChange={(e) => setOrgName(e.target.value)} maxLength={255} placeholder="Acme Security Ltd." className="w-full px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition" />
                                    <p className="mt-1 text-[11px] text-slate-500">
                                        {hasPendingInvite
                                            ? 'You have a pending invitation. You will join that organization after you verify your email and sign in.'
                                            : 'You become the owner of this organization and can invite your team.'}
                                    </p>
                                </div>
                            )}

                            <div>
                                <label className="block text-xs font-medium text-slate-300 mb-1.5">Work Email</label>
                                <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required placeholder="analyst@company.com" className="w-full px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm text-white font-mono placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition" />
                            </div>

                            {mode === 'verify' && (
                                <div>
                                    <div className="flex items-center justify-between mb-1.5">
                                        <label className="text-xs font-medium text-slate-300">6-Digit Verification Code</label>
                                        <span className="text-[11px] font-mono text-slate-400">Expires in 15m</span>
                                    </div>
                                    <input
                                        type="text"
                                        inputMode="numeric"
                                        maxLength={6}
                                        value={verifyCode}
                                        onChange={(e) => setVerifyCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                                        required
                                        placeholder="000000"
                                        className="w-full px-3.5 py-3 rounded-lg bg-[#060A12] border border-[#1E293B] text-lg text-center tracking-[0.45em] text-cyan-300 font-mono placeholder-slate-600 focus:outline-none focus:border-cyan-500 transition"
                                    />
                                </div>
                            )}

                            {mode === 'reset' && (
                                <div>
                                    <div className="flex items-center justify-between mb-1.5">
                                        <label className="text-xs font-medium text-slate-300">6-Digit Recovery Code</label>
                                        <span className="text-[11px] font-mono text-slate-400">Expires in 15m</span>
                                    </div>
                                    <input
                                        type="text"
                                        inputMode="numeric"
                                        maxLength={6}
                                        value={resetCode}
                                        onChange={(e) => setResetCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                                        required
                                        placeholder="000000"
                                        className="w-full px-3.5 py-3 rounded-lg bg-[#060A12] border border-[#1E293B] text-lg text-center tracking-[0.45em] text-cyan-300 font-mono placeholder-slate-600 focus:outline-none focus:border-cyan-500 transition"
                                    />
                                </div>
                            )}

                            {(mode === 'login' || mode === 'register' || mode === 'reset') && (
                                <div>
                                    <div className="flex items-center justify-between mb-1.5">
                                        <label className="text-xs font-medium text-slate-300">{mode === 'reset' ? 'New Password' : 'Password'}</label>
                                        {mode === 'login' && (
                                            <button type="button" onClick={() => switchMode('forgot')} className="text-xs text-cyan-400 hover:text-cyan-300">Forgot password?</button>
                                        )}
                                    </div>
                                    <div className="relative">
                                        <input type={showPass ? 'text' : 'password'} value={password} onChange={(e) => setPassword(e.target.value)} required className="w-full px-3.5 py-2.5 pr-10 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm text-white font-mono focus:outline-none focus:border-cyan-500 transition" />
                                        <button type="button" onClick={() => setShowPass(!showPass)} className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200">
                                            {showPass ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                                        </button>
                                    </div>
                                </div>
                            )}

                            {mode === 'reset' && (
                                <div>
                                    <label className="block text-xs font-medium text-slate-300 mb-1.5">Confirm New Password</label>
                                    <input
                                        type={showPass ? 'text' : 'password'}
                                        value={confirmPassword}
                                        onChange={(e) => setConfirmPassword(e.target.value)}
                                        required
                                        className="w-full px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm text-white font-mono focus:outline-none focus:border-cyan-500 transition"
                                    />
                                </div>
                            )}

                            {(mode === 'login' || mode === 'register') && (
                                <TurnstileWidget
                                    siteKey={TURNSTILE_SITE_KEY}
                                    resetTrigger={turnstileReset}
                                    onToken={setTurnstileToken}
                                />
                            )}

                            <button
                                type="submit"
                                disabled={
                                    loading ||
                                    ((mode === 'login' || mode === 'register') && captchaPending) ||
                                    (mode === 'verify' && verifyCode.length !== 6) ||
                                    (mode === 'reset' && resetCode.length !== 6)
                                }
                                className="w-full py-2.5 px-4 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] font-semibold text-sm flex items-center justify-center gap-2 transition cursor-pointer disabled:opacity-60 disabled:cursor-not-allowed"
                            >
                                {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : mode === 'verify' ? <ShieldCheck className="w-4 h-4" /> : <Lock className="w-4 h-4" />}
                                {mode === 'login' && (loading ? 'Authenticating...' : 'Enter SOC Workspace')}
                                {mode === 'register' && (loading ? 'Provisioning...' : 'Create Account')}
                                {mode === 'verify' && (loading ? 'Verifying...' : 'Verify Account')}
                                {mode === 'forgot' && (loading ? 'Sending...' : 'Send Reset Code')}
                                {mode === 'reset' && (loading ? 'Updating...' : 'Update Password')}
                            </button>

                            {mode === 'verify' && (
                                <button
                                    type="button"
                                    onClick={handleResendCode}
                                    disabled={resending || resendCooldown > 0}
                                    className="w-full py-2 px-4 rounded-lg bg-[#060A12] border border-[#1E293B] hover:border-cyan-500/40 text-xs text-slate-300 font-medium flex items-center justify-center gap-2 transition cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                                >
                                    {resending && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                                    {resendCooldown > 0 ? `Resend Code (${resendCooldown}s)` : 'Resend Code'}
                                </button>
                            )}
                        </form>

                        <div className="mt-5 pt-5 border-t border-[#1E293B] flex items-center justify-between text-xs text-slate-400">
                            {mode === 'login' ? (
                                <>
                                    <span>No account yet?</span>
                                    <button type="button" onClick={() => switchMode('register')} className="text-cyan-400 hover:text-cyan-300 font-medium cursor-pointer">Request Access</button>
                                </>
                            ) : (
                                <button type="button" onClick={() => switchMode('login')} className="text-cyan-400 hover:text-cyan-300 font-medium cursor-pointer">← Back to Sign in</button>
                            )}
                        </div>
                    </div>
                </div>
            </div>
        </div>
    );
}

// ============================================================================
// MAIN APPLICATION
// ============================================================================

function NoOrganizationPanel({ error, onCreate, onRetry }) {
    const [name, setName] = useState('');
    const [busy, setBusy] = useState(false);
    const [err, setErr] = useState('');
    const submit = async (e) => {
        e.preventDefault();
        if (name.trim().length < 2 || busy) return;
        setBusy(true);
        setErr('');
        try {
            await onCreate(name.trim());
        } catch (ex) {
            setErr(ex.message);
        } finally {
            setBusy(false);
        }
    };
    return (
        <div className="max-w-lg mx-auto mt-10 bg-[#0B1120] border border-[#1E293B] rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-2 text-white font-semibold"><Building2 className="w-5 h-5 text-cyan-400" />Organization required</div>
            <p className="text-xs text-slate-400">{error || 'Loading your organization…'}</p>
            <form onSubmit={submit} className="flex gap-2">
                <input value={name} onChange={(e) => setName(e.target.value)} maxLength={255} placeholder="New organization name" aria-label="New organization name" className="flex-1 px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500" />
                <button type="submit" disabled={busy || name.trim().length < 2} className="px-3 py-2 rounded-lg bg-cyan-500 text-[#060A12] text-xs font-semibold disabled:opacity-50 cursor-pointer">{busy ? 'Creating…' : 'Create organization'}</button>
            </form>
            {err && <div className="text-xs text-red-400">{err}</div>}
            <button onClick={onRetry} className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer">Retry</button>
        </div>
    );
}

const NAV_GROUPS = [
    {
        label: 'Command',
        items: [
            { id: 'overview', label: 'Overview', icon: LayoutDashboard },
            { id: 'assets', label: 'Assets', icon: Server },
            { id: 'scanner', label: 'Security Scanner', icon: Radar },
            { id: 'vulnerabilities', label: 'Vulnerabilities', icon: Bug },
            { id: 'siem', label: 'Mini SIEM', icon: Activity },
        ],
    },
    {
        label: 'Intelligence',
        items: [
            { id: 'threat-intel', label: 'Threat Intelligence', icon: Globe },
            { id: 'forensics', label: 'Digital Forensics', icon: Fingerprint },
            { id: 'phishing', label: 'Phishing Detection', icon: MailWarning },
            { id: 'network', label: 'Network Monitoring', icon: Network },
        ],
    },
    {
        label: 'Operations',
        items: [
            { id: 'ai-assistant', label: 'AI Assistant', icon: Bot },
            { id: 'incidents', label: 'Incidents', icon: AlertTriangle },
            { id: 'reports', label: 'Reports', icon: FileText },
            { id: 'analytics', label: 'Analytics', icon: BarChart3 },
        ],
    },
    {
        label: 'System',
        items: [
            { id: 'team', label: 'Team & Organization', icon: Building2 },
            { id: 'admin', label: 'Platform Admin', icon: Users, platformAdminOnly: true },
            { id: 'settings', label: 'Settings', icon: Settings },
        ],
    },
];

// Permission (from the current organization) required to see each page.
const NAV_PERMS = {
    overview: 'dashboard:read',
    assets: 'assets:read',
    scanner: 'scans:read',
    vulnerabilities: 'vulns:read',
    siem: 'siem:read',
    'threat-intel': 'intel:read',
    forensics: 'forensics:read',
    phishing: 'phishing:read',
    network: 'network:read',
    'ai-assistant': 'ai:use',
    incidents: 'incidents:read',
    reports: 'reports:read',
    analytics: 'analytics:read',
};

export default function App() {
    const [currentUser, setCurrentUser] = useState(null);
    const [authChecking, setAuthChecking] = useState(true);
    const isAuthenticated = Boolean(currentUser);
    const userRole = currentUser?.role || 'viewer';
    // Platform super-admin (global role) - only governs the Platform Admin page.
    const isAdmin = userRole === 'admin';

    // Organization (tenant) context. Every module permission comes from the
    // role in the CURRENT organization, as reported by the backend.
    const [myOrgs, setMyOrgs] = useState([]);
    const [orgCtx, setOrgCtx] = useState(null);
    const [orgError, setOrgError] = useState('');
    const [orgVersion, setOrgVersion] = useState(0);
    const orgPerms = useMemo(() => new Set(orgCtx?.permissions || []), [orgCtx]);
    const can = useCallback((perm) => orgPerms.has(perm), [orgPerms]);
    const canSiem = can('siem:read');
    const canAnalytics = can('analytics:read');
    const canNetworkRead = can('network:read');
    const canNetworkScan = can('network:scan');
    const canManageIncidents = can('incidents:manage');

    const [activeNav, setActiveNav] = useState('overview');
    const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
    const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
    const [searchOpen, setSearchOpen] = useState(false);
    const [searchQuery, setSearchQuery] = useState('');
    const [notifOpen, setNotifOpen] = useState(false);
    const [profileOpen, setProfileOpen] = useState(false);
    const [toast, setToast] = useState(null);
    const notifMenuRef = useRef(null);
    const profileMenuRef = useRef(null);

    // Overview state
    const [overviewLoading, setOverviewLoading] = useState(false);
    const [overviewError, setOverviewError] = useState('');
    const [dashboardSummary, setDashboardSummary] = useState(null);
    const [overviewAnalytics, setOverviewAnalytics] = useState(null);
    const [scanSearch, setScanSearch] = useState('');

    // Scanner state
    const [scans, setScans] = useState([]);
    const [selectedScan, setSelectedScan] = useState(null);
    const [scanUrl, setScanUrl] = useState('');
    // Only verified assets of the current organization can be scanned.
    const [scanAssets, setScanAssets] = useState([]);
    const [scanAssetId, setScanAssetId] = useState('');
    const [scanAuthorized, setScanAuthorized] = useState(false);
    const [assetDepartments, setAssetDepartments] = useState([]);
    const [scanning, setScanning] = useState(false);
    const [scanJob, setScanJob] = useState(null);
    const [scanDiff, setScanDiff] = useState(null);
    const [schedules, setSchedules] = useState([]);
    const [scheduleFreq, setScheduleFreq] = useState('weekly');
    const [scheduleBusy, setScheduleBusy] = useState(false);
    const [scannerLoading, setScannerLoading] = useState(false);
    const [scannerError, setScannerError] = useState('');
    const [expandedFinding, setExpandedFinding] = useState(null);

    // SIEM state
    const [siemLive, setSiemLive] = useState(false);
    const [siemTab, setSiemTab] = useState('alerts'); // alerts | events
    const [siemFilter, setSiemFilter] = useState('All');
    const [siemSearch, setSiemSearch] = useState('');
    const [siemAlerts, setSiemAlerts] = useState([]);
    const [siemEvents, setSiemEvents] = useState([]);
    const [siemLoading, setSiemLoading] = useState(false);
    const [siemError, setSiemError] = useState('');
    const [selectedLog, setSelectedLog] = useState(null);

    // Threat Intel state
    const [iocType, setIocType] = useState('auto');
    const [iocInput, setIocInput] = useState('');
    const [iocResult, setIocResult] = useState(null);
    const [iocHistory, setIocHistory] = useState([]);
    const [iocLoading, setIocLoading] = useState(false);
    const [iocError, setIocError] = useState('');

    // Forensics state
    const [forensicsRecords, setForensicsRecords] = useState([]);
    const [selectedForensics, setSelectedForensics] = useState(null);
    const [forensicsLoading, setForensicsLoading] = useState(false);
    const [forensicsUploading, setForensicsUploading] = useState(false);
    const [forensicsError, setForensicsError] = useState('');
    const [verifyResult, setVerifyResult] = useState(null);
    const forensicsInputRef = useRef(null);
    const verifyInputRef = useRef(null);

    // Phishing state
    const [phishMode, setPhishMode] = useState('url');
    const [phishInput, setPhishInput] = useState('');
    const [phishResult, setPhishResult] = useState(null);
    const [phishHistory, setPhishHistory] = useState([]);
    const [phishLoading, setPhishLoading] = useState(false);
    const [phishError, setPhishError] = useState('');

    // Network Monitoring state
    const [netRange, setNetRange] = useState('192.168.1.0/28');
    const [netScans, setNetScans] = useState([]);
    const [selectedNetScan, setSelectedNetScan] = useState(null);
    const [netLoading, setNetLoading] = useState(false);
    const [netScanning, setNetScanning] = useState(false);
    const [netError, setNetError] = useState('');

    // AI Assistant state
    const [chatInput, setChatInput] = useState('');
    const [copiedIdx, setCopiedIdx] = useState(null);
    const [chatMessages, setChatMessages] = useState([]);
    const [chatLoading, setChatLoading] = useState(false);
    const [chatSending, setChatSending] = useState(false);
    const [chatError, setChatError] = useState('');

    // Incidents state
    const [incidents, setIncidents] = useState([]);
    const [selectedIncident, setSelectedIncident] = useState(null);
    const [incLoading, setIncLoading] = useState(false);
    const [incError, setIncError] = useState('');
    const [newIncTitle, setNewIncTitle] = useState('');
    const [newIncSeverity, setNewIncSeverity] = useState('medium');
    const [newIncDesc, setNewIncDesc] = useState('');
    const [creatingInc, setCreatingInc] = useState(false);
    const [noteInput, setNoteInput] = useState('');

    // Reports state
    const [reportSummary, setReportSummary] = useState(null);
    const [reportsLoading, setReportsLoading] = useState(false);
    const [reportsError, setReportsError] = useState('');
    const [downloadingReport, setDownloadingReport] = useState('');

    // Analytics state
    const [analyticsDays, setAnalyticsDays] = useState(30);
    const [analyticsData, setAnalyticsData] = useState(null);
    const [analyticsLoading, setAnalyticsLoading] = useState(false);
    const [analyticsError, setAnalyticsError] = useState('');

    // Admin & Settings state
    const [adminUsers, setAdminUsers] = useState([]);
    const [auditLogs, setAuditLogs] = useState([]);
    const [adminSettings, setAdminSettings] = useState([]);
    const [settingDrafts, setSettingDrafts] = useState({});
    const [adminLoading, setAdminLoading] = useState(false);
    const [adminError, setAdminError] = useState('');

    const showToast = useCallback((message, type = 'success') => {
        setToast({ message, type });
        setTimeout(() => setToast(null), 3200);
    }, []);

    // Restore persistent session on startup & listen for 401 auth-logout events
    useEffect(() => {
        let active = true;

        const handleAuthLogout = () => {
            if (!active) return;
            setCurrentUser(null);
            setProfileOpen(false);
        };
        window.addEventListener('auth-logout', handleAuthLogout);

        // The access token is memory-only: restore the session from the httpOnly cookie.
        restoreSession()
            .then((user) => {
                if (!active) return;
                if (user) setCurrentUser(user);
                else clearAuthTokens();
            })
            .catch(() => {
                clearAuthTokens();
                if (active) setCurrentUser(null);
            })
            .finally(() => {
                if (active) setAuthChecking(false);
            });

        return () => {
            active = false;
            window.removeEventListener('auth-logout', handleAuthLogout);
        };
    }, []);

    const handleLogout = async () => {
        setProfileOpen(false);
        await logoutUser();
        setCurrentUser(null);
        showToast('Signed out of CyberGuard AI SOC');
    };

    // ========================================================================
    // ORGANIZATION (TENANT) CONTEXT
    // ========================================================================

    // Clear module state so nothing from the previous organization stays on screen.
    const resetTenantState = useCallback(() => {
        setDashboardSummary(null); setOverviewAnalytics(null); setScans([]); setSelectedScan(null); setScanDiff(null); setSchedules([]); setScanJob(null);
        setSiemAlerts([]); setSiemEvents([]); setSelectedLog(null); setSiemLive(false);
        setIocResult(null); setIocHistory([]); setForensicsRecords([]); setSelectedForensics(null);
        setVerifyResult(null); setPhishResult(null); setPhishHistory([]); setNetScans([]);
        setSelectedNetScan(null); setChatMessages([]); setIncidents([]); setSelectedIncident(null);
        setReportSummary(null); setAnalyticsData(null);
        setScanAssets([]); setScanAssetId(''); setScanUrl(''); setScanAuthorized(false);
    }, []);

    const loadOrganizations = useCallback(async (preferredOrgId = null) => {
        setOrgError('');
        try {
            // Accept a pending invitation (from an ?invite= link) first.
            const pendingInvite = sessionStorage.getItem(INVITE_KEY);
            if (pendingInvite) {
                sessionStorage.removeItem(INVITE_KEY);
                try {
                    const joined = await acceptInvitation(pendingInvite);
                    preferredOrgId = joined.organization.id;
                    showToast(`You joined ${joined.organization.name} as ${joined.role.replace(/_/g, ' ')}`);
                } catch (err) {
                    showToast(`Invitation could not be accepted: ${err.message}`, 'error');
                }
            }

            const orgs = await listMyOrganizations();
            setMyOrgs(orgs);
            const stored = preferredOrgId || getActiveOrgId();
            const pick = orgs.find((m) => m.organization.id === stored) || orgs[0];
            if (!pick && !(isAdmin && stored)) {
                setActiveOrgId('');
                setOrgCtx(null);
                setOrgError('Your account is not an active member of any organization. Create one below, or ask an administrator to invite you.');
                return;
            }
            setActiveOrgId(pick ? pick.organization.id : stored);
            setOrgCtx(await getCurrentOrganization());
        } catch (err) {
            if (err.status === 403) setActiveOrgId('');
            setOrgCtx(null);
            setOrgError(err.message);
        }
    }, [isAdmin, showToast]);

    useEffect(() => {
        if (!isAuthenticated) {
            setMyOrgs([]);
            setOrgCtx(null);
            return;
        }
        loadOrganizations();
    }, [isAuthenticated, loadOrganizations]);

    const handleSwitchOrg = useCallback(async (orgId) => {
        setActiveOrgId(orgId);
        resetTenantState();
        await loadOrganizations(orgId);
        setActiveNav('overview');
        setOrgVersion((v) => v + 1);
    }, [loadOrganizations, resetTenantState]);

    const handleCreateOrg = useCallback(async (name) => {
        const org = await createOrganization(name);
        showToast(`Organization "${org.name}" created. You are its owner.`);
        await handleSwitchOrg(org.id);
    }, [handleSwitchOrg, showToast]);

    const handleLeftOrg = useCallback(async () => {
        setActiveOrgId('');
        resetTenantState();
        await loadOrganizations();
        setActiveNav('overview');
        setOrgVersion((v) => v + 1);
    }, [loadOrganizations, resetTenantState]);

    // Global Cmd/Ctrl+K, Escape, and click-outside auto-close for popovers
    useEffect(() => {
        const onKey = (e) => {
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
                setSearchOpen((prev) => !prev);
            }
            if (e.key === 'Escape') {
                setSearchOpen(false);
                setNotifOpen(false);
                setProfileOpen(false);
                setMobileMenuOpen(false);
                setSelectedLog(null);
                setSelectedIncident(null);
            }
        };
        const onOutsideMouseDown = (e) => {
            if (notifMenuRef.current && !notifMenuRef.current.contains(e.target)) {
                setNotifOpen(false);
            }
            if (profileMenuRef.current && !profileMenuRef.current.contains(e.target)) {
                setProfileOpen(false);
            }
        };
        window.addEventListener('keydown', onKey);
        document.addEventListener('mousedown', onOutsideMouseDown);
        return () => {
            window.removeEventListener('keydown', onKey);
            document.removeEventListener('mousedown', onOutsideMouseDown);
        };
    }, []);

    // ========================================================================
    // DATA LOADERS PER PANEL
    // ========================================================================

    const loadOverview = useCallback(async () => {
        setOverviewLoading(true);
        setOverviewError('');
        try {
            const [summary, scanList] = await Promise.all([
                getDashboardSummary(),
                listScans(),
            ]);
            setDashboardSummary(summary);
            setScans(scanList);
            if (canAnalytics) {
                getAnalyticsSummary(30).then(setOverviewAnalytics).catch(() => {});
            } else {
                setOverviewAnalytics(null);
            }
        } catch (err) {
            setOverviewError(err.message);
        } finally {
            setOverviewLoading(false);
        }
    }, [canAnalytics]);

    const loadScanner = useCallback(async () => {
        setScannerLoading(true);
        setScannerError('');
        try {
            if (orgPerms.has('assets:read')) {
                const scannable = (await listAssets({ status: 'active', limit: 500 })).filter((a) => a.scannable);
                setScanAssets(scannable);
                setScanAssetId((prev) => {
                    if (prev && scannable.some((a) => a.id === prev)) return prev;
                    const first = scannable[0];
                    if (first) setScanUrl(assetUrl(first));
                    return first ? first.id : '';
                });
            }
            const [scanList, scheduleList] = await Promise.all([listScans(), listScanSchedules()]);
            setScans(scanList);
            setSchedules(scheduleList);
            if (scanList.length > 0) {
                const detail = await getScan(scanList[0].id);
                setSelectedScan(detail);
                if (detail.findings?.length > 0) {
                    setExpandedFinding(detail.findings[0].id);
                }
                getScanDiff(detail.id).then(setScanDiff).catch(() => setScanDiff(null));
            }
        } catch (err) {
            setScannerError(err.message);
        } finally {
            setScannerLoading(false);
        }
    }, [orgPerms]);

    const loadSiem = useCallback(async () => {
        if (!canSiem) {
            setSiemError('Your role in this organization cannot view the SIEM (requires siem:read).');
            return;
        }
        setSiemLoading(true);
        setSiemError('');
        try {
            const [alerts, events] = await Promise.all([listSiemAlerts(50), listSiemEvents(100)]);
            setSiemAlerts(alerts);
            setSiemEvents(events);
        } catch (err) {
            setSiemError(err.message);
        } finally {
            setSiemLoading(false);
        }
    }, [canSiem]);

    const loadThreatIntel = useCallback(async () => {
        setIocLoading(true);
        setIocError('');
        try {
            const history = await getThreatHistory(50);
            setIocHistory(history);
            if (history.length > 0 && !iocResult) {
                setIocResult(history[0]);
            }
        } catch (err) {
            setIocError(err.message);
        } finally {
            setIocLoading(false);
        }
    }, [iocResult]);

    const loadForensics = useCallback(async () => {
        setForensicsLoading(true);
        setForensicsError('');
        try {
            const records = await listForensicsAnalyses(50);
            setForensicsRecords(records);
            if (records.length > 0) {
                setSelectedForensics((prev) => prev || records[0]);
            }
        } catch (err) {
            setForensicsError(err.message);
        } finally {
            setForensicsLoading(false);
        }
    }, []);

    const loadPhishing = useCallback(async () => {
        setPhishLoading(true);
        setPhishError('');
        try {
            const history = await getPhishingHistory(50);
            setPhishHistory(history);
            if (history.length > 0 && !phishResult) {
                setPhishResult(history[0]);
            }
        } catch (err) {
            setPhishError(err.message);
        } finally {
            setPhishLoading(false);
        }
    }, [phishResult]);

    const loadNetwork = useCallback(async () => {
        if (!canNetworkRead) {
            setNetError('Your role in this organization cannot view Network Monitoring (requires network:read).');
            return;
        }
        setNetLoading(true);
        setNetError('');
        try {
            const scanList = await listNetworkScans(50);
            setNetScans(scanList);
            if (scanList.length > 0) {
                const detail = await getNetworkScan(scanList[0].id);
                setSelectedNetScan(detail);
            }
        } catch (err) {
            setNetError(err.message);
        } finally {
            setNetLoading(false);
        }
    }, [canNetworkRead]);

    const loadAssistant = useCallback(async () => {
        setChatLoading(true);
        setChatError('');
        try {
            const history = await getAssistantHistory();
            setChatMessages(history);
        } catch (err) {
            setChatError(err.message);
        } finally {
            setChatLoading(false);
        }
    }, []);

    const loadIncidents = useCallback(async () => {
        setIncLoading(true);
        setIncError('');
        try {
            const rows = await listIncidents('', 100);
            setIncidents(rows);
        } catch (err) {
            setIncError(err.message);
        } finally {
            setIncLoading(false);
        }
    }, []);

    const loadReports = useCallback(async () => {
        setReportsLoading(true);
        setReportsError('');
        try {
            const data = await getReportSummary();
            setReportSummary(data);
        } catch (err) {
            setReportsError(err.message);
        } finally {
            setReportsLoading(false);
        }
    }, []);

    const loadAnalytics = useCallback(async (days = analyticsDays) => {
        if (!canAnalytics) {
            setAnalyticsError('Your role in this organization cannot view Analytics (requires analytics:read).');
            return;
        }
        setAnalyticsLoading(true);
        setAnalyticsError('');
        try {
            const data = await getAnalyticsSummary(days);
            setAnalyticsData(data);
        } catch (err) {
            setAnalyticsError(err.message);
        } finally {
            setAnalyticsLoading(false);
        }
    }, [canAnalytics, analyticsDays]);

    const loadAdmin = useCallback(async () => {
        if (!isAdmin) {
            setAdminError('Administration & Platform Settings require Admin role.');
            return;
        }
        setAdminLoading(true);
        setAdminError('');
        try {
            const [users, logs, settingsList] = await Promise.all([
                listAdminUsers(),
                listAdminAuditLogs(),
                listAdminSettings(),
            ]);
            setAdminUsers(users);
            setAuditLogs(logs);
            setAdminSettings(settingsList);
            const drafts = {};
            settingsList.forEach((s) => { drafts[s.key] = s.value; });
            setSettingDrafts(drafts);
        } catch (err) {
            setAdminError(err.message);
        } finally {
            setAdminLoading(false);
        }
    }, [isAdmin]);

    // Trigger panel load when switching activeNav
    useEffect(() => {
        if (!isAuthenticated || !orgCtx) return;
        const navPerm = NAV_PERMS[activeNav];
        if (navPerm && !orgPerms.has(navPerm)) return;
        const loaders = {
            overview: loadOverview,
            assets: () => {
                if (orgPerms.has('members:read')) listDepartments().then(setAssetDepartments).catch(() => setAssetDepartments([]));
                else setAssetDepartments([]);
            },
            scanner: loadScanner,
            siem: loadSiem,
            'threat-intel': loadThreatIntel,
            forensics: loadForensics,
            phishing: loadPhishing,
            network: loadNetwork,
            'ai-assistant': loadAssistant,
            incidents: loadIncidents,
            reports: loadReports,
            analytics: () => loadAnalytics(analyticsDays),
            admin: loadAdmin,
            settings: loadAdmin,
        };
        loaders[activeNav]?.();
    }, [
        isAuthenticated,
        orgCtx,
        orgPerms,
        orgVersion,
        activeNav,
        loadOverview,
        loadScanner,
        loadSiem,
        loadThreatIntel,
        loadForensics,
        loadPhishing,
        loadNetwork,
        loadAssistant,
        loadIncidents,
        loadReports,
        loadAnalytics,
        analyticsDays,
        loadAdmin,
    ]);

    // Optional live SIEM polling
    useEffect(() => {
        if (!isAuthenticated || activeNav !== 'siem' || !siemLive || !canSiem) return;
        const interval = setInterval(() => {
            loadSiem();
        }, 5000);
        return () => clearInterval(interval);
    }, [isAuthenticated, activeNav, siemLive, canSiem, loadSiem]);

    // ========================================================================
    // ACTION HANDLERS
    // ========================================================================

    const handleRunScan = async () => {
        const target = scanUrl.trim();
        if (!target || scanning) return;
        if (!scanAssetId) {
            setScannerError('Choose a verified asset to scan.');
            return;
        }
        if (!scanAuthorized) {
            setScannerError('Confirm that you are authorized to test this asset.');
            return;
        }
        setScanning(true);
        setScannerError('');
        setScanDiff(null);
        try {
            // Phase 4.1: the scan runs as a background job; poll its progress.
            const job = await createScanJob(target, scanAssetId, scanAuthorized);
            setScanJob(job);
            const done = await waitForJob(job.id, setScanJob);
            if (done.scan_id) {
                const created = await getScan(done.scan_id);
                setSelectedScan(created);
                setScans((prev) => [created, ...prev.filter((s) => s.id !== created.id)]);
                setExpandedFinding(created.findings?.[0]?.id || null);
                getScanDiff(created.id).then(setScanDiff).catch(() => setScanDiff(null));
            }
            if (done.status === 'succeeded') {
                showToast(done.message || `Scan completed for ${target}`);
            } else {
                setScannerError(done.error || 'The scan failed.');
            }
        } catch (err) {
            setScannerError(err.message);
        } finally {
            setScanning(false);
        }
    };

    const refreshSchedules = async () => {
        try {
            setSchedules(await listScanSchedules());
        } catch (err) {
            setScannerError(err.message);
        }
    };

    const handleCreateSchedule = async () => {
        if (!scanAssetId || !scanAuthorized) {
            setScannerError('Choose a verified asset and confirm you are authorized to scan it.');
            return;
        }
        setScheduleBusy(true);
        setScannerError('');
        try {
            await createScanSchedule(scanAssetId, scanUrl.trim(), scheduleFreq, scanAuthorized);
            showToast(`Scheduled a ${scheduleFreq} scan of ${scanUrl.trim()}`);
            await refreshSchedules();
        } catch (err) {
            setScannerError(err.message);
        } finally {
            setScheduleBusy(false);
        }
    };

    const handleToggleSchedule = async (sch) => {
        setScheduleBusy(true);
        setScannerError('');
        try {
            if (!sch.enabled && !window.confirm(`Resume scheduled scans of ${sch.target_url}? You confirm you are authorized to scan this asset; this is recorded in the audit log.`)) return;
            await updateScanSchedule(sch.id, sch.enabled ? { enabled: false } : { enabled: true, authorization_confirmed: true });
            await refreshSchedules();
        } catch (err) {
            setScannerError(err.message);
        } finally {
            setScheduleBusy(false);
        }
    };

    const handleDeleteSchedule = async (sch) => {
        if (!window.confirm(`Delete the ${sch.frequency} schedule for ${sch.target_url}?`)) return;
        try {
            await deleteScanSchedule(sch.id);
            await refreshSchedules();
            showToast('Schedule deleted');
        } catch (err) {
            setScannerError(err.message);
        }
    };

    const handleSelectScan = async (scanId) => {
        setScannerError('');
        try {
            const detail = await getScan(scanId);
            setSelectedScan(detail);
            setExpandedFinding(detail.findings?.[0]?.id || null);
            setScanDiff(null);
            getScanDiff(scanId).then(setScanDiff).catch(() => setScanDiff(null));
        } catch (err) {
            setScannerError(err.message);
        }
    };

    const handleExportReport = async (type) => {
        setDownloadingReport(type);
        try {
            if (type === 'pdf') {
                await downloadReportPdf();
                showToast('Downloaded security audit PDF');
            } else {
                await downloadReportCsv(type);
                showToast(`Downloaded ${type} CSV export`);
            }
        } catch (err) {
            showToast(err.message, 'error');
        } finally {
            setDownloadingReport('');
        }
    };

    const handleIocLookup = async () => {
        const val = iocInput.trim();
        if (!val || iocLoading) return;
        setIocLoading(true);
        setIocError('');
        const resolvedType = iocType === 'auto' ? detectLookupType(val) : iocType;
        try {
            const result = await lookupIoc(resolvedType, val);
            setIocResult(result);
            setIocHistory((prev) => [result, ...prev.filter((r) => r.id !== result.id)]);
            showToast(`IOC lookup completed (${result.verdict})`);
        } catch (err) {
            setIocError(err.message);
        } finally {
            setIocLoading(false);
        }
    };

    const handleForensicsUpload = async (e) => {
        const file = e.target.files?.[0];
        if (!file) return;
        setForensicsUploading(true);
        setForensicsError('');
        setVerifyResult(null);
        try {
            const record = await analyzeForensicsFile(file);
            setForensicsRecords((prev) => [record, ...prev]);
            setSelectedForensics(record);
            showToast(`Analyzed ${record.filename}`);
        } catch (err) {
            setForensicsError(err.message);
        } finally {
            setForensicsUploading(false);
            e.target.value = '';
        }
    };

    const handleVerifyUpload = async (e) => {
        const file = e.target.files?.[0];
        if (!file || !selectedForensics) return;
        setForensicsError('');
        try {
            const res = await verifyForensicsFile(selectedForensics.id, file);
            setVerifyResult(res);
            showToast(res.is_match ? 'Integrity verified: SHA-256 matches' : 'Integrity mismatch detected!', res.is_match ? 'success' : 'warning');
        } catch (err) {
            setForensicsError(err.message);
        } finally {
            e.target.value = '';
        }
    };

    const handlePhishingAnalyze = async () => {
        const val = phishInput.trim();
        if (!val || phishLoading) return;
        setPhishLoading(true);
        setPhishError('');
        try {
            const res = phishMode === 'url'
                ? await analyzePhishingUrl(val)
                : await analyzePhishingEmail(val);
            setPhishResult(res);
            setPhishHistory((prev) => [res, ...prev]);
            showToast(`Phishing analysis completed (${res.risk_level})`);
        } catch (err) {
            setPhishError(err.message);
        } finally {
            setPhishLoading(false);
        }
    };

    const handleRunNetworkScan = async () => {
        const range = netRange.trim();
        if (!range || netScanning) return;
        setNetScanning(true);
        setNetError('');
        try {
            const scan = await runNetworkScan(range);
            setSelectedNetScan(scan);
            setNetScans((prev) => [scan, ...prev.filter((s) => s.id !== scan.id)]);
            showToast(`Scanned ${scan.target_range} (${scan.hosts_up} hosts up)`);
        } catch (err) {
            setNetError(err.message);
        } finally {
            setNetScanning(false);
        }
    };

    const handleSelectNetScan = async (scanId) => {
        setNetError('');
        try {
            const detail = await getNetworkScan(scanId);
            setSelectedNetScan(detail);
        } catch (err) {
            setNetError(err.message);
        }
    };

    const handleSendAiPrompt = async (promptText) => {
        const text = (promptText ?? chatInput).trim();
        if (!text || chatSending) return;
        setChatSending(true);
        setChatError('');
        if (!promptText) setChatInput('');
        const optimisticId = `temp-${Date.now()}`;
        setChatMessages((prev) => [...prev, { id: optimisticId, role: 'user', content: text }]);
        try {
            const reply = await sendAssistantChat(text);
            setChatMessages((prev) => [
                ...prev.filter((m) => m.id !== optimisticId),
                reply.user_message,
                reply.assistant_message,
            ]);
        } catch (err) {
            setChatMessages((prev) => prev.filter((m) => m.id !== optimisticId));
            setChatError(err.message);
        } finally {
            setChatSending(false);
        }
    };

    const handleClearChat = async () => {
        setChatError('');
        try {
            await clearAssistantHistory();
            setChatMessages([]);
            showToast('Assistant conversation cleared');
        } catch (err) {
            setChatError(err.message);
        }
    };

    const handleCreateIncident = async (e) => {
        e.preventDefault();
        if (!newIncTitle.trim() || !newIncDesc.trim() || creatingInc) return;
        setCreatingInc(true);
        setIncError('');
        try {
            const created = await createIncident({
                title: newIncTitle.trim(),
                description: newIncDesc.trim(),
                severity: newIncSeverity,
            });
            setIncidents((prev) => [created, ...prev]);
            setSelectedIncident(created);
            setNewIncTitle('');
            setNewIncDesc('');
            showToast('Incident created');
        } catch (err) {
            setIncError(err.message);
        } finally {
            setCreatingInc(false);
        }
    };

    const handleOpenIncident = async (id) => {
        setIncError('');
        try {
            const detail = await getIncident(id);
            setSelectedIncident(detail);
        } catch (err) {
            setIncError(err.message);
        }
    };

    const handleIncidentTransition = async (incidentId, nextStatus) => {
        setIncError('');
        try {
            const updated = await updateIncident(incidentId, { status: nextStatus });
            setSelectedIncident(updated);
            setIncidents((prev) => prev.map((i) => (i.id === incidentId ? { ...i, status: updated.status } : i)));
            showToast(`Incident status updated to ${nextStatus}`);
        } catch (err) {
            setIncError(err.message);
        }
    };

    const handleAddIncidentNote = async (e) => {
        e.preventDefault();
        if (!selectedIncident || !noteInput.trim()) return;
        setIncError('');
        try {
            const note = await addIncidentNote(selectedIncident.id, noteInput.trim());
            setSelectedIncident((prev) => ({ ...prev, notes: [...(prev.notes || []), note] }));
            setNoteInput('');
            showToast('Investigation note added');
        } catch (err) {
            setIncError(err.message);
        }
    };

    const handleUpdateUser = async (userId, patch) => {
        setAdminError('');
        try {
            const updated = await updateAdminUser(userId, patch);
            setAdminUsers((prev) => prev.map((u) => (u.id === userId ? updated : u)));
            listAdminAuditLogs().then(setAuditLogs).catch(() => {});
            showToast(`Updated ${updated.email}`);
        } catch (err) {
            setAdminError(err.message);
        }
    };

    const handleSaveSetting = async (key) => {
        setAdminError('');
        try {
            const updated = await updateAdminSetting(key, String(settingDrafts[key] ?? ''));
            setAdminSettings((prev) => prev.map((s) => (s.key === key ? updated : s)));
            listAdminAuditLogs().then(setAuditLogs).catch(() => {});
            showToast(`Saved ${key}`);
        } catch (err) {
            setAdminError(err.message);
        }
    };

    // ========================================================================
    // DERIVED DATA
    // ========================================================================

    const filteredScans = useMemo(
        () =>
            scans.filter(
                (s) =>
                    s.target_url.toLowerCase().includes(scanSearch.toLowerCase()) ||
                    s.id.toLowerCase().includes(scanSearch.toLowerCase())
            ),
        [scans, scanSearch]
    );

    const filteredSiemAlerts = useMemo(
        () =>
            siemAlerts.filter(
                (a) =>
                    (siemFilter === 'All' || a.severity.toLowerCase() === siemFilter.toLowerCase()) &&
                    (a.source_ip.includes(siemSearch) || a.title.toLowerCase().includes(siemSearch.toLowerCase()))
            ),
        [siemAlerts, siemFilter, siemSearch]
    );

    const filteredSiemEvents = useMemo(
        () =>
            siemEvents.filter(
                (ev) =>
                    (siemFilter === 'All' ||
                        (siemFilter === 'Success' && ev.success) ||
                        (siemFilter === 'Failed' && !ev.success)) &&
                    (ev.ip_address.includes(siemSearch) || ev.email_attempted.toLowerCase().includes(siemSearch.toLowerCase()))
            ),
        [siemEvents, siemFilter, siemSearch]
    );

    const overviewChart = useMemo(() => {
        if (overviewAnalytics?.alert_trend?.length) {
            const alertTrend = overviewAnalytics.alert_trend;
            const incTrend = overviewAnalytics.incident_trend || [];
            return {
                labels: alertTrend.map((d) => d.date.slice(5)),
                primary: alertTrend.map((d) => d.count),
                secondary: incTrend.map((d) => d.count),
                subtitle: 'Daily alerts vs incidents (last 30d)',
            };
        }
        const recent = [...scans].slice(0, 10).reverse();
        return {
            labels: recent.map((s) => formatDate(s.started_at).split(',')[0]),
            primary: recent.map((s) => s.security_score ?? 0),
            secondary: [],
            subtitle: 'Security score across recent scans',
        };
    }, [overviewAnalytics, scans]);

    const overviewDistribution = useMemo(() => {
        const dist = overviewAnalytics?.finding_severity_distribution;
        if (dist && Object.keys(dist).length > 0) {
            const total = Object.values(dist).reduce((a, b) => a + b, 0) || 1;
            const colors = { critical: 'bg-rose-500', high: 'bg-orange-500', medium: 'bg-amber-500', low: 'bg-cyan-500', info: 'bg-slate-500' };
            return Object.entries(dist).map(([label, count]) => ({
                label: label.toUpperCase(),
                pct: Math.round((count / total) * 100),
                count,
                color: colors[label.toLowerCase()] || 'bg-cyan-500',
            }));
        }
        return [];
    }, [overviewAnalytics]);

    // ========================================================================
    // RENDER GATES
    // ========================================================================

    if (authChecking) {
        return (
            <div className="min-h-screen w-full bg-[#060A12] text-slate-100 flex flex-col items-center justify-center gap-3">
                <RefreshCw className="w-6 h-6 text-cyan-400 animate-spin" />
                <span className="text-xs font-mono text-slate-400">Verifying SOC session...</span>
            </div>
        );
    }

    if (!isAuthenticated) {
        return (
            <AuthView
                onLoginSuccess={(user) => {
                    setCurrentUser(user);
                    showToast(`Authenticated as ${user?.full_name || user?.email || 'Analyst'}`);
                }}
            />
        );
    }

    const displayName = currentUser?.full_name || currentUser?.email || 'Analyst';
    const userInitials =
        displayName
            .split(/\s+/)
            .filter(Boolean)
            .slice(0, 2)
            .map((part) => part[0]?.toUpperCase() || '')
            .join('') || 'CG';

    // Pages the current organization role may open (the backend still enforces).
    const visibleNavGroups = NAV_GROUPS
        .map((group) => ({
            ...group,
            items: group.items.filter((item) => {
                if (item.platformAdminOnly) return isAdmin;
                const perm = NAV_PERMS[item.id];
                return !perm || orgPerms.has(perm);
            }),
        }))
        .filter((group) => group.items.length > 0);

    const parsedPhishFindings = phishResult ? safeJsonParse(phishResult.findings_json, []) : [];
    const parsedForensicsMeta = selectedForensics ? safeJsonParse(selectedForensics.metadata_json, {}) : {};

    return (
        <div className="min-h-screen bg-[#060A12] text-slate-100 flex overflow-x-hidden font-sans">
            {mobileMenuOpen && (
                <div onClick={() => setMobileMenuOpen(false)} className="fixed inset-0 bg-black/60 backdrop-blur-sm z-40 lg:hidden" />
            )}

            {/* SIDEBAR */}
            <aside className={`fixed lg:sticky top-0 left-0 z-50 h-screen bg-[#0B1120] border-r border-[#1E293B] flex flex-col transition-all duration-200 ${sidebarCollapsed ? 'lg:w-[72px]' : 'lg:w-64'} ${mobileMenuOpen ? 'translate-x-0 w-64' : '-translate-x-full lg:translate-x-0'}`}>
                <div className="h-16 px-4 flex items-center justify-between border-b border-[#1E293B] shrink-0">
                    <div className="flex items-center gap-2.5 overflow-hidden">
                        <div className="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center shrink-0">
                            <Shield className="w-4 h-4 text-cyan-400" />
                        </div>
                        {!sidebarCollapsed && <span className="font-semibold text-white tracking-tight whitespace-nowrap">CyberGuard <span className="text-cyan-400">AI</span></span>}
                    </div>
                    <button onClick={() => setMobileMenuOpen(false)} className="lg:hidden text-slate-400 hover:text-white"><X className="w-5 h-5" /></button>
                </div>

                <div className="px-3 pt-3 shrink-0">
                    <OrgSwitcher orgs={myOrgs} current={orgCtx} onSwitch={handleSwitchOrg} onCreate={handleCreateOrg} collapsed={sidebarCollapsed} />
                </div>

                <nav className="flex-1 overflow-y-auto p-3 space-y-5">
                    {visibleNavGroups.map((group) => (
                        <div key={group.label}>
                            {!sidebarCollapsed && <div className="px-2.5 mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">{group.label}</div>}
                            <div className="space-y-0.5">
                                {group.items.map((item) => {
                                    const Icon = item.icon;
                                    const active = activeNav === item.id;
                                    return (
                                        <button
                                            key={item.id}
                                            onClick={() => { setActiveNav(item.id); setMobileMenuOpen(false); setNotifOpen(false); setProfileOpen(false); }}
                                            title={sidebarCollapsed ? item.label : undefined}
                                            className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-sm transition cursor-pointer ${active ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20 font-medium' : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'}`}
                                        >
                                            <Icon className="w-4 h-4 shrink-0" />
                                            {!sidebarCollapsed && <span className="truncate">{item.label}</span>}
                                        </button>
                                    );
                                })}
                            </div>
                        </div>
                    ))}
                </nav>

                <div className="p-3 border-t border-[#1E293B] shrink-0">
                    <button onClick={() => setSidebarCollapsed(!sidebarCollapsed)} className="hidden lg:flex w-full items-center justify-center gap-2 py-2 rounded-lg text-xs text-slate-400 hover:text-white hover:bg-slate-800/50 transition cursor-pointer">
                        {sidebarCollapsed ? <ChevronRight className="w-4 h-4" /> : <><ChevronLeft className="w-4 h-4" /><span>Collapse</span></>}
                    </button>
                </div>
            </aside>

            {/* MAIN CONTENT */}
            <div className="flex-1 flex flex-col min-w-0">
                {/* TOP NAV */}
                <header className="sticky top-0 z-30 h-16 bg-[#060A12]/85 backdrop-blur-md border-b border-[#1E293B] px-4 lg:px-6 flex items-center justify-between gap-4">
                    <div className="flex items-center gap-3 min-w-0">
                        <button onClick={() => setMobileMenuOpen(true)} className="lg:hidden p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/60"><Menu className="w-5 h-5" /></button>
                        <button onClick={() => setSearchOpen(true)} className="flex items-center gap-2.5 px-3 py-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-slate-400 hover:border-slate-600 text-xs w-48 sm:w-72 transition cursor-pointer">
                            <Search className="w-3.5 h-3.5 shrink-0" />
                            <span className="truncate">Jump to module...</span>
                            <kbd className="ml-auto hidden sm:inline px-1.5 py-0.5 rounded bg-slate-800 text-[10px] font-mono text-slate-400">⌘K</kbd>
                        </button>
                    </div>

                    <div className="flex items-center gap-2 sm:gap-3 shrink-0">
                        <ThemeDropdown />
                        <div ref={notifMenuRef} className="relative">
                            <button onClick={() => { setNotifOpen(!notifOpen); setProfileOpen(false); }} className="relative p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/60 cursor-pointer">
                                <Bell className="w-4 h-4" />
                                {(dashboardSummary?.critical_alerts > 0 || siemAlerts.length > 0) && (
                                    <span className="absolute top-1.5 right-1.5 w-1.5 h-1.5 rounded-full bg-rose-500" />
                                )}
                            </button>
                            {notifOpen && (
                                <div className="absolute right-0 mt-2 w-80 bg-[#0B1120] border border-[#1E293B] rounded-xl shadow-2xl p-3 z-50">
                                    <div className="text-xs font-semibold text-white mb-2">Platform Activity</div>
                                    <div className="space-y-2 text-xs max-h-60 overflow-y-auto">
                                        {siemAlerts.slice(0, 3).map((a) => (
                                            <div key={a.id} className="p-2 rounded-lg bg-[#111827] border border-[#1E293B]">
                                                <span className="text-rose-400 font-medium uppercase">{a.severity}: </span>
                                                <span className="text-slate-200">{a.title}</span>
                                            </div>
                                        ))}
                                        {(dashboardSummary?.recent_activity || []).slice(0, 3).map((act, idx) => (
                                            <div key={idx} className="p-2 rounded-lg bg-[#111827] border border-[#1E293B] text-slate-300">
                                                Scan <span className="font-mono text-cyan-400">{act.target_url}</span> ({act.status})
                                            </div>
                                        ))}
                                        {siemAlerts.length === 0 && !(dashboardSummary?.recent_activity?.length) && (
                                            <div className="text-slate-400 py-2">No recent alerts or scan activity.</div>
                                        )}
                                    </div>
                                </div>
                            )}
                        </div>

                        <div ref={profileMenuRef} className="relative">
                            <button onClick={() => { setProfileOpen(!profileOpen); setNotifOpen(false); }} className="flex items-center gap-2 p-1 pr-2 rounded-lg hover:bg-slate-800/60 cursor-pointer">
                                <div className="w-7 h-7 rounded-full bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center text-xs font-bold text-white">{userInitials}</div>
                                <span className="hidden sm:inline text-xs font-medium text-slate-200">{displayName}</span>
                            </button>
                            {profileOpen && (
                                <div className="absolute right-0 mt-2 w-56 bg-[#0B1120] border border-[#1E293B] rounded-xl shadow-2xl p-1.5 z-50 text-xs">
                                    <div className="px-3 py-2 border-b border-[#1E293B] mb-1">
                                        <div className="font-medium text-white truncate">{displayName}</div>
                                        <div className="text-[11px] font-mono text-slate-400 truncate">{currentUser?.email}</div>
                                        {currentUser?.role && <div className="text-[10px] font-mono uppercase text-cyan-400 mt-0.5">{currentUser.role}</div>}
                                    </div>
                                    <button onClick={() => { setActiveNav('settings'); setProfileOpen(false); }} className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-slate-300 hover:bg-slate-800 cursor-pointer"><Settings className="w-3.5 h-3.5" />Settings</button>
                                    <button onClick={handleLogout} className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-rose-400 hover:bg-rose-500/10 cursor-pointer"><LogOut className="w-3.5 h-3.5" />Sign out</button>
                                </div>
                            )}
                        </div>
                    </div>
                </header>

                {/* PAGE BODY */}
                <main className="flex-1 p-4 lg:p-6 max-w-[1440px] w-full mx-auto space-y-6">

                    {/* ORGANIZATION REQUIRED */}
                    {!orgCtx && (
                        <NoOrganizationPanel error={orgError} onCreate={handleCreateOrg} onRetry={() => loadOrganizations()} />
                    )}

                    {/* PAGE NOT PERMITTED FOR THIS ROLE */}
                    {orgCtx && NAV_PERMS[activeNav] && !can(NAV_PERMS[activeNav]) && (
                        <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-6 text-sm text-slate-300 space-y-2">
                            <div className="font-semibold text-white">Not available for your role</div>
                            <p className="text-xs text-slate-400">Your role in {orgCtx.organization.name} does not include access to this module. Ask an organization owner or administrator if you need it.</p>
                            <button onClick={() => setActiveNav('overview')} className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer">Back to overview</button>
                        </div>
                    )}

                    {/* TEAM & ORGANIZATION */}
                    {orgCtx && activeNav === 'team' && (
                        <TeamPage
                            org={orgCtx}
                            currentUserId={currentUser?.id}
                            can={can}
                            onOrgChanged={() => loadOrganizations(orgCtx.organization.id)}
                            onLeft={handleLeftOrg}
                            showToast={showToast}
                        />
                    )}

                    {/* VULNERABILITIES (Phase 4.2) */}
                    {orgCtx && can(NAV_PERMS['vulnerabilities']) && activeNav === 'vulnerabilities' && (
                        <VulnerabilitiesPage key={orgCtx.organization.id} can={can} showToast={showToast} />
                    )}

                    {/* ASSETS */}
                    {orgCtx && can(NAV_PERMS['assets']) && activeNav === 'assets' && (
                        <AssetsPage
                            key={orgCtx.organization.id}
                            can={can}
                            departments={assetDepartments}
                            showToast={showToast}
                            onScanAsset={(a) => {
                                setScanAssetId(a.id);
                                setScanUrl(assetUrl(a));
                                setScanAuthorized(false);
                                setActiveNav('scanner');
                            }}
                        />
                    )}

                    {/* OVERVIEW */}
                    {orgCtx && can(NAV_PERMS['overview']) && activeNav === 'overview' && (
                        <div className="space-y-6">
                            {can('org:manage') && !orgCtx.organization.onboarding_completed && (
                                <OnboardingWizard
                                    key={orgCtx.organization.id}
                                    org={orgCtx.organization}
                                    myRole={orgCtx.role}
                                    onNavigate={setActiveNav}
                                    onOrgChanged={() => loadOrganizations(orgCtx.organization.id)}
                                    showToast={showToast}
                                />
                            )}
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                                <div>
                                    <h1 className="text-xl font-semibold text-white tracking-tight">Security Operations Overview</h1>
                                    <p className="text-xs text-slate-400 mt-0.5">Live security posture, vulnerability findings, and platform telemetry.</p>
                                </div>
                                <div className="flex items-center gap-2">
                                    <button onClick={() => setActiveNav('scanner')} className="px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold flex items-center gap-1.5 cursor-pointer transition"><Radar className="w-3.5 h-3.5" />New Scan</button>
                                    <button onClick={() => handleExportReport('pdf')} disabled={downloadingReport === 'pdf'} className="px-3.5 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] hover:border-slate-600 text-slate-200 text-xs font-medium flex items-center gap-1.5 cursor-pointer transition disabled:opacity-60"><Download className="w-3.5 h-3.5" />{downloadingReport === 'pdf' ? 'Exporting...' : 'Export PDF'}</button>
                                </div>
                            </div>

                            <PanelNotice message={overviewError} />

                            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                                <div className="lg:col-span-3 bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 flex flex-col items-center justify-center">
                                    <RadialGauge score={dashboardSummary?.security_score ?? 0} label="Posture" color="var(--accent)" />
                                    <p className="text-xs text-slate-400 mt-3 flex items-center gap-1 font-mono">
                                        {overviewLoading ? 'Refreshing...' : `${dashboardSummary?.total_scans_run ?? 0} scan(s) completed`}
                                    </p>
                                </div>
                                <div className="lg:col-span-9 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                                    {[
                                        { label: 'Total Security Scans', val: dashboardSummary?.total_scans_run ?? 0, sub: 'Your workspace', icon: Radar },
                                        { label: 'Total Findings', val: dashboardSummary?.active_alerts ?? 0, sub: 'Across all scans', icon: ShieldAlert },
                                        { label: 'Critical Findings', val: dashboardSummary?.critical_alerts ?? 0, sub: 'Immediate action', icon: AlertTriangle },
                                        { label: 'Recent Activities', val: dashboardSummary?.recent_activity?.length ?? 0, sub: 'Latest events', icon: Activity },
                                    ].map((kpi) => {
                                        const Icon = kpi.icon;
                                        return (
                                            <div key={kpi.label} className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 flex flex-col justify-between">
                                                <div className="flex items-center justify-between text-slate-400">
                                                    <span className="text-xs font-medium">{kpi.label}</span>
                                                    <Icon className="w-4 h-4 text-cyan-400" />
                                                </div>
                                                <div className="mt-4">
                                                    <div className="text-2xl font-bold text-white font-mono">{kpi.val}</div>
                                                    <div className="text-[11px] font-mono mt-1 text-slate-400">{kpi.sub}</div>
                                                </div>
                                            </div>
                                        );
                                    })}
                                </div>
                            </div>

                            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                                <div className="lg:col-span-8 bg-[#0B1120] border border-[#1E293B] rounded-xl p-5">
                                    <div className="flex items-center justify-between mb-4">
                                        <div>
                                            <h2 className="text-sm font-semibold text-white">Security Trends & Activity</h2>
                                            <p className="text-xs text-slate-400">{overviewChart.subtitle}</p>
                                        </div>
                                        <button onClick={loadOverview} className="px-2.5 py-1 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs font-mono text-slate-300 hover:text-white cursor-pointer flex items-center gap-1.5">
                                            <RefreshCw className={`w-3 h-3 ${overviewLoading ? 'animate-spin' : ''}`} />Refresh
                                        </button>
                                    </div>
                                    <AreaLineChart labels={overviewChart.labels} primary={overviewChart.primary} secondary={overviewChart.secondary} />
                                </div>

                                <div className="lg:col-span-4 bg-[#0B1120] border border-[#1E293B] rounded-xl p-5">
                                    <h2 className="text-sm font-semibold text-white mb-4">Finding Severity Distribution</h2>
                                    {overviewDistribution.length > 0 ? (
                                        <div className="space-y-3.5 text-xs">
                                            {overviewDistribution.map((bar) => (
                                                <div key={bar.label}>
                                                    <div className="flex justify-between mb-1">
                                                        <span className="text-slate-300">{bar.label} ({bar.count})</span>
                                                        <span className="font-mono text-slate-400">{bar.pct}%</span>
                                                    </div>
                                                    <div className="h-2 rounded-full bg-[#111827] overflow-hidden">
                                                        <div className={`h-full ${bar.color} rounded-full`} style={{ width: `${bar.pct}%` }} />
                                                    </div>
                                                </div>
                                            ))}
                                        </div>
                                    ) : (
                                        <EmptyPanel text={canAnalytics ? 'Run scans to populate distribution.' : 'Organization-wide breakdown requires the analytics:read permission.'} />
                                    )}
                                </div>
                            </div>

                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                <div className="p-4 border-b border-[#1E293B] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                                    <h2 className="text-sm font-semibold text-white">Recent Scan History</h2>
                                    <input value={scanSearch} onChange={(e) => setScanSearch(e.target.value)} placeholder="Filter targets..." className="px-3 py-1.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white font-mono focus:outline-none focus:border-cyan-500" />
                                </div>
                                <div className="overflow-x-auto">
                                    {filteredScans.length === 0 ? (
                                        <EmptyPanel text="No scans yet. Click 'New Scan' to analyze a target URL." />
                                    ) : (
                                        <table className="w-full text-left text-xs">
                                            <thead className="bg-[#111827] text-slate-400 uppercase font-mono text-[10px]">
                                                <tr>
                                                    <th className="px-4 py-3">Target</th>
                                                    <th className="px-4 py-3">Score</th>
                                                    <th className="px-4 py-3">Status</th>
                                                    <th className="px-4 py-3">Started</th>
                                                </tr>
                                            </thead>
                                            <tbody className="divide-y divide-[#1E293B]">
                                                {filteredScans.map((s) => (
                                                    <tr key={s.id} onClick={() => { setActiveNav('scanner'); handleSelectScan(s.id); }} className="hover:bg-slate-800/30 transition cursor-pointer">
                                                        <td className="px-4 py-3 font-mono text-cyan-400">{s.target_url}</td>
                                                        <td className="px-4 py-3 font-mono text-emerald-400">{s.security_score ?? '—'}/100</td>
                                                        <td className="px-4 py-3"><SeverityBadge level={s.status} /></td>
                                                        <td className="px-4 py-3 font-mono text-slate-400">{formatDate(s.started_at)}</td>
                                                    </tr>
                                                ))}
                                            </tbody>
                                        </table>
                                    )}
                                </div>
                            </div>
                        </div>
                    )}

                    {/* SECURITY SCANNER */}
                    {orgCtx && can(NAV_PERMS['scanner']) && activeNav === 'scanner' && (
                        <div className="space-y-6">
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                                <div>
                                    <h1 className="text-xl font-semibold text-white">Website Vulnerability Scanner</h1>
                                    <p className="text-xs text-slate-400">Non-destructive checks of verified assets: security headers, TLS certificate and protocol versions, DNS email/CA records (SPF, DMARC, CAA, DNSSEC), technology fingerprint and robots.txt. Issues become tracked vulnerabilities.</p>
                                </div>
                                <div className="flex gap-2">
                                    <button onClick={() => handleExportReport('pdf')} className="px-3 py-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs text-slate-200 hover:border-cyan-500/50 cursor-pointer flex items-center gap-1.5"><Download className="w-3.5 h-3.5" />PDF</button>
                                    <button onClick={() => handleExportReport('scans')} className="px-3 py-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs text-slate-200 hover:border-cyan-500/50 cursor-pointer flex items-center gap-1.5"><Download className="w-3.5 h-3.5" />CSV</button>
                                </div>
                            </div>

                            <PanelNotice message={scannerError} />

                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 space-y-4">
                                {!can('scans:run') ? (
                                    <PanelNotice type="warning" message="Your role can view scan results but cannot start scans." />
                                ) : scanAssets.length === 0 ? (
                                    <div className="text-xs text-slate-300 space-y-2">
                                        <p>Scans only run against assets your organization has <span className="text-white">verified</span> it owns. You have no verified, active assets yet.</p>
                                        {can('assets:read') && (
                                            <button onClick={() => setActiveNav('assets')} className="px-3 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer flex items-center gap-1.5"><Server className="w-3.5 h-3.5" />Add and verify assets</button>
                                        )}
                                    </div>
                                ) : (
                                    <div className="space-y-3">
                                        <div className="flex flex-col md:flex-row gap-3">
                                            <select
                                                value={scanAssetId}
                                                onChange={(e) => {
                                                    const a = scanAssets.find((x) => x.id === e.target.value);
                                                    setScanAssetId(e.target.value);
                                                    setScanAuthorized(false);
                                                    if (a) setScanUrl(assetUrl(a));
                                                }}
                                                aria-label="Verified asset"
                                                className="md:w-72 px-3 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm text-white focus:outline-none focus:border-cyan-500"
                                            >
                                                {scanAssets.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.identifier})</option>)}
                                            </select>
                                            <input value={scanUrl} onChange={(e) => setScanUrl(e.target.value)} aria-label="URL to scan" placeholder="https://example.com" className="flex-1 px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm font-mono text-white focus:outline-none focus:border-cyan-500" />
                                            <button onClick={handleRunScan} disabled={scanning || !scanAuthorized} className="px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-sm font-semibold flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60">
                                                {scanning ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
                                                {scanning ? 'Scanning...' : 'Run Scan'}
                                            </button>
                                        </div>
                                        {scanning && scanJob && (
                                            <div className="space-y-1" role="status" aria-live="polite">
                                                <div className="h-1.5 rounded bg-[#1E293B] overflow-hidden">
                                                    <div className="h-full bg-cyan-500 transition-all" style={{ width: `${Math.max(5, scanJob.progress || 0)}%` }} />
                                                </div>
                                                <div className="text-[11px] font-mono text-slate-400">{scanJob.status === 'queued' ? 'Queued...' : `${scanJob.progress}% · ${scanJob.message}`}</div>
                                            </div>
                                        )}
                                        <label className="flex items-start gap-2 text-[11px] text-slate-400 cursor-pointer">
                                            <input type="checkbox" checked={scanAuthorized} onChange={(e) => setScanAuthorized(e.target.checked)} className="mt-0.5 accent-cyan-500" />
                                            <span>I confirm I am authorized to run a non-destructive security scan of this asset. This confirmation is recorded in the organization audit log.</span>
                                        </label>
                                        <p className="text-[11px] text-slate-500">The URL must be on the selected asset{scanAssets.find((a) => a.id === scanAssetId)?.verification_method === 'dns_txt' && scanAssets.find((a) => a.id === scanAssetId)?.asset_type === 'domain' ? ' or one of its subdomains' : ''}. Redirects to other hosts are not followed.</p>
                                    </div>
                                )}

                                {selectedScan && (
                                    <div className="pt-2 flex flex-wrap items-center justify-between gap-3 border-t border-[#1E293B] text-xs">
                                        <div className="font-mono text-slate-300">
                                            Target: <span className="text-cyan-400">{selectedScan.target_url}</span>
                                        </div>
                                        <div className="flex items-center gap-3">
                                            <span className="font-mono text-emerald-400 font-semibold">Score: {selectedScan.security_score != null ? `${selectedScan.security_score}/100` : '—'}</span>
                                            <SeverityBadge level={selectedScan.status} />
                                        </div>
                                    </div>
                                )}
                            </div>

                            {selectedScan?.error_message && <PanelNotice type="warning" message={selectedScan.error_message} />}

                            {selectedScan && (selectedScan.technologies?.length > 0 || scanDiff?.previous_scan_id) && (
                                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                                    {selectedScan.technologies?.length > 0 && (
                                        <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-4 space-y-2">
                                            <h2 className="text-sm font-semibold text-white">Detected technologies</h2>
                                            <p className="text-[11px] text-slate-500">From response headers, cookies and page HTML only (passive).</p>
                                            <div className="flex flex-wrap gap-1.5">
                                                {selectedScan.technologies.map((t) => (
                                                    <span key={t.name} title={t.evidence} className="px-2 py-1 rounded border border-[#1E293B] text-[11px] font-mono text-slate-200">{t.name}{t.version ? ` ${t.version}` : ''}</span>
                                                ))}
                                            </div>
                                        </div>
                                    )}
                                    {scanDiff?.previous_scan_id && (
                                        <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-4 space-y-2 text-xs">
                                            <h2 className="text-sm font-semibold text-white">Changes since the previous scan</h2>
                                            <div className="text-slate-400 font-mono">Score {scanDiff.previous_score ?? '—'} → {scanDiff.score ?? '—'}</div>
                                            {scanDiff.new.length === 0 && scanDiff.resolved.length === 0 ? (
                                                <div className="text-slate-400">No changes in findings ({scanDiff.unchanged.length} unchanged).</div>
                                            ) : (
                                                <ul className="space-y-1">
                                                    {scanDiff.new.map((i) => <li key={`n-${i.check_id}`} className="text-red-300">+ New: {i.title}</li>)}
                                                    {scanDiff.resolved.map((i) => <li key={`r-${i.check_id}`} className="text-emerald-300">− Resolved: {i.title}</li>)}
                                                </ul>
                                            )}
                                            {scanDiff.not_compared.length > 0 && <div className="text-[11px] text-slate-500">Not compared (check ran in only one scan): {scanDiff.not_compared.join(', ')}</div>}
                                        </div>
                                    )}
                                </div>
                            )}

                            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                                <div className="lg:col-span-8 space-y-3">
                                    <h2 className="text-sm font-semibold text-white">Findings ({selectedScan?.findings?.length ?? 0})</h2>
                                    {scannerLoading && !selectedScan ? (
                                        <EmptyPanel text="Loading scans..." />
                                    ) : (selectedScan?.findings?.length || 0) === 0 ? (
                                        <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl">
                                            <EmptyPanel text={selectedScan ? 'Zero findings reported for this scan.' : 'Run a scan or select one from history.'} />
                                        </div>
                                    ) : (
                                        selectedScan.findings.map((f) => {
                                            const open = expandedFinding === f.id;
                                            return (
                                                <div key={f.id} className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                                    <button onClick={() => setExpandedFinding(open ? null : f.id)} className="w-full p-4 flex flex-wrap items-center justify-between gap-3 text-left cursor-pointer hover:bg-slate-800/30">
                                                        <div className="flex items-center gap-3">
                                                            <SeverityBadge level={f.severity} />
                                                            <div>
                                                                <div className="text-sm font-medium text-white">{f.title}</div>
                                                                <div className="text-xs font-mono text-slate-400 mt-0.5 uppercase">{f.category}</div>
                                                            </div>
                                                        </div>
                                                        {open ? <ChevronUp className="w-4 h-4 text-slate-400" /> : <ChevronDown className="w-4 h-4 text-slate-400" />}
                                                    </button>
                                                    {open && (
                                                        <div className="px-4 pb-4 pt-2 border-t border-[#1E293B] space-y-3 text-xs">
                                                            <p className="text-slate-300">{f.description}</p>
                                                            <div className="bg-[#060A12] border border-[#1E293B] rounded-lg p-3 font-mono text-cyan-300 whitespace-pre-wrap">{f.recommendation}</div>
                                                        </div>
                                                    )}
                                                </div>
                                            );
                                        })
                                    )}
                                </div>

                                <div className="lg:col-span-4 space-y-3">
                                    <h2 className="text-sm font-semibold text-white flex items-center gap-1.5"><CalendarClock className="w-4 h-4 text-cyan-400" />Scheduled scans</h2>
                                    <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-3 space-y-3 text-xs">
                                        {can('scans:run') && scanAssets.length > 0 && (
                                            <div className="space-y-2">
                                                <div className="flex gap-2">
                                                    <select value={scheduleFreq} onChange={(e) => setScheduleFreq(e.target.value)} aria-label="Schedule frequency" className="px-2 py-1.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white">
                                                        <option value="daily">Daily</option>
                                                        <option value="weekly">Weekly</option>
                                                        <option value="monthly">Monthly</option>
                                                    </select>
                                                    <button onClick={handleCreateSchedule} disabled={scheduleBusy || !scanAuthorized} className="px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer disabled:opacity-50">Schedule this target</button>
                                                </div>
                                                <p className="text-[11px] text-slate-500">Uses the asset, URL and authorization confirmation above. Authorization is re-checked before every run; a run stops if the asset is no longer verified.</p>
                                            </div>
                                        )}
                                        {schedules.length === 0 ? (
                                            <div className="text-slate-500">No scheduled scans.</div>
                                        ) : schedules.map((sch) => (
                                            <div key={sch.id} className="border-t border-[#1E293B] pt-2 first:border-0 first:pt-0 space-y-1">
                                                <div className="flex items-center justify-between gap-2">
                                                    <span className="font-mono text-white truncate" title={sch.target_url}>{sch.target_url}</span>
                                                    <span className={`text-[10px] font-mono uppercase ${sch.enabled ? 'text-emerald-300' : 'text-slate-500'}`}>{sch.enabled ? sch.frequency : 'paused'}</span>
                                                </div>
                                                <div className="text-[11px] text-slate-500">{sch.enabled ? `Next run ${formatDate(sch.next_run_at)}` : 'Paused'}{sch.last_run_at ? ` · last ${formatDate(sch.last_run_at)}` : ''}</div>
                                                {sch.last_error && <div className="text-[11px] text-amber-300">{sch.last_error}</div>}
                                                {can('scans:run') && (
                                                    <div className="flex gap-3 text-[11px]">
                                                        <button onClick={() => handleToggleSchedule(sch)} disabled={scheduleBusy} className="text-cyan-400 hover:text-cyan-300 cursor-pointer disabled:opacity-50">{sch.enabled ? 'Pause' : 'Resume'}</button>
                                                        <button onClick={() => handleDeleteSchedule(sch)} className="text-red-400 hover:text-red-300 cursor-pointer">Delete</button>
                                                    </div>
                                                )}
                                            </div>
                                        ))}
                                    </div>
                                    <h2 className="text-sm font-semibold text-white">Scan History</h2>
                                    <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl divide-y divide-[#1E293B] max-h-[460px] overflow-y-auto">
                                        {scans.length === 0 ? (
                                            <EmptyPanel text="No previous scans." />
                                        ) : (
                                            scans.map((s) => (
                                                <button key={s.id} onClick={() => handleSelectScan(s.id)} className={`w-full p-3 text-left hover:bg-slate-800/40 cursor-pointer flex items-center justify-between gap-2 ${selectedScan?.id === s.id ? 'bg-cyan-500/10' : ''}`}>
                                                    <div className="min-w-0">
                                                        <div className="text-xs font-mono text-white truncate">{s.target_url}</div>
                                                        <div className="text-[11px] font-mono text-slate-400">{formatDate(s.started_at)}</div>
                                                    </div>
                                                    <span className="text-xs font-mono text-cyan-400 shrink-0">{s.security_score ?? '—'}</span>
                                                </button>
                                            ))
                                        )}
                                    </div>
                                </div>
                            </div>
                        </div>
                    )}

                    {/* MINI SIEM */}
                    {orgCtx && can(NAV_PERMS['siem']) && activeNav === 'siem' && (
                        <div className="space-y-5">
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                                <div>
                                    <h1 className="text-xl font-semibold text-white">Mini SIEM — Security Alerts & Login Events</h1>
                                    <p className="text-xs text-slate-400">Real-time brute-force detection alerts and authentication logs. Click any row to inspect JSON.</p>
                                </div>
                                <div className="flex items-center gap-2">
                                    <button onClick={loadSiem} className="px-3 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs text-slate-200 cursor-pointer flex items-center gap-1.5"><RefreshCw className={`w-3.5 h-3.5 ${siemLoading ? 'animate-spin' : ''}`} />Refresh</button>
                                    <button onClick={() => setSiemLive(!siemLive)} className={`px-3.5 py-2 rounded-lg text-xs font-medium flex items-center gap-2 border cursor-pointer ${siemLive ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-300'}`}>
                                        {siemLive ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                                        {siemLive ? 'Auto-Poll ON' : 'Auto-Poll OFF'}
                                    </button>
                                </div>
                            </div>

                            <PanelNotice message={siemError} />

                            <div className="flex flex-wrap items-center justify-between gap-3">
                                <div className="flex gap-2">
                                    <button onClick={() => { setSiemTab('alerts'); setSiemFilter('All'); }} className={`px-3.5 py-1.5 rounded-lg text-xs font-medium border cursor-pointer ${siemTab === 'alerts' ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-400'}`}>Alerts ({siemAlerts.length})</button>
                                    <button onClick={() => { setSiemTab('events'); setSiemFilter('All'); }} className={`px-3.5 py-1.5 rounded-lg text-xs font-medium border cursor-pointer ${siemTab === 'events' ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-400'}`}>Login Events ({siemEvents.length})</button>
                                </div>
                                <div className="flex flex-wrap gap-1.5">
                                    {(siemTab === 'alerts' ? ['All', 'critical', 'high', 'medium', 'low'] : ['All', 'Success', 'Failed']).map((chip) => (
                                        <button key={chip} onClick={() => setSiemFilter(chip)} className={`px-3 py-1.5 rounded-lg text-xs font-medium border capitalize cursor-pointer ${siemFilter === chip ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-400 hover:text-white'}`}>{chip}</button>
                                    ))}
                                    <input value={siemSearch} onChange={(e) => setSiemSearch(e.target.value)} placeholder="Search IP, title, email..." className="px-3 py-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs font-mono text-white focus:outline-none focus:border-cyan-500" />
                                </div>
                            </div>

                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                <div className="overflow-x-auto">
                                    {siemTab === 'alerts' ? (
                                        filteredSiemAlerts.length === 0 ? (
                                            <EmptyPanel text="No security alerts recorded." />
                                        ) : (
                                            <table className="w-full text-left text-xs">
                                                <thead className="bg-[#111827] text-slate-400 uppercase font-mono text-[10px]">
                                                    <tr><th className="px-4 py-3">Time</th><th className="px-4 py-3">Severity</th><th className="px-4 py-3">Source IP</th><th className="px-4 py-3">Title</th><th className="px-4 py-3">Status</th></tr>
                                                </thead>
                                                <tbody className="divide-y divide-[#1E293B]">
                                                    {filteredSiemAlerts.map((a) => (
                                                        <tr key={a.id} onClick={() => setSelectedLog(a)} className="hover:bg-slate-800/40 cursor-pointer transition">
                                                            <td className="px-4 py-2.5 font-mono text-slate-400">{formatDate(a.created_at)}</td>
                                                            <td className="px-4 py-2.5"><SeverityBadge level={a.severity} /></td>
                                                            <td className="px-4 py-2.5 font-mono text-cyan-400">{a.source_ip}</td>
                                                            <td className="px-4 py-2.5 text-white">{a.title}</td>
                                                            <td className="px-4 py-2.5"><SeverityBadge level={a.is_resolved ? 'resolved' : 'open'} /></td>
                                                        </tr>
                                                    ))}
                                                </tbody>
                                            </table>
                                        )
                                    ) : filteredSiemEvents.length === 0 ? (
                                        <EmptyPanel text="No login events recorded." />
                                    ) : (
                                        <table className="w-full text-left text-xs">
                                            <thead className="bg-[#111827] text-slate-400 uppercase font-mono text-[10px]">
                                                <tr><th className="px-4 py-3">Time</th><th className="px-4 py-3">Outcome</th><th className="px-4 py-3">Source IP</th><th className="px-4 py-3">Email Attempted</th></tr>
                                            </thead>
                                            <tbody className="divide-y divide-[#1E293B]">
                                                {filteredSiemEvents.map((ev) => (
                                                    <tr key={ev.id} onClick={() => setSelectedLog(ev)} className="hover:bg-slate-800/40 cursor-pointer transition">
                                                        <td className="px-4 py-2.5 font-mono text-slate-400">{formatDate(ev.created_at)}</td>
                                                        <td className="px-4 py-2.5"><SeverityBadge level={ev.success ? 'success' : 'failed'} /></td>
                                                        <td className="px-4 py-2.5 font-mono text-cyan-400">{ev.ip_address}</td>
                                                        <td className="px-4 py-2.5 font-mono text-white">{ev.email_attempted}</td>
                                                    </tr>
                                                ))}
                                            </tbody>
                                        </table>
                                    )}
                                </div>
                            </div>
                        </div>
                    )}

                    {/* THREAT INTELLIGENCE */}
                    {orgCtx && can(NAV_PERMS['threat-intel']) && activeNav === 'threat-intel' && (
                        <div className="space-y-6">
                            <div>
                                <h1 className="text-xl font-semibold text-white">Threat Intelligence</h1>
                                <p className="text-xs text-slate-400">IP, domain, URL, and file-hash reputation lookup powered by VirusTotal + Redis cache.</p>
                            </div>

                            <PanelNotice message={iocError} />

                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 flex flex-col sm:flex-row gap-3">
                                <select value={iocType} onChange={(e) => setIocType(e.target.value)} className="px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm text-white focus:outline-none focus:border-cyan-500">
                                    <option value="auto">Auto-detect</option>
                                    <option value="ip">IP</option>
                                    <option value="domain">Domain</option>
                                    <option value="url">URL</option>
                                    <option value="hash">File Hash</option>
                                </select>
                                <input value={iocInput} onChange={(e) => setIocInput(e.target.value)} placeholder="Enter IP, domain, URL, or SHA-256 hash..." className="flex-1 px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm font-mono text-white focus:outline-none focus:border-cyan-500" />
                                <button onClick={handleIocLookup} disabled={iocLoading} className="px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-sm font-semibold cursor-pointer disabled:opacity-60 flex items-center gap-2">
                                    {iocLoading && <RefreshCw className="w-4 h-4 animate-spin" />}
                                    Lookup IOC
                                </button>
                            </div>

                            {iocResult && (
                                <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 grid grid-cols-1 md:grid-cols-3 gap-6">
                                    <div>
                                        <div className="text-xs text-slate-400 mb-1 uppercase font-mono">Indicator ({iocResult.lookup_type})</div>
                                        <div className="text-sm font-mono text-white break-all">{iocResult.query_value}</div>
                                        <div className="mt-2"><SeverityBadge level={iocResult.verdict} /></div>
                                    </div>
                                    <div>
                                        <div className="flex justify-between text-xs mb-2">
                                            <span className="text-slate-400">Malicious / Total Engines</span>
                                            <span className="font-mono text-rose-400">{iocResult.malicious_count} / {iocResult.total_engines}</span>
                                        </div>
                                        <div className="h-3 rounded-full bg-[#111827] overflow-hidden">
                                            <div
                                                className={`h-full ${iocResult.malicious_count > 0 ? 'bg-rose-500' : 'bg-emerald-500'}`}
                                                style={{ width: `${iocResult.total_engines ? Math.min(100, (iocResult.malicious_count / iocResult.total_engines) * 100) : 0}%` }}
                                            />
                                        </div>
                                        <div className="text-[11px] font-mono text-slate-400 mt-2">Suspicious: {iocResult.suspicious_count}</div>
                                    </div>
                                    <div className="text-xs space-y-1.5">
                                        <div className="text-slate-400 font-mono">Summary</div>
                                        <p className="text-slate-200">{iocResult.summary}</p>
                                    </div>
                                </div>
                            )}

                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                <div className="p-4 border-b border-[#1E293B] text-sm font-semibold text-white">Lookup History</div>
                                <div className="overflow-x-auto">
                                    {iocHistory.length === 0 ? (
                                        <EmptyPanel text="No threat intelligence lookups yet." />
                                    ) : (
                                        <table className="w-full text-left text-xs">
                                            <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase">
                                                <tr><th className="px-4 py-3">Indicator</th><th className="px-4 py-3">Type</th><th className="px-4 py-3">Verdict</th><th className="px-4 py-3">Detections</th><th className="px-4 py-3">Date</th></tr>
                                            </thead>
                                            <tbody className="divide-y divide-[#1E293B]">
                                                {iocHistory.map((row) => (
                                                    <tr key={row.id} onClick={() => setIocResult(row)} className="hover:bg-slate-800/30 cursor-pointer">
                                                        <td className="px-4 py-3 font-mono text-cyan-400 max-w-xs truncate">{row.query_value}</td>
                                                        <td className="px-4 py-3 text-slate-300 uppercase font-mono">{row.lookup_type}</td>
                                                        <td className="px-4 py-3"><SeverityBadge level={row.verdict} /></td>
                                                        <td className="px-4 py-3 font-mono text-rose-400">{row.malicious_count}/{row.total_engines}</td>
                                                        <td className="px-4 py-3 font-mono text-slate-400">{formatDate(row.created_at)}</td>
                                                    </tr>
                                                ))}
                                            </tbody>
                                        </table>
                                    )}
                                </div>
                            </div>
                        </div>
                    )}

                    {/* DIGITAL FORENSICS */}
                    {orgCtx && can(NAV_PERMS['forensics']) && activeNav === 'forensics' && (
                        <div className="space-y-6">
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                                <div>
                                    <h1 className="text-xl font-semibold text-white">Digital Forensics Workspace</h1>
                                    <p className="text-xs text-slate-400">Upload files (max 25MB) for MD5/SHA-1/SHA-256 hashing, EXIF/GPS inspection, and integrity verification.</p>
                                </div>
                                <div>
                                    <input ref={forensicsInputRef} type="file" className="hidden" onChange={handleForensicsUpload} />
                                    <button onClick={() => forensicsInputRef.current?.click()} disabled={forensicsUploading} className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold flex items-center gap-2 cursor-pointer disabled:opacity-60">
                                        {forensicsUploading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Upload className="w-4 h-4" />}
                                        {forensicsUploading ? 'Analyzing...' : 'Analyze File'}
                                    </button>
                                </div>
                            </div>

                            <PanelNotice message={forensicsError} />

                            {forensicsLoading && forensicsRecords.length === 0 ? (
                                <EmptyPanel text="Loading forensics records..." />
                            ) : forensicsRecords.length === 0 ? (
                                <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl">
                                    <EmptyPanel text="No files analyzed yet. Upload a file to compute hashes and inspect metadata." />
                                </div>
                            ) : (
                                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                                    {forensicsRecords.map((item) => (
                                        <div key={item.id} onClick={() => { setSelectedForensics(item); setVerifyResult(null); }} className={`bg-[#0B1120] border rounded-xl p-5 space-y-3 cursor-pointer transition ${selectedForensics?.id === item.id ? 'border-cyan-500/60' : 'border-[#1E293B] hover:border-slate-600'}`}>
                                            <div className="flex items-center justify-between gap-2">
                                                <span className="font-mono text-[11px] text-slate-400">{formatDate(item.created_at)}</span>
                                                <div className="flex items-center gap-1.5">
                                                    {item.has_gps_data && <SeverityBadge level="warning" />}
                                                    {item.threat_verdict && <SeverityBadge level={item.threat_verdict} />}
                                                </div>
                                            </div>
                                            <div className="text-sm font-semibold text-white font-mono truncate">{item.filename}</div>
                                            <div className="text-xs text-slate-400">{item.mime_type} • {formatBytes(item.file_size_bytes)}</div>
                                            <div className="p-2 rounded bg-[#060A12] border border-[#1E293B] font-mono text-[10px] text-slate-400 break-all">SHA-256: {item.sha256_hash}</div>
                                        </div>
                                    ))}
                                </div>
                            )}

                            {selectedForensics && (
                                <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 space-y-4">
                                    <div className="flex flex-wrap items-center justify-between gap-3">
                                        <div>
                                            <h2 className="text-sm font-semibold text-white font-mono">{selectedForensics.filename}</h2>
                                            <p className="text-xs text-slate-400">MD5: {selectedForensics.md5_hash} • SHA-1: {selectedForensics.sha1_hash}</p>
                                        </div>
                                        <div>
                                            <input ref={verifyInputRef} type="file" className="hidden" onChange={handleVerifyUpload} />
                                            <button onClick={() => verifyInputRef.current?.click()} className="px-3.5 py-2 rounded-lg bg-[#111827] border border-[#1E293B] hover:border-cyan-500/40 text-xs text-cyan-400 flex items-center gap-1.5 cursor-pointer">
                                                <ShieldCheck className="w-3.5 h-3.5" />Verify Integrity
                                            </button>
                                        </div>
                                    </div>
                                    {selectedForensics.has_gps_data && (
                                        <PanelNotice type="warning" message="Privacy alert: EXIF GPS location coordinates were detected in this file's metadata." />
                                    )}
                                    {verifyResult && (
                                        <div className={`p-3 rounded-lg border text-xs font-mono ${verifyResult.is_match ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300' : 'bg-rose-500/10 border-rose-500/30 text-rose-300'}`}>
                                            {verifyResult.is_match ? 'MATCH: Uploaded file SHA-256 matches original evidence.' : `MISMATCH: Expected ${verifyResult.original_sha256}, got ${verifyResult.uploaded_sha256}`}
                                        </div>
                                    )}
                                    <pre className="bg-[#060A12] border border-[#1E293B] rounded-lg p-4 font-mono text-xs text-cyan-300/90 overflow-x-auto">{JSON.stringify(parsedForensicsMeta, null, 2)}</pre>
                                </div>
                            )}
                        </div>
                    )}

                    {/* PHISHING DETECTION */}
                    {orgCtx && can(NAV_PERMS['phishing']) && activeNav === 'phishing' && (
                        <div className="space-y-6">
                            <div>
                                <h1 className="text-xl font-semibold text-white">Phishing Detection</h1>
                                <p className="text-xs text-slate-400">Analyze suspicious URLs and raw email headers/bodies for phishing heuristics and AI explanations.</p>
                            </div>

                            <PanelNotice message={phishError} />

                            <div className="flex gap-2">
                                {['url', 'email'].map((m) => (
                                    <button key={m} onClick={() => setPhishMode(m)} className={`px-4 py-2 rounded-lg text-xs font-medium uppercase border cursor-pointer ${phishMode === m ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-400'}`}>{m} Analysis</button>
                                ))}
                            </div>

                            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                                <div className="lg:col-span-8 bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 space-y-4">
                                    <textarea
                                        rows={4}
                                        value={phishInput}
                                        onChange={(e) => setPhishInput(e.target.value)}
                                        placeholder={phishMode === 'url' ? 'https://secure-login-verify.example/auth' : 'Paste raw email source (From, Reply-To, Subject, body)...'}
                                        className="w-full px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs font-mono text-white focus:outline-none focus:border-cyan-500"
                                    />
                                    <button onClick={handlePhishingAnalyze} disabled={phishLoading} className="px-5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer disabled:opacity-60 flex items-center gap-2">
                                        {phishLoading && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                                        {phishLoading ? 'Analyzing...' : 'Analyze Payload'}
                                    </button>

                                    {phishResult && (
                                        <div className="space-y-2.5 pt-2 border-t border-[#1E293B]">
                                            {phishResult.ai_explanation && (
                                                <div className="p-3 rounded-lg bg-[#111827] border border-[#1E293B] text-xs text-slate-200">{phishResult.ai_explanation}</div>
                                            )}
                                            {parsedPhishFindings.length === 0 ? (
                                                <div className="text-xs text-emerald-400 font-mono">No suspicious phishing indicators detected.</div>
                                            ) : (
                                                parsedPhishFindings.map((flag, i) => (
                                                    <div key={i} className="flex items-start gap-2 p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/20 text-xs text-rose-300">
                                                        <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                                                        <div>
                                                            <div className="font-semibold">{flag.title}</div>
                                                            {flag.description && <div className="text-rose-200/80 mt-0.5">{flag.description}</div>}
                                                        </div>
                                                    </div>
                                                ))
                                            )}
                                        </div>
                                    )}
                                </div>
                                <div className="lg:col-span-4 bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 flex flex-col items-center justify-center">
                                    <RadialGauge score={phishResult?.risk_score ?? 0} label="Risk Score" color={(phishResult?.risk_score ?? 0) >= 60 ? '#EF4444' : '#06B6D4'} />
                                    <span className="mt-3 text-xs font-mono text-slate-300 uppercase font-semibold">
                                        {phishResult ? `VERDICT: ${phishResult.risk_level}` : 'Awaiting analysis'}
                                    </span>
                                </div>
                            </div>

                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                <div className="p-4 border-b border-[#1E293B] text-sm font-semibold text-white">Recent Phishing Analyses</div>
                                {phishHistory.length === 0 ? (
                                    <EmptyPanel text="No phishing analyses recorded yet." />
                                ) : (
                                    <div className="divide-y divide-[#1E293B]">
                                        {phishHistory.map((item) => (
                                            <button key={item.id} onClick={() => setPhishResult(item)} className="w-full p-3.5 text-left hover:bg-slate-800/30 flex items-center justify-between gap-3 cursor-pointer text-xs">
                                                <div className="min-w-0">
                                                    <div className="font-mono text-white truncate">{item.input_preview}</div>
                                                    <div className="text-slate-400 font-mono text-[11px] uppercase">{item.analysis_type} • {formatDate(item.created_at)}</div>
                                                </div>
                                                <div className="flex items-center gap-2 shrink-0">
                                                    <span className="font-mono text-slate-300">{item.risk_score}/100</span>
                                                    <SeverityBadge level={item.risk_level} />
                                                </div>
                                            </button>
                                        ))}
                                    </div>
                                )}
                            </div>
                        </div>
                    )}

                    {/* NETWORK MONITORING */}
                    {orgCtx && can(NAV_PERMS['network']) && activeNav === 'network' && (
                        <div className="space-y-6">
                            <div>
                                <h1 className="text-xl font-semibold text-white">Network Monitoring</h1>
                                <p className="text-xs text-slate-400">TCP connect host discovery for private RFC1918 ranges (max /27). Runs from the server, so it is disabled on hosted deployments until on-premises collectors ship.</p>
                            </div>

                            <PanelNotice message={netError} />

                            {canNetworkScan && (
                                <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 flex flex-col sm:flex-row gap-3">
                                    <input value={netRange} onChange={(e) => setNetRange(e.target.value)} placeholder="192.168.1.0/28" className="flex-1 px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm font-mono text-white focus:outline-none focus:border-cyan-500" />
                                    <button onClick={handleRunNetworkScan} disabled={netScanning} className="px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-sm font-semibold cursor-pointer disabled:opacity-60 flex items-center gap-2">
                                        {netScanning && <RefreshCw className="w-4 h-4 animate-spin" />}
                                        {netScanning ? 'Scanning...' : 'Run Network Scan'}
                                    </button>
                                </div>
                            )}

                            {selectedNetScan && (
                                <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-[#1E293B] flex items-center justify-between text-xs">
                                        <span className="font-mono text-white">Target: <span className="text-cyan-400">{selectedNetScan.target_range}</span> ({selectedNetScan.hosts_up}/{selectedNetScan.hosts_scanned} up)</span>
                                        <SeverityBadge level={selectedNetScan.status} />
                                    </div>
                                    {(selectedNetScan.hosts?.length || 0) === 0 ? (
                                        <EmptyPanel text="No live hosts discovered in this scan." />
                                    ) : (
                                        <div className="overflow-x-auto">
                                            <table className="w-full text-left text-xs">
                                                <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase">
                                                    <tr><th className="px-4 py-3">IP Address</th><th className="px-4 py-3">Hostname</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Open Ports</th></tr>
                                                </thead>
                                                <tbody className="divide-y divide-[#1E293B]">
                                                    {selectedNetScan.hosts.map((h) => {
                                                        const ports = safeJsonParse(h.open_ports_json, []);
                                                        return (
                                                            <tr key={h.id} className="hover:bg-slate-800/30">
                                                                <td className="px-4 py-3 font-mono text-cyan-400">{h.ip_address}</td>
                                                                <td className="px-4 py-3 font-mono text-white">{h.hostname || '—'}</td>
                                                                <td className="px-4 py-3"><SeverityBadge level={h.is_up ? 'online' : 'closed'} /></td>
                                                                <td className="px-4 py-3 font-mono text-slate-300">{Array.isArray(ports) && ports.length ? ports.join(', ') : 'None'}</td>
                                                            </tr>
                                                        );
                                                    })}
                                                </tbody>
                                            </table>
                                        </div>
                                    )}
                                </div>
                            )}

                            {canNetworkRead && (
                                <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                    <div className="p-4 border-b border-[#1E293B] text-sm font-semibold text-white">Network Scan History</div>
                                    {netLoading && netScans.length === 0 ? (
                                        <EmptyPanel text="Loading network scans..." />
                                    ) : netScans.length === 0 ? (
                                        <EmptyPanel text="No network scans recorded yet." />
                                    ) : (
                                        <div className="divide-y divide-[#1E293B]">
                                            {netScans.map((s) => (
                                                <button key={s.id} onClick={() => handleSelectNetScan(s.id)} className="w-full p-3.5 text-left hover:bg-slate-800/30 flex items-center justify-between text-xs cursor-pointer">
                                                    <span className="font-mono text-cyan-400">{s.target_range}</span>
                                                    <span className="font-mono text-slate-300">{s.hosts_up}/{s.hosts_scanned} up • {formatDate(s.created_at)}</span>
                                                </button>
                                            ))}
                                        </div>
                                    )}
                                </div>
                            )}
                        </div>
                    )}

                    {/* AI ASSISTANT */}
                    {orgCtx && can(NAV_PERMS['ai-assistant']) && activeNav === 'ai-assistant' && (
                        <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl flex flex-col h-[calc(100vh-140px)] min-h-[520px] overflow-hidden">
                            <div className="p-4 border-b border-[#1E293B] flex items-center justify-between">
                                <div className="flex items-center gap-2"><Sparkles className="w-4 h-4 text-cyan-400" /><span className="text-sm font-semibold text-white">AI Security Assistant</span></div>
                                <button onClick={handleClearChat} className="text-xs text-slate-400 hover:text-rose-400 flex items-center gap-1 cursor-pointer"><Trash2 className="w-3.5 h-3.5" />Clear</button>
                            </div>
                            {chatError && <div className="p-3"><PanelNotice message={chatError} /></div>}
                            <div className="flex-1 overflow-y-auto p-4 space-y-4">
                                {chatLoading ? (
                                    <EmptyPanel text="Loading conversation history..." />
                                ) : chatMessages.length === 0 ? (
                                    <EmptyPanel text="Ask about your live scan findings, SIEM alerts, threat intel verdicts, or remediation steps." />
                                ) : (
                                    chatMessages.map((m, idx) => {
                                        const blocks = parseMessageBlocks(m.content);
                                        return (
                                            <div key={m.id || idx} className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                                                <div className={`max-w-[85%] rounded-xl p-3.5 text-xs space-y-2 ${m.role === 'user' ? 'bg-cyan-500/20 border border-cyan-500/30 text-white' : 'bg-[#111827] border border-[#1E293B] text-slate-200'}`}>
                                                    {blocks.map((blk, bIdx) =>
                                                        blk.type === 'code' ? (
                                                            <div key={bIdx} className="relative bg-[#060A12] border border-[#1E293B] rounded-lg p-3 font-mono text-cyan-300 overflow-x-auto whitespace-pre">
                                                                <button onClick={() => { navigator.clipboard?.writeText(blk.value); setCopiedIdx(`${idx}-${bIdx}`); setTimeout(() => setCopiedIdx(null), 1500); showToast('Copied command'); }} className="absolute top-2 right-2 p-1 rounded bg-slate-800 text-slate-300 hover:text-white cursor-pointer">
                                                                    {copiedIdx === `${idx}-${bIdx}` ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                                                                </button>
                                                                {blk.value}
                                                            </div>
                                                        ) : (
                                                            <p key={bIdx} className="whitespace-pre-wrap leading-relaxed">{blk.value}</p>
                                                        )
                                                    )}
                                                </div>
                                            </div>
                                        );
                                    })
                                )}
                            </div>
                            <div className="p-3 border-t border-[#1E293B] space-y-2.5">
                                <div className="flex flex-wrap gap-1.5">
                                    {['Summarize my latest scan posture', 'Review open SIEM alerts', 'Recommend top remediations'].map((chip) => (
                                        <button key={chip} onClick={() => handleSendAiPrompt(chip)} className="px-2.5 py-1 rounded-full bg-[#111827] border border-[#1E293B] hover:border-cyan-500/40 text-[11px] text-slate-300 cursor-pointer">{chip}</button>
                                    ))}
                                </div>
                                <div className="flex gap-2">
                                    <input value={chatInput} onChange={(e) => setChatInput(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && handleSendAiPrompt()} placeholder="Ask about your live security telemetry..." className="flex-1 px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500" />
                                    <button onClick={() => handleSendAiPrompt()} disabled={chatSending} className="px-4 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] cursor-pointer disabled:opacity-60">
                                        {chatSending ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Send className="w-4 h-4" />}
                                    </button>
                                </div>
                            </div>
                        </div>
                    )}

                    {/* INCIDENTS */}
                    {orgCtx && can(NAV_PERMS['incidents']) && activeNav === 'incidents' && (
                        <div className="space-y-5">
                            <div>
                                <h1 className="text-xl font-semibold text-white">Incident Management</h1>
                                <p className="text-xs text-slate-400">Create incidents, inspect investigation notes, and transition workflow status.</p>
                            </div>

                            <PanelNotice message={incError} />

                            <form onSubmit={handleCreateIncident} className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-4 grid grid-cols-1 md:grid-cols-12 gap-3">
                                <input value={newIncTitle} onChange={(e) => setNewIncTitle(e.target.value)} required placeholder="Incident title..." className="md:col-span-4 px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500" />
                                <input value={newIncDesc} onChange={(e) => setNewIncDesc(e.target.value)} required placeholder="Description..." className="md:col-span-5 px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500" />
                                <select value={newIncSeverity} onChange={(e) => setNewIncSeverity(e.target.value)} className="md:col-span-1 px-2.5 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white">
                                    <option value="low">Low</option>
                                    <option value="medium">Medium</option>
                                    <option value="high">High</option>
                                    <option value="critical">Critical</option>
                                </select>
                                <button type="submit" disabled={creatingInc} className="md:col-span-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold flex items-center justify-center gap-1.5 cursor-pointer disabled:opacity-60">
                                    <Plus className="w-3.5 h-3.5" />Create
                                </button>
                            </form>

                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                {incLoading && incidents.length === 0 ? (
                                    <EmptyPanel text="Loading incidents..." />
                                ) : incidents.length === 0 ? (
                                    <EmptyPanel text="No incidents created yet." />
                                ) : (
                                    <table className="w-full text-left text-xs">
                                        <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase">
                                            <tr><th className="px-4 py-3">Title</th><th className="px-4 py-3">Severity</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Created</th></tr>
                                        </thead>
                                        <tbody className="divide-y divide-[#1E293B]">
                                            {incidents.map((inc) => (
                                                <tr key={inc.id} onClick={() => handleOpenIncident(inc.id)} className="hover:bg-slate-800/30 cursor-pointer">
                                                    <td className="px-4 py-3 text-white font-medium">{inc.title}</td>
                                                    <td className="px-4 py-3"><SeverityBadge level={inc.severity} /></td>
                                                    <td className="px-4 py-3"><SeverityBadge level={inc.status} /></td>
                                                    <td className="px-4 py-3 font-mono text-slate-400">{formatDate(inc.created_at)}</td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                )}
                            </div>
                        </div>
                    )}

                    {/* REPORTS */}
                    {orgCtx && can(NAV_PERMS['reports']) && activeNav === 'reports' && (
                        <div className="space-y-5">
                            <div>
                                <h1 className="text-xl font-semibold text-white">Security Reports</h1>
                                <p className="text-xs text-slate-400">Generate executive PDF security summaries and CSV exports from live platform data.</p>
                            </div>

                            <PanelNotice message={reportsError} />

                            {reportsLoading && !reportSummary ? (
                                <EmptyPanel text="Loading report summary..." />
                            ) : reportSummary && (
                                <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
                                    {[
                                        { l: 'Avg Score', v: reportSummary.average_security_score ?? '—' },
                                        { l: 'Total Scans', v: reportSummary.total_scans },
                                        { l: 'Total Alerts', v: reportSummary.total_alerts },
                                        { l: 'Unresolved Alerts', v: reportSummary.unresolved_alerts },
                                        { l: 'Total Incidents', v: reportSummary.total_incidents },
                                        { l: 'Open Incidents', v: reportSummary.open_incidents },
                                    ].map((stat) => (
                                        <div key={stat.l} className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-4">
                                            <div className="text-[11px] text-slate-400">{stat.l}</div>
                                            <div className="text-xl font-bold font-mono text-white mt-1">{stat.v}</div>
                                        </div>
                                    ))}
                                </div>
                            )}

                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                                <div>
                                    <h3 className="text-sm font-semibold text-white">Executive Security Audit Report (PDF)</h3>
                                    <p className="text-xs text-slate-400 mt-0.5">Comprehensive PDF summary across scans, SIEM alerts, and incidents.</p>
                                </div>
                                <button onClick={() => handleExportReport('pdf')} disabled={downloadingReport === 'pdf'} className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold flex items-center gap-2 cursor-pointer disabled:opacity-60">
                                    <Download className="w-3.5 h-3.5" />{downloadingReport === 'pdf' ? 'Generating...' : 'Download PDF'}
                                </button>
                            </div>

                            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
                                {REPORT_CSV_TYPES.map((rep) => (
                                    <div key={rep.id} className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 flex flex-col justify-between gap-4">
                                        <div>
                                            <FileText className="w-5 h-5 text-cyan-400 mb-2" />
                                            <h3 className="text-sm font-semibold text-white">{rep.label}</h3>
                                        </div>
                                        <button onClick={() => handleExportReport(rep.id)} disabled={downloadingReport === rep.id} className="w-full py-2 rounded-lg bg-[#111827] border border-[#1E293B] hover:border-cyan-500/40 text-xs text-white cursor-pointer disabled:opacity-60">
                                            {downloadingReport === rep.id ? 'Exporting...' : 'Download CSV'}
                                        </button>
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}

                    {/* ANALYTICS */}
                    {orgCtx && can(NAV_PERMS['analytics']) && activeNav === 'analytics' && (
                        <div className="space-y-5">
                            <div className="flex flex-wrap items-center justify-between gap-3">
                                <div>
                                    <h1 className="text-xl font-semibold text-white">Security Analytics</h1>
                                    <p className="text-xs text-slate-400">Platform-wide executive KPIs, alert/incident trends, and severity distributions.</p>
                                </div>
                                {canAnalytics && (
                                    <div className="flex bg-[#0B1120] border border-[#1E293B] rounded-lg p-0.5 text-xs font-mono">
                                        {[7, 30, 90].map((d) => (
                                            <button key={d} onClick={() => setAnalyticsDays(d)} className={`px-2.5 py-1 rounded-md cursor-pointer ${analyticsDays === d ? 'bg-cyan-500/20 text-cyan-400' : 'text-slate-400 hover:text-white'}`}>{d}D</button>
                                        ))}
                                    </div>
                                )}
                            </div>

                            <PanelNotice message={analyticsError} />

                            {analyticsLoading && !analyticsData ? (
                                <EmptyPanel text="Loading analytics..." />
                            ) : analyticsData && (
                                <>
                                    <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                                        {[
                                            { l: 'Total Users', v: analyticsData.executive_summary?.total_users ?? 0 },
                                            { l: 'Completed Scans', v: analyticsData.executive_summary?.total_scans ?? 0 },
                                            { l: 'Avg Score', v: analyticsData.executive_summary?.average_security_score ?? '—' },
                                            { l: 'Total Alerts', v: analyticsData.executive_summary?.total_alerts ?? 0 },
                                            { l: 'Total Incidents', v: analyticsData.executive_summary?.total_incidents ?? 0 },
                                            { l: 'Resolution Rate', v: analyticsData.executive_summary?.incident_resolution_rate_percent != null ? `${analyticsData.executive_summary.incident_resolution_rate_percent}%` : '—' },
                                        ].map((m) => (
                                            <div key={m.l} className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-4">
                                                <div className="text-[11px] text-slate-400">{m.l}</div>
                                                <div className="text-xl font-bold font-mono text-white mt-1.5">{m.v}</div>
                                            </div>
                                        ))}
                                    </div>

                                    <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5">
                                        <h2 className="text-sm font-semibold text-white mb-3">Alerts vs Incidents ({analyticsDays}d)</h2>
                                        <AreaLineChart
                                            labels={(analyticsData.alert_trend || []).map((d) => d.date.slice(5))}
                                            primary={(analyticsData.alert_trend || []).map((d) => d.count)}
                                            secondary={(analyticsData.incident_trend || []).map((d) => d.count)}
                                        />
                                    </div>

                                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                                        {[
                                            { title: 'Scan Score Distribution', data: analyticsData.scan_score_distribution },
                                            { title: 'Finding Severities', data: analyticsData.finding_severity_distribution },
                                            { title: 'Alert Severities', data: analyticsData.alert_severity_distribution },
                                            { title: 'Phishing Risk Levels', data: analyticsData.phishing_risk_distribution },
                                        ].map((dist) => {
                                            const entries = Object.entries(dist.data || {});
                                            const total = entries.reduce((acc, [, v]) => acc + v, 0) || 1;
                                            return (
                                                <div key={dist.title} className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 space-y-3">
                                                    <h3 className="text-sm font-semibold text-white">{dist.title}</h3>
                                                    {entries.length === 0 ? (
                                                        <EmptyPanel text="No data yet." />
                                                    ) : (
                                                        entries.map(([k, v]) => (
                                                            <div key={k} className="text-xs">
                                                                <div className="flex justify-between mb-1"><span className="text-slate-300 capitalize">{k}</span><span className="font-mono text-slate-400">{v}</span></div>
                                                                <div className="h-2 rounded-full bg-[#111827] overflow-hidden"><div className="h-full bg-cyan-500 rounded-full" style={{ width: `${Math.round((v / total) * 100)}%` }} /></div>
                                                            </div>
                                                        ))
                                                    )}
                                                </div>
                                            );
                                        })}
                                    </div>
                                </>
                            )}
                        </div>
                    )}

                    {/* ADMINISTRATION */}
                    {activeNav === 'admin' && (
                        <div className="space-y-5">
                            <div>
                                <h1 className="text-xl font-semibold text-white">Platform Administration</h1>
                                <p className="text-xs text-slate-400">Platform super-admin only: user accounts across all organizations, platform settings, and the platform-level audit log. Team roles inside an organization are managed under Team &amp; Organization.</p>
                            </div>

                            <PanelNotice message={adminError} />

                            {isAdmin && (
                                <>
                                    <AdminPlansPanel showToast={showToast} />
                                    <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                        <div className="p-4 border-b border-[#1E293B] text-sm font-semibold text-white">Users ({adminUsers.length})</div>
                                        {adminLoading && adminUsers.length === 0 ? (
                                            <EmptyPanel text="Loading users..." />
                                        ) : (
                                            <div className="overflow-x-auto">
                                                <table className="w-full text-left text-xs">
                                                    <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase">
                                                        <tr><th className="px-4 py-3">User</th><th className="px-4 py-3">Role</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Action</th></tr>
                                                    </thead>
                                                    <tbody className="divide-y divide-[#1E293B]">
                                                        {adminUsers.map((u) => {
                                                            const isSelf = u.id === currentUser?.id;
                                                            return (
                                                                <tr key={u.id} className="hover:bg-slate-800/30">
                                                                    <td className="px-4 py-3"><div className="text-white font-medium">{u.full_name}</div><div className="font-mono text-slate-400 text-[11px]">{u.email}</div></td>
                                                                    <td className="px-4 py-3">
                                                                        <select
                                                                            value={u.role}
                                                                            disabled={isSelf}
                                                                            onChange={(e) => handleUpdateUser(u.id, { role: e.target.value })}
                                                                            className="px-2.5 py-1 rounded bg-[#060A12] border border-[#1E293B] text-xs text-white disabled:opacity-50"
                                                                        >
                                                                            <option value="viewer">viewer</option>
                                                                            <option value="analyst">analyst</option>
                                                                            <option value="admin">admin</option>
                                                                        </select>
                                                                    </td>
                                                                    <td className="px-4 py-3"><SeverityBadge level={u.is_active ? 'active' : 'disabled'} /></td>
                                                                    <td className="px-4 py-3">
                                                                        <button
                                                                            disabled={isSelf}
                                                                            onClick={() => handleUpdateUser(u.id, { is_active: !u.is_active })}
                                                                            className="px-2.5 py-1 rounded bg-[#111827] border border-[#1E293B] hover:border-cyan-500/40 text-xs text-slate-200 cursor-pointer disabled:opacity-40"
                                                                        >
                                                                            {isSelf ? 'Current Admin' : u.is_active ? 'Deactivate' : 'Activate'}
                                                                        </button>
                                                                    </td>
                                                                </tr>
                                                            );
                                                        })}
                                                    </tbody>
                                                </table>
                                            </div>
                                        )}
                                    </div>

                                    <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                        <div className="p-4 border-b border-[#1E293B] text-sm font-semibold text-white">Audit Log</div>
                                        {auditLogs.length === 0 ? (
                                            <EmptyPanel text="No administrative actions logged yet." />
                                        ) : (
                                            <div className="divide-y divide-[#1E293B] max-h-72 overflow-y-auto">
                                                {auditLogs.map((log) => (
                                                    <div key={log.id} className="p-3.5 text-xs flex flex-wrap items-center justify-between gap-2">
                                                        <div>
                                                            <span className="font-mono text-cyan-400">{log.action}</span>
                                                            <span className="text-slate-300 ml-2">{log.details}</span>
                                                        </div>
                                                        <span className="font-mono text-slate-400 text-[11px]">{formatDate(log.created_at)}</span>
                                                    </div>
                                                ))}
                                            </div>
                                        )}
                                    </div>
                                </>
                            )}
                        </div>
                    )}

                    {/* SETTINGS */}
                    {activeNav === 'settings' && (
                        <div className="space-y-5 max-w-4xl">
                            <div>
                                <h1 className="text-xl font-semibold text-white">Platform Settings</h1>
                                <p className="text-xs text-slate-400">Personal appearance preferences, SIEM thresholds, and platform metadata.</p>
                            </div>

                            <AppearanceSettings />

                            <PanelNotice message={adminError} />

                            {isAdmin && (
                                <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 space-y-4">
                                    {adminSettings.length === 0 ? (
                                        <EmptyPanel text={adminLoading ? 'Loading settings...' : 'No platform settings found.'} />
                                    ) : (
                                        adminSettings.map((s) => (
                                            <div key={s.key} className="space-y-1.5 pb-4 border-b border-[#1E293B] last:border-b-0 last:pb-0">
                                                <div className="flex items-center justify-between">
                                                    <span className="text-xs font-mono font-semibold text-white">{s.key}</span>
                                                    <span className="text-[11px] text-slate-400">{formatDate(s.updated_at)}</span>
                                                </div>
                                                <p className="text-[11px] text-slate-400">{s.description}</p>
                                                <div className="flex gap-2 pt-1">
                                                    <input
                                                        value={settingDrafts[s.key] ?? ''}
                                                        onChange={(e) => setSettingDrafts((prev) => ({ ...prev, [s.key]: e.target.value }))}
                                                        className="flex-1 px-3 py-1.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs font-mono text-white focus:outline-none focus:border-cyan-500"
                                                    />
                                                    <button onClick={() => handleSaveSetting(s.key)} className="px-3.5 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer">Save</button>
                                                </div>
                                            </div>
                                        ))
                                    )}
                                </div>
                            )}

                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 space-y-3 text-xs">
                                <div className="font-semibold text-white">External Integrations (Configured via Server Environment)</div>
                                <div className="flex justify-between text-slate-400 font-mono"><span>VirusTotal API</span><span>VIRUSTOTAL_API_KEY</span></div>
                                <div className="flex justify-between text-slate-400 font-mono"><span>AI Provider (Groq / OpenAI-compatible)</span><span>AI_API_KEY</span></div>
                            </div>
                        </div>
                    )}
                </main>
            </div>

            {/* GLOBAL SEARCH MODAL (Cmd/Ctrl+K) */}
            {searchOpen && (
                <div className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-start justify-center pt-20 p-4" onClick={() => setSearchOpen(false)}>
                    <div className="w-full max-w-lg bg-[#0B1120] border border-[#1E293B] rounded-2xl shadow-2xl overflow-hidden" onClick={(e) => e.stopPropagation()}>
                        <div className="flex items-center gap-3 p-4 border-b border-[#1E293B]">
                            <Search className="w-4 h-4 text-slate-400" />
                            <input autoFocus value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} placeholder="Jump to module..." className="flex-1 bg-transparent text-sm text-white focus:outline-none" />
                            <button onClick={() => setSearchOpen(false)} className="text-slate-400 hover:text-white"><X className="w-4 h-4" /></button>
                        </div>
                        <div className="p-2 max-h-64 overflow-y-auto space-y-1">
                            {visibleNavGroups.flatMap((g) => g.items).filter((i) => i.label.toLowerCase().includes(searchQuery.toLowerCase())).map((i) => {
                                const Icon = i.icon;
                                return (
                                    <button key={i.id} onClick={() => { setActiveNav(i.id); setSearchOpen(false); setSearchQuery(''); }} className="w-full flex items-center gap-3 px-3 py-2 rounded-lg text-xs text-slate-200 hover:bg-slate-800 cursor-pointer">
                                        <Icon className="w-4 h-4 text-cyan-400" />{i.label}
                                    </button>
                                );
                            })}
                        </div>
                    </div>
                </div>
            )}

            {/* SIEM LOG JSON DRAWER */}
            {selectedLog && (
                <div className="fixed inset-0 z-50 bg-black/50 backdrop-blur-sm flex justify-end" onClick={() => setSelectedLog(null)}>
                    <div className="w-full max-w-md bg-[#0B1120] border-l border-[#1E293B] h-full p-5 overflow-y-auto space-y-4" onClick={(e) => e.stopPropagation()}>
                        <div className="flex items-center justify-between">
                            <h3 className="text-sm font-semibold text-white font-mono truncate">{selectedLog.id}</h3>
                            <button onClick={() => setSelectedLog(null)} className="text-slate-400 hover:text-white"><X className="w-5 h-5" /></button>
                        </div>
                        <SeverityBadge level={selectedLog.severity || (selectedLog.success ? 'success' : 'failed')} />
                        <pre className="p-4 rounded-xl bg-[#060A12] border border-[#1E293B] text-xs font-mono text-cyan-300 overflow-x-auto">{JSON.stringify(selectedLog, null, 2)}</pre>
                    </div>
                </div>
            )}

            {/* INCIDENT DETAIL DRAWER */}
            {selectedIncident && (
                <div className="fixed inset-0 z-50 bg-black/50 backdrop-blur-sm flex justify-end" onClick={() => setSelectedIncident(null)}>
                    <div className="w-full max-w-lg bg-[#0B1120] border-l border-[#1E293B] h-full p-5 overflow-y-auto space-y-4" onClick={(e) => e.stopPropagation()}>
                        <div className="flex items-center justify-between gap-2">
                            <h3 className="text-sm font-semibold text-white">{selectedIncident.title}</h3>
                            <button onClick={() => setSelectedIncident(null)} className="text-slate-400 hover:text-white"><X className="w-5 h-5" /></button>
                        </div>
                        <div className="flex items-center gap-2">
                            <SeverityBadge level={selectedIncident.severity} />
                            <SeverityBadge level={selectedIncident.status} />
                        </div>
                        <p className="text-xs text-slate-300 whitespace-pre-wrap">{selectedIncident.description}</p>

                        {canManageIncidents && (
                            <div className="pt-3 border-t border-[#1E293B] space-y-2">
                                <div className="text-[11px] font-mono text-slate-400 uppercase">Transition Status</div>
                                <div className="flex flex-wrap gap-2">
                                    {(INCIDENT_TRANSITIONS[selectedIncident.status] || []).map((next) => (
                                        <button key={next} onClick={() => handleIncidentTransition(selectedIncident.id, next)} className="px-3 py-1.5 rounded-lg bg-[#111827] border border-[#1E293B] hover:border-cyan-500/40 text-xs text-cyan-400 capitalize cursor-pointer">
                                            Move to {next}
                                        </button>
                                    ))}
                                </div>
                            </div>
                        )}

                        <div className="pt-3 border-t border-[#1E293B] space-y-3">
                            <div className="text-[11px] font-mono text-slate-400 uppercase">Investigation Notes ({selectedIncident.notes?.length ?? 0})</div>
                            <div className="space-y-2">
                                {(selectedIncident.notes || []).map((n) => (
                                    <div key={n.id} className="p-3 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs space-y-1">
                                        <div className="text-slate-200 whitespace-pre-wrap">{n.content}</div>
                                        <div className="text-[10px] font-mono text-slate-500">{formatDate(n.created_at)}</div>
                                    </div>
                                ))}
                            </div>
                            <form onSubmit={handleAddIncidentNote} className="flex gap-2">
                                <input value={noteInput} onChange={(e) => setNoteInput(e.target.value)} placeholder="Add investigation note..." className="flex-1 px-3 py-2 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500" />
                                <button type="submit" className="px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer">Add</button>
                            </form>
                        </div>
                    </div>
                </div>
            )}

            {/* TOAST */}
            {toast && (
                <div className={`fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-xl bg-[#111827] border text-xs text-white shadow-2xl flex items-center gap-2 ${toast.type === 'error' ? 'border-rose-500/40' : toast.type === 'warning' ? 'border-amber-500/40' : 'border-cyan-500/40'}`}>
                    {toast.type === 'error' ? <AlertCircle className="w-4 h-4 text-rose-400 shrink-0" /> : <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />}
                    <span>{toast.message}</span>
                </div>
            )}
        </div>
    );
}
