import React, { useState, useEffect, useRef, useMemo } from 'react';
import {
    Shield, LayoutDashboard, Radar, Activity, Globe, Fingerprint, MailWarning,
    Network, Bot, AlertTriangle, FileText, BarChart3, Users, Settings,
    Search, Bell, ChevronLeft, ChevronRight, Menu, X, Lock, Eye, EyeOff,
    CheckCircle2, XCircle, AlertCircle, Download, Copy, Check, Send, Trash2,
    Play, Pause, RefreshCw, ExternalLink, Terminal, Key, Cpu, Database,
    ArrowUpRight, ArrowDownRight, Filter, Clock, LogOut, User, Sparkles,
    ChevronDown, ChevronUp, ShieldCheck, ShieldAlert, Zap, Server, HardDrive
} from 'lucide-react';
import { loginUser, registerUser, fetchCurrentUser, logoutUser, TOKEN_KEY, clearAuthTokens } from './api';

// ============================================================================
// MOCK DATA & CONSTANTS
// ============================================================================

const INITIAL_SCANS = [
    { id: 'SCN-9042', target: 'api.cyberguard-corp.io', profile: 'OWASP Top 10', status: 'Completed', score: 92, vulns: { crit: 0, high: 1, med: 3, low: 5 }, date: '2026-12-18 14:12', duration: '42s' },
    { id: 'SCN-9041', target: 'auth.staging.internal', profile: 'Deep Scan', status: 'Completed', score: 74, vulns: { crit: 2, high: 4, med: 6, low: 2 }, date: '2026-12-18 13:45', duration: '1m 18s' },
    { id: 'SCN-9040', target: 'payments.gateway.net', profile: 'OWASP Top 10', status: 'Completed', score: 96, vulns: { crit: 0, high: 0, med: 2, low: 3 }, date: '2026-12-18 11:30', duration: '55s' },
    { id: 'SCN-9039', target: 'portal.legacy-app.org', profile: 'Quick Scan', status: 'Completed', score: 61, vulns: { crit: 3, high: 5, med: 8, low: 4 }, date: '2026-12-17 22:10', duration: '24s' },
    { id: 'SCN-9038', target: 'cdn-edge-04.prod.io', profile: 'Deep Scan', status: 'Completed', score: 89, vulns: { crit: 0, high: 1, med: 4, low: 7 }, date: '2026-12-17 18:04', duration: '1m 05s' },
];

const INITIAL_FINDINGS = [
    {
        id: 'VULN-101', title: 'Missing Strict-Transport-Security (HSTS) Header', severity: 'Medium',
        cve: 'CWE-319', endpoint: '/api/v2/auth/login', cvss: '5.4',
        desc: 'HTTP responses do not include the Strict-Transport-Security header, allowing potential downgrade attacks over insecure Wi-Fi.',
        remediation: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;`
    },
    {
        id: 'VULN-102', title: 'Outdated OpenSSL TLS 1.1 Cipher Suite Enabled', severity: 'Critical',
        cve: 'CVE-2024-0727', endpoint: '443/tcp (TLS)', cvss: '9.1',
        desc: 'Server negotiates deprecated TLS 1.1 connections which are susceptible to downgrade and cryptographic padding oracle attacks.',
        remediation: `ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;`
    },
    {
        id: 'VULN-103', title: 'Reflected XSS via Unsanitized Query Parameter', severity: 'High',
        cve: 'CVE-2024-21413', endpoint: '/search?q=<payload>', cvss: '7.8',
        desc: 'The search endpoint echoes the `q` parameter back into the DOM without proper context-aware HTML entity encoding.',
        remediation: `// Use strict escaping / React JSX rendering\nconst safeQuery = escapeHtml(req.query.q);`
    },
    {
        id: 'VULN-104', title: 'Permissive CORS Origin Reflection', severity: 'Medium',
        cve: 'CWE-942', endpoint: '/api/v2/user/profile', cvss: '6.1',
        desc: 'Access-Control-Allow-Origin reflects arbitrary origins while Allow-Credentials is set to true.',
        remediation: `const allowedOrigins = ['https://app.cyberguard.ai'];\nif (allowedOrigins.includes(origin)) res.setHeader('Access-Control-Allow-Origin', origin);`
    },
    {
        id: 'VULN-105', title: 'Server Version Disclosure in Response Header', severity: 'Low',
        cve: 'CWE-200', endpoint: '/*', cvss: '3.1',
        desc: 'The Server HTTP header exposes `nginx/1.18.0 (Ubuntu)`, aiding attackers in fingerprinting exact patch levels.',
        remediation: `server_tokens off;`
    }
];

const INITIAL_SIEM_LOGS = [
    { id: 'EVT-88412', ts: '14:36:52', severity: 'Critical', source: '185.220.101.44', dest: '10.0.14.22:22', rule: 'SSH Brute Force Burst', action: 'BLOCKED', details: { proto: 'TCP', attempts: 142, country: 'RU', asn: 'AS205100', user: 'root', sensor: 'edge-fw-01' } },
    { id: 'EVT-88411', ts: '14:36:48', severity: 'Warning', source: '45.155.205.91', dest: '10.0.12.8:443', rule: 'SQLi Pattern in URI', action: 'FLAGGED', details: { proto: 'HTTPS', uri: '/api/items?id=1%20UNION%20SELECT', country: 'NL', waf_score: 84, sensor: 'waf-prod-02' } },
    { id: 'EVT-88410', ts: '14:36:39', severity: 'Info', source: '10.0.4.112', dest: '10.0.2.15:5432', rule: 'TLS Mutual Auth OK', action: 'ALLOWED', details: { proto: 'TCP', service: 'postgresql', cert_cn: 'worker-node-04', latency_ms: 1.8 } },
    { id: 'EVT-88409', ts: '14:36:31', severity: 'Critical', source: '194.26.135.88', dest: '10.0.12.8:443', rule: 'Credential Stuffing Spike', action: 'BLOCKED', details: { proto: 'HTTPS', rps: 310, endpoint: '/auth/token', ja3: 'e7d705a3286e19ea42f587b344ee6865', country: 'DE' } },
    { id: 'EVT-88408', ts: '14:36:22', severity: 'Warning', source: '10.0.8.19', dest: '172.67.184.12:443', rule: 'Unusual Outbound TLS JA3', action: 'ALERTED', details: { proto: 'TLS', bytes_out: 4829100, process: 'curl', host: 'build-runner-02' } },
    { id: 'EVT-88407', ts: '14:36:14', severity: 'Info', source: '10.0.1.5', dest: '10.0.1.1:53', rule: 'DNS Query Allowed', action: 'ALLOWED', details: { proto: 'UDP', query: 'api.github.com', rcode: 'NOERROR', cache: 'HIT' } },
];

const IOC_FEED = [
    { indicator: '185.220.101.44', type: 'IPv4', threat: 'Tor Exit / SSH Bruteforce', confidence: 98, ratio: '64/92', seen: '2m ago' },
    { indicator: 'secure-login-verify[.]xyz', type: 'Domain', threat: 'Credential Phishing Kit', confidence: 95, ratio: '58/92', seen: '14m ago' },
    { indicator: 'e3b0c44298fc1c149afbf4c8996fb924', type: 'SHA-256', threat: 'Loader.Win32.CobaltStrike', confidence: 91, ratio: '52/72', seen: '38m ago' },
    { indicator: '45.155.205.91', type: 'IPv4', threat: 'Automated SQLi Scanner', confidence: 87, ratio: '41/92', seen: '1h ago' },
    { indicator: 'cdn-update-patch[.]top', type: 'Domain', threat: 'Malware C2 Beacon', confidence: 99, ratio: '71/92', seen: '2h ago' },
];

const EVIDENCE_ITEMS = [
    { id: 'EVD-2026-01', name: 'memdump_prod_web02.raw', type: 'Memory Dump', size: '4.2 GB', hash: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', custodian: 'A. Sharma', status: 'Verified', collected: '2026-12-18 09:15' },
    { id: 'EVD-2026-02', name: 'nginx_access_20261218.tar.gz', type: 'Log Archive', size: '842 MB', hash: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a', custodian: 'M. Rana', status: 'Analyzed', collected: '2026-12-18 10:42' },
    { id: 'EVD-2026-03', name: 'suspect_binary_svc.exe', type: 'PE Executable', size: '2.8 MB', hash: 'ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d', custodian: 'S. Patel', status: 'Quarantined', collected: '2026-12-17 19:20' },
];

const CONNECTED_HOSTS = [
    { host: 'edge-fw-01.prod', ip: '10.0.1.1', role: 'Firewall', status: 'Online', latency: '0.8 ms', load: 34, traffic: '4.2 Gbps' },
    { host: 'waf-prod-02.prod', ip: '10.0.12.8', role: 'WAF Node', status: 'Online', latency: '1.2 ms', load: 58, traffic: '2.8 Gbps' },
    { host: 'api-core-01.prod', ip: '10.0.14.22', role: 'App Server', status: 'Warning', latency: '14.6 ms', load: 82, traffic: '1.1 Gbps' },
    { host: 'db-primary-01.prod', ip: '10.0.2.15', role: 'PostgreSQL', status: 'Online', latency: '1.5 ms', load: 41, traffic: '890 Mbps' },
    { host: 'redis-cache-01.prod', ip: '10.0.2.28', role: 'Redis Cluster', status: 'Online', latency: '0.4 ms', load: 22, traffic: '640 Mbps' },
];

const INITIAL_INCIDENTS = [
    { id: 'INC-409', title: 'Sustained SSH Brute Force on edge-fw-01', severity: 'Critical', owner: 'M. Rana', status: 'Investigating', created: '12m ago', assets: 'edge-fw-01.prod' },
    { id: 'INC-408', title: 'Suspicious OAuth Token Replay Attempt', severity: 'High', owner: 'A. Sharma', status: 'Open', created: '48m ago', assets: 'auth.staging.internal' },
    { id: 'INC-407', title: 'TLS 1.1 Downgrade Exposure Detected', severity: 'High', owner: 'S. Patel', status: 'Open', created: '2h ago', assets: 'portal.legacy-app.org' },
    { id: 'INC-406', title: 'Phishing Email Reported by Finance', severity: 'Medium', owner: 'R. Verma', status: 'Resolved', created: '5h ago', assets: 'mail-gw-01' },
];

const TEAM_USERS = [
    { name: 'Mithlesh Rana', email: 'mithlesh@cyberguard.ai', role: 'SOC Admin', status: 'Active', mfa: 'Hardware Key', lastSeen: 'Just now' },
    { name: 'Ananya Sharma', email: 'ananya@cyberguard.ai', role: 'Lead Analyst', status: 'Active', mfa: 'TOTP', lastSeen: '8m ago' },
    { name: 'Siddharth Patel', email: 'siddharth@cyberguard.ai', role: 'Forensics Eng', status: 'Active', mfa: 'TOTP', lastSeen: '32m ago' },
    { name: 'Riya Verma', email: 'riya@cyberguard.ai', role: 'Read-Only', status: 'Invited', mfa: 'Pending', lastSeen: '—' },
];

const TREND_DATA = {
    '24H': { labels: ['00:00', '04:00', '08:00', '12:00', '16:00', '20:00', '23:59'], threats: [24, 18, 42, 68, 55, 79, 44], blocked: [22, 18, 40, 65, 53, 76, 43] },
    '7D': { labels: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'], threats: [120, 148, 132, 210, 189, 142, 165], blocked: [115, 144, 129, 204, 182, 139, 160] },
    '30D': { labels: ['W1', 'W2', 'W3', 'W4'], threats: [640, 720, 590, 810], blocked: [622, 705, 578, 794] },
};

// ============================================================================
// UTILITY COMPONENTS
// ============================================================================

function SeverityBadge({ level }) {
    const styles = {
        Critical: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
        High: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
        Warning: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
        Medium: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
        Low: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
        Info: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
        Online: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
        Active: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
        Completed: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
        Resolved: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
        Investigating: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
        Open: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
        BLOCKED: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
        FLAGGED: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
        ALERTED: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
        ALLOWED: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
        Verified: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
        Analyzed: 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
        Quarantined: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
        Invited: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    };
    return (
        <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium border font-mono tracking-tight ${styles[level] || styles.Info}`}>
            {level}
        </span>
    );
}

function RadialGauge({ score = 88, label = 'Security Score', color = '#06B6D4', size = 148 }) {
    const stroke = 10;
    const r = (size - stroke) / 2;
    const circ = 2 * Math.PI * r;
    const offset = circ - (score / 100) * circ;
    return (
        <div className="relative flex flex-col items-center justify-center" style={{ width: size, height: size }}>
            <svg width={size} height={size} className="-rotate-90">
                <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="#1E293B" strokeWidth={stroke} />
                <circle
                    cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={stroke}
                    strokeDasharray={circ} strokeDashoffset={offset} strokeLinecap="round"
                    className="transition-all duration-700 ease-out"
                />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className="text-3xl font-bold text-white font-mono">{score}</span>
                <span className="text-[11px] text-slate-400 uppercase tracking-wider mt-0.5">{label}</span>
            </div>
        </div>
    );
}

function AreaLineChart({ data, height = 200 }) {
    const { labels, threats, blocked } = data;
    const maxVal = Math.max(...threats, ...blocked, 10) * 1.15;
    const w = 600;
    const h = height;
    const padX = 24;
    const padY = 20;
    const stepX = (w - padX * 2) / Math.max(labels.length - 1, 1);

    const toPoints = (arr) => arr.map((v, i) => ({ x: padX + i * stepX, y: h - padY - (v / maxVal) * (h - padY * 2) }));
    const tPts = toPoints(threats);
    const bPts = toPoints(blocked);

    const linePath = (pts) => pts.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x} ${p.y}`).join(' ');
    const areaPath = (pts) => `${linePath(pts)} L ${pts[pts.length - 1].x} ${h - padY} L ${pts[0].x} ${h - padY} Z`;

    return (
        <div className="w-full overflow-hidden">
            <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-auto">
                <defs>
                    <linearGradient id="cgThreatGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#06B6D4" stopOpacity="0.32" />
                        <stop offset="100%" stopColor="#06B6D4" stopOpacity="0.0" />
                    </linearGradient>
                    <linearGradient id="cgBlockGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#10B981" stopOpacity="0.22" />
                        <stop offset="100%" stopColor="#10B981" stopOpacity="0.0" />
                    </linearGradient>
                </defs>
                {[0.25, 0.5, 0.75].map((pct) => (
                    <line key={pct} x1={padX} x2={w - padX} y1={padY + (h - padY * 2) * pct} y2={padY + (h - padY * 2) * pct} stroke="#1E293B" strokeDasharray="4 4" />
                ))}
                <path d={areaPath(tPts)} fill="url(#cgThreatGrad)" />
                <path d={linePath(tPts)} fill="none" stroke="#06B6D4" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
                <path d={areaPath(bPts)} fill="url(#cgBlockGrad)" />
                <path d={linePath(bPts)} fill="none" stroke="#10B981" strokeWidth="2" strokeDasharray="5 3" strokeLinecap="round" strokeLinejoin="round" />
                {tPts.map((p, i) => (
                    <g key={i}>
                        <circle cx={p.x} cy={p.y} r="3.5" fill="#060A12" stroke="#06B6D4" strokeWidth="2" />
                        <text x={p.x} y={h - 4} textAnchor="middle" fill="#64748B" fontSize="10" fontFamily="monospace">{labels[i]}</text>
                    </g>
                ))}
            </svg>
        </div>
    );
}

// ============================================================================
// AUTHENTICATION VIEW WITH ANIMATED NETWORK NODE CANVAS
// ============================================================================

function AuthView({ onLoginSuccess }) {
    const canvasRef = useRef(null);
    const [mode, setMode] = useState('login'); // login | register | forgot | reset
    const [showPass, setShowPass] = useState(false);
    const [loading, setLoading] = useState(false);
    const [email, setEmail] = useState('');
    const [password, setPassword] = useState('');
    const [name, setName] = useState('');
    const [msg, setMsg] = useState('');
    const [err, setErr] = useState('');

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
            for (let i = 0; i < nodes.length; i++) {
                const n = nodes[i];
                n.x += n.vx;
                n.y += n.vy;
                if (n.x < 0 || n.x > width) n.vx *= -1;
                if (n.y < 0 || n.y > height) n.vy *= -1;

                ctx.beginPath();
                ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
                ctx.fillStyle = 'rgba(6, 182, 212, 0.55)';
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
                        ctx.strokeStyle = `rgba(6, 182, 212, ${0.14 * (1 - dist / 140)})`;
                        ctx.lineWidth = 1;
                        ctx.stroke();
                    }
                }
            }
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

        const trimmedEmail = email.trim();
        if (!trimmedEmail || !trimmedEmail.includes('@')) {
            setErr('Please enter a valid enterprise email address.');
            return;
        }

        if (mode === 'forgot') {
            setErr('Self-service password reset is not enabled. Contact your SOC administrator.');
            return;
        }

        if (mode === 'reset') {
            setErr('Password reset tokens are managed by your SOC administrator.');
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

        setLoading(true);
        try {
            const user = mode === 'register'
                ? await registerUser(name.trim(), trimmedEmail, password)
                : await loginUser(trimmedEmail, password);
            onLoginSuccess(user);
        } catch (error) {
            setErr(error?.message || 'Authentication failed. Please check your credentials.');
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className="relative min-h-screen w-full bg-[#060A12] text-slate-100 flex items-center justify-center p-4 overflow-hidden">
            <canvas ref={canvasRef} className="absolute inset-0 pointer-events-none" />
            <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_rgba(6,182,212,0.12),_transparent_55%)] pointer-events-none" />

            <div className="relative z-10 w-full max-w-md bg-[#0B1120]/90 backdrop-blur-xl border border-[#1E293B] rounded-2xl p-6 sm:p-8 shadow-2xl">
                <div className="flex items-center gap-3 mb-6">
                    <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-500/20 to-emerald-500/20 border border-cyan-500/30 flex items-center justify-center">
                        <Shield className="w-5 h-5 text-cyan-400" />
                    </div>
                    <div>
                        <h1 className="text-lg font-semibold tracking-tight text-white">CyberGuard AI</h1>
                        <p className="text-xs text-slate-400 font-mono">Enterprise Threat Intelligence</p>
                    </div>
                </div>

                <h2 className="text-xl font-semibold text-white mb-1">
                    {mode === 'login' && 'Sign in to SOC Workspace'}
                    {mode === 'register' && 'Create Analyst Account'}
                    {mode === 'forgot' && 'Reset your password'}
                    {mode === 'reset' && 'Set a new password'}
                </h2>
                <p className="text-xs text-slate-400 mb-6">
                    {mode === 'login' && 'Zero-trust SSO & JWT authentication protected.'}
                    {mode === 'register' && 'Request access to your organization security tenant.'}
                    {mode === 'forgot' && 'Enter your work email to receive a recovery token.'}
                    {mode === 'reset' && 'Choose a strong password with 12+ characters.'}
                </p>

                {err && <div className="mb-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs flex items-center gap-2"><AlertCircle className="w-4 h-4 shrink-0" />{err}</div>}
                {msg && <div className="mb-4 p-3 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs flex items-center gap-2"><CheckCircle2 className="w-4 h-4 shrink-0" />{msg}</div>}

                <form onSubmit={handleSubmit} className="space-y-4">
                    {mode === 'register' && (
                        <div>
                            <label className="block text-xs font-medium text-slate-300 mb-1.5">Full Name</label>
                            <input value={name} onChange={(e) => setName(e.target.value)} required placeholder="Mithlesh Rana" className="w-full px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm text-white placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition" />
                        </div>
                    )}

                    <div>
                        <label className="block text-xs font-medium text-slate-300 mb-1.5">Work Email</label>
                        <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required placeholder="analyst@company.com" className="w-full px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm text-white font-mono placeholder-slate-500 focus:outline-none focus:border-cyan-500 transition" />
                    </div>

                    {(mode === 'login' || mode === 'register' || mode === 'reset') && (
                        <div>
                            <div className="flex items-center justify-between mb-1.5">
                                <label className="text-xs font-medium text-slate-300">{mode === 'reset' ? 'New Password' : 'Password'}</label>
                                {mode === 'login' && (
                                    <button type="button" onClick={() => { setMode('forgot'); setErr(''); setMsg(''); }} className="text-xs text-cyan-400 hover:text-cyan-300">Forgot password?</button>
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

                    <button type="submit" disabled={loading} className="w-full py-2.5 px-4 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] font-semibold text-sm flex items-center justify-center gap-2 transition cursor-pointer disabled:opacity-60">
                        {loading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Lock className="w-4 h-4" />}
                        {mode === 'login' && (loading ? 'Authenticating...' : 'Enter SOC Workspace')}
                        {mode === 'register' && (loading ? 'Provisioning...' : 'Create Account')}
                        {mode === 'forgot' && 'Send Reset Link'}
                        {mode === 'reset' && 'Update Password'}
                    </button>
                </form>

                <div className="mt-5 pt-5 border-t border-[#1E293B] flex items-center justify-between text-xs text-slate-400">
                    {mode === 'login' ? (
                        <>
                            <span>No account yet?</span>
                            <button type="button" onClick={() => { setMode('register'); setErr(''); setMsg(''); }} className="text-cyan-400 hover:text-cyan-300 font-medium cursor-pointer">Request Access</button>
                        </>
                    ) : (
                        <button type="button" onClick={() => { setMode('login'); setErr(''); setMsg(''); }} className="text-cyan-400 hover:text-cyan-300 font-medium cursor-pointer">← Back to Sign in</button>
                    )}
                </div>
            </div>
        </div>
    );
}

// ============================================================================
// MAIN APPLICATION
// ============================================================================

const NAV_GROUPS = [
    {
        label: 'Command',
        items: [
            { id: 'overview', label: 'Overview', icon: LayoutDashboard },
            { id: 'scanner', label: 'Security Scanner', icon: Radar },
            { id: 'siem', label: 'Mini SIEM', icon: Activity },
        ]
    },
    {
        label: 'Intelligence',
        items: [
            { id: 'threat-intel', label: 'Threat Intelligence', icon: Globe },
            { id: 'forensics', label: 'Digital Forensics', icon: Fingerprint },
            { id: 'phishing', label: 'Phishing Detection', icon: MailWarning },
            { id: 'network', label: 'Network Monitoring', icon: Network },
        ]
    },
    {
        label: 'Operations',
        items: [
            { id: 'ai-assistant', label: 'AI Assistant', icon: Bot },
            { id: 'incidents', label: 'Incidents', icon: AlertTriangle },
            { id: 'reports', label: 'Reports', icon: FileText },
            { id: 'analytics', label: 'Analytics', icon: BarChart3 },
        ]
    },
    {
        label: 'System',
        items: [
            { id: 'admin', label: 'Administration', icon: Users },
            { id: 'settings', label: 'Settings', icon: Settings },
        ]
    }
];

export default function App() {
    const [currentUser, setCurrentUser] = useState(null);
    const [authChecking, setAuthChecking] = useState(true);
    const isAuthenticated = Boolean(currentUser);
    const [activeNav, setActiveNav] = useState('overview');
    const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
    const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
    const [searchOpen, setSearchOpen] = useState(false);
    const [searchQuery, setSearchQuery] = useState('');
    const [notifOpen, setNotifOpen] = useState(false);
    const [profileOpen, setProfileOpen] = useState(false);
    const [toast, setToast] = useState(null);

    // Shared interactive states
    const [trendRange, setTrendRange] = useState('24H');
    const [scanSearch, setScanSearch] = useState('');
    const [scans, setScans] = useState(INITIAL_SCANS);
    const [scanUrl, setScanUrl] = useState('https://api.cyberguard-corp.io');
    const [scanProfile, setScanProfile] = useState('OWASP Top 10');
    const [scanning, setScanning] = useState(false);
    const [scanStage, setScanStage] = useState(-1);
    const [expandedFinding, setExpandedFinding] = useState('VULN-102');

    // SIEM state
    const [siemLive, setSiemLive] = useState(true);
    const [siemFilter, setSiemFilter] = useState('All');
    const [siemSearch, setSiemSearch] = useState('');
    const [siemLogs, setSiemLogs] = useState(INITIAL_SIEM_LOGS);
    const [selectedLog, setSelectedLog] = useState(null);

    // Threat Intel state
    const [iocInput, setIocInput] = useState('185.220.101.44');
    const [iocResult, setIocResult] = useState({ query: '185.220.101.44', type: 'IPv4', detections: 64, total: 92, asn: 'AS205100', org: 'F3Netze e.V.', country: 'Germany (DE)', verdict: 'Malicious' });

    // Phishing state
    const [phishMode, setPhishMode] = useState('url');
    const [phishInput, setPhishInput] = useState('https://secure-login-verify.xyz/auth?session=992');
    const [phishAnalyzed, setPhishAnalyzed] = useState(true);

    // Incidents state
    const [incidents, setIncidents] = useState(INITIAL_INCIDENTS);

    // AI Assistant state
    const [chatInput, setChatInput] = useState('');
    const [copiedIdx, setCopiedIdx] = useState(null);
    const [chatMessages, setChatMessages] = useState([
        { role: 'assistant', text: 'Welcome to **CyberGuard AI Assistant**. Ask me to analyze CVEs, write firewall rules, triage SIEM logs, or generate remediation scripts.', code: null }
    ]);

    const showToast = (message, type = 'success') => {
        setToast({ message, type });
        setTimeout(() => setToast(null), 3000);
    };

    // Restore persistent session on startup & listen for 401 auth-logout events
    useEffect(() => {
        let active = true;

        const handleAuthLogout = () => {
            if (!active) return;
            setCurrentUser(null);
            setProfileOpen(false);
        };
        window.addEventListener('auth-logout', handleAuthLogout);

        const token = localStorage.getItem(TOKEN_KEY);
        if (!token) {
            setAuthChecking(false);
        } else {
            fetchCurrentUser()
                .then((user) => {
                    if (active) setCurrentUser(user);
                })
                .catch(() => {
                    clearAuthTokens();
                    if (active) setCurrentUser(null);
                })
                .finally(() => {
                    if (active) setAuthChecking(false);
                });
        }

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

    // Global Cmd/Ctrl+K shortcut
    useEffect(() => {
        const onKey = (e) => {
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
                setSearchOpen((prev) => !prev);
            }
            if (e.key === 'Escape') {
                setSearchOpen(false);
                setSelectedLog(null);
            }
        };
        window.addEventListener('keydown', onKey);
        return () => window.removeEventListener('keydown', onKey);
    }, []);

    // Simulated SIEM live stream
    useEffect(() => {
        if (!isAuthenticated || activeNav !== 'siem' || !siemLive) return;
        const interval = setInterval(() => {
            const severities = ['Info', 'Info', 'Warning', 'Critical'];
            const sev = severities[Math.floor(Math.random() * severities.length)];
            const ips = ['185.220.101.44', '45.155.205.91', '10.0.4.112', '194.26.135.88', '10.0.8.19'];
            const src = ips[Math.floor(Math.random() * ips.length)];
            const newEvt = {
                id: `EVT-${Math.floor(88500 + Math.random() * 999)}`,
                ts: new Date().toTimeString().slice(0, 8),
                severity: sev,
                source: src,
                dest: '10.0.12.8:443',
                rule: sev === 'Critical' ? 'Brute Force Burst' : sev === 'Warning' ? 'Rate Limit Approached' : 'TLS Handshake Verified',
                action: sev === 'Critical' ? 'BLOCKED' : sev === 'Warning' ? 'FLAGGED' : 'ALLOWED',
                details: { proto: 'HTTPS', sensor: 'waf-prod-02', automated: true }
            };
            setSiemLogs((prev) => [newEvt, ...prev.slice(0, 19)]);
        }, 3200);
        return () => clearInterval(interval);
    }, [isAuthenticated, activeNav, siemLive]);

    const startScan = () => {
        if (!scanUrl.trim() || scanning) return;
        setScanning(true);
        setScanStage(0);
        let stage = 0;
        const timer = setInterval(() => {
            stage += 1;
            if (stage > 4) {
                clearInterval(timer);
                setScanning(false);
                setScanStage(5);
                const newScan = {
                    id: `SCN-${Math.floor(9050 + Math.random() * 90)}`,
                    target: scanUrl.replace(/^https?:\/\//, ''),
                    profile: scanProfile,
                    status: 'Completed',
                    score: Math.floor(82 + Math.random() * 14),
                    vulns: { crit: 1, high: 1, med: 2, low: 1 },
                    date: 'Just now',
                    duration: '12s'
                };
                setScans((prev) => [newScan, ...prev]);
                showToast(`Scan completed for ${newScan.target}`);
            } else {
                setScanStage(stage);
            }
        }, 550);
    };

    const handleExport = (format) => {
        const content = format === 'json'
            ? JSON.stringify(INITIAL_FINDINGS, null, 2)
            : 'ID,Severity,CVE,CVSS,Title\n' + INITIAL_FINDINGS.map(f => `${f.id},${f.severity},${f.cve},${f.cvss},"${f.title}"`).join('\n');
        const blob = new Blob([content], { type: format === 'json' ? 'application/json' : 'text/csv' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `cyberguard-report.${format}`;
        a.click();
        URL.revokeObjectURL(url);
        showToast(`Exported report as ${format.toUpperCase()}`);
    };

    const runIocLookup = () => {
        if (!iocInput.trim()) return;
        const isSuspicious = iocInput.includes('185.') || iocInput.includes('xyz') || iocInput.includes('top');
        setIocResult({
            query: iocInput.trim(),
            type: iocInput.includes('.') && !/[a-zA-Z]/.test(iocInput) ? 'IPv4' : iocInput.length > 24 ? 'SHA-256' : 'Domain',
            detections: isSuspicious ? 64 : 4,
            total: 92,
            asn: isSuspicious ? 'AS205100' : 'AS13335',
            org: isSuspicious ? 'F3Netze e.V.' : 'Cloudflare, Inc.',
            country: isSuspicious ? 'Germany (DE)' : 'United States (US)',
            verdict: isSuspicious ? 'Malicious' : 'Low Risk'
        });
        showToast(`Reputation lookup completed for ${iocInput.trim()}`);
    };

    const sendAiPrompt = (promptText) => {
        const text = (promptText ?? chatInput).trim();
        if (!text) return;
        setChatMessages((prev) => [...prev, { role: 'user', text }]);
        setChatInput('');
        setTimeout(() => {
            let reply = 'I have analyzed your request against current threat intelligence feeds. Recommend enabling strict egress filtering and MFA enforcement on privileged endpoints.';
            let code = null;
            if (text.toLowerCase().includes('ufw')) {
                reply = 'Here is a hardened UFW rule set to rate-limit SSH and drop known malicious ingress traffic:';
                code = `sudo ufw default deny incoming\nsudo ufw limit 22/tcp comment 'Rate-limit SSH'\nsudo ufw allow 443/tcp\nsudo ufw deny from 185.220.101.44\nsudo ufw enable`;
            } else if (text.toLowerCase().includes('cve')) {
                reply = 'CVE-2024-3094 (XZ Utils backdoor) impacts liblzma versions 5.6.0 and 5.6.1 via compromised upstream tarballs targeting OpenSSH authentication hooks. Check your installed version immediately:';
                code = `xz --version | head -n 1\nldd $(which sshd) | grep liblzma`;
            } else if (text.toLowerCase().includes('ssh')) {
                reply = 'Triage summary for failed SSH bursts on `edge-fw-01`: 142 attempts originated from `185.220.101.44` (AS205100). Auto-ban via Fail2ban is recommended:';
                code = `sudo fail2ban-client set sshd banip 185.220.101.44`;
            }
            setChatMessages((prev) => [...prev, { role: 'assistant', text: reply, code }]);
        }, 450);
    };

    const cycleIncidentStatus = (id) => {
        const order = ['Open', 'Investigating', 'Resolved'];
        setIncidents((prev) => prev.map((inc) => inc.id === id ? { ...inc, status: order[(order.indexOf(inc.status) + 1) % order.length] } : inc));
        showToast(`Updated status for ${id}`);
    };

    const filteredScans = useMemo(() => scans.filter(s => s.target.toLowerCase().includes(scanSearch.toLowerCase()) || s.id.toLowerCase().includes(scanSearch.toLowerCase())), [scans, scanSearch]);
    const filteredSiem = useMemo(() => siemLogs.filter(l => (siemFilter === 'All' || l.severity === siemFilter) && (l.source.includes(siemSearch) || l.rule.toLowerCase().includes(siemSearch.toLowerCase()))), [siemLogs, siemFilter, siemSearch]);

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
    const userInitials = displayName
        .split(/\s+/)
        .filter(Boolean)
        .slice(0, 2)
        .map((part) => part[0]?.toUpperCase() || '')
        .join('') || 'CG';

    return (
        <div className="min-h-screen bg-[#060A12] text-slate-100 flex overflow-x-hidden font-sans">
            {/* Mobile Sidebar Backdrop */}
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

                <nav className="flex-1 overflow-y-auto p-3 space-y-5">
                    {NAV_GROUPS.map((group) => (
                        <div key={group.label}>
                            {!sidebarCollapsed && <div className="px-2.5 mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500">{group.label}</div>}
                            <div className="space-y-0.5">
                                {group.items.map((item) => {
                                    const Icon = item.icon;
                                    const active = activeNav === item.id;
                                    return (
                                        <button
                                            key={item.id}
                                            onClick={() => { setActiveNav(item.id); setMobileMenuOpen(false); }}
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
                            <span className="truncate">Search scans, CVEs, IPs...</span>
                            <kbd className="ml-auto hidden sm:inline px-1.5 py-0.5 rounded bg-slate-800 text-[10px] font-mono text-slate-400">⌘K</kbd>
                        </button>
                    </div>

                    <div className="flex items-center gap-2 sm:gap-3 shrink-0">
                        <div className="hidden md:flex items-center gap-2 px-2.5 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-[11px] font-mono text-emerald-400">
                            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse" />
                            API • Redis • DB Online
                        </div>

                        <div className="relative">
                            <button onClick={() => { setNotifOpen(!notifOpen); setProfileOpen(false); }} className="relative p-2 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/60 cursor-pointer">
                                <Bell className="w-4 h-4" />
                                <span className="absolute top-1.5 right-1.5 w-1.5 h-1.5 rounded-full bg-rose-500" />
                            </button>
                            {notifOpen && (
                                <div className="absolute right-0 mt-2 w-72 bg-[#0B1120] border border-[#1E293B] rounded-xl shadow-2xl p-3 z-50">
                                    <div className="text-xs font-semibold text-white mb-2">Security Alerts</div>
                                    <div className="space-y-2 text-xs">
                                        <div className="p-2 rounded-lg bg-[#111827] border border-[#1E293B]"><span className="text-rose-400 font-medium">Critical:</span> SSH burst blocked on edge-fw-01</div>
                                        <div className="p-2 rounded-lg bg-[#111827] border border-[#1E293B]"><span className="text-amber-400 font-medium">Warning:</span> TLS 1.1 detected on legacy-app</div>
                                    </div>
                                </div>
                            )}
                        </div>

                        <div className="relative">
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

                    {/* OVERVIEW */}
                    {activeNav === 'overview' && (
                        <div className="space-y-6">
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                                <div>
                                    <h1 className="text-xl font-semibold text-white tracking-tight">Security Operations Overview</h1>
                                    <p className="text-xs text-slate-400 mt-0.5">Real-time posture, threat telemetry, and active vulnerability metrics.</p>
                                </div>
                                <div className="flex items-center gap-2">
                                    <button onClick={() => setActiveNav('scanner')} className="px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold flex items-center gap-1.5 cursor-pointer transition"><Radar className="w-3.5 h-3.5" />New Scan</button>
                                    <button onClick={() => handleExport('json')} className="px-3.5 py-2 rounded-lg bg-[#0B1120] border border-[#1E293B] hover:border-slate-600 text-slate-200 text-xs font-medium flex items-center gap-1.5 cursor-pointer transition"><Download className="w-3.5 h-3.5" />Export</button>
                                </div>
                            </div>

                            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                                <div className="lg:col-span-3 bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 flex flex-col items-center justify-center">
                                    <RadialGauge score={88} label="Posture" color="#06B6D4" />
                                    <p className="text-xs text-emerald-400 mt-3 flex items-center gap-1 font-mono"><ArrowUpRight className="w-3.5 h-3.5" />+4.2 pts vs last 7d</p>
                                </div>
                                <div className="lg:col-span-9 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                                    {[
                                        { label: 'Total Security Scans', val: '1,284', delta: '+12.4%', up: true, icon: Radar },
                                        { label: 'Threats Detected', val: '342', delta: '-8.1%', up: false, icon: ShieldAlert },
                                        { label: 'Critical Vulnerabilities', val: '5', delta: '-2 today', up: false, icon: AlertTriangle },
                                        { label: 'Active Incidents', val: '3', delta: '1 Critical', up: true, icon: Activity },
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
                                                    <div className={`text-[11px] font-mono mt-1 ${kpi.up && kpi.label === 'Total Security Scans' ? 'text-emerald-400' : !kpi.up ? 'text-emerald-400' : 'text-amber-400'}`}>{kpi.delta}</div>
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
                                            <h2 className="text-sm font-semibold text-white">Security Trends & Threat Activity</h2>
                                            <p className="text-xs text-slate-400">Detected vs auto-mitigated threats</p>
                                        </div>
                                        <div className="flex bg-[#060A12] border border-[#1E293B] rounded-lg p-0.5 text-xs font-mono">
                                            {['24H', '7D', '30D'].map((r) => (
                                                <button key={r} onClick={() => setTrendRange(r)} className={`px-2.5 py-1 rounded-md cursor-pointer transition ${trendRange === r ? 'bg-cyan-500/20 text-cyan-400' : 'text-slate-400 hover:text-white'}`}>{r}</button>
                                            ))}
                                        </div>
                                    </div>
                                    <AreaLineChart data={TREND_DATA[trendRange]} />
                                </div>

                                <div className="lg:col-span-4 bg-[#0B1120] border border-[#1E293B] rounded-xl p-5">
                                    <h2 className="text-sm font-semibold text-white mb-4">Threat Distribution</h2>
                                    <div className="space-y-3.5 text-xs">
                                        {[
                                            { label: 'SSH Brute Force', pct: 44, color: 'bg-rose-500' },
                                            { label: 'SQLi / Web Probes', pct: 28, color: 'bg-amber-500' },
                                            { label: 'Credential Stuffing', pct: 18, color: 'bg-cyan-500' },
                                            { label: 'Malware C2 Beacons', pct: 10, color: 'bg-emerald-500' },
                                        ].map((bar) => (
                                            <div key={bar.label}>
                                                <div className="flex justify-between mb-1"><span className="text-slate-300">{bar.label}</span><span className="font-mono text-slate-400">{bar.pct}%</span></div>
                                                <div className="h-2 rounded-full bg-[#111827] overflow-hidden"><div className={`h-full ${bar.color} rounded-full`} style={{ width: `${bar.pct}%` }} /></div>
                                            </div>
                                        ))}
                                    </div>
                                </div>
                            </div>

                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                <div className="p-4 border-b border-[#1E293B] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                                    <h2 className="text-sm font-semibold text-white">Recent Scan History</h2>
                                    <input value={scanSearch} onChange={(e) => setScanSearch(e.target.value)} placeholder="Filter targets..." className="px-3 py-1.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white font-mono focus:outline-none focus:border-cyan-500" />
                                </div>
                                <div className="overflow-x-auto">
                                    <table className="w-full text-left text-xs">
                                        <thead className="bg-[#111827] text-slate-400 uppercase font-mono text-[10px]">
                                            <tr>
                                                <th className="px-4 py-3">Scan ID</th>
                                                <th className="px-4 py-3">Target</th>
                                                <th className="px-4 py-3">Profile</th>
                                                <th className="px-4 py-3">Score</th>
                                                <th className="px-4 py-3">Status</th>
                                                <th className="px-4 py-3">Date</th>
                                            </tr>
                                        </thead>
                                        <tbody className="divide-y divide-[#1E293B]">
                                            {filteredScans.map((s) => (
                                                <tr key={s.id} className="hover:bg-slate-800/30 transition">
                                                    <td className="px-4 py-3 font-mono text-cyan-400">{s.id}</td>
                                                    <td className="px-4 py-3 font-mono text-white">{s.target}</td>
                                                    <td className="px-4 py-3 text-slate-300">{s.profile}</td>
                                                    <td className="px-4 py-3 font-mono text-emerald-400">{s.score}/100</td>
                                                    <td className="px-4 py-3"><SeverityBadge level={s.status} /></td>
                                                    <td className="px-4 py-3 font-mono text-slate-400">{s.date}</td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        </div>
                    )}

                    {/* SECURITY SCANNER */}
                    {activeNav === 'scanner' && (
                        <div className="space-y-6">
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                                <div>
                                    <h1 className="text-xl font-semibold text-white">Website Vulnerability Scanner</h1>
                                    <p className="text-xs text-slate-400">Automated OWASP Top 10, TLS cipher, header audit, and CVE matching.</p>
                                </div>
                                <div className="flex gap-2">
                                    <button onClick={() => handleExport('json')} className="px-3 py-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs text-slate-200 hover:border-cyan-500/50 cursor-pointer flex items-center gap-1.5"><Download className="w-3.5 h-3.5" />JSON</button>
                                    <button onClick={() => handleExport('csv')} className="px-3 py-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs text-slate-200 hover:border-cyan-500/50 cursor-pointer flex items-center gap-1.5"><Download className="w-3.5 h-3.5" />CSV</button>
                                </div>
                            </div>

                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 space-y-4">
                                <div className="flex flex-col md:flex-row gap-3">
                                    <input value={scanUrl} onChange={(e) => setScanUrl(e.target.value)} placeholder="https://example.com" className="flex-1 px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm font-mono text-white focus:outline-none focus:border-cyan-500" />
                                    <select value={scanProfile} onChange={(e) => setScanProfile(e.target.value)} className="px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm text-white focus:outline-none focus:border-cyan-500">
                                        <option>Quick Scan</option>
                                        <option>Deep Scan</option>
                                        <option>OWASP Top 10</option>
                                    </select>
                                    <button onClick={startScan} disabled={scanning} className="px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-sm font-semibold flex items-center justify-center gap-2 cursor-pointer disabled:opacity-60">
                                        {scanning ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
                                        {scanning ? 'Scanning...' : 'Run Scan'}
                                    </button>
                                </div>
                                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 pt-2">
                                    {['DNS Recon', 'SSL/TLS Audit', 'Header Check', 'Endpoint Fuzz', 'CVE Match'].map((step, i) => {
                                        const done = scanStage > i;
                                        const active = scanStage === i;
                                        return (
                                            <div key={step} className={`p-2.5 rounded-lg border text-xs font-mono flex items-center gap-2 ${done ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400' : active ? 'bg-cyan-500/10 border-cyan-500/40 text-cyan-400 animate-pulse' : 'bg-[#060A12] border-[#1E293B] text-slate-500'}`}>
                                                {done ? <CheckCircle2 className="w-3.5 h-3.5" /> : <span className="w-3.5 h-3.5 rounded-full border border-current" />}
                                                <span className="truncate">{step}</span>
                                            </div>
                                        );
                                    })}
                                </div>
                            </div>

                            <div className="space-y-3">
                                {INITIAL_FINDINGS.map((f) => {
                                    const open = expandedFinding === f.id;
                                    return (
                                        <div key={f.id} className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                            <button onClick={() => setExpandedFinding(open ? null : f.id)} className="w-full p-4 flex flex-wrap items-center justify-between gap-3 text-left cursor-pointer hover:bg-slate-800/30">
                                                <div className="flex items-center gap-3">
                                                    <SeverityBadge level={f.severity} />
                                                    <div>
                                                        <div className="text-sm font-medium text-white">{f.title}</div>
                                                        <div className="text-xs font-mono text-slate-400 mt-0.5">{f.cve} • CVSS {f.cvss} • {f.endpoint}</div>
                                                    </div>
                                                </div>
                                                {open ? <ChevronUp className="w-4 h-4 text-slate-400" /> : <ChevronDown className="w-4 h-4 text-slate-400" />}
                                            </button>
                                            {open && (
                                                <div className="px-4 pb-4 pt-2 border-t border-[#1E293B] space-y-3 text-xs">
                                                    <p className="text-slate-300">{f.desc}</p>
                                                    <div className="bg-[#060A12] border border-[#1E293B] rounded-lg p-3 font-mono text-cyan-300 overflow-x-auto whitespace-pre">{f.remediation}</div>
                                                </div>
                                            )}
                                        </div>
                                    );
                                })}
                            </div>
                        </div>
                    )}

                    {/* MINI SIEM */}
                    {activeNav === 'siem' && (
                        <div className="space-y-5">
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                                <div>
                                    <h1 className="text-xl font-semibold text-white">Mini SIEM — Live Event Stream</h1>
                                    <p className="text-xs text-slate-400">Click any log entry to inspect raw JSON telemetry.</p>
                                </div>
                                <button onClick={() => setSiemLive(!siemLive)} className={`px-3.5 py-2 rounded-lg text-xs font-medium flex items-center gap-2 border cursor-pointer ${siemLive ? 'bg-emerald-500/15 border-emerald-500/30 text-emerald-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-300'}`}>
                                    {siemLive ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                                    {siemLive ? 'Live Stream ON' : 'Paused'}
                                </button>
                            </div>

                            <div className="flex flex-wrap items-center justify-between gap-3">
                                <div className="flex gap-1.5">
                                    {['All', 'Critical', 'Warning', 'Info'].map((chip) => (
                                        <button key={chip} onClick={() => setSiemFilter(chip)} className={`px-3 py-1.5 rounded-lg text-xs font-medium border cursor-pointer ${siemFilter === chip ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-400 hover:text-white'}`}>{chip}</button>
                                    ))}
                                </div>
                                <input value={siemSearch} onChange={(e) => setSiemSearch(e.target.value)} placeholder="Search IP or rule..." className="px-3 py-1.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-xs font-mono text-white focus:outline-none focus:border-cyan-500" />
                            </div>

                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                <div className="overflow-x-auto">
                                    <table className="w-full text-left text-xs">
                                        <thead className="bg-[#111827] text-slate-400 uppercase font-mono text-[10px]">
                                            <tr>
                                                <th className="px-4 py-3">Time</th>
                                                <th className="px-4 py-3">Severity</th>
                                                <th className="px-4 py-3">Source IP</th>
                                                <th className="px-4 py-3">Rule</th>
                                                <th className="px-4 py-3">Action</th>
                                            </tr>
                                        </thead>
                                        <tbody className="divide-y divide-[#1E293B]">
                                            {filteredSiem.map((log) => (
                                                <tr key={log.id} onClick={() => setSelectedLog(log)} className="hover:bg-slate-800/40 cursor-pointer transition">
                                                    <td className="px-4 py-2.5 font-mono text-slate-400">{log.ts}</td>
                                                    <td className="px-4 py-2.5"><SeverityBadge level={log.severity} /></td>
                                                    <td className="px-4 py-2.5 font-mono text-cyan-400">{log.source}</td>
                                                    <td className="px-4 py-2.5 text-white">{log.rule}</td>
                                                    <td className="px-4 py-2.5"><SeverityBadge level={log.action} /></td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        </div>
                    )}

                    {/* THREAT INTELLIGENCE */}
                    {activeNav === 'threat-intel' && (
                        <div className="space-y-6">
                            <div>
                                <h1 className="text-xl font-semibold text-white">Threat Intelligence</h1>
                                <p className="text-xs text-slate-400">IP, domain, and SHA-256 reputation lookup powered by multi-engine feeds.</p>
                            </div>
                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 flex flex-col sm:flex-row gap-3">
                                <input value={iocInput} onChange={(e) => setIocInput(e.target.value)} placeholder="Enter IP, domain, or SHA-256 hash..." className="flex-1 px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-sm font-mono text-white focus:outline-none focus:border-cyan-500" />
                                <button onClick={runIocLookup} className="px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-sm font-semibold cursor-pointer">Lookup IOC</button>
                            </div>
                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 grid grid-cols-1 md:grid-cols-3 gap-6">
                                <div>
                                    <div className="text-xs text-slate-400 mb-1">Indicator ({iocResult.type})</div>
                                    <div className="text-lg font-mono text-white break-all">{iocResult.query}</div>
                                    <div className="mt-2"><SeverityBadge level={iocResult.verdict === 'Malicious' ? 'Critical' : 'Online'} /></div>
                                </div>
                                <div>
                                    <div className="flex justify-between text-xs mb-2"><span className="text-slate-400">Engine Detection Ratio</span><span className="font-mono text-rose-400">{iocResult.detections} / {iocResult.total}</span></div>
                                    <div className="h-3 rounded-full bg-[#111827] overflow-hidden"><div className={`h-full ${iocResult.detections > 20 ? 'bg-rose-500' : 'bg-emerald-500'}`} style={{ width: `${(iocResult.detections / iocResult.total) * 100}%` }} /></div>
                                </div>
                                <div className="text-xs space-y-1.5 font-mono">
                                    <div className="text-slate-400">ASN: <span className="text-white">{iocResult.asn}</span></div>
                                    <div className="text-slate-400">Org: <span className="text-white">{iocResult.org}</span></div>
                                    <div className="text-slate-400">Geo: <span className="text-white">{iocResult.country}</span></div>
                                </div>
                            </div>
                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                <div className="p-4 border-b border-[#1E293B] text-sm font-semibold text-white">Active IOC Threat Feed</div>
                                <div className="overflow-x-auto">
                                    <table className="w-full text-left text-xs">
                                        <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase">
                                            <tr><th className="px-4 py-3">Indicator</th><th className="px-4 py-3">Type</th><th className="px-4 py-3">Classification</th><th className="px-4 py-3">Ratio</th><th className="px-4 py-3">Seen</th></tr>
                                        </thead>
                                        <tbody className="divide-y divide-[#1E293B]">
                                            {IOC_FEED.map((row) => (
                                                <tr key={row.indicator} className="hover:bg-slate-800/30">
                                                    <td className="px-4 py-3 font-mono text-cyan-400">{row.indicator}</td>
                                                    <td className="px-4 py-3 text-slate-300">{row.type}</td>
                                                    <td className="px-4 py-3 text-white">{row.threat}</td>
                                                    <td className="px-4 py-3 font-mono text-rose-400">{row.ratio}</td>
                                                    <td className="px-4 py-3 font-mono text-slate-400">{row.seen}</td>
                                                </tr>
                                            ))}
                                        </tbody>
                                    </table>
                                </div>
                            </div>
                        </div>
                    )}

                    {/* DIGITAL FORENSICS */}
                    {activeNav === 'forensics' && (
                        <div className="space-y-6">
                            <div>
                                <h1 className="text-xl font-semibold text-white">Digital Forensics Workspace</h1>
                                <p className="text-xs text-slate-400">Chain-of-custody evidence locker, SHA-256 verification, and timeline analysis.</p>
                            </div>
                            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                                {EVIDENCE_ITEMS.map((item) => (
                                    <div key={item.id} className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 space-y-3">
                                        <div className="flex items-center justify-between"><span className="font-mono text-xs text-cyan-400">{item.id}</span><SeverityBadge level={item.status} /></div>
                                        <div className="text-sm font-semibold text-white font-mono truncate">{item.name}</div>
                                        <div className="text-xs text-slate-400">{item.type} • {item.size} • Custodian: {item.custodian}</div>
                                        <div className="p-2 rounded bg-[#060A12] border border-[#1E293B] font-mono text-[10px] text-slate-400 break-all">SHA-256: {item.hash}</div>
                                    </div>
                                ))}
                            </div>
                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5">
                                <h2 className="text-sm font-semibold text-white mb-4">Hex / Binary Summary (suspect_binary_svc.exe)</h2>
                                <div className="bg-[#060A12] border border-[#1E293B] rounded-lg p-4 font-mono text-xs text-cyan-300/90 overflow-x-auto leading-relaxed">
                                    {`00000000  4d 5a 90 00 03 00 00 00  04 00 00 00 ff ff 00 00  |MZ..............|
00000010  b8 00 00 00 00 00 00 00  40 00 00 00 00 00 00 00  |........@.......|
00000020  50 45 00 00 64 86 06 00  21 a8 7c 65 00 00 00 00  |PE..d...!.|e....|`}
                                </div>
                            </div>
                        </div>
                    )}

                    {/* PHISHING DETECTION */}
                    {activeNav === 'phishing' && (
                        <div className="space-y-6">
                            <div>
                                <h1 className="text-xl font-semibold text-white">Phishing Detection</h1>
                                <p className="text-xs text-slate-400">Analyze suspicious URLs and email headers for spoofed indicators.</p>
                            </div>
                            <div className="flex gap-2">
                                {['url', 'email'].map((m) => (
                                    <button key={m} onClick={() => setPhishMode(m)} className={`px-4 py-2 rounded-lg text-xs font-medium uppercase border cursor-pointer ${phishMode === m ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-400' : 'bg-[#0B1120] border-[#1E293B] text-slate-400'}`}>{m} Analysis</button>
                                ))}
                            </div>
                            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
                                <div className="lg:col-span-8 bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 space-y-4">
                                    <textarea rows={4} value={phishInput} onChange={(e) => setPhishInput(e.target.value)} className="w-full px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs font-mono text-white focus:outline-none focus:border-cyan-500" />
                                    <button onClick={() => { setPhishAnalyzed(true); showToast('Phishing analysis completed'); }} className="px-5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] text-xs font-semibold cursor-pointer">Analyze Payload</button>
                                    {phishAnalyzed && (
                                        <div className="space-y-2 pt-2">
                                            {['SPF / DKIM Signature Mismatch', 'Lookalike Homograph Domain (.xyz)', 'Urgency Keyword Pattern Detected'].map((flag) => (
                                                <div key={flag} className="flex items-center gap-2 p-2.5 rounded-lg bg-rose-500/10 border border-rose-500/20 text-xs text-rose-300"><AlertTriangle className="w-4 h-4 shrink-0" />{flag}</div>
                                            ))}
                                        </div>
                                    )}
                                </div>
                                <div className="lg:col-span-4 bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 flex flex-col items-center justify-center">
                                    <RadialGauge score={91} label="Risk Score" color="#EF4444" />
                                    <span className="mt-3 text-xs font-mono text-rose-400 font-semibold">VERDICT: HIGH RISK PHISHING</span>
                                </div>
                            </div>
                        </div>
                    )}

                    {/* NETWORK MONITORING */}
                    {activeNav === 'network' && (
                        <div className="space-y-6">
                            <div>
                                <h1 className="text-xl font-semibold text-white">Network Monitoring</h1>
                                <p className="text-xs text-slate-400">Live throughput, connected infrastructure hosts, and suspicious connections.</p>
                            </div>
                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5">
                                <h2 className="text-sm font-semibold text-white mb-3">Throughput (Mbps)</h2>
                                <AreaLineChart data={TREND_DATA['24H']} height={160} />
                            </div>
                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                <table className="w-full text-left text-xs">
                                    <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase">
                                        <tr><th className="px-4 py-3">Host</th><th className="px-4 py-3">IP</th><th className="px-4 py-3">Role</th><th className="px-4 py-3">Status</th><th className="px-4 py-3">Latency</th><th className="px-4 py-3">Action</th></tr>
                                    </thead>
                                    <tbody className="divide-y divide-[#1E293B]">
                                        {CONNECTED_HOSTS.map((h) => (
                                            <tr key={h.ip} className="hover:bg-slate-800/30">
                                                <td className="px-4 py-3 font-mono text-white">{h.host}</td>
                                                <td className="px-4 py-3 font-mono text-cyan-400">{h.ip}</td>
                                                <td className="px-4 py-3 text-slate-300">{h.role}</td>
                                                <td className="px-4 py-3"><SeverityBadge level={h.status} /></td>
                                                <td className="px-4 py-3 font-mono text-slate-300">{h.latency}</td>
                                                <td className="px-4 py-3"><button onClick={() => showToast(`Isolated suspicious traffic on ${h.ip}`, 'warning')} className="px-2.5 py-1 rounded bg-rose-500/15 border border-rose-500/30 text-rose-400 text-[11px] hover:bg-rose-500/25 cursor-pointer">Block IP</button></td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    )}

                    {/* AI ASSISTANT */}
                    {activeNav === 'ai-assistant' && (
                        <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl flex flex-col h-[calc(100vh-140px)] min-h-[520px] overflow-hidden">
                            <div className="p-4 border-b border-[#1E293B] flex items-center justify-between">
                                <div className="flex items-center gap-2"><Sparkles className="w-4 h-4 text-cyan-400" /><span className="text-sm font-semibold text-white">AI Security Assistant</span></div>
                                <button onClick={() => setChatMessages([{ role: 'assistant', text: 'Conversation cleared. How can I assist your SOC workflow?', code: null }])} className="text-xs text-slate-400 hover:text-rose-400 flex items-center gap-1 cursor-pointer"><Trash2 className="w-3.5 h-3.5" />Clear</button>
                            </div>
                            <div className="flex-1 overflow-y-auto p-4 space-y-4">
                                {chatMessages.map((m, idx) => (
                                    <div key={idx} className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                                        <div className={`max-w-[85%] rounded-xl p-3.5 text-xs space-y-2 ${m.role === 'user' ? 'bg-cyan-500/20 border border-cyan-500/30 text-white' : 'bg-[#111827] border border-[#1E293B] text-slate-200'}`}>
                                            <p>{m.text}</p>
                                            {m.code && (
                                                <div className="relative bg-[#060A12] border border-[#1E293B] rounded-lg p-3 font-mono text-cyan-300 overflow-x-auto whitespace-pre">
                                                    <button onClick={() => { navigator.clipboard?.writeText(m.code); setCopiedIdx(idx); setTimeout(() => setCopiedIdx(null), 1500); showToast('Copied command'); }} className="absolute top-2 right-2 p-1 rounded bg-slate-800 text-slate-300 hover:text-white cursor-pointer">
                                                        {copiedIdx === idx ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                                                    </button>
                                                    {m.code}
                                                </div>
                                            )}
                                        </div>
                                    </div>
                                ))}
                            </div>
                            <div className="p-3 border-t border-[#1E293B] space-y-2.5">
                                <div className="flex flex-wrap gap-1.5">
                                    {['Analyze CVE-2024-3094', 'Write UFW rule', 'Triage failed SSH'].map((chip) => (
                                        <button key={chip} onClick={() => sendAiPrompt(chip)} className="px-2.5 py-1 rounded-full bg-[#111827] border border-[#1E293B] hover:border-cyan-500/40 text-[11px] text-slate-300 cursor-pointer">{chip}</button>
                                    ))}
                                </div>
                                <div className="flex gap-2">
                                    <input value={chatInput} onChange={(e) => setChatInput(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && sendAiPrompt()} placeholder="Ask about CVEs, firewall rules, or logs..." className="flex-1 px-3.5 py-2.5 rounded-lg bg-[#060A12] border border-[#1E293B] text-xs text-white focus:outline-none focus:border-cyan-500" />
                                    <button onClick={() => sendAiPrompt()} className="px-4 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-[#060A12] cursor-pointer"><Send className="w-4 h-4" /></button>
                                </div>
                            </div>
                        </div>
                    )}

                    {/* INCIDENTS */}
                    {activeNav === 'incidents' && (
                        <div className="space-y-5">
                            <div><h1 className="text-xl font-semibold text-white">Incident Management</h1><p className="text-xs text-slate-400">Click status badges to cycle triage state (Open → Investigating → Resolved).</p></div>
                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                <table className="w-full text-left text-xs">
                                    <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase">
                                        <tr><th className="px-4 py-3">ID</th><th className="px-4 py-3">Title</th><th className="px-4 py-3">Severity</th><th className="px-4 py-3">Owner</th><th className="px-4 py-3">Status</th></tr>
                                    </thead>
                                    <tbody className="divide-y divide-[#1E293B]">
                                        {incidents.map((inc) => (
                                            <tr key={inc.id} className="hover:bg-slate-800/30">
                                                <td className="px-4 py-3 font-mono text-cyan-400">{inc.id}</td>
                                                <td className="px-4 py-3 text-white">{inc.title}</td>
                                                <td className="px-4 py-3"><SeverityBadge level={inc.severity} /></td>
                                                <td className="px-4 py-3 text-slate-300">{inc.owner}</td>
                                                <td className="px-4 py-3"><button onClick={() => cycleIncidentStatus(inc.id)} className="cursor-pointer"><SeverityBadge level={inc.status} /></button></td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    )}

                    {/* REPORTS */}
                    {activeNav === 'reports' && (
                        <div className="space-y-5">
                            <div><h1 className="text-xl font-semibold text-white">Security Reports</h1><p className="text-xs text-slate-400">Generate executive and technical compliance exports.</p></div>
                            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                                {['Executive SOC Summary', 'OWASP Top 10 Audit', 'ISO 27001 Readiness'].map((r) => (
                                    <div key={r} className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 flex flex-col justify-between gap-4">
                                        <div><FileText className="w-5 h-5 text-cyan-400 mb-3" /><h3 className="text-sm font-semibold text-white">{r}</h3><p className="text-xs text-slate-400 mt-1">Last generated today • PDF / JSON / CSV</p></div>
                                        <button onClick={() => handleExport('json')} className="w-full py-2 rounded-lg bg-[#111827] border border-[#1E293B] hover:border-cyan-500/40 text-xs text-white cursor-pointer">Download Report</button>
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}

                    {/* ANALYTICS */}
                    {activeNav === 'analytics' && (
                        <div className="space-y-5">
                            <div><h1 className="text-xl font-semibold text-white">Security Analytics</h1><p className="text-xs text-slate-400">Long-term MTTD, MTTR, and posture velocity metrics.</p></div>
                            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                                {[{ l: 'Mean Time to Detect (MTTD)', v: '4.2 min' }, { l: 'Mean Time to Respond (MTTR)', v: '18.5 min' }, { l: 'Auto-Mitigation Rate', v: '94.6%' }].map((m) => (
                                    <div key={m.l} className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5"><div className="text-xs text-slate-400">{m.l}</div><div className="text-2xl font-bold font-mono text-white mt-2">{m.v}</div></div>
                                ))}
                            </div>
                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5"><AreaLineChart data={TREND_DATA['30D']} /></div>
                        </div>
                    )}

                    {/* ADMINISTRATION */}
                    {activeNav === 'admin' && (
                        <div className="space-y-5">
                            <div><h1 className="text-xl font-semibold text-white">Administration & RBAC</h1><p className="text-xs text-slate-400">Manage analysts, roles, and MFA enforcement.</p></div>
                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl overflow-hidden">
                                <table className="w-full text-left text-xs">
                                    <thead className="bg-[#111827] text-slate-400 font-mono text-[10px] uppercase">
                                        <tr><th className="px-4 py-3">User</th><th className="px-4 py-3">Role</th><th className="px-4 py-3">MFA</th><th className="px-4 py-3">Status</th></tr>
                                    </thead>
                                    <tbody className="divide-y divide-[#1E293B]">
                                        {TEAM_USERS.map((u) => (
                                            <tr key={u.email} className="hover:bg-slate-800/30">
                                                <td className="px-4 py-3"><div className="text-white font-medium">{u.name}</div><div className="font-mono text-slate-400 text-[11px]">{u.email}</div></td>
                                                <td className="px-4 py-3 text-slate-300">{u.role}</td>
                                                <td className="px-4 py-3 font-mono text-slate-300">{u.mfa}</td>
                                                <td className="px-4 py-3"><SeverityBadge level={u.status} /></td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    )}

                    {/* SETTINGS */}
                    {activeNav === 'settings' && (
                        <div className="space-y-5 max-w-2xl">
                            <div><h1 className="text-xl font-semibold text-white">Platform Settings</h1><p className="text-xs text-slate-400">API integrations, alert thresholds, and notification preferences.</p></div>
                            <div className="bg-[#0B1120] border border-[#1E293B] rounded-xl p-5 space-y-4">
                                <div className="flex items-center justify-between gap-3">
                                    <div><div className="text-xs font-semibold text-white">VirusTotal API Key</div><div className="text-[11px] font-mono text-slate-400">Managed via backend .env (VIRUSTOTAL_API_KEY)</div></div>
                                    <button onClick={() => showToast('API key rotated successfully')} className="px-3 py-1.5 rounded-lg bg-[#111827] border border-[#1E293B] text-xs text-cyan-400 hover:border-cyan-500/40 cursor-pointer">Rotate Key</button>
                                </div>
                                <div className="flex items-center justify-between gap-3 pt-4 border-t border-[#1E293B]">
                                    <div><div className="text-xs font-semibold text-white">OpenAI Assistant Key</div><div className="text-[11px] font-mono text-slate-400">Managed via backend .env (OPENAI_API_KEY)</div></div>
                                    <button onClick={() => showToast('OpenAI integration verified')} className="px-3 py-1.5 rounded-lg bg-[#111827] border border-[#1E293B] text-xs text-emerald-400 cursor-pointer">Test Connection</button>
                                </div>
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
                            {NAV_GROUPS.flatMap(g => g.items).filter(i => i.label.toLowerCase().includes(searchQuery.toLowerCase())).map((i) => {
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
                            <h3 className="text-sm font-semibold text-white font-mono">{selectedLog.id}</h3>
                            <button onClick={() => setSelectedLog(null)} className="text-slate-400 hover:text-white"><X className="w-5 h-5" /></button>
                        </div>
                        <SeverityBadge level={selectedLog.severity} />
                        <pre className="p-4 rounded-xl bg-[#060A12] border border-[#1E293B] text-xs font-mono text-cyan-300 overflow-x-auto">{JSON.stringify(selectedLog, null, 2)}</pre>
                    </div>
                </div>
            )}

            {/* TOAST */}
            {toast && (
                <div className="fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-xl bg-[#111827] border border-cyan-500/40 text-xs text-white shadow-2xl flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    <span>{toast.message}</span>
                </div>
            )}
        </div>
    );
}