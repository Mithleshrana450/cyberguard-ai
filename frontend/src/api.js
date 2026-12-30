// frontend/src/api.js
//
// Session model (Phase 2b, CG-08):
//   * The REFRESH token lives only in an httpOnly cookie set by the backend.
//     JavaScript can never read it, so an XSS payload cannot steal a session.
//   * The ACCESS token (15 min) is kept in memory only. After a page reload
//     the session is restored with one /auth/refresh call.
//   * Refresh/logout send the X-CSRF-Token header. The CSRF token is useless
//     without the cookie, so it may be kept in localStorage (shared by tabs).
//
// The API is always reached on the page's own origin (/api/...): through the
// Vercel rewrite in production (vercel.json) and the Vite proxy in development
// (vite.config.ts, which uses VITE_API_URL as its target). The refresh cookie
// is therefore first-party in every browser. Set VITE_API_SAME_ORIGIN=false
// only to call a cross-site API URL directly (needs REFRESH_COOKIE_SAMESITE=none).
const configuredApiBase = import.meta.env.VITE_API_BASE_URL || import.meta.env.VITE_API_URL || '';
const useSameOrigin = import.meta.env.VITE_API_SAME_ORIGIN !== 'false';
const API_BASE = useSameOrigin ? '' : configuredApiBase.replace(/\/+$/, '').replace(/\/api\/v1$/, '');

// Kept for compatibility with older imports; tokens are no longer stored under these keys.
export const TOKEN_KEY = 'cyberguard_token';
export const REFRESH_TOKEN_KEY = 'cyberguard_refresh_token';
const CSRF_KEY = 'cyberguard_csrf';
// Selected organization (tenant). Only a hint: the backend validates the
// user's membership on every request and rejects anything else with 403.
export const ORG_KEY = 'cyberguard_org_id';

// One-time cleanup of tokens stored by earlier versions (they were readable by JS).
try {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(REFRESH_TOKEN_KEY);
} catch {
    /* storage unavailable */
}

let accessToken = null;

export function getActiveOrgId() {
    return localStorage.getItem(ORG_KEY) || '';
}

export function setActiveOrgId(orgId) {
    if (orgId) localStorage.setItem(ORG_KEY, orgId);
    else localStorage.removeItem(ORG_KEY);
}

function formatApiError(data, status) {
    if (Array.isArray(data?.detail)) {
        const messages = data.detail
            .map((item) => item?.msg || (typeof item === 'string' ? item : ''))
            .filter(Boolean);
        if (messages.length > 0) {
            return messages.join(' • ');
        }
    }
    if (typeof data?.detail === 'string' && data.detail.trim()) {
        return data.detail;
    }
    return `Request failed (${status})`;
}

function setSession(data) {
    accessToken = data.access_token;
    localStorage.setItem(CSRF_KEY, data.csrf_token);
}

export function hasStoredSession() {
    return Boolean(localStorage.getItem(CSRF_KEY));
}

export function clearAuthTokens() {
    accessToken = null;
    localStorage.removeItem(CSRF_KEY);
    localStorage.removeItem(ORG_KEY);
}

// Refresh tokens are ROTATED by the backend and re-using an old one revokes
// the whole session (theft detection). Concurrent 401s in this tab share ONE
// refresh call, and tabs serialize through a Web Lock so two tabs never
// present the same (already rotated) cookie.
let inflightRefresh = null;

async function doRefresh() {
    const csrf = localStorage.getItem(CSRF_KEY); // read inside the lock: another tab may have rotated it
    if (!csrf) return false;
    const res = await fetch(`${API_BASE}/api/v1/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'X-CSRF-Token': csrf },
    });
    if (!res.ok) {
        if (res.status === 401 || res.status === 403) clearAuthTokens();
        return false;
    }
    setSession(await res.json());
    return true;
}

function refreshSessionOnce() {
    if (!inflightRefresh) {
        inflightRefresh = (async () => {
            try {
                if (typeof navigator !== 'undefined' && navigator.locks?.request) {
                    return await navigator.locks.request('cyberguard-auth-refresh', doRefresh);
                }
                return await doRefresh();
            } catch {
                return false;
            } finally {
                // Release on the next tick so requests already awaiting this
                // promise resolve first, then later 401s may refresh again.
                setTimeout(() => { inflightRefresh = null; }, 0);
            }
        })();
    }
    return inflightRefresh;
}

const AUTH_PATHS = ['/api/v1/auth/login', '/api/v1/auth/register', '/api/v1/auth/refresh', '/api/v1/auth/logout'];

async function fetchWithAuth(endpoint, options = {}) {
    const isAuthEndpoint = AUTH_PATHS.some((p) => endpoint.startsWith(p));
    // After a reload the access token is gone: restore it before the first API call.
    if (!accessToken && !isAuthEndpoint && hasStoredSession()) {
        await refreshSessionOnce();
    }
    const token = accessToken;
    const orgId = getActiveOrgId();
    const isFormData = typeof FormData !== 'undefined' && options.body instanceof FormData;
    const { _retried, ...fetchOptions } = options;
    const headers = {
        ...(isFormData ? {} : { 'Content-Type': 'application/json' }),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(token && orgId ? { 'X-Organization-Id': orgId } : {}),
        ...options.headers,
    };

    let response;
    try {
        response = await fetch(`${API_BASE}${endpoint}`, {
            ...fetchOptions,
            ...(isAuthEndpoint ? { credentials: 'include' } : {}),
            headers,
        });
    } catch {
        const err = new Error(
            'Unable to reach the CyberGuard backend. If it is hosted on the Render free tier, wait about 30 seconds for it to wake up and try again.'
        );
        err.status = 0;
        throw err;
    }

    if (response.status === 401 && !isAuthEndpoint) {
        if (!_retried && hasStoredSession()) {
            const refreshed = await refreshSessionOnce();
            if (refreshed) {
                return fetchWithAuth(endpoint, { ...options, _retried: true });
            }
        }
        clearAuthTokens();
        window.dispatchEvent(new Event('auth-logout'));
    }

    return response;
}

export async function apiRequest(endpoint, options = {}) {
    const response = await fetchWithAuth(endpoint, options);
    const data = await response.json().catch(() => null);
    if (!response.ok) {
        const err = new Error(formatApiError(data, response.status));
        err.status = response.status;
        throw err;
    }
    return data;
}

export async function apiDownload(endpoint, filename) {
    const response = await fetchWithAuth(endpoint, { method: 'GET' });
    if (!response.ok) {
        const data = await response.json().catch(() => null);
        const err = new Error(formatApiError(data, response.status));
        err.status = response.status;
        throw err;
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
}

// ============================================================================
// AUTHENTICATION
// ============================================================================

export async function loginUser(email, password, turnstileToken = '') {
    const tokens = await apiRequest('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({
            email,
            password,
            ...(turnstileToken ? { turnstile_token: turnstileToken } : {}),
        }),
    });
    if (tokens.two_factor_required) return { ticket: tokens.ticket };
    setSession(tokens);
    return { user: await fetchCurrentUser() };
}

/** Second step of a sign-in: a code from the authenticator app, or a backup code. */
export async function finishTwoFactorLogin(ticket, code) {
    setSession(await apiRequest('/api/v1/auth/login/two-factor', { method: 'POST', body: JSON.stringify({ ticket, code }) }));
    return fetchCurrentUser();
}

const twoFactor = (path, body) => apiRequest(`/api/v1/auth/two-factor/${path}`, {
    method: 'POST',
    credentials: 'include', // the server keeps this device signed in when it signs out the others
    body: JSON.stringify(body),
});
export const getTwoFactor = () => apiRequest('/api/v1/auth/two-factor');
export const beginTwoFactor = (password) => twoFactor('setup', { password });
export const enableTwoFactor = (code) => twoFactor('enable', { code });
export const newBackupCodes = (password, code) => twoFactor('backup-codes', { password, code });
export const disableTwoFactor = (password, code) => twoFactor('disable', { password, code });
export const getAccountDeletion = () => apiRequest('/api/v1/auth/account/deletion');
/** Ends the session on success. `organizationIds`: the organizations the person was told will be deleted. */
export async function deleteAccount(password, code, organizationIds) {
    await apiRequest('/api/v1/auth/account/delete', {
        method: 'POST',
        credentials: 'include',
        body: JSON.stringify({ password, code, organizations_deleted: organizationIds }),
    });
    clearAuthTokens();
}
export const resetUserTwoFactor = (userId) => apiRequest(`/api/v1/admin/users/${userId}/two-factor/reset`, { method: 'POST' });

export async function registerUser(fullName, email, password, turnstileToken = '', organizationName = '') {
    return apiRequest('/api/v1/auth/register', {
        method: 'POST',
        body: JSON.stringify({
            full_name: fullName,
            email,
            password,
            ...(organizationName.trim() ? { organization_name: organizationName.trim() } : {}),
            ...(turnstileToken ? { turnstile_token: turnstileToken } : {}),
        }),
    });
}

export async function verifyEmail(email, code) {
    return apiRequest('/api/auth/verify-email', {
        method: 'POST',
        body: JSON.stringify({ email, code }),
    });
}

export async function resendVerification(email) {
    return apiRequest('/api/auth/resend-verification', {
        method: 'POST',
        body: JSON.stringify({ email }),
    });
}

export async function forgotPassword(email) {
    return apiRequest('/api/auth/forgot-password', {
        method: 'POST',
        body: JSON.stringify({ email }),
    });
}

export async function resetPassword(email, code, newPassword) {
    return apiRequest('/api/auth/reset-password', {
        method: 'POST',
        body: JSON.stringify({ email, code, new_password: newPassword }),
    });
}

export async function fetchCurrentUser() {
    return apiRequest('/api/v1/auth/me', { method: 'GET' });
}

/** Restore a session after a page load from the httpOnly cookie. Returns the user or null. */
export async function restoreSession() {
    if (!hasStoredSession()) return null;
    if (!(await refreshSessionOnce())) return null;
    try {
        return await fetchCurrentUser();
    } catch {
        return null;
    }
}

export async function logoutUser() {
    const csrf = localStorage.getItem(CSRF_KEY);
    try {
        // The cookie plus its CSRF token revoke the session server-side,
        // even when the access token has already expired.
        await fetch(`${API_BASE}/api/v1/auth/logout`, {
            method: 'POST',
            credentials: 'include',
            headers: csrf ? { 'X-CSRF-Token': csrf } : {},
        });
    } catch {
        // Network failure: still clear local state below.
    } finally {
        clearAuthTokens();
    }
}

// ============================================================================
// PLATFORM MODULES
// ============================================================================

export const getDashboardSummary = (range = '7d') => apiRequest(`/api/v1/dashboard/summary?range=${range}`);

// Scans require a verified asset of the current organization and an explicit
// authorization confirmation (both re-checked and audit-logged server-side).
export const createScan = (targetUrl, assetId, authorizationConfirmed) =>
    apiRequest('/api/v1/scanner/scans', {
        method: 'POST',
        body: JSON.stringify({
            target_url: targetUrl,
            asset_id: assetId || null,
            authorization_confirmed: Boolean(authorizationConfirmed),
        }),
    });
export const listScans = () => apiRequest('/api/v1/scanner/scans');
export const getScan = (scanId) => apiRequest(`/api/v1/scanner/scans/${scanId}`);

// Phase 4.1: background scans. POST returns a job; poll getJob until it is
// succeeded/failed, then load the scan it produced.
export const createScanJob = (targetUrl, assetId, authorizationConfirmed) =>
    apiRequest('/api/v1/scanner/jobs', {
        method: 'POST',
        body: JSON.stringify({
            target_url: targetUrl,
            asset_id: assetId,
            authorization_confirmed: Boolean(authorizationConfirmed),
        }),
    });
export const getJob = (jobId) => apiRequest(`/api/v1/jobs/${jobId}`);
export const cancelJob = (jobId) => apiRequest(`/api/v1/jobs/${jobId}/cancel`, { method: 'POST' });
export const listJobs = (limit = 20) => apiRequest(`/api/v1/jobs?limit=${limit}`);
export const getScanDiff = (scanId) => apiRequest(`/api/v1/scanner/scans/${scanId}/diff`);

/** Poll a job until it finishes. onUpdate(job) is called on every poll. */
export async function waitForJob(jobId, onUpdate, { intervalMs = 1500, timeoutMs = 10 * 60 * 1000 } = {}) {
    const started = Date.now();
    for (;;) {
        const job = await getJob(jobId);
        onUpdate?.(job);
        if (job.status === 'succeeded' || job.status === 'failed' || job.status === 'cancelled') return job;
        if (Date.now() - started > timeoutMs) {
            throw new Error('The scan is taking longer than expected. Check the job list again later.');
        }
        await new Promise((r) => setTimeout(r, intervalMs));
    }
}

export const listScanSchedules = () => apiRequest('/api/v1/scanner/schedules');
export const createScanSchedule = (assetId, targetUrl, frequency, authorizationConfirmed) =>
    apiRequest('/api/v1/scanner/schedules', {
        method: 'POST',
        body: JSON.stringify({
            asset_id: assetId,
            target_url: targetUrl,
            frequency,
            authorization_confirmed: Boolean(authorizationConfirmed),
        }),
    });
export const updateScanSchedule = (scheduleId, changes) =>
    apiRequest(`/api/v1/scanner/schedules/${scheduleId}`, { method: 'PATCH', body: JSON.stringify(changes) });
export const deleteScanSchedule = (scheduleId) =>
    apiRequest(`/api/v1/scanner/schedules/${scheduleId}`, { method: 'DELETE' });

// Phase 4.2: vulnerability management
export const listVulnerabilities = (params = {}) => {
    const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== '' && v != null && v !== false));
    return apiRequest(`/api/v1/vulnerabilities?${qs.toString()}`);
};
export const getVulnerabilitySummary = () => apiRequest('/api/v1/vulnerabilities/summary');
export const getVulnerability = (id) => apiRequest(`/api/v1/vulnerabilities/${id}`);
export const createVulnerability = (data) =>
    apiRequest('/api/v1/vulnerabilities', { method: 'POST', body: JSON.stringify(data) });
export const updateVulnerability = (id, changes) =>
    apiRequest(`/api/v1/vulnerabilities/${id}`, { method: 'PATCH', body: JSON.stringify(changes) });
export const changeVulnerabilityStatus = (id, status, reason = '', acceptedUntil = null) =>
    apiRequest(`/api/v1/vulnerabilities/${id}/status`, {
        method: 'POST',
        body: JSON.stringify({ status, reason, accepted_until: acceptedUntil }),
    });
export const commentOnVulnerability = (id, note) =>
    apiRequest(`/api/v1/vulnerabilities/${id}/comments`, { method: 'POST', body: JSON.stringify({ note }) });
export const listVulnerabilityEvents = (id) => apiRequest(`/api/v1/vulnerabilities/${id}/events`);
export const retestVulnerability = (id, authorizationConfirmed) =>
    apiRequest(`/api/v1/vulnerabilities/${id}/retest`, {
        method: 'POST',
        body: JSON.stringify({ authorization_confirmed: Boolean(authorizationConfirmed) }),
    });
export const downloadVulnerabilitiesCsv = () => apiDownload('/api/v1/vulnerabilities/export.csv', 'cyberguard_vulnerabilities.csv');

export const listSiemEvents = (limit = 100) => apiRequest(`/api/v1/siem/events?limit=${limit}`);
export const listSiemAlerts = (limit = 50) => apiRequest(`/api/v1/siem/alerts?limit=${limit}`);

// Phase 4.3: SIEM log pipeline (booleans are sent explicitly, so include_demo=false works)
const siemQs = (params = {}) =>
    new URLSearchParams(Object.entries(params).filter(([, v]) => v !== '' && v != null).map(([k, v]) => [k, String(v)])).toString();
export const getSiemOverview = () => apiRequest('/api/v1/siem/overview');
export const listSiemDetections = (params = {}) => apiRequest(`/api/v1/siem/detections?${siemQs(params)}`);
export const getSiemDetection = (id) => apiRequest(`/api/v1/siem/detections/${id}`);
export const changeSiemDetectionStatus = (id, status, note = '') =>
    apiRequest(`/api/v1/siem/detections/${id}/status`, { method: 'POST', body: JSON.stringify({ status, note }) });
export const escalateSiemDetection = (id) => apiRequest(`/api/v1/siem/detections/${id}/incident`, { method: 'POST' });
export const searchSiemLogs = (params = {}) => apiRequest(`/api/v1/siem/logs?${siemQs(params)}`);
export const getSiemLog = (id) => apiRequest(`/api/v1/siem/logs/${id}`);
export const listSiemRules = () => apiRequest('/api/v1/siem/rules');
export const setSiemRuleEnabled = (ruleId, enabled) =>
    apiRequest(`/api/v1/siem/rules/${ruleId}`, { method: 'PATCH', body: JSON.stringify({ enabled }) });
export const listSiemSources = () => apiRequest('/api/v1/siem/sources');
export const createSiemSource = (name) => apiRequest('/api/v1/siem/sources', { method: 'POST', body: JSON.stringify({ name }) });
export const revokeSiemSource = (id) => apiRequest(`/api/v1/siem/sources/${id}`, { method: 'DELETE' });
export const seedSiemDemo = () => apiRequest('/api/v1/siem/demo', { method: 'POST' });
export const deleteSiemDemo = () => apiRequest('/api/v1/siem/demo', { method: 'DELETE' });

export const lookupIoc = (lookupType, value) =>
    apiRequest('/api/v1/threat-intel/lookup', {
        method: 'POST',
        body: JSON.stringify({ lookup_type: lookupType, value }),
    });
export const getThreatHistory = (limit = 50) => apiRequest(`/api/v1/threat-intel/history?limit=${limit}`);

// Phase 4.4: providers and the indicator (IOC) store
export const getThreatProviders = () => apiRequest('/api/v1/threat-intel/providers');
export const getThreatLookup = (id) => apiRequest(`/api/v1/threat-intel/history/${id}`);
export const listIocs = (params = {}) => apiRequest(`/api/v1/threat-intel/iocs?${siemQs(params)}`);
export const getIoc = (id) => apiRequest(`/api/v1/threat-intel/iocs/${id}`);
export const getIocSummary = () => apiRequest('/api/v1/threat-intel/iocs/summary');
export const createIoc = (data) => apiRequest('/api/v1/threat-intel/iocs', { method: 'POST', body: JSON.stringify(data) });
export const importIocs = (data) => apiRequest('/api/v1/threat-intel/iocs/import', { method: 'POST', body: JSON.stringify(data) });
export const updateIoc = (id, changes) =>
    apiRequest(`/api/v1/threat-intel/iocs/${id}`, { method: 'PATCH', body: JSON.stringify(changes) });
export const deleteIoc = (id) => apiRequest(`/api/v1/threat-intel/iocs/${id}`, { method: 'DELETE' });
export const recheckIoc = (id) => apiRequest(`/api/v1/threat-intel/iocs/${id}/recheck`, { method: 'POST' });
export const downloadIocsCsv = () => apiDownload('/api/v1/threat-intel/iocs/export.csv', 'indicators.csv');

export const analyzeForensicsFile = (file) => {
    const formData = new FormData();
    formData.append('file', file);
    return apiRequest('/api/v1/forensics/analyze', { method: 'POST', body: formData });
};
export const listForensicsAnalyses = (limit = 50) => apiRequest(`/api/v1/forensics/analyses?limit=${limit}`);
export const verifyForensicsFile = (recordId, file) => {
    const formData = new FormData();
    formData.append('file', file);
    return apiRequest(`/api/v1/forensics/analyses/${recordId}/verify`, { method: 'POST', body: formData });
};

// Investigations and custody log. Opening, checking and exporting add entries to the log.
const casePath = (id, rest = '') => `/api/v1/forensics/cases/${encodeURIComponent(id)}${rest}`;
const caseSend = (id, rest, body, method = 'POST') => apiRequest(casePath(id, rest), { method, body: JSON.stringify(body) });
export const listForensicCases = (params = {}) => apiRequest(`/api/v1/forensics/cases?${siemQs(params)}`);
export const listForensicAssignees = () => apiRequest('/api/v1/forensics/assignees');
export const createForensicCase = (body) => apiRequest('/api/v1/forensics/cases', { method: 'POST', body: JSON.stringify(body) });
export const getForensicCase = (id) => apiRequest(casePath(id));
export const updateForensicCase = (id, body) => caseSend(id, '', body, 'PATCH');
export const closeForensicCase = (id, summary) => caseSend(id, '/close', { summary });
export const reopenForensicCase = (id, reason) => caseSend(id, '/reopen', { reason });
export const addForensicMember = (id, userId) => caseSend(id, '/members', { user_id: userId });
export const removeForensicMember = (id, userId) => apiRequest(casePath(id, `/members/${encodeURIComponent(userId)}`), { method: 'DELETE' });
export const uploadForensicEvidence = (id, file, fields) => {
    const formData = new FormData();
    formData.append('file', file);
    Object.entries(fields).forEach(([k, v]) => formData.append(k, v));
    return apiRequest(casePath(id, '/evidence'), { method: 'POST', body: formData });
};
export const addExistingEvidence = (id, body) => caseSend(id, '/evidence/existing', body);
export const viewForensicEvidence = (id, evidenceId) => apiRequest(casePath(id, `/evidence/${encodeURIComponent(evidenceId)}`));
export const checkForensicEvidence = (id, evidenceId, file) => {
    const formData = new FormData();
    formData.append('file', file);
    return apiRequest(casePath(id, `/evidence/${encodeURIComponent(evidenceId)}/verify`), { method: 'POST', body: formData });
};
export const transferForensicEvidence = (id, evidenceId, toUserId, reason) =>
    caseSend(id, `/evidence/${encodeURIComponent(evidenceId)}/transfer`, { to_user_id: toUserId, reason });
export const addForensicNote = (id, body) => caseSend(id, '/notes', body);
export const getCustodyLog = (id, offset = 0, limit = 100) => apiRequest(casePath(id, `/custody?limit=${limit}&offset=${offset}`));
export const verifyCustodyLog = (id) => apiRequest(casePath(id, '/custody/verify'));
export const downloadCaseReport = (id, number) => apiDownload(casePath(id, '/report.pdf'), `case-${number}-report.pdf`);

export const analyzePhishingUrl = (url, followLinks = false) =>
    apiRequest('/api/v1/phishing/analyze-url', {
        method: 'POST',
        body: JSON.stringify({ url, follow_links: followLinks }),
    });
export const analyzePhishingEmail = (rawEmail, followLinks = false) =>
    apiRequest('/api/v1/phishing/analyze-email', {
        method: 'POST',
        body: JSON.stringify({ raw_email: rawEmail, follow_links: followLinks }),
    });
export const analyzePhishingFile = (file, followLinks = false) => {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('follow_links', String(followLinks));
    return apiRequest('/api/v1/phishing/analyze-file', { method: 'POST', body: formData });
};
export const getPhishingAnalysis = (id) => apiRequest(`/api/v1/phishing/analyses/${encodeURIComponent(id)}`);
export const getPhishingHistory = (limit = 50) => apiRequest(`/api/v1/phishing/history?limit=${limit}`);

// Network monitoring. Discovery runs on a collector (an enrolled agent in your network).
export const runNetworkScan = (targetRange, collectorId = null, confirmAuthorized = false) =>
    apiRequest('/api/v1/network/scan', {
        method: 'POST',
        body: JSON.stringify(collectorId
            ? { target_range: targetRange, collector_id: collectorId, confirm_authorized: confirmAuthorized }
            : { target_range: targetRange }),
    });
export const listNetworkScans = (limit = 50) => apiRequest(`/api/v1/network/scans?limit=${limit}`);
export const getNetworkScan = (scanId) => apiRequest(`/api/v1/network/scans/${scanId}`);
export const getNetworkOverview = () => apiRequest('/api/v1/network/overview');
export const listCollectors = () => apiRequest('/api/v1/network/collectors');
export const setCollectorEnabled = (deviceId, enabled) =>
    apiRequest(`/api/v1/network/collectors/${deviceId}`, { method: 'PATCH', body: JSON.stringify({ collector_enabled: enabled }) });
export const listMonitors = (params = {}) => apiRequest(`/api/v1/network/monitors?${siemQs(params)}`);
export const getMonitor = (id) => apiRequest(`/api/v1/network/monitors/${id}`);
export const createMonitor = (data) => apiRequest('/api/v1/network/monitors', { method: 'POST', body: JSON.stringify(data) });
export const updateMonitor = (id, data) => apiRequest(`/api/v1/network/monitors/${id}`, { method: 'PATCH', body: JSON.stringify(data) });
export const deleteMonitor = (id) => apiRequest(`/api/v1/network/monitors/${id}`, { method: 'DELETE' });
export const getMonitorHistory = (id, hours = 24) => apiRequest(`/api/v1/network/monitors/${id}/history?hours=${hours}`);
export const getMonitorInterfaces = (id) => apiRequest(`/api/v1/network/monitors/${id}/interfaces`);
export const setInterfaceAlert = (id, alertOnDown) =>
    apiRequest(`/api/v1/network/interfaces/${id}`, { method: 'PATCH', body: JSON.stringify({ alert_on_down: alertOnDown }) });
export const getInterfaceSamples = (id, hours = 24) => apiRequest(`/api/v1/network/interfaces/${id}/samples?hours=${hours}`);
// Phase 4.6b: firewall syslog senders and NetFlow/IPFIX exporters, traffic views
export const updateCollector = (deviceId, data) =>
    apiRequest(`/api/v1/network/collectors/${deviceId}`, { method: 'PATCH', body: JSON.stringify(data) });
export const listSources = (kind = '') => apiRequest(`/api/v1/network/sources?${siemQs({ kind })}`);
export const createSource = (data) => apiRequest('/api/v1/network/sources', { method: 'POST', body: JSON.stringify(data) });
export const updateSource = (id, data) =>
    apiRequest(`/api/v1/network/sources/${id}`, { method: 'PATCH', body: JSON.stringify(data) });
export const deleteSource = (id) => apiRequest(`/api/v1/network/sources/${id}`, { method: 'DELETE' });
export const getTraffic = (hours = 24, sourceId = '') =>
    apiRequest(`/api/v1/network/traffic?${siemQs({ hours, source_id: sourceId })}`);
export const listFlows = (params = {}) => apiRequest(`/api/v1/network/flows?${siemQs(params)}`);

export const sendAssistantChat = (message) =>
    apiRequest('/api/v1/assistant/chat', {
        method: 'POST',
        body: JSON.stringify({ message }),
    });
export const getAssistantState = () => apiRequest('/api/v1/assistant/state');
export const getAssistantHistory = () => apiRequest('/api/v1/assistant/history');
export const clearAssistantHistory = () => apiRequest('/api/v1/assistant/history', { method: 'DELETE' });

export const listIncidents = (statusFilter = '', limit = 100) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (statusFilter) params.set('status_filter', statusFilter);
    return apiRequest(`/api/v1/incidents?${params.toString()}`);
};
export const getIncident = (incidentId) => apiRequest(`/api/v1/incidents/${incidentId}`);
export const createIncident = (payload) =>
    apiRequest('/api/v1/incidents', {
        method: 'POST',
        body: JSON.stringify(payload),
    });
export const updateIncident = (incidentId, payload) =>
    apiRequest(`/api/v1/incidents/${incidentId}`, {
        method: 'PATCH',
        body: JSON.stringify(payload),
    });
export const addIncidentNote = (incidentId, content) =>
    apiRequest(`/api/v1/incidents/${incidentId}/notes`, {
        method: 'POST',
        body: JSON.stringify({ content }),
    });
export const searchIncidents = (filters) => {
    const params = new URLSearchParams(Object.entries(filters).filter(([, v]) => v !== '' && v !== undefined));
    return apiRequest(`/api/v1/incidents?${params}`);
};
const incidentSend = (path, method, body) =>
    apiRequest(`/api/v1/incidents${path}`, { method, body: body === undefined ? undefined : JSON.stringify(body) });
export const listIncidentAssignees = () => apiRequest('/api/v1/incidents/assignees');
export const listIncidentLinkOptions = (kind, q) => apiRequest(`/api/v1/incidents/link-options?${new URLSearchParams({ kind, q })}`);
export const closeIncident = (id, payload) => incidentSend(`/${id}/close`, 'POST', payload);
export const approveIncidentClose = (id) => incidentSend(`/${id}/close/approve`, 'POST');
export const rejectIncidentClose = (id, reason) => incidentSend(`/${id}/close/reject`, 'POST', { reason });
export const addIncidentTask = (id, payload) => incidentSend(`/${id}/tasks`, 'POST', payload);
export const updateIncidentTask = (id, taskId, payload) => incidentSend(`/${id}/tasks/${taskId}`, 'PATCH', payload);
export const applyPlaybook = (id, playbook) => incidentSend(`/${id}/playbook`, 'POST', { playbook });
export const addIncidentLink = (id, kind, targetId) => incidentSend(`/${id}/links`, 'POST', { kind, target_id: targetId });
export const removeIncidentLink = (id, kind, targetId) => incidentSend(`/${id}/links/${kind}/${targetId}`, 'DELETE');
export const listPlaybooks = () => apiRequest('/api/v1/incidents/playbooks');
export const savePlaybook = (payload, id) => incidentSend(id ? `/playbooks/${id}` : '/playbooks', id ? 'PUT' : 'POST', payload);
export const deletePlaybook = (id) => incidentSend(`/playbooks/${id}`, 'DELETE');
export const listActionOptions = (kind, q) => apiRequest(`/api/v1/incidents/action-options?${new URLSearchParams({ kind, q })}`);
export const requestAction = (id, payload) => incidentSend(`/${id}/actions`, 'POST', payload);
export const approveAction = (id, actionId) => incidentSend(`/${id}/actions/${actionId}/approve`, 'POST');
export const rejectAction = (id, actionId, reason) => incidentSend(`/${id}/actions/${actionId}/reject`, 'POST', { reason });
export const withdrawAction = (id, actionId) => incidentSend(`/${id}/actions/${actionId}/withdraw`, 'POST');
export const finishAction = (id, actionId, done, note) => incidentSend(`/${id}/actions/${actionId}/finish`, 'POST', { done, note });
export const downloadIncidentReport = (id) => apiDownload(`/api/v1/incidents/${id}/report.pdf`, `incident-${id.slice(0, 8)}.pdf`);

const reportQs = (options) => new URLSearchParams(Object.entries(options).filter(([, v]) => v)).toString();
export const getReportKinds = () => apiRequest('/api/v1/reports/kinds');
export const previewReport = (kind, options) => apiRequest(`/api/v1/reports/preview/${kind}?${reportQs(options)}`);
export const downloadSecurityReport = (kind, format, options, filename) =>
    apiDownload(`/api/v1/reports/export/${kind}/${format}?${reportQs(options)}`, `${filename}.${format}`);
export const downloadReportPdf = () => apiDownload('/api/v1/reports/pdf', 'cyberguard_security_report.pdf');
export const downloadReportCsv = (reportType) =>
    apiDownload(`/api/v1/reports/csv/${reportType}`, `cyberguard_${reportType}.csv`);

export const getAnalyticsSummary = (days = 30) => apiRequest(`/api/v1/analytics/summary?days=${days}`);

export const listAdminUsers = () => apiRequest('/api/v1/admin/users');
export const updateAdminUser = (userId, payload) =>
    apiRequest(`/api/v1/admin/users/${userId}`, {
        method: 'PATCH',
        body: JSON.stringify(payload),
    });
export const listAdminAuditLogs = () => apiRequest('/api/v1/admin/audit-logs');
export const listAdminSettings = () => apiRequest('/api/v1/admin/settings');
export const updateAdminSetting = (key, value) =>
    apiRequest(`/api/v1/admin/settings/${encodeURIComponent(key)}`, {
        method: 'PATCH',
        body: JSON.stringify({ value }),
    });

// ============================================================================
// ORGANIZATIONS (multi-tenancy)
// ============================================================================

export const listMyOrganizations = () => apiRequest('/api/v1/organizations');
export const createOrganization = (name, industry = null) =>
    apiRequest('/api/v1/organizations', { method: 'POST', body: JSON.stringify({ name, industry }) });
export const getCurrentOrganization = () => apiRequest('/api/v1/organizations/current');
export const updateCurrentOrganization = (changes) =>
    apiRequest('/api/v1/organizations/current', { method: 'PATCH', body: JSON.stringify(changes) });
export const leaveCurrentOrganization = () =>
    apiRequest('/api/v1/organizations/current/leave', { method: 'POST' });

export const listMembers = () => apiRequest('/api/v1/organizations/current/members');
export const updateMember = (memberId, changes) =>
    apiRequest(`/api/v1/organizations/current/members/${encodeURIComponent(memberId)}`, {
        method: 'PATCH',
        body: JSON.stringify(changes),
    });
export const removeMember = (memberId) =>
    apiRequest(`/api/v1/organizations/current/members/${encodeURIComponent(memberId)}`, { method: 'DELETE' });

export const listInvitations = () => apiRequest('/api/v1/organizations/current/invitations');
export const createInvitation = (email, role) =>
    apiRequest('/api/v1/organizations/current/invitations', {
        method: 'POST',
        body: JSON.stringify({ email, role }),
    });
export const revokeInvitation = (invitationId) =>
    apiRequest(`/api/v1/organizations/current/invitations/${encodeURIComponent(invitationId)}`, {
        method: 'DELETE',
    });
export const acceptInvitation = (token) =>
    apiRequest('/api/v1/organizations/invitations/accept', { method: 'POST', body: JSON.stringify({ token }) });

export const listDepartments = () => apiRequest('/api/v1/organizations/current/departments');
export const createDepartment = (name, description = '') =>
    apiRequest('/api/v1/organizations/current/departments', {
        method: 'POST',
        body: JSON.stringify({ name, description }),
    });
export const deleteDepartment = (departmentId) =>
    apiRequest(`/api/v1/organizations/current/departments/${encodeURIComponent(departmentId)}`, {
        method: 'DELETE',
    });

export const getOrgAuditLogs = () => apiRequest('/api/v1/organizations/current/audit-logs');

// ============================================================================
// ASSET INTELLIGENCE
// ============================================================================

export const listAssets = (params = {}) => {
    const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== '' && v != null)).toString();
    return apiRequest(`/api/v1/assets${qs ? `?${qs}` : ''}`);
};
export const createAsset = (data) => apiRequest('/api/v1/assets', { method: 'POST', body: JSON.stringify(data) });
export const updateAsset = (id, changes) =>
    apiRequest(`/api/v1/assets/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(changes) });
export const deleteAsset = (id) => apiRequest(`/api/v1/assets/${encodeURIComponent(id)}`, { method: 'DELETE' });
export const getAssetHistory = (id) => apiRequest(`/api/v1/assets/${encodeURIComponent(id)}/history`);
export const getAssetVerification = (id) => apiRequest(`/api/v1/assets/${encodeURIComponent(id)}/verification`);
export const startAssetVerification = (id, method) =>
    apiRequest(`/api/v1/assets/${encodeURIComponent(id)}/verification`, {
        method: 'POST',
        body: JSON.stringify({ method }),
    });
export const checkAssetVerification = (id) =>
    apiRequest(`/api/v1/assets/${encodeURIComponent(id)}/verification/check`, { method: 'POST' });
export const revokeAssetVerification = (id) =>
    apiRequest(`/api/v1/assets/${encodeURIComponent(id)}/verification`, { method: 'DELETE' });
export const importAssetsCsv = (file, dryRun) => {
    const form = new FormData();
    form.append('file', file);
    return apiRequest(`/api/v1/assets/import?dry_run=${dryRun ? 'true' : 'false'}`, { method: 'POST', body: form });
};

// ============================================================================
// ONBOARDING, PLANS & USAGE, TEAMS (Phase 3.3b)
// ============================================================================

export const getOnboardingStatus = () => apiRequest('/api/v1/organizations/current/onboarding');
export const getOrgUsage = () => apiRequest('/api/v1/organizations/current/usage');

export const listTeams = () => apiRequest('/api/v1/organizations/current/teams');
export const createTeam = (data) =>
    apiRequest('/api/v1/organizations/current/teams', { method: 'POST', body: JSON.stringify(data) });
export const updateTeam = (teamId, changes) =>
    apiRequest(`/api/v1/organizations/current/teams/${encodeURIComponent(teamId)}`, {
        method: 'PATCH',
        body: JSON.stringify(changes),
    });
export const deleteTeam = (teamId) =>
    apiRequest(`/api/v1/organizations/current/teams/${encodeURIComponent(teamId)}`, { method: 'DELETE' });
export const addTeamMember = (teamId, memberId) =>
    apiRequest(`/api/v1/organizations/current/teams/${encodeURIComponent(teamId)}/members`, {
        method: 'POST',
        body: JSON.stringify({ member_id: memberId }),
    });
export const removeTeamMember = (teamId, memberId) =>
    apiRequest(
        `/api/v1/organizations/current/teams/${encodeURIComponent(teamId)}/members/${encodeURIComponent(memberId)}`,
        { method: 'DELETE' },
    );

// Platform super-admin only.
export const adminListOrganizations = () => apiRequest('/api/v1/admin/organizations');
export const adminAssignPlan = (orgId, plan) =>
    apiRequest(`/api/v1/admin/organizations/${encodeURIComponent(orgId)}/plan`, {
        method: 'PUT',
        body: JSON.stringify({ plan }),
    });

// Phase 4.5: endpoint monitoring
export const getEndpointOverview = () => apiRequest('/api/v1/endpoints/overview');
export const listDevices = (params = {}) => apiRequest(`/api/v1/endpoints/devices?${siemQs(params)}`);
export const getDevice = (id) => apiRequest(`/api/v1/endpoints/devices/${id}`);
export const getDeviceSoftware = (id, q = '') => apiRequest(`/api/v1/endpoints/devices/${id}/software?${siemQs({ q })}`);
export const getDeviceEvents = (id, limit = 50) => apiRequest(`/api/v1/endpoints/devices/${id}/events?limit=${limit}`);
export const updateDevice = (id, changes) =>
    apiRequest(`/api/v1/endpoints/devices/${id}`, { method: 'PATCH', body: JSON.stringify(changes) });
export const revokeDevice = (id) => apiRequest(`/api/v1/endpoints/devices/${id}/revoke`, { method: 'POST' });
export const deleteDevice = (id) => apiRequest(`/api/v1/endpoints/devices/${id}`, { method: 'DELETE' });
export const listEnrollmentTokens = () => apiRequest('/api/v1/endpoints/tokens');
export const createEnrollmentToken = (data) => apiRequest('/api/v1/endpoints/tokens', { method: 'POST', body: JSON.stringify(data) });
export const revokeEnrollmentToken = (id) => apiRequest(`/api/v1/endpoints/tokens/${id}`, { method: 'DELETE' });

// --- Notifications (Phase 5.1) ---
export const getUnreadCount = () => apiRequest('/api/v1/notifications/unread-count');
export const listNotifications = ({ offset = 0 } = {}) => apiRequest(`/api/v1/notifications?limit=20&offset=${offset}`);
export const markNotificationsRead = (ids) => apiRequest('/api/v1/notifications/read', { method: 'POST', body: JSON.stringify({ ids }) });
export const getNotificationSettings = () => apiRequest('/api/v1/notifications/settings');
export const saveNotificationSettings = (email) => apiRequest('/api/v1/notifications/settings', { method: 'PUT', body: JSON.stringify({ email }) });
export const sendTestEmail = () => apiRequest('/api/v1/notifications/test-email', { method: 'POST' });

// Alerts in Slack, Teams and webhooks (Phase 5.2)
export const listAlertChannels = () => apiRequest('/api/v1/alert-channels');
export const createAlertChannel = (body) => apiRequest('/api/v1/alert-channels', { method: 'POST', body: JSON.stringify(body) });
export const updateAlertChannel = (id, body) => apiRequest(`/api/v1/alert-channels/${id}`, { method: 'PATCH', body: JSON.stringify(body) });
export const deleteAlertChannel = (id) => apiRequest(`/api/v1/alert-channels/${id}`, { method: 'DELETE' });
export const newAlertChannelSecret = (id) => apiRequest(`/api/v1/alert-channels/${id}/secret`, { method: 'POST' });
export const testAlertChannel = (id) => apiRequest(`/api/v1/alert-channels/${id}/test`, { method: 'POST' });
