// frontend/src/api.js
const rawApiBase =
    import.meta.env.VITE_API_BASE_URL ||
    import.meta.env.VITE_API_URL ||
    'http://127.0.0.1:8000';
const API_BASE = rawApiBase.replace(/\/+$/, '').replace(/\/api\/v1$/, '');

export const TOKEN_KEY = 'cyberguard_token';
export const REFRESH_TOKEN_KEY = 'cyberguard_refresh_token';
// Selected organization (tenant). Only a hint: the backend validates the
// user's membership on every request and rejects anything else with 403.
export const ORG_KEY = 'cyberguard_org_id';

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

export function clearAuthTokens() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(REFRESH_TOKEN_KEY);
    localStorage.removeItem(ORG_KEY);
}

// Refresh tokens are ROTATED by the backend and re-using an old one revokes
// the whole session (theft detection). When several requests hit 401 at the
// same time they must share ONE refresh call, otherwise the 2nd call would
// present an already-rotated token and log the user out.
let inflightRefresh = null;

function refreshTokensOnce(refreshToken) {
    if (!inflightRefresh) {
        inflightRefresh = (async () => {
            try {
                const res = await fetch(`${API_BASE}/api/v1/auth/refresh`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ refresh_token: refreshToken }),
                });
                if (!res.ok) return false;
                const data = await res.json();
                localStorage.setItem(TOKEN_KEY, data.access_token);
                if (data.refresh_token) {
                    localStorage.setItem(REFRESH_TOKEN_KEY, data.refresh_token);
                }
                return true;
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

async function fetchWithAuth(endpoint, options = {}) {
    const token = localStorage.getItem(TOKEN_KEY);
    const orgId = getActiveOrgId();
    const isFormData = typeof FormData !== 'undefined' && options.body instanceof FormData;
    const headers = {
        ...(isFormData ? {} : { 'Content-Type': 'application/json' }),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(token && orgId ? { 'X-Organization-Id': orgId } : {}),
        ...options.headers,
    };

    let response;
    try {
        response = await fetch(`${API_BASE}${endpoint}`, {
            ...options,
            headers,
        });
    } catch {
        const isLocalTarget = /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(API_BASE);
        const isRemotePage =
            typeof window !== 'undefined' &&
            !/^(localhost|127\.0\.0\.1)$/i.test(window.location.hostname);

        if (isLocalTarget && isRemotePage) {
            const err = new Error(
                'Backend API URL is not configured for this deployment. Set VITE_API_BASE_URL (or VITE_API_URL) in Vercel and redeploy.'
            );
            err.status = 0;
            throw err;
        }
        const err = new Error(
            `Unable to reach backend server (${API_BASE}). If hosted on Render free tier, wait ~30s for wake-up and try again.`
        );
        err.status = 0;
        throw err;
    }

    if (response.status === 401) {
        const refreshToken = localStorage.getItem(REFRESH_TOKEN_KEY);
        const isAuthEndpoint =
            endpoint.startsWith('/api/v1/auth/login') ||
            endpoint.startsWith('/api/v1/auth/register') ||
            endpoint.startsWith('/api/v1/auth/refresh');

        if (!isAuthEndpoint && refreshToken && !options._retried) {
            const refreshed = await refreshTokensOnce(refreshToken);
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
    localStorage.setItem(TOKEN_KEY, tokens.access_token);
    if (tokens.refresh_token) {
        localStorage.setItem(REFRESH_TOKEN_KEY, tokens.refresh_token);
    }
    return fetchCurrentUser();
}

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

export async function logoutUser() {
    const refreshToken = localStorage.getItem(REFRESH_TOKEN_KEY);
    try {
        if (refreshToken) {
            // The refresh token alone is enough to revoke the session server-side,
            // even when the access token has already expired.
            await fetch(`${API_BASE}/api/v1/auth/logout`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ refresh_token: refreshToken }),
            });
        }
    } catch {
        // Network failure: still clear local credentials below.
    } finally {
        clearAuthTokens();
    }
}

// ============================================================================
// PLATFORM MODULES
// ============================================================================

export const getDashboardSummary = () => apiRequest('/api/v1/dashboard/summary');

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

export const listSiemEvents = (limit = 100) => apiRequest(`/api/v1/siem/events?limit=${limit}`);
export const listSiemAlerts = (limit = 50) => apiRequest(`/api/v1/siem/alerts?limit=${limit}`);

export const lookupIoc = (lookupType, value) =>
    apiRequest('/api/v1/threat-intel/lookup', {
        method: 'POST',
        body: JSON.stringify({ lookup_type: lookupType, value }),
    });
export const getThreatHistory = (limit = 50) => apiRequest(`/api/v1/threat-intel/history?limit=${limit}`);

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

export const analyzePhishingUrl = (url) =>
    apiRequest('/api/v1/phishing/analyze-url', {
        method: 'POST',
        body: JSON.stringify({ url }),
    });
export const analyzePhishingEmail = (rawEmail) =>
    apiRequest('/api/v1/phishing/analyze-email', {
        method: 'POST',
        body: JSON.stringify({ raw_email: rawEmail }),
    });
export const getPhishingHistory = (limit = 50) => apiRequest(`/api/v1/phishing/history?limit=${limit}`);

export const runNetworkScan = (targetRange) =>
    apiRequest('/api/v1/network/scan', {
        method: 'POST',
        body: JSON.stringify({ target_range: targetRange }),
    });
export const listNetworkScans = (limit = 50) => apiRequest(`/api/v1/network/scans?limit=${limit}`);
export const getNetworkScan = (scanId) => apiRequest(`/api/v1/network/scans/${scanId}`);

export const sendAssistantChat = (message) =>
    apiRequest('/api/v1/assistant/chat', {
        method: 'POST',
        body: JSON.stringify({ message }),
    });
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

export const getReportSummary = () => apiRequest('/api/v1/reports/summary');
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
