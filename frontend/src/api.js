// frontend/src/api.js
const rawApiBase =
    import.meta.env.VITE_API_BASE_URL ||
    import.meta.env.VITE_API_URL ||
    'http://127.0.0.1:8000';
const API_BASE = rawApiBase.replace(/\/+$/, '').replace(/\/api\/v1$/, '');

export const TOKEN_KEY = 'cyberguard_token';
export const REFRESH_TOKEN_KEY = 'cyberguard_refresh_token';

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
}

export async function apiRequest(endpoint, options = {}) {
    const token = localStorage.getItem(TOKEN_KEY);
    const headers = {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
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
            throw new Error(
                'Backend API URL is not configured for this deployment. Set VITE_API_BASE_URL (or VITE_API_URL) in Vercel and redeploy.'
            );
        }
        throw new Error(
            `Unable to reach backend server (${API_BASE}). If hosted on Render free tier, wait ~30s for wake-up and try again.`
        );
    }

    if (response.status === 401) {
        // Attempt silent token refresh once for authenticated requests (skip for auth endpoints themselves)
        const refreshToken = localStorage.getItem(REFRESH_TOKEN_KEY);
        const isAuthEndpoint =
            endpoint.startsWith('/api/v1/auth/login') ||
            endpoint.startsWith('/api/v1/auth/register') ||
            endpoint.startsWith('/api/v1/auth/refresh');

        if (!isAuthEndpoint && refreshToken && !options._retried) {
            try {
                const refreshRes = await fetch(`${API_BASE}/api/v1/auth/refresh`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ refresh_token: refreshToken }),
                });
                if (refreshRes.ok) {
                    const refreshed = await refreshRes.json();
                    localStorage.setItem(TOKEN_KEY, refreshed.access_token);
                    if (refreshed.refresh_token) {
                        localStorage.setItem(REFRESH_TOKEN_KEY, refreshed.refresh_token);
                    }
                    return apiRequest(endpoint, { ...options, _retried: true });
                }
            } catch {
                // Fall through to clearing tokens
            }
        }

        clearAuthTokens();
        window.dispatchEvent(new Event('auth-logout'));
    }

    const data = await response.json().catch(() => null);
    if (!response.ok) {
        throw new Error(formatApiError(data, response.status));
    }
    return data;
}

export async function loginUser(email, password) {
    const tokens = await apiRequest('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password }),
    });
    localStorage.setItem(TOKEN_KEY, tokens.access_token);
    if (tokens.refresh_token) {
        localStorage.setItem(REFRESH_TOKEN_KEY, tokens.refresh_token);
    }
    return fetchCurrentUser();
}

export async function registerUser(fullName, email, password) {
    await apiRequest('/api/v1/auth/register', {
        method: 'POST',
        body: JSON.stringify({
            full_name: fullName,
            email,
            password,
        }),
    });
    return loginUser(email, password);
}

export async function fetchCurrentUser() {
    return apiRequest('/api/v1/auth/me', {
        method: 'GET',
    });
}

export async function logoutUser() {
    const token = localStorage.getItem(TOKEN_KEY);
    const refreshToken = localStorage.getItem(REFRESH_TOKEN_KEY);
    try {
        if (token && refreshToken) {
            await apiRequest('/api/v1/auth/logout', {
                method: 'POST',
                body: JSON.stringify({ refresh_token: refreshToken }),
            });
        }
    } finally {
        clearAuthTokens();
    }
}
