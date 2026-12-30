import { defineConfig } from '@playwright/test';

// Needs `npm run build` first, and a Python with the backend requirements, pytest and httpx (set PYTHON to choose it).
export default defineConfig({
    testDir: 'e2e',
    testMatch: '*.e2e.js',
    timeout: 45_000,
    expect: { timeout: 10_000 },
    workers: 1, // one shared database
    forbidOnly: Boolean(process.env.CI),
    use: { baseURL: 'http://localhost:4174', contextOptions: { reducedMotion: 'reduce' }, trace: 'retain-on-failure' },
    webServer: [
        { command: `"${process.env.PYTHON || 'python'}" e2e/server.py`, url: 'http://127.0.0.1:8124/api/v1/ready', timeout: 90_000 },
        {
            command: 'npx vite preview --port 4174 --strictPort',
            url: 'http://localhost:4174',
            env: { VITE_PROXY_TARGET: 'http://127.0.0.1:8124' },
        },
    ],
});
