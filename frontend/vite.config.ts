import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

// In development the frontend calls the API on its own origin (/api/...),
// and Vite forwards it to the backend - mirroring the production Vercel
// rewrite, so the httpOnly refresh cookie is first-party in both.
// Target: VITE_PROXY_TARGET, else VITE_API_URL / VITE_API_BASE_URL (older
// .env files keep working), else http://127.0.0.1:8000.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const legacy = (env.VITE_API_BASE_URL || env.VITE_API_URL || "").replace(/\/+$/, "").replace(/\/api\/v1$/, "");
  const target = env.VITE_PROXY_TARGET || (/^https?:\/\//.test(legacy) ? legacy : "") || "http://127.0.0.1:8000";
  return {
    plugins: [react()],
    server: {
      host: "0.0.0.0",
      port: 5173,
      proxy: {
        "/api": { target, changeOrigin: true },
      },
    },
  };
});
