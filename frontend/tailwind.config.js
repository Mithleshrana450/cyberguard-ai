/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  darkMode: "class",
  theme: {
    extend: {
      colors: {
        background: "var(--bg-base)",
        surface: "var(--bg-surface)",
        "surface-elevated": "var(--bg-elevated)",
        "surface-hover": "var(--bg-hover)",
        border: "var(--border-subtle)",
        "border-strong": "var(--border-strong)",
        "text-primary": "var(--text-primary)",
        "text-secondary": "var(--text-secondary)",
        "text-muted": "var(--text-muted)",
        accent: "var(--accent)",
        "accent-hover": "var(--accent-hover)",
        "accent-soft": "var(--accent-soft)",
        "accent-dim": "var(--accent-soft)",
        safe: "var(--status-safe)",
        warning: "var(--status-medium)",
        high: "var(--status-high)",
        critical: "var(--status-critical)",
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["'JetBrains Mono'", "'Fira Code'", "monospace"],
      },
      borderRadius: {
        lg: "12px",
        xl: "14px",
      },
      boxShadow: {
        soft: "0 8px 30px -12px rgba(0, 0, 0, 0.55)",
        "soft-sm": "0 4px 16px -6px rgba(0, 0, 0, 0.4)",
      },
      keyframes: {
        "scan-sweep": {
          "0%": { transform: "translateX(-100%)", opacity: "0" },
          "10%": { opacity: "1" },
          "100%": { transform: "translateX(100%)", opacity: "0" },
        },
      },
      animation: {
        "scan-sweep": "scan-sweep 2s ease-out 1",
      },
    },
  },
  plugins: [],
};
