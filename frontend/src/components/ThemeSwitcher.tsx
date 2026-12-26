import { useEffect, useRef, useState } from "react";
import { Check, Contrast, Crown, Monitor, Moon, Palette, Sun, Terminal } from "lucide-react";
import { THEME_OPTIONS, useTheme, type ThemeMode, type ThemeOption } from "../context/ThemeContext";

function ThemeIcon({ mode, className = "w-4 h-4" }: { mode: ThemeMode; className?: string }) {
  switch (mode) {
    case "gold":
      return <Crown className={className} />;
    case "light":
      return <Sun className={className} />;
    case "system":
      return <Monitor className={className} />;
    case "high-contrast":
      return <Contrast className={className} />;
    case "terminal":
      return <Terminal className={className} />;
    case "dim":
    case "oled":
      return <Palette className={className} />;
    case "dark":
    default:
      return <Moon className={className} />;
  }
}

export function ThemeDropdown() {
  const { theme, resolvedTheme, setTheme } = useTheme();
  const [open, setOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onOutsideClick = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onOutsideClick);
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onOutsideClick);
      window.removeEventListener("keydown", onKeyDown);
    };
  }, []);

  const currentOption = THEME_OPTIONS.find((opt) => opt.id === theme) || THEME_OPTIONS[0];
  const quickModes = THEME_OPTIONS.filter((opt) => opt.group === "quick");
  const specializedModes = THEME_OPTIONS.filter((opt) => opt.group === "specialized");

  const renderOption = (opt: ThemeOption) => {
    const active = theme === opt.id;
    return (
      <button
        key={opt.id}
        type="button"
        onClick={() => {
          setTheme(opt.id);
          setOpen(false);
        }}
        className={`w-full flex items-center justify-between gap-2.5 px-2.5 py-2 rounded-lg text-xs transition cursor-pointer ${
          active
            ? "bg-accent-soft text-accent font-medium"
            : "text-text-secondary hover:bg-surface-hover hover:text-text-primary"
        }`}
      >
        <span className="flex items-center gap-2 min-w-0">
          <span
            className="w-3 h-3 rounded-full shrink-0 border"
            style={{
              background: opt.id === "system" ? "linear-gradient(135deg, #0A192F 50%, #F8FAFC 50%)" : opt.accent,
              borderColor: opt.border,
            }}
          />
          <ThemeIcon mode={opt.id} className="w-3.5 h-3.5 shrink-0 opacity-80" />
          <span className="truncate">{opt.label}</span>
        </span>
        {active && <Check className="w-3.5 h-3.5 text-accent shrink-0" />}
      </button>
    );
  };

  return (
    <div ref={menuRef} className="relative">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        title={`Theme: ${currentOption.label}${theme === "system" ? ` (${resolvedTheme})` : ""}`}
        aria-label="Change appearance theme"
        className="flex items-center gap-2 px-2.5 py-1.5 rounded-lg bg-surface border border-border hover:border-border-strong text-text-secondary hover:text-text-primary text-xs transition cursor-pointer"
      >
        <ThemeIcon mode={theme} className="w-3.5 h-3.5 text-accent" />
        <span className="hidden sm:inline font-medium">{currentOption.label}</span>
      </button>

      {open && (
        <div className="absolute right-0 mt-2 w-56 bg-surface border border-border rounded-xl shadow-2xl p-1.5 z-50 space-y-1.5">
          <div>
            <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-text-muted">
              Quick Modes
            </div>
            <div className="space-y-0.5">{quickModes.map(renderOption)}</div>
          </div>
          <div className="border-t border-border pt-1.5">
            <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-text-muted">
              Specialized
            </div>
            <div className="space-y-0.5">{specializedModes.map(renderOption)}</div>
          </div>
        </div>
      )}
    </div>
  );
}

export function AppearanceSettings() {
  const { theme, resolvedTheme, setTheme } = useTheme();
  const currentLabel = THEME_OPTIONS.find((opt) => opt.id === theme)?.label ?? theme;

  return (
    <div className="bg-surface border border-border rounded-xl p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-text-primary">Appearance</h2>
          <p className="text-xs text-text-secondary mt-0.5">
            Choose your preferred workspace theme. Saved automatically to this browser.
          </p>
        </div>
        <span className="text-[11px] font-mono px-2 py-0.5 rounded-md bg-accent-soft text-accent border border-accent/30 capitalize">
          Active: {theme === "system" ? `System (${resolvedTheme})` : currentLabel}
        </span>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
        {THEME_OPTIONS.map((opt) => {
          const active = theme === opt.id;
          return (
            <button
              key={opt.id}
              type="button"
              onClick={() => setTheme(opt.id)}
              className={`group text-left rounded-xl p-3 border transition cursor-pointer ${
                active
                  ? "border-accent bg-accent-soft ring-1 ring-accent/40"
                  : "border-border bg-surface-elevated hover:border-border-strong"
              }`}
            >
              {/* Mini UI preview swatch */}
              <div
                className="w-full h-16 rounded-lg border p-2 flex flex-col justify-between mb-3 overflow-hidden"
                style={{
                  background:
                    opt.id === "system"
                      ? "linear-gradient(120deg, #0A192F 0%, #0A192F 50%, #F8FAFC 50%, #F8FAFC 100%)"
                      : opt.base,
                  borderColor: opt.border,
                }}
              >
                <div className="flex items-center justify-between">
                  <span
                    className="w-2.5 h-2.5 rounded-full"
                    style={{ backgroundColor: opt.accent }}
                  />
                  <span
                    className="h-1.5 w-10 rounded-full opacity-75"
                    style={{ backgroundColor: opt.accent }}
                  />
                </div>
                <div className="flex gap-1.5">
                  <div
                    className="h-6 w-5 rounded border"
                    style={{
                      backgroundColor: opt.surface,
                      borderColor: opt.border,
                    }}
                  />
                  <div
                    className="h-6 flex-1 rounded border flex items-center px-1.5 gap-1"
                    style={{
                      backgroundColor: opt.surface,
                      borderColor: opt.border,
                    }}
                  >
                    <span
                      className="h-1.5 flex-1 rounded-full opacity-40"
                      style={{ backgroundColor: opt.id === "light" ? "#0F172A" : "#E2E8F0" }}
                    />
                    <span
                      className="h-2.5 w-2.5 rounded-sm"
                      style={{ backgroundColor: opt.accent }}
                    />
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="flex items-center gap-1.5 text-xs font-semibold text-text-primary">
                  <ThemeIcon mode={opt.id} className="w-3.5 h-3.5 text-accent" />
                  {opt.label}
                </span>
                {active && <Check className="w-3.5 h-3.5 text-accent shrink-0" />}
              </div>
              <p className="text-[11px] text-text-secondary mt-1 leading-snug">
                {opt.description}
              </p>
            </button>
          );
        })}
      </div>
    </div>
  );
}
