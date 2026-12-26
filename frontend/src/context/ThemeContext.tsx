import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

export type ThemeMode =
  | "gold"
  | "dark"
  | "light"
  | "system"
  | "dim"
  | "high-contrast"
  | "terminal"
  | "oled";

export type ResolvedTheme = Exclude<ThemeMode, "system">;

export const THEME_STORAGE_KEY = "cyberguard-theme";

const VALID_THEMES: ThemeMode[] = [
  "gold",
  "dark",
  "light",
  "system",
  "dim",
  "high-contrast",
  "terminal",
  "oled",
];

export type ThemeOption = {
  id: ThemeMode;
  label: string;
  group: "quick" | "specialized";
  description: string;
  base: string;
  surface: string;
  accent: string;
  border: string;
};

export const THEME_OPTIONS: ThemeOption[] = [
  {
    id: "gold",
    label: "Black and Gold",
    group: "quick",
    description: "Near-black with warm gold, the default look",
    base: "#0B0A09",
    surface: "#15130F",
    accent: "#D9B26A",
    border: "#332C1F",
  },
  {
    id: "dark",
    label: "Dark",
    group: "quick",
    description: "Deep navy with teal",
    base: "#0A192F",
    surface: "#112240",
    accent: "#64FFDA",
    border: "#233554",
  },
  {
    id: "light",
    label: "Light",
    group: "quick",
    description: "Clean daylight slate and teal",
    base: "#F8FAFC",
    surface: "#FFFFFF",
    accent: "#0F766E",
    border: "#E2E8F0",
  },
  {
    id: "system",
    label: "System",
    group: "quick",
    description: "Matches your OS appearance automatically",
    base: "#1E293B",
    surface: "#F8FAFC",
    accent: "#06B6D4",
    border: "#64748B",
  },
  {
    id: "dim",
    label: "Dim",
    group: "specialized",
    description: "Soft dark slate for low-glare sessions",
    base: "#161B22",
    surface: "#1F242C",
    accent: "#38BDF8",
    border: "#30363D",
  },
  {
    id: "high-contrast",
    label: "High Contrast",
    group: "specialized",
    description: "Maximum legibility with crisp borders",
    base: "#000000",
    surface: "#0A0A0A",
    accent: "#00E5FF",
    border: "#FFFFFF",
  },
  {
    id: "terminal",
    label: "Terminal",
    group: "specialized",
    description: "Hacker CLI mode with neon green & mono",
    base: "#050805",
    surface: "#0A120A",
    accent: "#00FF66",
    border: "#163A22",
  },
  {
    id: "oled",
    label: "OLED Black",
    group: "specialized",
    description: "Pure black power-saving theme",
    base: "#000000",
    surface: "#09090B",
    accent: "#22D3EE",
    border: "#18181B",
  },
];

function getSystemTheme(): "dark" | "light" {
  if (typeof window === "undefined" || !window.matchMedia) return "dark";
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function readStoredTheme(): ThemeMode {
  if (typeof window === "undefined") return "gold";
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY) as ThemeMode | null;
    if (saved && VALID_THEMES.includes(saved)) {
      return saved;
    }
  } catch {
    // Ignore storage access errors
  }
  return "gold";
}

function applyThemeToDocument(resolved: ResolvedTheme) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.setAttribute("data-theme", resolved);
  root.classList.toggle("dark", resolved !== "light");
}

type ThemeContextValue = {
  theme: ThemeMode;
  resolvedTheme: ResolvedTheme;
  setTheme: (mode: ThemeMode) => void;
};

const ThemeContext = createContext<ThemeContextValue | undefined>(undefined);

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<ThemeMode>(() => readStoredTheme());
  const [systemTheme, setSystemTheme] = useState<"dark" | "light">(() => getSystemTheme());

  const resolvedTheme: ResolvedTheme = theme === "system" ? systemTheme : theme;

  useEffect(() => {
    applyThemeToDocument(resolvedTheme);
  }, [resolvedTheme]);

  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return undefined;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (event: MediaQueryListEvent) => {
      setSystemTheme(event.matches ? "dark" : "light");
    };
    setSystemTheme(media.matches ? "dark" : "light");
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, []);

  const setTheme = (mode: ThemeMode) => {
    setThemeState(mode);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, mode);
    } catch {
      // Ignore storage access errors
    }
  };

  const value = useMemo(
    () => ({ theme, resolvedTheme, setTheme }),
    [theme, resolvedTheme]
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme() {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error("useTheme must be used within a ThemeProvider");
  }
  return ctx;
}
