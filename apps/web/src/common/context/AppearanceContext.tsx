import React, {
  createContext,
  useCallback,
  useContext,
  useLayoutEffect,
  useMemo,
  useState,
} from "react";
import {
  AccentPreset,
  applyAppearance,
  DEFAULT_APPEARANCE,
  resolveEffectiveTheme,
  ThemeMode,
  UiDensity,
  type AppearanceSettings,
} from "../lib/appearance";

export { AccentPreset, ThemeMode, UiDensity };
export type { AppearanceSettings };

const STORAGE_KEY = "privatemcp_appearance";

interface AppearanceContextValue {
  settings: AppearanceSettings;
  effectiveTheme: "dark" | "light";
  setTheme: (theme: ThemeMode) => void;
  toggleTheme: () => void;
  setAccent: (accent: AccentPreset) => void;
  setCustomAccent: (color: string) => void;
  setDensity: (density: UiDensity) => void;
  resetAppearance: () => void;
}

const AppearanceContext = createContext<AppearanceContextValue | undefined>(
  undefined,
);

function isOneOf<T extends string>(
  value: unknown,
  values: readonly T[],
): value is T {
  return typeof value === "string" && values.includes(value as T);
}

function sanitizeAppearance(raw: unknown): AppearanceSettings {
  if (typeof raw !== "object" || raw === null) {
    return DEFAULT_APPEARANCE;
  }

  const value = raw as Record<string, unknown>;
  const theme = isOneOf(value.theme, Object.values(ThemeMode))
    ? value.theme
    : DEFAULT_APPEARANCE.theme;
  const accent = isOneOf(value.accent, Object.values(AccentPreset))
    ? value.accent
    : DEFAULT_APPEARANCE.accent;
  const density = isOneOf(value.density, Object.values(UiDensity))
    ? value.density
    : DEFAULT_APPEARANCE.density;
  const customAccent =
    typeof value.customAccent === "string" &&
    /^#[\da-fA-F]{6}$/.test(value.customAccent)
      ? value.customAccent
      : DEFAULT_APPEARANCE.customAccent;

  return { theme, accent, customAccent, density };
}

function readAppearance(): AppearanceSettings {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (!saved) return DEFAULT_APPEARANCE;
    return sanitizeAppearance(JSON.parse(saved));
  } catch {
    return DEFAULT_APPEARANCE;
  }
}

export const AppearanceProvider: React.FC<{ children: React.ReactNode }> = ({
  children,
}) => {
  const [settings, setSettings] = useState<AppearanceSettings>(readAppearance);

  useLayoutEffect(() => {
    applyAppearance(settings);
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
    } catch {
      // ignore storage errors
    }

    if (settings.theme !== ThemeMode.SYSTEM || !window.matchMedia) {
      return;
    }

    const mq = window.matchMedia("(prefers-color-scheme: light)");
    const onChange = () => applyAppearance(settings);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, [settings]);

  const setTheme = useCallback((theme: ThemeMode) => {
    setSettings((current) => ({ ...current, theme }));
  }, []);

  const toggleTheme = useCallback(() => {
    setSettings((current) => {
      const effective = resolveEffectiveTheme(current.theme);
      return {
        ...current,
        theme: effective === "dark" ? ThemeMode.LIGHT : ThemeMode.DARK,
      };
    });
  }, []);

  const setAccent = useCallback((accent: AccentPreset) => {
    setSettings((current) => ({ ...current, accent }));
  }, []);

  const setCustomAccent = useCallback((customAccent: string) => {
    setSettings((current) => ({
      ...current,
      accent: AccentPreset.CUSTOM,
      customAccent,
    }));
  }, []);

  const setDensity = useCallback((density: UiDensity) => {
    setSettings((current) => ({ ...current, density }));
  }, []);

  const resetAppearance = useCallback(() => {
    setSettings(DEFAULT_APPEARANCE);
  }, []);

  const effectiveTheme = resolveEffectiveTheme(settings.theme);

  const value = useMemo<AppearanceContextValue>(
    () => ({
      settings,
      effectiveTheme,
      setTheme,
      toggleTheme,
      setAccent,
      setCustomAccent,
      setDensity,
      resetAppearance,
    }),
    [
      settings,
      effectiveTheme,
      setTheme,
      toggleTheme,
      setAccent,
      setCustomAccent,
      setDensity,
      resetAppearance,
    ],
  );

  return (
    <AppearanceContext.Provider value={value}>
      {children}
    </AppearanceContext.Provider>
  );
};

export function useAppearance() {
  const context = useContext(AppearanceContext);
  if (!context) {
    throw new Error("useAppearance must be used within AppearanceProvider.");
  }
  return context;
}
