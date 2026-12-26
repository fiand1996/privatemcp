import type { AccentPreset, ThemeMode, UiDensity } from "./enums.js";

export interface AppearanceSettings {
  theme: ThemeMode;
  accent: AccentPreset;
  customAccent: string;
  density: UiDensity;
}
