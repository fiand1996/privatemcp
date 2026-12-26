import React from "react";
import { Check, Monitor, Moon, RotateCcw, Sun } from "lucide-react";
import {
  AccentPreset,
  ThemeMode,
  UiDensity,
  useAppearance,
} from "../../context/AppearanceContext";
import {
  ACCENT_COLORS,
  getAccentForeground,
  getPresetAccentColor,
} from "../../lib/appearance";
import { Button } from "../ui/Button";
import { Modal } from "../ui/Modal";
import { Section } from "../ui/Section";

interface AppearanceModalProps {
  isOpen: boolean;
  onClose: () => void;
}

const themeOptions = [
  {
    value: ThemeMode.DARK,
    label: "Dark",
    description: "Dark color scheme",
    icon: Moon,
  },
  {
    value: ThemeMode.LIGHT,
    label: "Light",
    description: "Light color scheme",
    icon: Sun,
  },
  {
    value: ThemeMode.SYSTEM,
    label: "System",
    description: "Follow your device",
    icon: Monitor,
  },
];

const densityOptions = [
  {
    value: UiDensity.COMFORTABLE,
    label: "Comfortable",
    description: "Default spacing",
  },
  {
    value: UiDensity.COMPACT,
    label: "Compact",
    description: "More content on screen",
  },
];

export const AppearanceModal: React.FC<AppearanceModalProps> = ({
  isOpen,
  onClose,
}) => {
  const {
    settings,
    setTheme,
    setAccent,
    setCustomAccent,
    setDensity,
    resetAppearance,
  } = useAppearance();

  return (
    <Modal
      isOpen={isOpen}
      onClose={onClose}
      title="Appearance & Theme"
      description="Choose your theme, accent color, and spacing."
      maxWidth="xl"
    >
      <div className="space-y-6">
        <Section
          title="Color theme"
          description="Choose a theme for the dashboard."
        >
          <div
            className="grid gap-3 sm:grid-cols-3"
            role="radiogroup"
            aria-label="Color theme"
          >
            {themeOptions.map(({ value, label, description, icon: Icon }) => {
              const selected = settings.theme === value;
              return (
                <button
                  key={value}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  onClick={() => setTheme(value)}
                  className={`flex min-h-24 items-start gap-3 rounded-2xl border p-3.5 text-left transition cursor-pointer ${
                    selected
                      ? "border-accent bg-accent-subtle"
                      : "border-border-default bg-surface hover:border-border-hover hover:bg-surface-hover"
                  }`}
                >
                  <span className="rounded-xl border border-border-default bg-muted p-2 text-accent">
                    <Icon className="h-4 w-4" />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block text-sm font-semibold text-content-primary">
                      {label}
                    </span>
                    <span className="mt-0.5 block text-xs text-content-muted">
                      {description}
                    </span>
                  </span>
                  {selected && (
                    <Check className="h-4 w-4 shrink-0 text-accent" />
                  )}
                </button>
              );
            })}
          </div>
        </Section>

        <Section
          title="Accent color"
          description="Choose a highlight color for active navigation, buttons, and focus states."
        >
          <div className="rounded-2xl border border-border-subtle bg-surface p-4 space-y-4">
            <div
              className="flex flex-wrap gap-2.5"
              role="radiogroup"
              aria-label="Accent color presets"
            >
              {(
                Object.keys(ACCENT_COLORS) as Exclude<
                  AccentPreset,
                  AccentPreset.CUSTOM
                >[]
              ).map((preset) => {
                const color = getPresetAccentColor(preset, settings.theme);
                const selected = settings.accent === preset;
                return (
                  <button
                    key={preset}
                    type="button"
                    role="radio"
                    aria-label={`${preset} accent`}
                    aria-checked={selected}
                    onClick={() => setAccent(preset)}
                    className={`flex h-10 w-10 items-center justify-center rounded-full border-2 transition hover:scale-105 cursor-pointer ${
                      selected ? "border-content-primary" : "border-transparent"
                    }`}
                    style={{ backgroundColor: color }}
                  >
                    {selected && (
                      <Check
                        className="h-4 w-4"
                        style={{ color: getAccentForeground(color) }}
                      />
                    )}
                  </button>
                );
              })}

              <label
                className={`relative flex h-10 w-10 cursor-pointer items-center justify-center overflow-hidden rounded-full border-2 transition ${
                  settings.accent === AccentPreset.CUSTOM
                    ? "border-content-primary"
                    : "border-border-hover"
                }`}
                style={{ backgroundColor: settings.customAccent }}
                title="Choose custom accent color"
              >
                <input
                  type="color"
                  aria-label="Custom accent color"
                  value={settings.customAccent}
                  onChange={(e) => setCustomAccent(e.target.value)}
                  className="absolute inset-0 h-full w-full cursor-pointer opacity-0"
                />
                {settings.accent === AccentPreset.CUSTOM && (
                  <Check
                    className="pointer-events-none h-4 w-4"
                    style={{
                      color: getAccentForeground(settings.customAccent),
                    }}
                  />
                )}
              </label>

              <div className="ml-1 self-center">
                <p className="text-xs font-semibold capitalize text-content-primary">
                  {settings.accent === AccentPreset.CUSTOM
                    ? "Custom"
                    : settings.accent}
                </p>
                <p className="font-mono text-[11px] uppercase text-content-muted">
                  {settings.accent === AccentPreset.CUSTOM
                    ? settings.customAccent
                    : getPresetAccentColor(settings.accent, settings.theme)}
                </p>
              </div>
            </div>
          </div>
        </Section>

        <Section
          title="Interface density"
          description="Adjust spacing across the dashboard."
        >
          <div
            className="grid gap-3 sm:grid-cols-2"
            role="radiogroup"
            aria-label="Interface density"
          >
            {densityOptions.map(({ value, label, description }) => {
              const selected = settings.density === value;
              return (
                <button
                  key={value}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  onClick={() => setDensity(value)}
                  className={`rounded-2xl border p-3.5 text-left transition cursor-pointer ${
                    selected
                      ? "border-accent bg-accent-subtle"
                      : "border-border-default bg-surface hover:border-border-hover hover:bg-surface-hover"
                  }`}
                >
                  <span className="flex items-center justify-between">
                    <span className="text-sm font-semibold text-content-primary">
                      {label}
                    </span>
                    {selected && <Check className="h-4 w-4 text-accent" />}
                  </span>
                  <span className="mt-0.5 block text-xs text-content-muted">
                    {description}
                  </span>
                </button>
              );
            })}
          </div>
        </Section>

        <div className="flex items-center justify-between border-t border-border-subtle pt-4">
          <Button variant="outline" size="sm" onClick={resetAppearance}>
            <RotateCcw className="h-3.5 w-3.5" />
            <span>Reset defaults</span>
          </Button>
          <Button variant="primary" size="sm" onClick={onClose}>
            Done
          </Button>
        </div>
      </div>
    </Modal>
  );
};
