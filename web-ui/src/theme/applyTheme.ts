import type { PackagedTheme } from "./types";

export const THEME_STORAGE_KEY = "eggsec.webUi.themeId";

export function applyThemeToDocument(theme: PackagedTheme): void {
  const root = document.documentElement;
  for (const [key, value] of Object.entries(theme.cssVars)) {
    if (key === "color-scheme") {
      root.style.colorScheme = value as "dark" | "light";
    } else {
      root.style.setProperty(key, value);
    }
  }
  root.dataset.eggsecTheme = theme.id;
}

export function loadStoredThemeId(defaultId: string): string {
  try {
    return localStorage.getItem(THEME_STORAGE_KEY) ?? defaultId;
  } catch {
    return defaultId;
  }
}

export function storeThemeId(id: string): void {
  try {
    localStorage.setItem(THEME_STORAGE_KEY, id);
  } catch {
    // ignore quota / private mode
  }
}