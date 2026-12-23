import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import catalogJson from "./packaged-themes.json";
import { applyThemeToDocument, loadStoredThemeId, storeThemeId } from "./applyTheme";
import type { PackagedTheme, PackagedThemeCatalog } from "./types";

const catalog = catalogJson as PackagedThemeCatalog;

interface ThemeContextValue {
  themes: PackagedTheme[];
  theme: PackagedTheme;
  themeId: string;
  setThemeId: (id: string) => void;
  cycleTheme: (direction?: 1 | -1) => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

export function ThemeProvider({ children }: { children: ReactNode }) {
  const themes = catalog.themes;
  const byId = useMemo(() => new Map(themes.map((t) => [t.id, t])), [themes]);
  const sortedIds = useMemo(() => themes.map((t) => t.id).sort(), [themes]);

  const [themeId, setThemeIdState] = useState(() =>
    loadStoredThemeId(catalog.defaultThemeId),
  );

  const theme = byId.get(themeId) ?? byId.get(catalog.defaultThemeId) ?? themes[0];

  const setThemeId = useCallback(
    (id: string) => {
      if (!byId.has(id)) return;
      setThemeIdState(id);
      storeThemeId(id);
    },
    [byId],
  );

  const cycleTheme = useCallback(
    (direction: 1 | -1 = 1) => {
      const idx = sortedIds.indexOf(theme.id);
      const next = sortedIds[(idx + direction + sortedIds.length) % sortedIds.length];
      setThemeId(next);
    },
    [sortedIds, theme.id, setThemeId],
  );

  useEffect(() => {
    applyThemeToDocument(theme);
  }, [theme]);

  const value = useMemo(
    () => ({ themes, theme, themeId: theme.id, setThemeId, cycleTheme }),
    [themes, theme, setThemeId, cycleTheme],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error("useTheme requires ThemeProvider");
  return ctx;
}