export interface ThemeTokens {
  primary: string;
  secondary: string;
  accent: string;
  background: string;
  surface: string;
  border: string;
  border_focused: string;
  text: string;
  text_dim: string;
  text_bright: string;
  success: string;
  warning: string;
  error: string;
  info: string;
  highlight: string;
  danger: string;
  muted: string;
  nav_active_bg: string;
  nav_hover_bg: string;
  button_primary: string;
  button_secondary: string;
  code: string;
  link: string;
}

export interface PackagedTheme {
  id: string;
  displayName: string;
  mode: "dark" | "light";
  sourceFile: string;
  tokens: ThemeTokens;
  cssVars: Record<string, string>;
}

export interface PackagedThemeCatalog {
  version: number;
  themeCount: number;
  defaultThemeId: string;
  themes: PackagedTheme[];
}