import { useRef } from "react";
import type { OperationPage } from "../catalog/operations";
import { EGGSEC_WEB_KEYBINDINGS } from "../theme/keybindings";
import type { PackagedTheme } from "../theme/types";

export function Sidebar(props: {
  width: number;
  collapsed: boolean;
  onToggleCollapsed: () => void;
  onBeginResize: (e: React.PointerEvent<HTMLDivElement>) => void;
  themes: PackagedTheme[];
  themeId: string;
  onThemeId: (id: string) => void;
  sessionId: string | null;
  navByCategory: Map<string, OperationPage[]>;
  activeOp: string;
  onSelectOp: (id: string) => void;
  capabilityAvailable: (name: string) => boolean;
}) {
  const navRef = useRef<HTMLElement>(null);
  const {
    width,
    collapsed,
    onToggleCollapsed,
    onBeginResize,
    themes,
    themeId,
    onThemeId,
    sessionId,
    navByCategory,
    activeOp,
    onSelectOp,
    capabilityAvailable,
  } = props;

  return (
    <>
      <aside
        className={`sidebar${collapsed ? " collapsed" : ""}`}
        style={{ width: collapsed ? undefined : width }}
        aria-label="Navigation"
        ref={navRef}
      >
        <div className="sidebar-head">
          {!collapsed && <h1>Eggsec</h1>}
          <button
            type="button"
            className="btn secondary sidebar-toggle"
            onClick={onToggleCollapsed}
            title={collapsed ? "Expand navigation" : "Collapse navigation"}
            aria-expanded={!collapsed}
          >
            {collapsed ? "»" : "«"}
          </button>
        </div>
        {!collapsed && (
          <>
            <p className="muted sidebar-session">Session {sessionId?.slice(0, 8) ?? "—"}</p>
            <div className="theme-select sidebar-theme">
              <label className="label" htmlFor="theme-picker">
                Theme
              </label>
              <select
                id="theme-picker"
                value={themeId}
                onChange={(e) => onThemeId(e.target.value)}
                title={EGGSEC_WEB_KEYBINDINGS.themeCycle.label}
              >
                {themes.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.displayName}
                  </option>
                ))}
              </select>
            </div>
          </>
        )}
        <nav className="sidebar-nav">
          {Array.from(navByCategory.entries()).map(([cat, ops]) => (
            <div key={cat} className="nav-group">
              {!collapsed && <div className="nav-group-title">{cat}</div>}
              {ops.map((op) => (
                <button
                  key={op.id}
                  type="button"
                  className={`nav-btn${activeOp === op.id ? " active" : ""}`}
                  onClick={() => onSelectOp(op.id)}
                  title={collapsed ? op.title : undefined}
                >
                  {collapsed ? op.title.slice(0, 1) : op.title}
                  {!collapsed &&
                    op.compileFeature &&
                    op.variants[0] &&
                    !capabilityAvailable(op.variants[0].capability) && (
                      <span className="badge warn">limited</span>
                    )}
                </button>
              ))}
            </div>
          ))}
        </nav>
        {!collapsed && (
          <div className="kbd-hints">
            <div>
              <kbd>Ctrl</kbd>+<kbd>P</kbd> palette
            </div>
            <div>
              <kbd>Ctrl</kbd>+<kbd>/</kbd> help
            </div>
            <div>
              <kbd>n</kbd> / <kbd>p</kbd> next / prev tab
            </div>
            <div>
              <kbd>Ctrl</kbd>+<kbd>B</kbd> toggle nav
            </div>
          </div>
        )}
      </aside>
      {!collapsed && (
        <div
          className="sidebar-resizer"
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize navigation panel"
          onPointerDown={onBeginResize}
        />
      )}
    </>
  );
}