import { useEffect, useRef, useState } from "react";
import type { OperationPage } from "../catalog/operations";
import { EGGSEC_WEB_KEYBINDINGS } from "../theme/keybindings";
import type { PackagedTheme } from "../theme/types";

function NavList(props: {
  navByCategory: Map<string, OperationPage[]>;
  activeOp: string;
  onSelectOp: (id: string) => void;
  capabilityAvailable: (name: string) => boolean;
  onItemChosen?: () => void;
}) {
  const { navByCategory, activeOp, onSelectOp, capabilityAvailable, onItemChosen } = props;
  return (
    <>
      {Array.from(navByCategory.entries()).map(([cat, ops]) => (
        <div key={cat} className="nav-group">
          <div className="nav-group-title">{cat}</div>
          {ops.map((op) => {
            const limited =
              op.compileFeature &&
              op.variants[0] &&
              !capabilityAvailable(op.variants[0].capability);
            return (
              <button
                key={op.id}
                type="button"
                className={`nav-btn${activeOp === op.id ? " active" : ""}`}
                onClick={() => {
                  onSelectOp(op.id);
                  onItemChosen?.();
                }}
              >
                <span className="nav-btn-label">{op.title}</span>
                {limited && <span className="badge warn nav-btn-badge">limited</span>}
              </button>
            );
          })}
        </div>
      ))}
    </>
  );
}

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
  activeTitle: string;
  onSelectOp: (id: string) => void;
  capabilityAvailable: (name: string) => boolean;
}) {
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
    activeTitle,
    onSelectOp,
    capabilityAvailable,
  } = props;

  const [flyoutOpen, setFlyoutOpen] = useState(false);
  const flyoutRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!collapsed) setFlyoutOpen(false);
  }, [collapsed]);

  useEffect(() => {
    if (!flyoutOpen) return;
    const onDoc = (e: MouseEvent) => {
      const t = e.target;
      if (flyoutRef.current && t instanceof Node && !flyoutRef.current.contains(t)) {
        setFlyoutOpen(false);
      }
    };
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, [flyoutOpen]);

  return (
    <>
      <aside
        className={`sidebar${collapsed ? " collapsed" : ""}`}
        style={{ width: collapsed ? undefined : width }}
        aria-label="Navigation"
      >
        <div className="sidebar-head">
          {!collapsed && <h1>Eggsec</h1>}
          <div className="sidebar-head-actions">
            {collapsed && (
              <button
                type="button"
                className={`btn secondary sidebar-rail-btn${flyoutOpen ? " active" : ""}`}
                onClick={() => setFlyoutOpen((o) => !o)}
                aria-expanded={flyoutOpen}
                aria-haspopup="dialog"
                title="Open surface list"
              >
                Surfaces
              </button>
            )}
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
        </div>

        {collapsed ? (
          <div className="sidebar-rail-current" title={activeTitle}>
            <span className="sidebar-rail-current-label">Current</span>
            <span className="sidebar-rail-current-title">{activeTitle}</span>
          </div>
        ) : (
          <>
            <div className="sidebar-static">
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
            </div>
            <nav className="sidebar-nav" aria-label="Surfaces">
              <NavList
                navByCategory={navByCategory}
                activeOp={activeOp}
                onSelectOp={onSelectOp}
                capabilityAvailable={capabilityAvailable}
              />
            </nav>
            <div className="sidebar-footer kbd-hints">
              <div>
                <kbd>Ctrl</kbd>+<kbd>P</kbd> palette
              </div>
              <div>
                <kbd>Ctrl</kbd>+<kbd>/</kbd> help
              </div>
              <div>
                <kbd>n</kbd> / <kbd>p</kbd> next / prev
              </div>
              <div>
                <kbd>Ctrl</kbd>+<kbd>B</kbd> toggle nav
              </div>
            </div>
          </>
        )}

        {collapsed && flyoutOpen && (
          <div
            className="sidebar-flyout"
            ref={flyoutRef}
            role="dialog"
            aria-label="Surface navigation"
          >
            <div className="sidebar-flyout-head">
              <strong>Surfaces</strong>
              <button
                type="button"
                className="btn secondary"
                onClick={() => setFlyoutOpen(false)}
              >
                Close
              </button>
            </div>
            <nav className="sidebar-flyout-nav">
              <NavList
                navByCategory={navByCategory}
                activeOp={activeOp}
                onSelectOp={onSelectOp}
                capabilityAvailable={capabilityAvailable}
                onItemChosen={() => setFlyoutOpen(false)}
              />
            </nav>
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