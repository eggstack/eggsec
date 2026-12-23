import { useEffect, useMemo, useRef, useState } from "react";
import { EGGSEC_WEB_KEYBINDINGS } from "../theme/keybindings";
import { useTheme } from "../theme/ThemeProvider";

export interface PaletteCommand {
  id: string;
  title: string;
  subtitle?: string;
  group: string;
  keywords?: string;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  commands: PaletteCommand[];
}

function score(query: string, cmd: PaletteCommand): number {
  if (!query) return 1;
  const q = query.toLowerCase();
  const hay = `${cmd.title} ${cmd.subtitle ?? ""} ${cmd.keywords ?? ""}`.toLowerCase();
  if (hay.startsWith(q)) return 100;
  if (hay.includes(q)) return 50;
  return 0;
}

export function CommandPalette({ open, onClose, commands }: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const { theme } = useTheme();

  const results = useMemo(() => {
    const ranked = commands
      .map((c) => ({ c, s: score(query, c) }))
      .filter((x) => x.s > 0)
      .sort((a, b) => b.s - a.s || a.c.title.localeCompare(b.c.title));
    return ranked.map((x) => x.c);
  }, [commands, query]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setSelected(0);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  useEffect(() => {
    setSelected(0);
  }, [query]);

  if (!open) return null;

  const runSelected = () => {
    const cmd = results[selected];
    if (!cmd) return;
    onClose();
    cmd.run();
  };

  return (
    <div className="palette-backdrop" role="presentation" onClick={onClose}>
      <div
        className="palette card"
        role="dialog"
        aria-label="Command palette"
        onClick={(e) => e.stopPropagation()}
      >
        <input
          ref={inputRef}
          className="palette-input"
          placeholder={`Search commands (${EGGSEC_WEB_KEYBINDINGS.commandPalette.label}…)`}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown") {
              e.preventDefault();
              setSelected((i) => Math.min(i + 1, Math.max(results.length - 1, 0)));
            } else if (e.key === "ArrowUp") {
              e.preventDefault();
              setSelected((i) => Math.max(i - 1, 0));
            } else if (e.key === "Enter") {
              e.preventDefault();
              runSelected();
            } else if (e.key === "Escape") {
              e.preventDefault();
              onClose();
            }
          }}
        />
        <p className="muted palette-meta">
          Theme: {theme.displayName} · {results.length} match
          {results.length === 1 ? "" : "es"}
        </p>
        <ul className="palette-list">
          {results.length === 0 && <li className="palette-empty muted">No matching commands</li>}
          {results.map((cmd, i) => (
            <li key={cmd.id}>
              <button
                type="button"
                className={`palette-item${i === selected ? " active" : ""}`}
                onMouseEnter={() => setSelected(i)}
                onClick={() => {
                  onClose();
                  cmd.run();
                }}
              >
                <span className="palette-title">{cmd.title}</span>
                {cmd.subtitle && <span className="palette-sub muted">{cmd.subtitle}</span>}
                <span className="palette-group">{cmd.group}</span>
              </button>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}