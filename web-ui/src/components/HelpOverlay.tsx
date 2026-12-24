import { EGGSEC_WEB_KEYBINDINGS, type KeyBinding } from "../theme/keybindings";

function KeyComboHint({ binding }: { binding: KeyBinding }) {
  const mods = binding.modifiers ?? [];
  const parts: string[] = [];
  if (mods.includes("ctrl") || mods.includes("meta")) parts.push("Ctrl");
  if (mods.includes("shift")) parts.push("Shift");
  if (mods.includes("alt")) parts.push("Alt");
  if (binding.key.length === 1) parts.push(binding.key.toUpperCase());
  else parts.push(binding.key);
  return (
    <span className="kbd-inline">
      {parts.map((p) => (
        <kbd key={p}>{p}</kbd>
      ))}
    </span>
  );
}

export function HelpOverlay(props: { open: boolean; onClose: () => void }) {
  const { open, onClose } = props;
  if (!open) return null;

  const rows = Object.entries(EGGSEC_WEB_KEYBINDINGS);

  return (
    <div
      className="palette-backdrop"
      role="presentation"
      onClick={() => onClose()}
    >
      <section
        className="card palette help-overlay"
        role="dialog"
        aria-label="Keyboard shortcuts"
        onClick={(e) => e.stopPropagation()}
      >
        <h2>Keyboard shortcuts</h2>
        <p className="muted">Aligned with the Eggsec TUI where practical.</p>
        <table className="data-table help-table">
          <tbody>
            {rows.map(([id, binding]) => (
              <tr key={id}>
                <td>
                  <KeyComboHint binding={binding} />
                </td>
                <td>{binding.label}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <button type="button" className="btn secondary" onClick={() => onClose()}>
          Close
        </button>
      </section>
    </div>
  );
}