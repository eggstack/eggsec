/**
 * Keyboard shortcuts aligned with the Eggsec TUI where practical.
 * Shared here so Tauri/desktop shells can import the same map.
 */

export type Modifier = "ctrl" | "shift" | "alt" | "meta";

export interface KeyBinding {
  /** Human label for help text */
  label: string;
  key: string;
  modifiers?: readonly Modifier[];
}

export const EGGSEC_WEB_KEYBINDINGS = {
  commandPalette: {
    label: "Command palette",
    key: "p",
    modifiers: ["ctrl"],
  },
  themeCycle: {
    label: "Cycle theme",
    key: "t",
    modifiers: ["ctrl"],
  },
  themePicker: {
    label: "Theme picker (palette)",
    key: "t",
    modifiers: ["ctrl", "shift"],
  },
  cancelTask: {
    label: "Cancel active task",
    key: "Escape",
    modifiers: [],
  },
  focusSidebar: {
    label: "Focus navigation",
    key: "1",
    modifiers: ["alt"],
  },
} as const satisfies Record<string, KeyBinding>;

function modifiersMatch(event: KeyboardEvent, wanted: readonly Modifier[]): boolean {
  const ctrl = event.ctrlKey || event.metaKey;
  const wantCtrl = wanted.includes("ctrl") || wanted.includes("meta");
  if (wantCtrl !== ctrl) return false;
  if (event.shiftKey !== wanted.includes("shift")) return false;
  if (event.altKey !== wanted.includes("alt")) return false;
  return true;
}

function eventKey(binding: KeyBinding): string {
  if (binding.key === "Escape") return "Escape";
  return binding.key.length === 1 ? binding.key.toLowerCase() : binding.key;
}

export function matchesBinding(event: KeyboardEvent, binding: KeyBinding): boolean {
  const mods = binding.modifiers ?? [];
  if (!modifiersMatch(event, mods)) return false;
  const ek = event.key === "Escape" ? "Escape" : event.key.length === 1 ? event.key.toLowerCase() : event.key;
  return ek === eventKey(binding);
}

export function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  return target.isContentEditable;
}