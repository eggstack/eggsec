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
  toggleSidebar: {
    label: "Toggle navigation panel",
    key: "b",
    modifiers: ["ctrl"],
  },
  help: {
    label: "Keyboard shortcuts",
    key: "/",
    modifiers: ["ctrl"],
  },
  nextTab: {
    label: "Next surface",
    key: "n",
    modifiers: [],
  },
  prevTab: {
    label: "Previous surface",
    key: "p",
    modifiers: [],
  },
  pageUp: {
    label: "Scroll up one page",
    key: "u",
    modifiers: ["ctrl"],
  },
  pageDown: {
    label: "Scroll down one page",
    key: "d",
    modifiers: ["ctrl"],
  },
  scrollTop: {
    label: "Scroll to top",
    key: "Home",
    modifiers: [],
  },
  scrollBottom: {
    label: "Scroll to end",
    key: "End",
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
  if (binding.key === "Home") return "Home";
  if (binding.key === "End") return "End";
  return binding.key.length === 1 ? binding.key.toLowerCase() : binding.key;
}

export function matchesBinding(event: KeyboardEvent, binding: KeyBinding): boolean {
  const mods = binding.modifiers ?? [];
  if (!modifiersMatch(event, mods)) return false;
  let ek = event.key;
  if (ek === "Escape") ek = "Escape";
  else if (ek === "Home") ek = "Home";
  else if (ek === "End") ek = "End";
  else if (ek.length === 1) ek = ek.toLowerCase();
  return ek === eventKey(binding);
}

export function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  return target.isContentEditable;
}