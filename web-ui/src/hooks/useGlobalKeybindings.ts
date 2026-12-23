import { useEffect } from "react";
import {
  EGGSEC_WEB_KEYBINDINGS,
  isEditableTarget,
  matchesBinding,
} from "../theme/keybindings";

interface Handlers {
  onCommandPalette: () => void;
  onThemeCycle: () => void;
  onThemePicker: () => void;
  onCancelTask: () => void;
  paletteOpen: boolean;
  onClosePalette: () => void;
}

export function useGlobalKeybindings(handlers: Handlers): void {
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (handlers.paletteOpen) {
        return;
      }

      if (
        matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.commandPalette) &&
        !isEditableTarget(event.target)
      ) {
        event.preventDefault();
        handlers.onCommandPalette();
        return;
      }

      if (
        matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.themeCycle) &&
        !isEditableTarget(event.target)
      ) {
        event.preventDefault();
        handlers.onThemeCycle();
        return;
      }

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.themePicker)) {
        event.preventDefault();
        handlers.onThemePicker();
        return;
      }

      if (
        matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.cancelTask) &&
        !isEditableTarget(event.target)
      ) {
        handlers.onCancelTask();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [handlers]);
}