import { useEffect, type RefObject } from "react";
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
  onToggleSidebar: () => void;
  onHelp: () => void;
  onNextTab: () => void;
  onPrevTab: () => void;
  onPageUp: () => void;
  onPageDown: () => void;
  onScrollTop: () => void;
  onScrollBottom: () => void;
  paletteOpen: boolean;
  helpOpen: boolean;
  onClosePalette: () => void;
  onCloseHelp: () => void;
  mainScrollRef: RefObject<HTMLDivElement | null>;
}

export function useGlobalKeybindings(handlers: Handlers): void {
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (handlers.paletteOpen) {
        if (event.key === "Escape") {
          event.preventDefault();
          handlers.onClosePalette();
        }
        return;
      }
      if (handlers.helpOpen) {
        if (event.key === "Escape") {
          event.preventDefault();
          handlers.onCloseHelp();
        }
        return;
      }

      const editable = isEditableTarget(event.target);

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.commandPalette) && !editable) {
        event.preventDefault();
        handlers.onCommandPalette();
        return;
      }

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.themeCycle) && !editable) {
        event.preventDefault();
        handlers.onThemeCycle();
        return;
      }

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.themePicker)) {
        event.preventDefault();
        handlers.onThemePicker();
        return;
      }

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.toggleSidebar) && !editable) {
        event.preventDefault();
        handlers.onToggleSidebar();
        return;
      }

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.help) && !editable) {
        event.preventDefault();
        handlers.onHelp();
        return;
      }

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.nextTab) && !editable) {
        event.preventDefault();
        handlers.onNextTab();
        return;
      }

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.prevTab) && !editable) {
        event.preventDefault();
        handlers.onPrevTab();
        return;
      }

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.pageUp) && !editable) {
        event.preventDefault();
        handlers.onPageUp();
        return;
      }

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.pageDown) && !editable) {
        event.preventDefault();
        handlers.onPageDown();
        return;
      }

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.scrollTop) && !editable) {
        event.preventDefault();
        handlers.onScrollTop();
        return;
      }

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.scrollBottom) && !editable) {
        event.preventDefault();
        handlers.onScrollBottom();
        return;
      }

      if (matchesBinding(event, EGGSEC_WEB_KEYBINDINGS.cancelTask) && !editable) {
        handlers.onCancelTask();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [handlers]);
}