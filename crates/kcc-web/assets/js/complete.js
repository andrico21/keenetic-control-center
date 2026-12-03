// kcc Web UI: command completion under the CLI console's line and the RCI console's path.
// Loaded with `defer` after htmx and only on those pages; the form submits without it, and
// nothing here evaluates strings as code. The list is a server fragment that htmx swaps
// into the region marked `data-complete-input` while the field changes; this file adds the
// keyboard (Tab completes, the arrows choose, Enter takes the choice without running it,
// Esc closes) and keeps the combobox state.
(() => {
  "use strict";

  const mount = (input, box) => {
    const list = () => box.querySelector('[role="listbox"]');
    const options = () => Array.from(box.querySelectorAll('[role="option"]'));
    const chosen = () => box.querySelector('[role="option"][aria-selected="true"]');

    const choose = (option) => {
      for (const item of options()) {
        item.setAttribute("aria-selected", item === option ? "true" : "false");
      }
      if (option) {
        input.setAttribute("aria-activedescendant", option.id);
        option.scrollIntoView({ block: "nearest" });
      } else {
        input.removeAttribute("aria-activedescendant");
      }
    };

    // The list is open exactly while the fragment holds one.
    const sync = () => {
      input.setAttribute("aria-expanded", list() ? "true" : "false");
      choose(null);
    };

    const close = () => {
      box.replaceChildren();
      document.getElementById("complete-status")?.replaceChildren();
      sync();
    };

    // Puts `line` in the input as typed text, so the validation and the next completion run.
    const take = (line) => {
      choose(null);
      input.value = line;
      input.setSelectionRange(line.length, line.length);
      input.dispatchEvent(new Event("input", { bubbles: true }));
    };

    const plain = (event) => !(event.altKey || event.ctrlKey || event.metaKey || event.shiftKey);

    input.addEventListener("keydown", (event) => {
      if (event.isComposing) {
        return;
      }
      const items = options();
      const current = chosen();
      switch (event.key) {
        case "ArrowDown":
        case "ArrowUp": {
          event.preventDefault();
          if (items.length === 0) {
            if (event.key === "ArrowDown" && window.htmx) {
              window.htmx.trigger(box, "kcc:complete");
            }
            return;
          }
          const step = event.key === "ArrowDown" ? 1 : -1;
          const from = items.indexOf(current);
          const to = from < 0 ? (step > 0 ? 0 : items.length - 1) : (from + step + items.length) % items.length;
          choose(items[to]);
          return;
        }
        case "Enter":
          if (current && plain(event)) {
            event.preventDefault();
            take(current.dataset.line ?? "");
          }
          return;
        case "Tab": {
          const tab = list()?.dataset.tab;
          const line = current ? current.dataset.line : tab;
          if (line && plain(event)) {
            event.preventDefault();
            take(line);
          }
          return;
        }
        case "Escape":
          if (list()) {
            event.preventDefault();
            event.stopPropagation();
            close();
          }
          return;
        default:
      }
    });

    // A press on the list must not take the focus from the input.
    box.addEventListener("mousedown", (event) => {
      if (event.target instanceof Element && event.target.closest('[role="option"]')) {
        event.preventDefault();
      }
    });
    box.addEventListener("click", (event) => {
      const option = event.target instanceof Element ? event.target.closest('[role="option"]') : null;
      if (option) {
        take(option.dataset.line ?? "");
      }
    });
    box.addEventListener("htmx:afterSwap", sync);
    box.addEventListener("htmx:responseError", close);
    box.addEventListener("htmx:sendError", close);
    input.addEventListener("blur", close);
  };

  for (const box of document.querySelectorAll("[data-complete-input]")) {
    const input = document.getElementById(box.dataset.completeInput);
    if (input instanceof HTMLInputElement && box instanceof HTMLElement) {
      mount(input, box);
    }
  }
})();
