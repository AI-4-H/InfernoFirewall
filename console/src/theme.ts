// Light or dark. Follows the system until the user picks one; the pick is
// remembered in localStorage. styles.css reads data-theme on <html>.

export type Theme = "light" | "dark";

const KEY = "fw-console-theme";

function stored(): Theme | null {
  try {
    const v = localStorage.getItem(KEY);
    return v === "light" || v === "dark" ? v : null;
  } catch {
    return null;
  }
}

function system(): Theme {
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function currentTheme(): Theme {
  return stored() ?? system();
}

/** The theme the page is showing right now. */
export function activeTheme(): Theme {
  return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
}

/** Fired on window whenever the theme in force changes, whoever changed it. */
export const THEME_EVENT = "fw-theme";

function apply(t: Theme) {
  document.documentElement.dataset.theme = t;
  window.dispatchEvent(new Event(THEME_EVENT));
}

export function setTheme(t: Theme) {
  try {
    localStorage.setItem(KEY, t);
  } catch {
    /* storage can be unavailable; the choice then lasts until reload */
  }
  apply(t);
}

/** Call once before the first render. */
export function initTheme() {
  apply(currentTheme());
  window.matchMedia?.("(prefers-color-scheme: dark)").addEventListener?.("change", () => {
    if (!stored()) apply(system());
  });
}
