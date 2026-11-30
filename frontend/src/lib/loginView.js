// The login screen's picture (2026-12-01): the team logo, very large and dark, on the right half of the screen.
// Its brightness is plain opacity over black. ?aperture=45 is a preview key for comparing two brightnesses on the
// check server; it changes nothing else and goes away once one of them is chosen.

/** Opacity of the logo in percent: the base look and the brighter one of the preview key (styles/login.css holds the same two). */
export const APERTURE_LEVELS = {base: 33, preview: 45};

/** '45' only with ?aperture=45; undefined otherwise, which is the base look. */
export function apertureLevel(search) {
  return new URLSearchParams(search || '').get('aperture') === String(APERTURE_LEVELS.preview) ? String(APERTURE_LEVELS.preview) : undefined;
}
