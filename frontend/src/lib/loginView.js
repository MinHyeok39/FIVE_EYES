// The login screen's picture (2026-12-01): the team logo, very large and dark, on the right half of the screen.
// Its brightness is plain opacity over black: 45% since the second screen check. ?aperture=33 is a preview key that
// shows the first version's 33% for comparing on the check server; it changes nothing else and goes away once the
// brightness is settled.

/** Opacity of the logo in percent: the base look and the darker one of the preview key (styles/login.css holds the same two). */
export const APERTURE_LEVELS = {base: 45, preview: 33};

/** '33' only with ?aperture=33; undefined otherwise, which is the base look. */
export function apertureLevel(search) {
  return new URLSearchParams(search || '').get('aperture') === String(APERTURE_LEVELS.preview) ? String(APERTURE_LEVELS.preview) : undefined;
}
