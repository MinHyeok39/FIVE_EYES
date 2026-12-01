// Console color skins for the screen check (2026-12-01): ?skin=a, ?skin=b or ?skin=c in the address when the page opens.
// The key is read once and marks the document, so the choice stays while this tab moves between screens (the address
// loses the key on the first filter change); a reload needs the key again. Nothing is stored, so a tab without the key
// always shows the usual colors. styles/skin.css holds the values. Making a skin the default is a separate decision.

export const SKINS = ['a', 'b', 'c'];

/** 'a', 'b' or 'c' from the address; undefined for anything else, which means the usual colors. */
export function skinOf(search) {
  const value = new URLSearchParams(search || '').get('skin');
  return SKINS.includes(value) ? value : undefined;
}

/** Marks `root` (<html>) with the address's skin, if it has one. */
export function applySkin(search, root) {
  const skin = skinOf(search);
  if (skin && root) root.dataset.skin = skin;
  return skin;
}
