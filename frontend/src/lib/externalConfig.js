import {externalConfig} from './externalTools.js';

// The four outside addresses as the build read them (Vite reads frontend/.env.production.local for a build; the
// names and an empty example are in frontend/external-tools.env.example). Where there is no build — the Node tests,
// a folder without that file — every address is empty and no button shows.
export const EXTERNAL = externalConfig(import.meta.env || {});
