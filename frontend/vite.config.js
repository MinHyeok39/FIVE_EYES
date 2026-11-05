import {defineConfig} from 'vite';

// Fontsource CSS lists woff2 and woff. Every target browser takes woff2, so the woff copies stay out of the build.
const woff2Only = {
  name: 'fontsource-woff2-only',
  enforce: 'pre',
  transform(code, id) {
    if (!/@fontsource[\\/].+\.css$/.test(id)) return null;
    return {code: code.replace(/,\s*url\([^)]*\.woff\)\s*format\(['"]woff['"]\)/g, ''), map: null};
  },
};

export default defineConfig({
  plugins: [woff2Only],
  esbuild: {jsx: 'automatic'},
  // Keep fonts as files: inlining small subsets into the CSS would make it larger for every page.
  build: {assetsInlineLimit: 0},
  server: {proxy: {'/api': 'http://127.0.0.1:8001'}},
});
