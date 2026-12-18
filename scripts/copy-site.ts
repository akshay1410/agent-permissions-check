// Copies the built web pages into dist/site so `apc serve` can run them from the npm package.
import { cpSync, existsSync, rmSync } from 'node:fs';

const skip = new Set(['CNAME', 'robots.txt', 'sitemap.xml', 'og.png']);
if (!existsSync('site/app.js')) throw new Error('site/app.js is missing. Run: npm run build:site');
rmSync('dist/site', { recursive: true, force: true });
cpSync('site', 'dist/site', { recursive: true, filter: (src) => !skip.has(src.replace(/^site\//, '')) });
console.log('copied site to dist/site');
