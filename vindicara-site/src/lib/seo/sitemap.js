import { posts } from '../blog/posts.js';
import { SITE } from './facts.js';

// Every page under routes/, read at build time, so a new page is listed without
// anyone remembering to add it. Only the keys are used; no page is loaded.
const pages = Object.keys(import.meta.glob('/src/routes/**/+page.svelte'));

/** The signed-in console and parameterized routes are not public pages. */
export function publicPaths() {
  return pages
    .map((file) => file.replace(/^\/src\/routes/, '').replace(/\/\+page\.svelte$/, '') || '/')
    .filter((path) => path !== '/flightdeck' && !path.startsWith('/flightdeck/') && !path.includes('['))
    .sort();
}

/** Only blog posts carry a real date, so only they get a lastmod. */
export function sitemapXml() {
  const dates = new Map(posts.map((post) => [post.href, post.updated ?? post.date]));
  const urls = publicPaths().map((path) => {
    const date = dates.get(path);
    return `  <url><loc>${SITE}${path}</loc>${date ? `<lastmod>${date}</lastmod>` : ''}</url>`;
  });
  return `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.join('\n')}
</urlset>
`;
}
