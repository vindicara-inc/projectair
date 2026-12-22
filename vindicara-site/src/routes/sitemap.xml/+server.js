import { sitemapXml } from '$lib/seo/sitemap.js';

/** @type {import('./$types').RequestHandler} */
export function GET() {
  return new Response(sitemapXml(), {
    headers: {
      'Content-Type': 'application/xml; charset=utf-8',
      'Cache-Control': 'max-age=0, s-maxage=3600'
    }
  });
}
