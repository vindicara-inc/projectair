import { describe, expect, it } from 'vitest';
import { posts } from '../blog/posts.js';
import { llmsText } from './llms.js';
import { publicPaths, sitemapXml } from './sitemap.js';
import { jsonLd, organization, softwareApplication } from './structured-data.js';

describe('sitemap', () => {
  it('lists public pages and every blog post, and no console routes', () => {
    const paths = publicPaths();
    for (const path of ['/', '/home', '/get-started', '/pricing/enterprise', '/solutions/hipaa']) {
      expect(paths).toContain(path);
    }
    for (const post of posts) expect(paths).toContain(post.href);
    expect(paths.some((path) => path.startsWith('/flightdeck'))).toBe(false);
  });

  it('writes the home page as the bare origin with a slash', () => {
    expect(sitemapXml()).toContain('<loc>https://vindicara.io/</loc>');
  });
});

describe('llms.txt', () => {
  const text = llmsText();

  it('states the install command and the exact detector taxonomy', () => {
    expect(text).toContain('pip install projectair --index-url https://packages.vindicara.io/simple/');
    expect(text).toContain('10 OWASP Agentic + 3 OWASP LLM + 3 AIR-native = 16');
  });

  it('has no em dashes', () => {
    expect(text).not.toContain('\u2014');
  });
});

describe('structured data', () => {
  it('stays parseable and cannot close its own script element', () => {
    const open = '<script type="application/ld+json">';
    const close = '</script>';
    for (const data of [organization, softwareApplication, { name: '</script>' }]) {
      const element = jsonLd(data);
      expect(element.startsWith(open) && element.endsWith(close)).toBe(true);
      const body = element.slice(open.length, -close.length);
      expect(body).not.toContain('<');
      expect(JSON.parse(body)).toEqual(data);
    }
  });
});
