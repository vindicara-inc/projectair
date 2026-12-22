// Plain-text product summary for AI assistants and other tools (llmstxt.org).
import { llmsText } from '$lib/seo/llms.js';

/** @type {import('./$types').RequestHandler} */
export function GET() {
  return new Response(llmsText(), {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'max-age=0, s-maxage=3600'
    }
  });
}
