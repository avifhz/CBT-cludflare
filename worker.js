import { onRequestPost as rpcPost } from './functions/api/rpc.js';
import { onRequestGet as healthGet } from './functions/api/health.js';
import { onRequestPost as parseGformPost } from './functions/api/parse-gform.js';
import { onRequestPost as submitGformPost } from './functions/api/submit-gform.js';

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();

    if (path === '/api/rpc' && method === 'POST') return rpcPost({ request, env, ctx });
    if (path === '/api/health' && method === 'GET') return healthGet({ request, env, ctx });
    if (path === '/api/parse-gform' && method === 'POST') return parseGformPost({ request, env, ctx });
    if (path === '/api/submit-gform' && method === 'POST') return submitGformPost({ request, env, ctx });

    if (env && env.ASSETS) return env.ASSETS.fetch(request);
    return new Response('Not Found', { status: 404 });
  },
};
