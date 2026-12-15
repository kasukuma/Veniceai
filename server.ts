import 'dotenv/config';
import express from 'express';
import { isIP } from 'node:net';
import { createProxyHandler, attachWebSocketProxy } from './src/proxy/proxyServer.ts';
import { loadProxyConfig } from './src/proxy/proxyConfigLoader.ts';

async function startServer() {
  const config = await loadProxyConfig();

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', true);

  app.get('/ip', async (_req, res) => {
    try {
      const response = await fetch('https://api.ipify.org', {
        signal: AbortSignal.timeout(5000),
      });
      if (!response.ok) {
        throw new Error(`IP lookup failed with status ${response.status}`);
      }

      const ip = (await response.text()).trim();
      if (isIP(ip) === 0) {
        throw new Error('IP lookup returned an invalid address');
      }

      res.type('text/plain').send(`${ip}\n`);
    } catch (err) {
      console.error(
        'Failed to look up server egress IP:',
        err instanceof Error ? err.message : String(err)
      );
      res.status(502).type('text/plain').send('Failed to look up server egress IP');
    }
  });

  // Directly mount the transparent reverse proxy on `/` with zero landing or admin UI
  app.all('*', createProxyHandler(() => config));

  const port = Number(process.env.PORT ?? 3000) || 3000;
  const server = app.listen(port, '0.0.0.0', () => {
    console.log(
      `Reverse proxy listening on http://0.0.0.0:${port} -> ${config.targetOrigin}`
    );
  });

  attachWebSocketProxy(server, () => config);
}

startServer().catch((err) => {
  console.error('Failed to start reverse proxy:', err);
  process.exit(1);
});
