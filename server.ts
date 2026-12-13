import 'dotenv/config';
import express from 'express';
import { createProxyHandler, attachWebSocketProxy } from './src/proxy/proxyServer.ts';
import { loadProxyConfig } from './src/proxy/proxyUtils.ts';

async function startServer() {
  const config = await loadProxyConfig();

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', true);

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
