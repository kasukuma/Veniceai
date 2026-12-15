import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { normalizeProxyConfig } from './proxyUtils.ts';
import type { NormalizedProxyConfig, RawProxyConfig } from './types.ts';

export async function loadProxyConfig(
  configPath = path.resolve(process.cwd(), 'proxy.config.js')
): Promise<NormalizedProxyConfig> {
  const fileUrl = pathToFileURL(configPath).href;
  const loaded = await import(`${fileUrl}?t=${Date.now()}`);
  const raw: RawProxyConfig = loaded.default ?? loaded;
  return normalizeProxyConfig(raw);
}
