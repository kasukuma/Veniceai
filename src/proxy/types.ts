export interface ProxyAuthConfig {
  rewriteOrigin: boolean;
  rewriteCookies: boolean;
  rewriteRedirectUrls: boolean;
  iframeCookieFix: boolean;
}

export interface ProxyHeadersConfig {
  stripFrameAncestors: boolean;
  stripHsts: boolean;
  stripCrossOriginPolicies: boolean;
  enableCorsForProxiedSubdomains: boolean;
  apiUserAgent: string;
  apiUserAgentHosts: string[];
}

export interface RawProxyConfig {
  target: string;
  allowedHosts?: string[];
  proxyPrefix?: string;
  auth?: Partial<ProxyAuthConfig>;
  headers?: Partial<ProxyHeadersConfig>;
  rewriteBodyUrls?: boolean;
  rewriteJsBodyUrls?: boolean;
  injectClientInterceptor?: boolean;
  websocket?: boolean;
  timeoutMs?: number;
}

export interface NormalizedProxyConfig {
  targetOrigin: string;
  targetHost: string;
  targetProtocol: 'http:' | 'https:';
  allowedHosts: string[];
  proxyPrefix: string;
  auth: ProxyAuthConfig;
  headers: ProxyHeadersConfig;
  rewriteBodyUrls: boolean;
  rewriteJsBodyUrls: boolean;
  injectClientInterceptor: boolean;
  websocket: boolean;
  timeoutMs: number;
}

export type UpstreamResolution =
  | {
      ok: true;
      upstreamUrl: string;
      upstreamOrigin: string;
      upstreamHost: string;
      upstreamPathAndQuery: string;
      isPrefixedProxy: boolean;
    }
  | {
      ok: false;
      status: number;
      error: string;
    };
