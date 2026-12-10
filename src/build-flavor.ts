/**
 * Whether this build offers the development AI gateway as a provider. True in the development repository; the Cribl-Community copy is built
 * with false (PUBLIC_REWRITES in scripts/publish-community.mjs), because nobody
 * outside Cribl can reach it.
 */
export const INTERNAL_AI = false;

/**
 * 360 Workbench Lite: a build for Cribl plans without app proxies (free plans refuse to install
 * an app that declares any). It ships no config/proxies.yml, so nothing outside Cribl is
 * reachable: Goatpedia, the shared golden pool, the samples pool, the Marketplace update check
 * and logo search are off. False here and in every community build; only
 * scripts/package-lite.mjs flips it, and that build never goes to the community repository.
 */
export const LITE = false;

/**
 * Whether this build ships the development server's `/api/pack-generator/*` handlers (the
 * scripts/*.mjs routes Vite serves in standalone mode). True in the development repository and
 * in the Pack Generator's community copy, which ships them. The Sample Sanitizer's community
 * copy does not, so scripts/publish-sanitizer-dist.mjs builds it with false and no code path
 * can reach a route that is not there.
 */
export const DEV_BACKEND = false;

/**
 * fetch() for a development-server route. Without that server it answers the 404 the missing
 * route would have given, so callers fail exactly as before — but nothing touches the network.
 */
export function devServerFetch(path: string, init?: RequestInit): Promise<Response> {
  if (!DEV_BACKEND) {
    return Promise.resolve(new Response(JSON.stringify({ error: 'The development server is not part of this build.' }), {
      status: 404,
      headers: { 'Content-Type': 'application/json' },
    }));
  }
  return fetch(path, init);
}
