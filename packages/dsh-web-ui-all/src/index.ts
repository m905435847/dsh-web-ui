/**
 * Host half of the dsh-web-ui family aggregate: no host behavior of its own.
 * The browser half (./client) carries the compat shim that stamps the legacy
 * DOM hooks (data-pane / data-dsh-frame) the family plugins and skins expect
 * onto current dsh web shells — folded into the aggregate so npm installs
 * need no separate compat package (npm charges per new package name).
 *
 * super-pocock extension: on mount, forward the official dsh-web-app
 * `--trusted-host` whitelist (LAN IPs + explicit trusted hosts, exposed via
 * the `webRuntime` service) into the shared loopback fence. This lets the
 * family plugins' /api routes accept requests coming through a domain
 * reverse proxy (e.g. Tailscale Serve) that are already trusted by the
 * official fence — unifying the two trust systems behind one --trusted-host.
 */
import type { Context } from '@deepseek-ai/cordis'
import { configureLoopbackTrust } from './loopback.ts'

/** Required services: the official web runtime, which carries trustedHosts. */
export const inject = ['webRuntime'] as const

/** Shape of the official web-runtime service (host/authority trust). */
interface WebRuntimeShape {
  trustedHosts?: string[]
  lanAddresses?: string[]
}

/** Host plugin body: forward the official trust whitelist into the shared fence. */
export function apply(ctx: Context): void {
  try {
    const rt = ctx.get('webRuntime') as WebRuntimeShape | undefined
    const hosts = rt?.trustedHosts
    if (Array.isArray(hosts) && hosts.length > 0) {
      configureLoopbackTrust(hosts)
    }
  } catch {
    // webRuntime unavailable (headless / non-web boot): leave fence at upstream default.
  }
}
