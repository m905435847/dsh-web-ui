/**
 * Loopback trust fence shared by the host route families: socket address,
 * Host header, and browser same-origin markers. Packages receive this file as
 * a generated copy via scripts/sync-shared.mjs; edit the shared source and
 * re-run the sync instead of editing a copy.
 *
 * Semantics: RFC 5735 IPv4 127/8, ::1, IPv4-mapped ::ffff:127/8 (matching the
 * remote-web-ui gate), localhost hostnames, plus the browser same-origin
 * markers (sec-fetch-site and Origin) for the request-level fence.
 *
 * super-pocock extension: a trusted-authority allow-list (configureLoopbackTrust)
 * lets deployments running behind a domain reverse proxy (e.g. Tailscale Serve /
 * nginx) opt those hosts into the fence, matching dsh-web-app's --trusted-host
 * whitelist. Defaults to empty so upstream behaviour is unchanged.
 * @module dsh-web-ui-shared/host/loopback
 */

import type { IncomingMessage } from 'node:http'

/** IPv4 127/8 predicate (four decimal octets, first == 127). */
export function isIPv4Loopback(v4: string): boolean {
  const parts = v4.split('.')
  return parts.length === 4
    && parts[0] === '127'
    && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255)
}

/** Whether a socket remote address names the loopback range (127/8, ::1, IPv4-mapped). */
export function isLoopbackAddress(address: string | undefined): boolean {
  if (address === undefined) return false
  const normalized = address.toLowerCase()
  if (normalized === '::1') return true
  if (normalized.startsWith('::ffff:')) return isIPv4Loopback(normalized.slice('::ffff:'.length))
  return isIPv4Loopback(normalized)
}

/** Whether a normalized URL hostname names the loopback authority (localhost, [::1], 127/8). */
export function isLoopbackHostname(hostname: string): boolean {
  if (hostname === 'localhost' || hostname === '[::1]') return true
  return isIPv4Loopback(hostname)
}

/** Trusted authorities allowed through the fence (from dsh-web-app --trusted-host). */
let trustedAuthorities: string[] = []

/**
 * Set the explicit trusted-authority allow-list (host or host:port entries).
 * Equivalent to dsh-web-app's `--trusted-host` values. Empty by default, which
 * keeps the fence at its original loopback-only semantics.
 */
export function configureLoopbackTrust(hosts: string[] | undefined): void {
  trustedAuthorities = Array.isArray(hosts) ? hosts.map(h => String(h).toLowerCase()) : []
}

/** Whether a Host header authority (optionally with :port) matches the trusted list. */
function isTrustedAuthority(hostHeader: string): boolean {
  if (trustedAuthorities.length === 0) return false
  const h = hostHeader.toLowerCase()
  // strip port for host-only matching
  const hostPart = h.startsWith('[') ? h : h.split(':')[0]
  return trustedAuthorities.some(t => t === h || t === hostPart)
}

/**
 * Request-level trust fence: a loopback socket address AND a loopback Host
 * header, plus browser same-origin markers. The socket address is
 * authoritative; X-Forwarded-For is never trusted.
 *
 * super-pocock extension: when the socket is loopback (e.g. a local reverse
 * proxy like Tailscale Serve) but the Host header is a trusted authority from
 * configureLoopbackTrust, the request is also accepted.
 */
export function isLoopbackRequest(request: IncomingMessage): boolean {
  const loopbackSocket = isLoopbackAddress(request.socket.remoteAddress)
  const host = request.headers.host
  if (typeof host !== 'string') return false
  if (request.headers['sec-fetch-site'] === 'cross-site') return false

  if (!loopbackSocket) {
    // Non-loopback socket: only trust an explicitly whitelisted authority.
    return isTrustedAuthority(host)
  }

  let hostUrl: URL
  try {
    hostUrl = new URL('http://' + host)
  } catch {
    return false
  }
  if (isLoopbackHostname(hostUrl.hostname)) {
    const origin = request.headers.origin
    if (origin === undefined) return true
    try {
      return new URL(origin).host === hostUrl.host
    } catch {
      return false
    }
  }
  // Loopback socket (local proxy) but non-loopback Host: honour whitelist.
  return isTrustedAuthority(host)
}
