import { BlockList, isIP } from "node:net";
import { isNonPublicAddress } from "@teamshare/verification";

export type PolicyResult = { ok: true } | { ok: false; reason: string };

export interface PeerPolicyOptions {
  /**
   * Development/test only: permit loopback, RFC 1918, CGNAT, link-local, ULA and documentation
   * peers. Multicast and unspecified addresses stay refused.
   */
  allowPrivatePeers?: boolean;
  /** Explicit allow-list (IP or CIDR). Overrides the non-public check; intended for tests. */
  allowPeers?: string[];
  /** Explicit deny-list (IP or CIDR). Always wins. */
  denyPeers?: string[];
  /** The relay's own addresses; relaying back to itself is refused unless explicitly allowed. */
  selfAddresses?: string[];
}

function addEntry(list: BlockList, entry: string): void {
  const [addr, bits] = entry.split("/");
  const fam = isIP(addr ?? "");
  if (!addr || fam === 0) throw new Error(`invalid address or CIDR: ${entry}`);
  const type = fam === 4 ? "ipv4" : "ipv6";
  if (bits === undefined) list.addAddress(addr, type);
  else {
    const prefix = Number(bits);
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > (fam === 4 ? 32 : 128))
      throw new Error(`invalid prefix: ${entry}`);
    list.addSubnet(addr, prefix, type);
  }
}

/** Strips brackets/zone ids and unwraps IPv4-mapped IPv6 so policy sees one canonical form. */
export function canonicalIp(raw: string): string | null {
  let ip = raw.trim().replace(/^\[|\]$/g, "");
  const zone = ip.indexOf("%");
  if (zone >= 0) ip = ip.slice(0, zone);
  const fam = isIP(ip);
  if (fam === 0) return null;
  if (fam === 6) {
    const m = /^(?:0{0,4}:){0,4}:?(?:0{0,4}:)?ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
    if (m && isIP(m[1] as string) === 4) return m[1] as string;
    // node-turn expands "::" into full zero groups; normalise mapped addresses written in hex too.
    const hex = /^(?:0{1,4}:){5}ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(ip);
    if (hex) {
      const hi = parseInt(hex[1] as string, 16);
      const lo = parseInt(hex[2] as string, 16);
      return `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
    }
    return ip.toLowerCase();
  }
  return ip;
}

const ALWAYS_REFUSED = (ip: string): boolean => {
  if (isIP(ip) === 4) {
    const a = Number(ip.split(".")[0]);
    return a === 0 || a >= 224;
  }
  const lower = ip.toLowerCase();
  return lower === "::" || /^0{0,4}(:0{0,4}){7}$/.test(lower) || /^ff[0-9a-f]{2}:/.test(lower);
};

/**
 * IPv6 ranges that embed or translate to IPv4 (deprecated IPv4-compatible ::/96, NAT64, 6to4,
 * Teredo). Via a translator they can reach private IPv4 space, so they are treated as non-public.
 */
const TRANSLATED_V6 = new BlockList();
TRANSLATED_V6.addSubnet("::", 96, "ipv6");
TRANSLATED_V6.addSubnet("64:ff9b::", 96, "ipv6");
TRANSLATED_V6.addSubnet("64:ff9b:1::", 48, "ipv6");
TRANSLATED_V6.addSubnet("2002::", 16, "ipv6");
TRANSLATED_V6.addSubnet("2001::", 32, "ipv6");

/**
 * Destination policy for relayed traffic. This is the open-proxy guard: a TURN allocation may only
 * create permissions/channels towards addresses this returns ok for.
 */
export function createPeerPolicy(opts: PeerPolicyOptions = {}): (address: string) => PolicyResult {
  const allow = new BlockList();
  const deny = new BlockList();
  const self = new BlockList();
  for (const e of opts.allowPeers ?? []) addEntry(allow, e);
  for (const e of opts.denyPeers ?? []) addEntry(deny, e);
  for (const e of opts.selfAddresses ?? []) {
    const c = canonicalIp(e);
    if (c && c !== "0.0.0.0" && c !== "::") addEntry(self, c);
  }
  return (address) => {
    const ip = canonicalIp(address);
    if (!ip) return { ok: false, reason: "peer must be an IP literal" };
    const type = isIP(ip) === 4 ? "ipv4" : "ipv6";
    if (deny.check(ip, type)) return { ok: false, reason: "peer denied by configuration" };
    if (allow.check(ip, type)) return { ok: true };
    if (ALWAYS_REFUSED(ip)) return { ok: false, reason: "multicast/unspecified peer" };
    if (self.check(ip, type)) return { ok: false, reason: "peer is the relay itself" };
    if (!opts.allowPrivatePeers && type === "ipv6" && TRANSLATED_V6.check(ip, "ipv6"))
      return { ok: false, reason: "IPv4-translating IPv6 peer" };
    if (!opts.allowPrivatePeers && isNonPublicAddress(ip))
      return { ok: false, reason: "non-public peer" };
    return { ok: true };
  };
}
