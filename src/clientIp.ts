import { BlockList, isIPv4, isIPv6 } from 'node:net';

/** The address without an IPv4-mapped prefix or a zone: `::ffff:192.0.2.1` is 192.0.2.1. */
export function plainIp(ip: string): string {
  const bare = ip.replace(/%.*$/, '');
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(bare);
  return mapped ? mapped[1]! : bare;
}

/**
 * Whether two requests come from the same place: the same IPv4 address, or the same IPv6 /64.
 * A /64 is one local network, and the computers in it change the rest of their address daily,
 * so it is the counterpart of one IPv4 address behind NAT. Anything unparsable never matches.
 */
export function sameAddress(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false;
  const [x, y] = [plainIp(a), plainIp(b)];
  if (isIPv4(x) && isIPv4(y)) return x === y;
  if (!isIPv6(x) || !isIPv6(y)) return false;
  const network = new BlockList();
  network.addSubnet(x, 64, 'ipv6');
  return network.check(y, 'ipv6');
}
