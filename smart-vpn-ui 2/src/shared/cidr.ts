type Range = { start: number; end: number; bits: number };
const num = (ip: string) => { const p = ip.split("."); return p.length === 4 && p.every((o) => /^(0|[1-9]\d{0,2})$/.test(o) && +o <= 255) ? p.reduce((n, o) => n * 256 + +o, 0) : null; };
function parse(text: string): (Range & { exact: boolean }) | null {
  const [ip, b, extra] = text.split("/"), n = num(ip ?? "");
  if (n === null || extra !== undefined || !/^\d{1,2}$/.test(b ?? "") || +b > 32) return null;
  const size = 2 ** (32 - +b), start = Math.floor(n / size) * size;
  return { start, end: start + size - 1, bits: +b, exact: start === n };
}
const hit = (a: Range, b: Range) => a.start <= b.end && b.start <= a.end;
const RESERVED: [string, string][] = [["127.0.0.0/8", "loopback"], ["169.254.0.0/16", "link-local"], ["224.0.0.0/4", "multicast"]];

/** The Go Engine's range rules (Slice 2, section 3), so the form refuses what the engine would refuse. IPv4 only. */
export function rangeProblem(text: string, inUse: { range: string; name: string }[] = []): string {
  const r = parse(text.trim());
  if (!text.trim()) return "Enter a network, such as 192.168.10.0/24.";
  if (!r) return "Enter an IPv4 network, such as 192.168.10.0/24.";
  if (r.bits < 8) return "This range is too broad. Use /8 or smaller.";
  if (!r.exact) return "This is a single address, not the start of a network. Check the last numbers.";
  const bad = RESERVED.find(([c]) => hit(r, parse(c)!));
  if (bad) return `This overlaps the ${bad[1]} range, which cannot be routed.`;
  const clash = inUse.find((u) => hit(r, parse(u.range)!));
  return clash ? `This overlaps ${clash.range} (${clash.name}). Renumber one side before you continue.` : "";
}
