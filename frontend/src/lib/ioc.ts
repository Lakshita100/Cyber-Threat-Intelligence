// Shared IOC normalization + type detection helpers (mirrors backend).

export const IOC_TYPES = ["ipv4", "ipv6", "domain", "url", "hash", "email", "cve", "onion"] as const;

export type IocType = (typeof IOC_TYPES)[number];

export const TYPE_LABELS: Record<string, string> = {
  ipv4: "IPv4",
  ipv6: "IPv6",
  domain: "Domain",
  url: "URL",
  hash: "Hash",
  email: "Email",
  cve: "CVE",
  onion: "Onion",
};

const HXXP_RE = /\bhxxps?:\/\//i;

export function defangToMachine(value: string): string {
  let v = value.trim().toLowerCase();
  v = v.replace(HXXP_RE, (m) => (m.toLowerCase().startsWith("hxxps") ? "https://" : "http://"));
  v = v.replace(/\[\.\]/g, ".").replace(/\(\.\)/g, ".").replace(/\{\.\}/g, ".");
  v = v.replace(/\[:\]/g, ":").replace(/\(:\)/g, ":");
  v = v.replace(/\[@\]/g, "@").replace(/\[at\]/g, "@").replace(/\(at\)/g, "@");
  v = v.replace(/[\[\](){}]/g, "");
  return v;
}

const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}$/;
const CVE_RE = /^cve-\d{4}-\d{4,}$/;
const MD5_RE = /^[0-9a-f]{32}$/;
const SHA1_RE = /^[0-9a-f]{40}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const IPV6_RE = /^[0-9a-fA-F:]+(:[0-9a-fA-F:]+)+$/;

export function detectType(value: string): IocType | null {
  const machine = defangToMachine(value);
  if (IPV4_RE.test(machine)) return "ipv4";
  if (machine.includes("@")) return "email";
  if (CVE_RE.test(machine)) return "cve";
  if (MD5_RE.test(machine) || SHA1_RE.test(machine) || SHA256_RE.test(machine)) return "hash";
  if (IPV6_RE.test(machine) && machine.includes(":")) return "ipv6";
  if (machine.startsWith("http://") || machine.startsWith("https://") || machine.startsWith("www.")) return "url";
  if (machine.endsWith(".onion")) return "onion";
  if (machine.includes(".") || machine.includes("/")) return "domain";
  return null;
}

export function typeLabel(type: string): string {
  return TYPE_LABELS[type] ?? type;
}