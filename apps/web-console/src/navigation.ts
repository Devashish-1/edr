// Scope catalogue. Only operational routes are navigable.
export const navigation = [
  ["Fleet & telemetry", [
    ["Overview", "/"],
    ["Endpoint Management", "/endpoints"],
    ["Network Security", "/endpoints/network"],
    ["System Tools", "/endpoints/events"],
    ["Device Control", "/endpoints/usb"],
  ]],
  ["Protection", [
    ["Antivirus and Antimalware", "/endpoints/scans"], ["Ransomware Protection"], ["Quarantine"], ["Firewall", "/endpoints/firewall"],
    ["Intrusion Detection and Prevention"], ["Web and DNS Security"], ["Email Security"],
    ["Data Loss Prevention"], ["Application Control"], ["Vulnerability Management"], ["Patch Management"],
  ]],
  ["Detection & response", [
    ["EDR"], ["Threat Hunting"], ["Threat Intelligence"], ["Incident Management"],
    ["Response and Remediation"], ["AI and Detection Engineering"], ["SIEM and Integrations"],
    ["SOAR and Automation"],
  ]],
  ["Administration", [
    ["Security Policies"], ["Compliance and Governance"], ["Reports and Analytics"],
    ["Enterprise Administration"], ["Product Management"], ["Settings"],
  ]],
] as const satisfies readonly (readonly [string, readonly (readonly [string, string?])[]])[];
