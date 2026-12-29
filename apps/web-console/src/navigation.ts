export const navigation = [
  { label: "Fleet", views: ["overview", "software", "processes", "keyboard"] },
  { label: "Activity", views: ["events", "network", "interfaces", "detections", "ssh", "usb", "kernel", "terminal", "files", "installs", "restrictions"] },
  { label: "Protection", views: ["scans", "canary", "firewall"] },
] as const;
