export const navigation = [
  { label: "Fleet", views: ["overview", "software", "keyboard"] },
  { label: "Activity", views: ["events", "network", "ssh", "usb", "kernel", "terminal", "files", "installs", "restrictions"] },
  { label: "Protection", views: ["scans", "firewall"] },
] as const;
