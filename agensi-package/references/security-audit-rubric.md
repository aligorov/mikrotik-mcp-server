# RouterOS 7 Security Audit Rubric

When auditing a MikroTik RouterOS 7 device, score and evaluate according to these 5 pillars:

### Pillar 1: Management Plane Security (Weight: 25%)
- Plaintext protocols (Telnet 23, FTP 21, HTTP 80, API 8728) must be disabled.
- Encrypted protocols (SSH 22, HTTPS 443, API-SSL 8729) restricted to trusted IP address lists.
- Default `admin` user renamed or disabled; strong passwords enforced.
- MAC-Telnet and Neighbor Discovery disabled on WAN-facing interfaces.

### Pillar 2: Firewall & Perimeter Hygiene (Weight: 30%)
- RAW table drops invalid packets before connection tracking saves CPU.
- Port-Scan Detection (PSD) configured to drop stealth scans (SYN/FIN, NULL, XMAS).
- Brute-force protection on SSH and Winbox ports with automatic staging and blacklisting.
- Default WAN drop policy in the filter table for both input and forward chains.

### Pillar 3: DNS & Privacy (Weight: 15%)
- DoH (DNS-over-HTTPS) active with verified CA certificates.
- WAN interface protected against acting as an open recursive resolver (`allow-remote-requests=yes` restricted to LAN).
- NXDOMAIN redirection or local overrides configured for tracking and telemetry endpoints.

### Pillar 4: High Availability & Clustering (Weight: 15%)
- Identical RouterOS versions across cluster nodes.
- VRRP virtual IPs configured as `/32` on bridge interfaces.
- Connection tracking synchronization (`sync-connection-tracking=yes`) enabled exclusively on the authority node.

### Pillar 5: Logging & Audit Trail (Weight: 15%)
- Configuration change logging enabled (`[MCP-LOG]` rules).
- Dedicated non-NAND disk storage for persistent security logs to prevent flash memory wear.
