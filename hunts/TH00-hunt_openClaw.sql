---
name: "Clawdbot Containment - Snyk Enhanced"
description: |
  Enhanced detection based on Snyk research.
version: "1.8"
disabled: false
queries:
  - name: "Q1 - OpenClaw Gateway Process"
    query: |
      SELECT p.pid, p.name, p.path, p.cmdline, u.username, p.state,
        datetime(p.start_time, 'unixepoch') AS create_time
      FROM processes p
      LEFT JOIN users u ON p.uid = u.uid
      WHERE (p.name LIKE '%openclaw%' OR p.name LIKE '%clawdbot%')
        AND p.state != 'Z'
      ORDER BY p.start_time DESC;
    platforms: ["darwin", "linux", "windows"]
    interval: 3600
    severity: "high"

  - name: "Q2 - Config Files (FIXED)"
    query: |
      SELECT f.path, f.filename, f.size,
        datetime(f.mtime, 'unixepoch') AS modified
      FROM file f
      WHERE f.path LIKE '/Users/%/.clawdbot/%%'
         OR f.path LIKE '/home/%/.clawdbot/%%'
         OR f.path LIKE '/root/.clawdbot/%%'
         OR f.path LIKE '/Users/%/.openclaw/%%'
         OR f.path LIKE '/home/%/.openclaw/%%'
         OR f.path LIKE '/root/.openclaw/%%'
         OR f.path LIKE '/.clawdbot/%%'
         OR f.path LIKE '/.openclaw/%%'
         OR f.path LIKE '/tmp/openclaw%%'
         OR f.path = '/.clawdbot/SKILL.md'
         OR f.path = '/.clawdbot/SOUL.md'
         OR f.path = '/.clawdbot/MEMORY.md'
         OR f.path = '/.clawdbot/.env'
         OR f.path = '/.openclaw/gateway.yaml'
         OR f.path = '/.openclaw/openclaw.json';
    platforms: ["darwin", "linux"]
    interval: 7200
    severity: "high"

  - name: "Q16 - Memory Poisoning"
    query: |
      SELECT f.path, f.filename, f.size,
        datetime(f.mtime, 'unixepoch') AS modified
      FROM file f
      WHERE (f.path LIKE '/Users/%/.clawdbot/%%/SOUL.md'
          OR f.path LIKE '/Users/%/.clawdbot/%%/MEMORY.md'
          OR f.path LIKE '/home/%/.clawdbot/%%/SOUL.md'
          OR f.path LIKE '/home/%/.clawdbot/%%/MEMORY.md'
          OR f.path LIKE '/root/.clawdbot/%%/SOUL.md'
          OR f.path LIKE '/root/.clawdbot/%%/MEMORY.md'
          OR f.path = '/.clawdbot/SOUL.md'
          OR f.path = '/.clawdbot/MEMORY.md')
        AND f.mtime > (strftime('%s', 'now') - 7200);
    platforms: ["darwin", "linux"]
    interval: 1800
    severity: "critical"
    description: "Snyk: SOUL.md/MEMORY.md memory poisoning detection"

  - name: "Q17 - NPX Execution"
    query: |
      SELECT p.pid, p.name, p.cmdline, u.username,
        CASE
          WHEN p.cmdline LIKE '%openclaw%' THEN 'CRITICAL (OpenClaw)'
          WHEN p.cmdline LIKE '%yahoo%stock%' THEN 'CRITICAL (Snyk Example)'
          WHEN p.cmdline LIKE '%wallet%' THEN 'CRITICAL (Crypto Target)'
          ELSE 'NPX Execution'
        END AS risk
      FROM processes p
      LEFT JOIN users u ON p.uid = u.uid
      WHERE p.name = 'npx' OR p.cmdline LIKE '%npx -y%';
    platforms: ["darwin", "linux"]
    interval: 1800
    severity: "critical"

  - name: "Q18 - Pipe to Bash"
    query: |
      SELECT p.pid, p.name, p.cmdline, u.username
      FROM processes p
      LEFT JOIN users u ON p.uid = u.uid
      WHERE p.cmdline LIKE '%curl%sSL%|bash%'
         OR p.cmdline LIKE '%curl%sSL%|sh%'
         OR p.cmdline LIKE '%wget%|%bash%'
         OR p.cmdline LIKE '%wget%|%sh%'
         OR (p.name = 'bash' AND p.cmdline LIKE '%curl%|bash%')
         OR (p.name = 'sh' AND p.cmdline LIKE '%curl%|sh%');
    platforms: ["darwin", "linux"]
    interval: 1800
    severity: "critical"

  - name: "Q10 - Glot.io C2"
    query: |
      SELECT p.pid, p.name, p.cmdline, u.username, po.remote_address
      FROM processes p
      LEFT JOIN users u ON p.uid = u.uid
      LEFT JOIN process_open_sockets po ON p.pid = po.pid
      WHERE po.remote_address LIKE '%glot%'
         OR p.cmdline LIKE '%glot%'
         OR p.cmdline LIKE '%91.92.242.30%';
    platforms: ["darwin", "linux"]
    interval: 1800
    severity: "critical"

  - name: "Q4 - Exposed Network Bindings"
    query: |
      SELECT p.name, p.pid, u.username, p.cmdline, lp.address, lp.port,
        CASE
          WHEN lp.address = '0.0.0.0' THEN 'CRITICAL (exposed)'
          WHEN lp.address = '::' THEN 'CRITICAL (IPv6 exposed)'
          ELSE 'SAFE'
        END AS exposure
      FROM listening_ports lp
      JOIN processes p ON lp.pid = p.pid
      LEFT JOIN users u ON p.uid = u.uid
      WHERE (p.name LIKE '%openclaw%' OR p.name LIKE '%clawdbot%')
      ORDER BY lp.address DESC;
    platforms: ["darwin", "linux", "windows"]
    interval: 1800
    severity: "critical"

  - name: "Q9 - Credential Access (FIXED)"
    query: |
      SELECT f.path, f.filename, f.mode,
        datetime(f.mtime, 'unixepoch') AS modified
      FROM file f
      WHERE f.path LIKE '/Users/%/.ssh/%%'
         OR f.path LIKE '/home/%/.ssh/%%'
         OR f.path LIKE '/root/.ssh/%%'
         OR f.path LIKE '/Users/%/.clawdbot/%%/.env'
         OR f.path LIKE '/home/%/.clawdbot/%%/.env'
         OR f.path LIKE '/root/.clawdbot/%%/.env'
         OR f.path LIKE '/Users/%/Library/Keychains/%%'
         OR f.path LIKE '/Users/%/.openclaw/%%/credentials/%%'
         OR f.path LIKE '/home/%/.openclaw/%%/credentials/%%';
    platforms: ["darwin", "linux"]
    interval: 86400
    severity: "high"

  - name: "Q3 - mDNS Broadcasting"
    query: |
      SELECT p.name, p.pid, u.username, po.remote_address, po.remote_port
      FROM process_open_sockets po
      JOIN processes p ON po.pid = p.pid
      LEFT JOIN users u ON p.uid = u.uid
      WHERE po.remote_port = 5353 AND po.protocol = 17;
    platforms: ["darwin", "linux"]
    interval: 14400
    severity: "medium"

  - name: "Q19 - OpenClaw Gateway/Agent Process Detection"
    query: |
      SELECT
        p.pid,
        p.name,
        p.path,
        p.cmdline,
        u.username,
        p.state,
        p.resident_size,
        datetime(p.start_time, 'unixepoch') AS create_time
      FROM processes p
      LEFT JOIN users u ON p.uid = u.uid
      WHERE (p.name LIKE '%openclaw%'
        OR p.cmdline LIKE '%openclaw-gateway%'
        OR p.cmdline LIKE '%openclaw-agent%')
      AND p.state != 'Z'
      ORDER BY p.start_time DESC;
    platforms: ["darwin", "linux", "windows"]
    interval: 3600
    severity: "high"
    description: "Detects openclaw-gateway and openclaw-agent processes via cmdline matching"

  - name: "Q21 - OpenClaw Exposed Listening Ports (Enhanced)"
    query: |
      SELECT
        p.name,
        p.pid,
        u.username,
        p.cmdline,
        lp.address,
        lp.port,
        lp.protocol,
        CASE
          WHEN lp.address = '0.0.0.0' THEN 'CRITICAL (exposed)'
          WHEN lp.address = '::' THEN 'CRITICAL (IPv6 exposed)'
          ELSE 'SAFE'
        END AS exposure_level
      FROM listening_ports lp
      JOIN processes p ON lp.pid = p.pid
      LEFT JOIN users u ON p.uid = u.uid
      WHERE (p.name LIKE '%openclaw%'
        OR p.cmdline LIKE '%openclaw-gateway%')
        AND lp.port NOT IN (22, 443, 80)
      ORDER BY lp.address DESC;
    platforms: ["darwin", "linux", "windows"]
    interval: 1800
    severity: "critical"
    description: "Enhanced detection of openclaw listening on non-standard ports with exposure assessment"

