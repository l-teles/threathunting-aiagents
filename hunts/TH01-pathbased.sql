/*******************************************************************************
 * THREAT HUNT: TH01 - Path-Based AI Agent Detection
 *******************************************************************************
 *
 * PURPOSE:
 *   Detect AI coding assistants and autonomous agents through filesystem
 *   artifacts (skills, plugins, configuration directories). This hunt focuses
 *   on INSTALLED components rather than active processes.
 *
 * WHY THIS HUNT MATTERS:
 *   - AI agents can persist malicious skills/plugins that execute code
 *   - Autonomous agents (OpenClaw, Clawdbot) may deploy modular components
 *     across nested directory structures
 *   - Skills can be injected into repos (.claude/skills) for supply chain attacks
 *   - Detects dormant threats that may not show up in process-based hunts
 *
 * WHAT IT DETECTS:
 *   1. Claude Desktop/Code skills & plugins (~/.claude/skills, ~/.claude/.plugins)
 *   2. Gemini CLI skills (~/.gemini/skills)
 *   3. OpenClaw agent skills in multiple locations:
 *      - Home config: ~/.openclaw/skills
 *      - Nested by agent: ~/.openclaw/<agent_id>/skills
 *   4. Repository-local Claude skills (e.g., ~/projects/repo/.claude/skills)
 *
 * DETECTION STRATEGY:
 *   - Path-based: searches known AI tool configuration directories
 *   - Cross-platform: uses osquery 'users' and 'file' tables (macOS/Linux/Windows)
 *   - Recursive: catches nested OpenClaw agent structures
 *
 * SECURITY IMPLICATIONS:
 *   - Unauthorized AI tool usage (policy violation)
 *   - Code exfiltration risk via AI assistants
 *   - Malicious skill injection (memory poisoning, credential theft)
 *   - Supply chain compromise via repo-local skills
 *
 ******************************************************************************/

-- Path based
-- Threat hunting: detect agentic skills/plugins (Claude, Gemini, OpenClaw)
-- Cross‑platform: uses users + file tables only.
-- OpenClaw is designed to be agentic and modular.
-- It doesn't just dump files in one folder; it might nest them by Agent ID or Workflow.

WITH targets AS (
  SELECT
    uid,
    username,
    directory AS home_dir
  FROM users
  WHERE directory != ''
),

-- 1. Known, fixed locations under each user home
base_hits AS (
  SELECT
    t.username,
    'Claude Code (home skills)' AS tool,
    f.filename AS skill_name,
    f.path       AS full_path,
    datetime(f.mtime, 'unixepoch') AS last_modified,
    'home_config' AS location_type
  FROM targets t
  JOIN file f
    ON f.directory = t.home_dir || '/.claude/skills'
   AND f.type = 'directory'

  UNION ALL

  SELECT
    t.username,
    'Claude Code (plugins)' AS tool,
    f.filename AS skill_name,
    f.path,
    datetime(f.mtime, 'unixepoch') AS last_modified,
    'home_config' AS location_type
  FROM targets t
  JOIN file f
    ON f.directory = t.home_dir || '/.claude/.plugins'
   AND f.type = 'directory'

  UNION ALL

  SELECT
    t.username,
    'Gemini CLI (home skills)' AS tool,
    f.filename AS skill_name,
    f.path,
    datetime(f.mtime, 'unixepoch') AS last_modified,
    'home_config' AS location_type
  FROM targets t
  JOIN file f
    ON f.directory = t.home_dir || '/.gemini/skills'
   AND f.type = 'directory'

  UNION ALL

  SELECT
    t.username,
    'OpenClaw (home skills)' AS tool,
    f.filename AS skill_name,
    f.path,
    datetime(f.mtime, 'unixepoch') AS last_modified,
    'home_config' AS location_type
  FROM targets t
  JOIN file f
    ON f.directory = t.home_dir || '/.openclaw/skills'
   AND f.type = 'directory'
),

-- 2. OpenClaw nested skills: ~/.openclaw/<agent>/skills/<skill>
openclaw_nested AS (
  SELECT
    t.username,
    'OpenClaw (nested)' AS tool,
    f.filename AS skill_name,
    f.path       AS full_path,
    datetime(f.mtime, 'unixepoch') AS last_modified,
    'openclaw_nested' AS location_type
  FROM targets t
  JOIN file f
    -- /home/user/.openclaw/<anything>/skills/<anything...>
    ON f.path LIKE t.home_dir || '/.openclaw/%/skills/%%'
   AND f.type = 'directory'
),

-- 3. Repo‑local .claude/skills anywhere under the user’s home
--    (e.g. ~/Documents/GitHub/.../.claude/skills/<skill>)
repo_claude AS (
  SELECT
    t.username,
    'Claude Code (repo-local)' AS tool,
    f.filename AS skill_name,
    f.path       AS full_path,
    datetime(f.mtime, 'unixepoch') AS last_modified,
    'repo_.claude' AS location_type
  FROM targets t
  JOIN file f
    -- any path like /home/user/<something>/.claude/skills/<anything...>
    ON f.path LIKE t.home_dir || '/%/.claude/skills/%%'
   AND f.type = 'directory'
)

SELECT *
FROM base_hits

UNION ALL

SELECT *
FROM openclaw_nested

UNION ALL

SELECT *
FROM repo_claude
ORDER BY username, tool, full_path;
