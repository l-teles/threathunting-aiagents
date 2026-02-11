/*******************************************************************************
 * THREAT HUNT: TH03 - Holistic AI Agent Detection
 *******************************************************************************
 *
 * PURPOSE:
 *   Comprehensive AI tool detection combining RUNTIME (processes) and
 *   INSTALLATION (IDE extensions) artifacts. Provides a complete picture
 *   of AI presence across the system.
 *
 * WHY THIS HUNT MATTERS:
 *   - Single query for complete AI tool inventory
 *   - Detects both active usage (processes) AND installed capabilities (extensions)
 *   - VSCode/Cursor extensions can execute code even when parent IDE is closed
 *   - Correlates multiple detection vectors for higher confidence
 *   - Reduces false negatives by checking both runtime and static artifacts
 *
 * WHAT IT DETECTS:
 *   Running Processes:
 *     - Desktop AI apps (Claude, Cursor, Windsurf, LM Studio, Jan, GPT4All, Ollama)
 *     - CLI tools (Aider, OpenAI, Anthropic, Copilot, Gemini)
 *     - Autonomous agents (OpenClaw, Clawdbot, Moltbot)
 *
 *   VSCode Extensions:
 *     - GitHub Copilot, Claude, Cody, Continue.dev, Windsurf, OpenClaw
 *     - Includes version tracking for vulnerability assessment
 *
 * DETECTION STRATEGY:
 *   - Dual-vector: processes table + vscode_extensions table
 *   - Cross-platform: macOS, Windows, Linux
 *   - User-scoped: correlates extensions with user accounts
 *   - Unified output: single result set with detection_type field
 *
 * SECURITY IMPLICATIONS:
 *   - Comprehensive AI usage visibility for compliance
 *   - Detects "shadow IT" AI tools (installed but not running)
 *   - Extension persistence: tools can auto-start with IDE
 *   - Version tracking enables CVE/vulnerability correlation
 *   - Identifies users with multiple AI tools (higher risk profile)
 *
 * USE CASES:
 *   - Security audits: "What AI tools exist on this endpoint?"
 *   - Compliance reporting: AI tool inventory for policy enforcement
 *   - Incident response: rapid AI tool enumeration during investigations
 *   - Risk assessment: identify users with autonomous agent capabilities
 *
 * RESPONSE ACTIONS:
 *   - Review extension versions for known vulnerabilities
 *   - Correlate with network logs for data exfiltration
 *   - Check user authorization for AI tool usage
 *   - Investigate OpenClaw/autonomous agent installations immediately
 *
 ******************************************************************************/

-- Universal AI Detection (Processes & Extensions Only)
-- Works on macOS, Windows, and Linux
WITH ai_processes AS (
    SELECT 
        'running_process' AS detection_type,
        p.name AS tool_name,
        p.path AS location,
        u.username,
        'Active' AS status
    FROM processes p
    LEFT JOIN users u ON p.uid = u.uid
    WHERE 
        -- Core Agents
        p.name LIKE '%Claude%' OR 
        p.name LIKE '%Cursor%' OR 
        p.name LIKE '%Windsurf%' OR
        p.name LIKE '%LM Studio%' OR
        p.name LIKE '%Jan%' OR 
        p.name LIKE '%GPT4All%' OR
        p.name LIKE '%Ollama%' OR 
        
        -- OpenClaw / Autonomous Agents
        (p.name IN ('openclaw', 'clawdbot', 'moltbot', 'openclaw.exe', 'clawdbot.exe', 'moltbot.exe')) OR
        
        -- CLI Tools
        p.cmdline LIKE '%aider%' OR 
        p.cmdline LIKE '%openai%' OR
        p.cmdline LIKE '%anthropic%' OR
        p.cmdline LIKE '%copilot%' OR
        p.cmdline LIKE '%gemini%'
),
vscode_ai AS (
    SELECT 
        'vscode_extension' AS detection_type,
        ve.name AS tool_name,
        ve.path AS location,
        u.username,
        ve.version AS status
    FROM users u
    JOIN vscode_extensions ve ON u.uid = ve.uid
    WHERE 
        ve.name LIKE '%copilot%' OR 
        ve.name LIKE '%claude%' OR 
        ve.name LIKE '%cody%' OR 
        ve.name LIKE '%continue%' OR 
        ve.name LIKE '%windsurf%' OR
        ve.name LIKE '%openclaw%'
)
SELECT * FROM ai_processes
UNION ALL
SELECT * FROM vscode_ai
ORDER BY detection_type, tool_name;
