/*******************************************************************************
 * THREAT HUNT: TH02 - Process-Based AI Agent Detection
 *******************************************************************************
 *
 * PURPOSE:
 *   Detect ACTIVE AI coding assistants, LLMs, and autonomous agents by
 *   monitoring running processes. This hunt identifies tools currently
 *   executing on the system.
 *
 * WHY THIS HUNT MATTERS:
 *   - Real-time detection of AI tools in use (vs. just installed)
 *   - Identifies unauthorized AI usage during active sessions
 *   - Catches ephemeral/portable AI tools that don't install files
 *   - Detects malicious autonomous agents (OpenClaw, Clawdbot) at runtime
 *   - Monitors for AI-driven code execution and potential data exfiltration
 *
 * WHAT IT DETECTS:
 *   Desktop AI Apps:
 *     - Claude Desktop, Cursor, Windsurf (Codeium), LM Studio, Jan.ai, GPT4All, Google Antigravity, Perplexity
 *
 *   CLI/Agent Tools:
 *     - GitHub Copilot, Cody (Sourcegraph), Aider, Continue.dev
 *     - OpenAI CLI, Anthropic CLI, Gemini CLI
 *
 *   Autonomous Agents:
 *     - OpenClaw, Clawdbot, Moltbot (malicious agentic frameworks)
 *
 * DETECTION STRATEGY:
 *   - Process name matching (e.g., 'Claude', 'Cursor', 'openclaw')
 *   - Path matching (e.g., '/Applications/Claude.app')
 *   - Command-line argument matching (e.g., 'aider', 'copilot')
 *   - Cross-platform: works on macOS, Linux, Windows
 *
 * SECURITY IMPLICATIONS:
 *   - Policy violation: unauthorized AI tool usage
 *   - Data leakage: code/secrets sent to AI providers
 *   - Malicious agents: autonomous code execution, C2 communication
 *   - Insider threat: developers bypassing security controls
 *
 * RESPONSE ACTIONS:
 *   - Investigate user context (username, UID)
 *   - Check parent process (p.parent) for suspicious spawning
 *   - Correlate with network connections (process_open_sockets)
 *   - Review command-line args for malicious payloads
 *
 ******************************************************************************/

SELECT
    p.pid,
    p.name,
    p.path,
    p.cmdline,
    p.uid,
    u.username,
    p.parent,
    p.start_time
FROM processes p
LEFT JOIN users u ON p.uid = u.uid
WHERE
    -- Google Antigravity
    (p.name LIKE 'Antigravity%' OR p.path LIKE '%Antigravity.app%') OR

    -- Claude Desktop
    (p.name LIKE '%Claude%' OR p.path LIKE '%Claude.app%') OR
    
    -- Cursor (IDEs often spawn helper processes). Exclude CursorUIViewService, which is an Apple system service unrelated to Cursor.
    ((p.name LIKE 'Cursor%' OR p.path LIKE '%Cursor.app%') AND p.name NOT LIKE '%CursorUIViewService%') OR
    
    -- Windsurf (Codeium)
    (p.name LIKE 'Windsurf%' OR p.path LIKE '%Windsurf.app%' OR p.name LIKE 'cascade') OR
    
    -- Continue.dev
    p.name LIKE '%continue%' OR
    
    -- GitHub Copilot CLI & Agent
    (p.name LIKE '%github-copilot%' OR p.cmdline LIKE '%copilot%') OR
    
    -- Cody (Sourcegraph)
    p.name LIKE '%Cody%' OR
    
    -- Aider
    p.cmdline LIKE '%aider%' OR
    
    -- OpenAI CLI / OpenInterpreter
    p.cmdline LIKE '%openai%' OR
    
    -- Anthropic CLI
    p.cmdline LIKE '%anthropic%' OR
    
    -- Gemini CLI
    p.cmdline LIKE '%gemini%' OR
    
    -- LM Studio
    (p.name LIKE 'LM Studio%' OR p.path LIKE '%LM Studio%') OR
    
    -- GPT4All
    p.name LIKE 'gpt4all%' OR
    
    -- Jan.ai
    (p.name = 'jan' OR p.path LIKE '%jan.app%') OR
    
    -- OpenClaw (formerly Clawdbot/Moltbot)
    (p.name IN ('openclaw', 'clawdbot', 'moltbot') OR p.cmdline LIKE '%openclaw%') OR
    
    -- Perplexity
    (p.name LIKE 'Perplexity%' OR p.path LIKE '%Perplexity.app%')

ORDER BY p.start_time DESC;
