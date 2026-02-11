# 🕵️‍♂️ threathunting-aiagents

> **Professional osquery hunts for the age of Autonomous Agents and AI Assistants.**

[![osquery](https://img.shields.io/badge/osquery-4.6.0%2B-blue.svg)](https://osquery.io)
[![Fleet](https://img.shields.io/badge/fleet-compatible-brightgreen.svg)](https://fleetdm.com)
[![License](https://img.shields.io/badge/license-MIT-informational.svg)](LICENSE)

## 🎯 Overview

As AI agents (like Claude Code, Gemini CLI, and OpenClaw) become integral to the modern developer workflow, they introduce a new attack surface. **threathunting-aiagents** provides a collection of production-ready osquery SQL hunts designed to detect, inventory, and audit AI presence across your fleet.

Whether you are monitoring for "Shadow AI" usage, auditing autonomous agent permissions, or hunting for memory poisoning in agentic frameworks, these queries provide the visibility required for modern SecOps.

---

## 🚀 Quick Start

### 1. The "One-Shot" Query Pack (Fleet/fleetctl)
If you use [Fleet](https://fleetdm.com), you can deploy the entire suite in seconds:

```bash
fleetctl apply -f ai-threathunting-pack.yaml
```

### 2. Standalone osquery
Run individual hunts via the osquery shell:

```bash
osqueryi --extension /path/to/extension --json < TH02-processbased.sql
```

---

## 🔍 Detailed Hunt Directory

| ID | Hunt Name | Vector | Description |
|:---|:---|:---|:---|
| **TH00** | [OpenClaw Containment](TH00-hunt_openClaw.sql) | Hybrid | High-fidelity detection for OpenClaw/Clawdbot C2 and memory poisoning. |
| **TH01** | [Path Architectures](TH01-pathbased.sql) | Filesystem | Scans for dormant/installed agent skills, plugins, and config artifacts. |
| **TH02** | [Runtime Activity](TH02-processbased.sql) | Process | Detects active AI IDEs (Cursor, Windsurf) and CLI agents in real-time. |
| **TH03** | [Holistic Inventory](TH03-wholistic.sql) | Extension | Unified view of IDE extensions and running AI processes. |

---

## 🛠️ Key Detections

### 🧬 Autonomous Agent "Souls" & "Memories"
Detects modifications to `.clawdbot/SOUL.md` or `.openclaw/MEMORY.md` which may indicate an agent has been "poisoned" or re-programmed by an external actor.

### 🔌 Modular Skill Injection
Scans for unauthorized skills and plugins in nested agent directories (~/.openclaw/agent_id/skills) that could be used for persistence or data exfiltration.

### 💻 Shadow AI IDEs
Identifies the use of non-standard, AI-powered IDEs and their background helper processes which may bypass traditional DLP controls.

---

## 📜 Professional Standard

All queries in this repository follow the **Snyk Enhanced** detection patterns and are structured for:
- **Low Performance Impact**: Optimized JOINS and filtered sub-queries.
- **Cross-Platform Support**: Works across macOS, Linux, and Windows where applicable.
- **Zero-Trust Readiness**: Designed to audit both the existence and the *behavior* of AI tools.

---

## ⚖️ License & Disclaimer

MIT License. 

*Note: These hunts are intended for security professionals. Always test queries in a lab environment before deploying to production endpoints.*
