# 🕵️‍♂️ threathunting-aiagents

> **Building visibility for the age of Autonomous Agents and AI Assistants.**

[![osquery](https://img.shields.io/badge/osquery-4.6.0%2B-blue.svg)](https://osquery.io)
[![Fleet](https://img.shields.io/badge/fleet-compatible-brightgreen.svg)](https://fleetdm.com)
[![License](https://img.shields.io/badge/license-MIT-informational.svg)](LICENSE)

## 👋 Welcome!

As AI tools like **Claude Code**, **Gemini CLI**, and **OpenClaw** become a daily part of our dev workflows, they bring some exciting—and sometimes unpredictable—security challenges. 

This repo isn't just about "locking things down." It's about giving security researchers and SecOps teams the tools they need to understand what's actually happening under the hood when AI agents start interacting with our systems. Whether you're hunting for "Shadow AI" or auditing the permissions of a new autonomous agent, we've got your back.

---

## 🚀 Getting Started

### The "One-Shot" Query Collection (for Fleet users)
If you're running [Fleet](https://fleetdm.com), you can get up and running in seconds. This file includes all 14 of our refined hunts:

```bash
fleetctl apply -f fleet/ai-threathunting-pack.yaml
```

---

## 🔍 What's in the Box?

We've organized our hunts into categories so you can pick the right tool for the job.

| ID | Hunt Name | Focus | What it finds |
|:---|:---|:---|:---|
| **TH00** | [OpenClaw Containment](hunts/TH00-hunt_openClaw.sql) | **Deep Audit** | High-fidelity detection for OpenClaw/Clawdbot behaviors. |
| **TH01** | [Path Architectures](hunts/TH01-pathbased.sql) | **Artifacts** | Scans for dormant agent skills, plugins, and hidden configs. |
| **TH02** | [Runtime Activity](hunts/TH02-processbased.sql) | **Live Info** | Sees active AI IDEs (Cursor, Windsurf) while they're running. |
| **TH03** | [Holistic Inventory](hunts/TH03-wholistic.sql) | **Unified** | A 360° view of IDE extensions and running processes. |

---

## 🛠️ Highlights

### 🧬 Agent "Souls" & "Memories"
One of our favorite detections! It flags modifications to files like `.clawdbot/SOUL.md` or `.openclaw/MEMORY.md`. These files define an agent's behavior; if they change unexpectedly, it could mean an agent is being re-programmed or "poisoned."

### 🔌 Modular Skill Discovery
AI agents are modular. These queries hunt for unauthorized "skills" tucked away in nested directories that might be used for persistence or stealthy data exfiltration.

---

## ❤️ Why we built this

Every hunt here follows the **Snyk Enhanced** detection patterns. We've focused on:
- **Being Kind to Systems**: Optimized SQL so your endpoints don't sweat.
- **Versatility**: Built to work across macOS, Linux, and Windows.
- **Transparency**: Clear comments so you know exactly what each query is looking for.

---

## 📜 Feedback & Usage

These hunts are built by and for the community. If you find a new AI agent artifact or have a better way to detect something, please open an issue or pull request!

**MIT License.** 

*Just a friendly reminder: Security tools are powerful. Please test these in your lab/testing environment before rolling them out to your entire fleet.*
