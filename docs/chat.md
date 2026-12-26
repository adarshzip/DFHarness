# Optional chat

[Quick start](../README.md) · [Review a finding](investigation.md#review-a-finding)

**Before connecting a provider**, confirm what you may share. A request can contain filenames, URLs, messages, tool results and images. Disk search results include up to 24 bytes of nearby data on each side of a hit, as decoded text and hex. These bytes can include deleted material. The Docker worker is offline. The backend connects to the provider you select.

## Connect

Select the model name below the prompt. In **Connection**, choose the provider, enter a model ID or use **Fetch models**, then enter a tab key. For a custom OpenAI-compatible endpoint, use its own key. A blank key sends the placeholder `local`. Changing the endpoint clears the tab key.

To keep credentials across sessions, edit `.env` in the repository root. On macOS, double-click **Edit API Keys.command**. Otherwise copy `.env.example` to `.env` if needed. Restart DFHarness after saving.

## Ask a focused question

> Compare the PDFs on E001 and E002. Which pairs have matching hashes? Cite both scan records and list any folders that still need scanning.

Chat covers the case even when the browser shows one device. Open the audit numbers in the response to inspect the evidence.

For a small group of files, ask the agent to review them together and specify which logs it should read. The `review_files` tool extracts up to ten live indexed files of 1–65,536 bytes each. It returns hashes and, when requested, up to 2,048 bytes of UTF-8 text per file. These previews can go to the configured provider. Expand tool details to see separate extraction and text audits, skipped files and shortened previews.

| Control | Effect |
| --- | --- |
| Enter / Shift+Enter | Send or steer / insert a line break |
| Ctrl+O | Toggle tool details |
| Steer | Add instructions to the next model request. An active tool batch may finish first. |
| Queue | Hold one follow-up in this tab. Reloading loses an unsent follow-up. |
| Pause | Save the run for later |
| Escape / Stop | End the run and keep the completed trace. An active call can finish first. |

Type `/` and use the arrow keys and Tab to choose a preset. Initial checks run locally, then the model receives the results.

| Preset | Starting point |
| --- | --- |
| `/triage` | Windows leads, omitted results and coverage by device |
| `/usb` | Windows device history |
| `/compare E001 E002` | File matches and removable volume references |
| `/duplicates` | Matching SHA-256 values, sampling up to 100 files per volume |
| `/deleted`, `/archives`, `/media` | Deletion markers or filename extensions |
| `/timeline 2024-02-01 2024-02-04` | Events across devices over inclusive UTC dates |
| `/verify 1` | Finding 1 and excerpts from up to 20 citations. You decide its status. |

## Limits and recovery

Open **Limits & budgets** and enter the quotas for your project. Gemini starts at 10 requests per minute with an 80% target. This is a provisional setting. Set run budgets explicitly. Zero disables a limit, or disables recovery for retries and wait time.

- **Throttled** — Temporary failures allow up to five retries and 300 seconds of automatic waiting per model step by default. Recognized daily quota errors pause immediately. Providers never switch automatically.
- **Request too large** — The default cap is 128,000 bytes. Older turns and large results may be trimmed from the outgoing request. The agent can page saved results with `read_result`. For additional database rows, rerun an ordered query with a stable tie breaker and the next offset.
- **Paused** — Resume with the original provider, endpoint, model and thinking level. Adjust budgets first if needed. If a tool may have run before interruption, inspect **Audit** and choose **End incomplete run**. The tool will not automatically repeat.

One backend process shares rolling 60-second and 24-hour counters per provider. Restarting resets those counters. Other clients are invisible. Saved runs retain their own usage. Input estimates use three bytes per token and actual responses can exceed a target. Use the provider's billing controls for spending limits.

Checkpoints can include conversations, tool results and attachments. Credentials are excluded from checkpoint settings. Clearing chat leaves findings, audit records and saved evidence snapshots in the case.
