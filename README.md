# `airgap-mcp-bridge`

**Zero-cloud Streamable HTTP (`/mcp`) + `stdio` MCP wrapper with deterministic HMAC-SHA256 session pseudonymisation, chunk-safe stream rehydration, hard local-only kill-switch, and 3-Lane SEP-1865 Vault HUD.**

[![MIT Licence](https://img.shields.io/badge/licence-MIT-22c55e)](LICENSE)
[![Python 3.9+ Stdlib Only](https://img.shields.io/badge/python-3.9%2B%20stdlib%20only-38bdf8)](bridge.py)
[![SEP-1865 MCP App](https://img.shields.io/badge/MCP%20App-SEP--1865%20Vault%20HUD-22c55e)](bridge.py)
[![Static HF Space](https://img.shields.io/badge/HF%20Space-PII%20Vault%20Demo-f59e0b)](https://huggingface.co/spaces/FreeholdLabs/pii-vault-demo)

Connecting coding or workflow agents to internal SQL, EHR, conveyancing, or accounting MCP servers exposes raw regulated identifiers directly to model context windows. Naive `[REDACTED]` masking breaks multi-turn relational reasoning because the model can no longer tell whether two records refer to the same patient or account.

`bridge.py` (`0` `pip` packages, pure Python 3 stdlib) wraps any local `stdio` MCP server (`--wrap "..."`) and exposes a hardened **Streamable HTTP (`/mcp`) + `stdio` gateway**:

1. **Deterministic Session-Salted HMAC-SHA256 Pseudonymisation:** Ephemeral 256-bit in-RAM key maps identical entities consistently across turns (`[NHS_9A4C]`, `[NINO_3F18]`, `[POSTCODE_7B2E]`, `[IBAN_5D01]`, `[EMAIL_C41A]`, `[PHONE_82E0]`, `[ENTITY_19F3]`) — never written to disk.
2. **Checksum-Validated Regulated Detectors:**
   - **UK NHS Numbers:** Official **Modulus-11** check-digit verification (avoids mangling random 10-digit integers).
   - **IBANs:** **ISO 7064 Mod-97-10** arithmetic verification.
   - **UK NI Numbers & UK Postcodes:** HMRC prefix rules & BS 7666 outward/inward grammar.
   - **Emails, E.164 / UK Phones & Custom Named Entities (`--entities`).**
3. **Chunk-Boundary-Safe Local Stream Rehydration:** Restores `[TYPE_XXXXXX]` pseudonyms back into local outputs even when SSE token streaming splits brackets across delta boundaries.
4. **`[Hard Local-Only Kill-Switch]`:** Blocks outbound transmission (`HARD_KILL_SWITCH_TRIPPED`) whenever regulated entities are detected and the configured model egress URL is outside loopback / RFC1918 private LAN.
5. **Dual 3-Lane Live Wiretap HUD:** Available simultaneously at `http://127.0.0.1:8790/ui` and natively inside MCP hosts via **SEP-1865** (`ui://airgap-mcp/vault-hud.html`, `mimeType: "text/html;profile=mcp-app"` in `text`, populating both `_meta.ui.resourceUri` and `_meta["ui/resourceUri"]` plus Antigravity `aux_pane`).

---

## Quick Start

```bash
curl -fsSLO https://raw.githubusercontent.com/FreeholdLabs/airgap-mcp-bridge/main/bridge.py

# Wrap an existing stdio MCP server and serve /mcp + /ui on 127.0.0.1:8790
python3 bridge.py \
  --wrap "python3 my_internal_records_mcp.py" \
  --entities "Eleanor Vance,Northgate Clinic Ltd" \
  --kill-switch \
  --ui 8790
```

> **Important Antigravity Configuration Note:**  
> In Google Antigravity's `~/.gemini/config/mcp_config.json` and workspace `.agents/mcp_config.json`, Streamable HTTP MCP servers **require `"serverUrl"`** (do **not** use `"url"`):

```json
{
  "mcpServers": {
    "airgap-vault": {
      "serverUrl": "http://127.0.0.1:8790/mcp"
    }
  }
}
```

For `stdio` transport (while still keeping the `:8790/ui` wiretap HUD live):
```json
{
  "mcpServers": {
    "airgap-vault": {
      "command": "python3",
      "args": ["/absolute/path/to/airgap-mcp-bridge/bridge.py", "--stdio", "--ui", "8790", "--kill-switch"]
    }
  }
}
```

## Running Unit & Smoke Tests

```bash
python3 -m unittest discover -s tests -v
```

---

Built by **[FreeholdLabs](https://github.com/FreeholdLabs)** · MIT Licence · Companion to [`local-offload-mcp`](https://github.com/FreeholdLabs/local-offload-mcp) and [`prompt-cache-xray`](https://github.com/FreeholdLabs/prompt-cache-xray).

*Independent third-party air-gap attestation, custom MCP PII vault connectors, or sovereign enclave deployment: [freeholdlabs.org/advisory](https://freeholdlabs.org/advisory) · `advisory@freeholdlabs.org` (4-field zero-tracker scoping brief; optional PGP key).*
