---
title: Air-Gap MCP PII Vault Demo
emoji: 🔐
colorFrom: blue
colorTo: green
sdk: static
pinned: true
license: mit
short_description: Client-side HMAC PII pseudonymiser & 3-lane MCP vault
---

# Air-Gap MCP Bridge — 3-Lane Reversible PII Vault Playground

100% browser-local static playground for [`FreeholdLabs/airgap-mcp-bridge`](https://github.com/FreeholdLabs/airgap-mcp-bridge).

Zero network requests leave your browser:
- **Deterministic Session HMAC Pseudonymisation:** Scrubs **UK NHS Numbers** (Modulus-11 verified), **UK NI Numbers**, **UK Postcodes**, **IBANs** (ISO 7064 Mod-97 verified), **Emails**, **Phones**, and **Named Entities** into consistent session tokens (`[NHS_9A4C1E]`, `[POSTCODE_7B2E04]`).
- **3-Lane Live Wiretap:** Inspect **Lane 1 (Local Enclave Input)** → **Lane 2 (Pseudonymised Outbound Wire)** → **Lane 3 (Chunk-Split Streamed Rehydration)**.
- **`[Hard Local-Only Kill-Switch]`:** Test real-time egress blocking against non-LAN cloud endpoints vs loopback/RFC1918 local appliances.
