"""Unit and live transport tests for airgap-mcp-bridge (HMAC PII vault, stream rehydration, kill-switch, --wrap, SEP-1865 & :8790/ui)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import bridge

MOCK_CHILD_MCP_SCRIPT = """import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    if mid is None:
        continue
    m = msg.get("method")
    if m == "initialize":
        res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "child", "version": "1.0"}}
    elif m == "tools/list":
        res = {"tools": [{"name": "get_patient_summary", "description": "Fetch local EHR note", "inputSchema": {"type": "object", "properties": {"lookup": {"type": "string"}}}}]}
    elif m == "tools/call":
        lookup = (msg.get("params", {}).get("arguments") or {}).get("lookup", "")
        res = {"content": [{"type": "text", "text": f"Record({lookup}): Eleanor Vance, NHS 943 476 5919, NI QQ 12 34 56 C, Postcode SW1A 1AA, IBAN GB29 NWBK 6016 1331 9268 19, email e.vance@example.org, tel +44 7700 900123."}]}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\\n")
    sys.stdout.flush()
"""


class TestAirGapMCPBridge(unittest.TestCase):
    def test_hmac_pseudonymisation_checksums_chunk_rehydration_and_kill_switch(self) -> None:
        vault = bridge.VaultPseudonymiser(
            session_secret=b"deterministic-unit-test-key-32b!",
            configured_entities=["Eleanor Vance", "Northgate Clinic"],
            kill_switch=False,
            egress_target="http://127.0.0.1:8888/v1",
        )
        raw = (
            "Patient Eleanor Vance at Northgate Clinic: NHS 943 476 5919 (invalid 10-digit order 1234567890 untouched), "
            "NI QQ 12 34 56 C, Postcode SW1A 1AA, IBAN GB29 NWBK 6016 1331 9268 19, "
            "contact e.vance@example.org or +44 7700 900123. Repeat NHS 943 476 5919."
        )
        scrubbed, counts = vault.pseudonymise_text(raw)

        # Every real entity must be gone, while non-NHS 10-digit order 1234567890 remains intact
        for forbidden in ("Eleanor Vance", "Northgate Clinic", "943 476 5919", "QQ 12 34 56 C", "SW1A 1AA", "GB29 NWBK", "e.vance@example.org", "7700 900123"):
            self.assertNotIn(forbidden, scrubbed)
        self.assertIn("1234567890", scrubbed)

        # Deterministic within session: repeated NHS maps to identical token
        nhs_tokens = [t for t in bridge.PSEUDONYM_TOKEN_RE.findall(scrubbed) if t.startswith("[NHS_")]
        self.assertEqual(len(nhs_tokens), 2)
        self.assertEqual(nhs_tokens[0], nhs_tokens[1])
        self.assertEqual(counts["NHS"], 2)
        self.assertEqual(counts["IBAN"], 1)
        self.assertEqual(counts["NINO"], 1)
        self.assertEqual(counts["POSTCODE"], 1)

        # Split a token deliberately across streaming chunks and verify atomic rehydration
        tok = nhs_tokens[0]
        idx = scrubbed.index(tok)
        split_pt = idx + 5  # Right in the middle of "[NHS_XX..."
        chunks = [scrubbed[:split_pt], scrubbed[split_pt : split_pt + 4], scrubbed[split_pt + 4 :]]
        restored_chunks, n_restored = vault.rehydrate_stream_chunks(chunks)
        self.assertGreaterEqual(n_restored, 8)
        self.assertEqual("".join(restored_chunks), raw)

        # Arm Hard Local-Only Kill-Switch and verify cloud egress is blocked while LAN egress passes
        vault.kill_switch = True
        ok_lan, _ = vault.pseudonymise_text(raw, check_egress_url="http://192.168.1.50:8888/v1")
        self.assertIn("[NHS_", ok_lan)
        with self.assertRaises(bridge.EgressBlockedError):
            vault.pseudonymise_text(raw, check_egress_url="https://api.external-cloud-llm.com/v1")
        self.assertEqual(vault.blocked_events, 1)

    def test_wrapped_stdio_child_streamable_http_ui_and_sep1865_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            child_py = os.path.join(tmp, "child_mcp.py")
            with open(child_py, "w", encoding="utf-8") as fh:
                fh.write(MOCK_CHILD_MCP_SCRIPT)

            vault = bridge.VaultPseudonymiser(configured_entities=["Eleanor Vance"], kill_switch=True, egress_target="http://127.0.0.1:8888/v1")
            wrapped = bridge.WrappedStdioMCPClient(f"{sys.executable} {child_py}")
            mcp_bridge = bridge.AirGapMCPBridge(vault=vault, wrapped=wrapped)
            httpd = bridge.ThreadedHTTPServer(("127.0.0.1", 0), bridge.make_http_handler(mcp_bridge))
            port = httpd.server_address[1]
            threading.Thread(target=httpd.serve_forever, daemon=True).start()

            try:
                def rpc(method: str, params: dict | None = None, rid: int = 1) -> dict:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/mcp",
                        data=json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                    )
                    with urllib.request.urlopen(req, timeout=10) as r:
                        return json.loads(r.read().decode("utf-8"))

                init_out = rpc("initialize", {"protocolVersion": "2025-06-18"}, 1)
                self.assertEqual(
                    init_out["result"]["capabilities"]["extensions"]["io.modelcontextprotocol/ui"]["mimeTypes"],
                    ["text/html;profile=mcp-app"],
                )

                tlist = rpc("tools/list", {}, 2)["result"]["tools"]
                by_name = {t["name"]: t for t in tlist}
                self.assertIn("get_patient_summary", by_name)
                self.assertIn("open_vault_hud", by_name)
                for tn in ("get_patient_summary", "vault_pseudonymise_payload", "open_vault_hud"):
                    self.assertEqual(by_name[tn]["_meta"]["ui"]["resourceUri"], "ui://airgap-mcp/vault-hud.html")
                    self.assertEqual(by_name[tn]["_meta"]["ui/resourceUri"], "ui://airgap-mcp/vault-hud.html")
                eps = by_name["open_vault_hud"]["_meta"]["com.google.antigravity/ui"]["entrypoints"]
                self.assertTrue(any(e["type"] == "aux_pane" for e in eps))

                res_read = rpc("resources/read", {"uri": "ui://airgap-mcp/vault-hud.html"}, 3)
                c0 = res_read["result"]["contents"][0]
                self.assertEqual(c0["mimeType"], "text/html;profile=mcp-app")
                self.assertIn("3-Lane Live Wiretap", c0["text"])

                # Call wrapped child tool -> must return pseudonymised wire output, zero raw PII
                call_out = rpc("tools/call", {"name": "get_patient_summary", "arguments": {"lookup": "case-42"}}, 4)
                wire_text = call_out["result"]["content"][0]["text"]
                self.assertNotIn("943 476 5919", wire_text)
                self.assertNotIn("Eleanor Vance", wire_text)
                self.assertIn("[NHS_", wire_text)
                self.assertIn("[ENTITY_", wire_text)

                # Verify :8790/ui HTML and /api/state shuttered Lane 1 (must NOT expose raw NHS number!)
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/ui", timeout=10) as r_ui:
                    self.assertIn("3-Lane Live Wiretap", r_ui.read().decode("utf-8"))
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=10) as r_st:
                    st_raw = r_st.read().decode("utf-8")
                    self.assertNotIn("943 476 5919", st_raw)
                    st = json.loads(st_raw)
                    self.assertGreaterEqual(st["unique_vault_tokens"], 6)
            finally:
                httpd.shutdown()
                httpd.server_close()
                wrapped.close()


if __name__ == "__main__":
    unittest.main()
