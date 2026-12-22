#!/usr/bin/env python3
"""
airgap-mcp-bridge — Zero-cloud Streamable HTTP (/mcp) + stdio MCP wrapper with deterministic
HMAC-SHA256 session pseudonymisation, chunk-safe local stream rehydration, hard local-only
kill-switch, and 3-lane Live Wiretap & Reversible PII Vault HUD (:8790/ui + SEP-1865 MCP App).

By FreeholdLabs (https://github.com/FreeholdLabs) | MIT Licence
Zero external dependencies (Python 3.9+ stdlib only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import http.server
import ipaddress
import json
import os
import re
import secrets
import shlex
import socketserver
import subprocess
import sys
import threading
import urllib.parse
from typing import Any

SERVER_NAME = "airgap-mcp-bridge"
SERVER_VERSION = "1.0.0"
HUD_URI = "ui://airgap-mcp/vault-hud.html"
HUD_MIME = "text/html;profile=mcp-app"

INLINE_HUD_META: dict[str, Any] = {
    "ui": {
        "resourceUri": HUD_URI,
        "visibility": ["model", "app"],
    },
    "ui/resourceUri": HUD_URI,
}

PANE_HUD_META: dict[str, Any] = {
    "ui": {
        "resourceUri": HUD_URI,
        "visibility": ["model", "app"],
    },
    "ui/resourceUri": HUD_URI,
    "com.google.antigravity/ui": {
        "entrypoints": [
            {"type": "aux_pane", "title": "PII Vault HUD"},
            {"type": "global", "title": "PII Vault HUD"},
        ]
    },
}

APP_ONLY_META: dict[str, Any] = {
    "ui": {
        "visibility": ["app"],
    }
}

# ---------------------------------------------------------------------------
# Precision UK / International Regulated Entity Validators
# ---------------------------------------------------------------------------
NHS_CANDIDATE_RE = re.compile(r"\b(\d{3}[\s-]?\d{3}[\s-]?\d{4})\b")
UK_NINO_RE = re.compile(
    r"\b(?!BG|GB|NK|KN|TN|NT|ZZ)([A-CEGHJ-NP-TW-Z][A-CEGHJ-NP-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D])\b",
    re.IGNORECASE,
)
UK_POSTCODE_RE = re.compile(
    r"\b(GIR\s?0AA|(?:[A-PR-UWYZ][0-9][0-9]?|[A-PR-UWYZ][A-HK-Y][0-9][0-9]?|"
    r"[A-PR-UWYZ][0-9][A-HJKPSTUW]|[A-PR-UWYZ][A-HK-Y][0-9][ABEHMNPRVWXY])\s?[0-9][ABD-HJLNP-UW-Z]{2})\b",
    re.IGNORECASE,
)
IBAN_CANDIDATE_RE = re.compile(r"\b([A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){3,7}(?:[\s-]?[A-Z0-9]{1,4})?)\b")
EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
PHONE_RE = re.compile(
    r"(?<!\w)((?:\+44\s?7\d{3}|\(?07\d{3}\)?|\+44\s?1\d{3}|\(?01\d{3}\)?|\+44\s?20|\(?020\)?)[\s.-]?\d{3,4}[\s.-]?\d{3,4}|"
    r"\+[1-9]\d{1,2}[\s.-]?\d{2,4}[\s.-]?\d{3,4}[\s.-]?\d{3,4})(?!\w)"
)
PSEUDONYM_TOKEN_RE = re.compile(r"\[(?:NHS|NINO|POSTCODE|IBAN|EMAIL|PHONE|ENTITY)_[0-9A-F]{6}\]")


def is_valid_nhs_number(raw: str) -> bool:
    """Validate 10-digit UK NHS Number using official Modulus-11 check digit."""
    digits = re.sub(r"[\s-]", "", raw)
    if len(digits) != 10 or not digits.isdigit() or len(set(digits)) == 1:
        return False
    total = sum(int(digits[i]) * (10 - i) for i in range(9))
    rem = total % 11
    check = 11 - rem
    if check == 11:
        check = 0
    if check == 10:
        return False
    return check == int(digits[9])


def is_valid_iban(raw: str) -> bool:
    """Validate ISO 13616 IBAN using ISO 7064 Mod-97-10 arithmetic."""
    cleaned = re.sub(r"[\s-]", "", raw).upper()
    if not (15 <= len(cleaned) <= 34) or not cleaned[:2].isalpha() or not cleaned[2:4].isdigit():
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric_chars = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_chars.append(ch)
        elif "A" <= ch <= "Z":
            numeric_chars.append(str(ord(ch) - 55))
        else:
            return False
    return int("".join(numeric_chars)) % 97 == 1


def is_local_or_lan_endpoint(url_or_host: str) -> bool:
    """Verify whether an endpoint URL resolves strictly to loopback or RFC1918 private LAN."""
    if not url_or_host:
        return True
    parsed = urllib.parse.urlsplit(url_or_host if "://" in url_or_host else f"http://{url_or_host}")
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("localhost", "ip6-localhost") or host.endswith(".local"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return bool(ip.is_loopback or ip.is_private)
    except ValueError:
        return False


class EgressBlockedError(RuntimeError):
    """Raised when Hard Local-Only Kill-Switch blocks non-LAN egress on sensitive payloads."""


class VaultPseudonymiser:
    """Thread-safe HMAC-SHA256 session-salted reversible PII vault."""

    def __init__(
        self,
        session_secret: bytes | None = None,
        configured_entities: list[str] | None = None,
        kill_switch: bool = False,
        egress_target: str = "http://127.0.0.1:8888/v1",
    ) -> None:
        self._secret = session_secret or secrets.token_bytes(32)
        self._lock = threading.Lock()
        self._forward: dict[tuple[str, str], str] = {}
        self._reverse: dict[str, str] = {}
        self._originals_display: dict[str, str] = {}
        self._category_counts: dict[str, int] = {
            "NHS": 0,
            "NINO": 0,
            "POSTCODE": 0,
            "IBAN": 0,
            "EMAIL": 0,
            "PHONE": 0,
            "ENTITY": 0,
        }
        self.kill_switch = kill_switch
        self.egress_target = egress_target
        self.blocked_events = 0
        self._wiretap_events: list[dict[str, Any]] = []
        self._event_seq = 0

        ents = sorted(
            {e.strip() for e in (configured_entities or []) if e and e.strip()},
            key=len,
            reverse=True,
        )
        self._entity_patterns = [
            (e, re.compile(rf"(?<!\w){re.escape(e)}(?!\w)", re.IGNORECASE))
            for e in ents
        ]

    def _mint_token(self, kind: str, raw_matched: str) -> str:
        canon = re.sub(r"\s+", " ", raw_matched.strip()).upper()
        key = (kind, canon)
        with self._lock:
            existing = self._forward.get(key)
            if existing:
                return existing
            digest = hmac.new(self._secret, f"{kind}:{canon}".encode("utf-8"), hashlib.sha256).hexdigest().upper()
            tok = f"[{kind}_{digest[:6]}]"
            # Collision guard
            suffix_idx = 6
            while tok in self._reverse and self._reverse[tok].upper() != canon:
                suffix_idx += 2
                tok = f"[{kind}_{digest[suffix_idx - 6 : suffix_idx]}]"
            self._forward[key] = tok
            self._reverse[tok] = raw_matched
            self._originals_display[tok] = f"{kind} ({len(raw_matched)} chars)"
            self._category_counts[kind] = self._category_counts.get(kind, 0) + 1
            return tok

    def pseudonymise_text(self, text: str, check_egress_url: str | None = None) -> tuple[str, dict[str, int]]:
        if not text:
            return text, {}

        hit_counts: dict[str, int] = {}

        def record_hit(kind: str, raw_val: str) -> str:
            hit_counts[kind] = hit_counts.get(kind, 0) + 1
            return self._mint_token(kind, raw_val)

        out = text

        # 1. Configured named entities / people / organisations first
        for _raw_ent, pat in self._entity_patterns:
            out = pat.sub(lambda m: record_hit("ENTITY", m.group(0)), out)

        # 2. IBAN (ISO 7064 Mod-97 validated)
        def sub_iban(m: re.Match[str]) -> str:
            cand = m.group(1)
            return record_hit("IBAN", cand) if is_valid_iban(cand) else cand

        out = IBAN_CANDIDATE_RE.sub(sub_iban, out)

        # 3. UK NHS Number (Modulus-11 validated)
        def sub_nhs(m: re.Match[str]) -> str:
            cand = m.group(1)
            return record_hit("NHS", cand) if is_valid_nhs_number(cand) else cand

        out = NHS_CANDIDATE_RE.sub(sub_nhs, out)

        # 4. UK National Insurance Number
        out = UK_NINO_RE.sub(lambda m: record_hit("NINO", m.group(1)), out)

        # 5. UK Postcode
        out = UK_POSTCODE_RE.sub(lambda m: record_hit("POSTCODE", m.group(1)), out)

        # 6. Email Address
        out = EMAIL_RE.sub(lambda m: record_hit("EMAIL", m.group(1)), out)

        # 7. Phone Number (skipping already tokenised spans)
        out = PHONE_RE.sub(lambda m: record_hit("PHONE", m.group(1)), out)

        target = check_egress_url if check_egress_url is not None else self.egress_target
        total_hits = sum(hit_counts.values())
        if self.kill_switch and total_hits > 0 and not is_local_or_lan_endpoint(target):
            with self._lock:
                self.blocked_events += 1
            self._record_wiretap(
                source="kill_switch_guard",
                raw_text=text,
                wire_text="[BLOCKED BY HARD LOCAL-ONLY KILL-SWITCH — NON-LAN EGRESS DENIED]",
                rehydrated_text="",
                hit_counts=hit_counts,
                blocked=True,
            )
            raise EgressBlockedError(
                f"HARD_KILL_SWITCH_TRIPPED: Blocked outbound transmission containing {total_hits} regulated "
                f"entities to non-LAN target '{target}'."
            )

        return out, hit_counts

    def pseudonymise_json_value(self, val: Any, check_egress_url: str | None = None) -> tuple[Any, dict[str, int]]:
        merged: dict[str, int] = {}

        def merge(c: dict[str, int]) -> None:
            for k, v in c.items():
                merged[k] = merged.get(k, 0) + v

        if isinstance(val, str):
            s, c = self.pseudonymise_text(val, check_egress_url=check_egress_url)
            return s, c
        if isinstance(val, list):
            out_list = []
            for item in val:
                sv, c = self.pseudonymise_json_value(item, check_egress_url=check_egress_url)
                merge(c)
                out_list.append(sv)
            return out_list, merged
        if isinstance(val, dict):
            out_dict = {}
            for k, v in val.items():
                sv, c = self.pseudonymise_json_value(v, check_egress_url=check_egress_url)
                merge(c)
                out_dict[k] = sv
            return out_dict, merged
        return val, merged

    def rehydrate_text(self, text: str) -> tuple[str, int]:
        if not text:
            return text, 0
        restored_count = 0
        with self._lock:
            rev = dict(self._reverse)

        def repl(m: re.Match[str]) -> str:
            nonlocal restored_count
            tok = m.group(0)
            if tok in rev:
                restored_count += 1
                return rev[tok]
            return tok

        return PSEUDONYM_TOKEN_RE.sub(repl, text), restored_count

    def rehydrate_stream_chunks(self, chunks: list[str]) -> tuple[list[str], int]:
        """Chunk-boundary-safe streaming rehydrator supporting tokens split across SSE deltas."""
        out_chunks: list[str] = []
        carry = ""
        total_restored = 0

        for ch in chunks:
            buf = carry + ch
            carry = ""
            last_open = buf.rfind("[")
            last_close = buf.rfind("]")
            if last_open != -1 and last_open > last_close and (len(buf) - last_open) < 20:
                carry = buf[last_open:]
                buf = buf[:last_open]
            rehyd, n = self.rehydrate_text(buf)
            total_restored += n
            if rehyd:
                out_chunks.append(rehyd)

        if carry:
            rehyd, n = self.rehydrate_text(carry)
            total_restored += n
            out_chunks.append(rehyd)

        return out_chunks, total_restored

    def _mask_raw_preview(self, raw_text: str) -> str:
        """Create a shoulder-safe masked preview for Lane 1 while keeping structure readable."""
        with self._lock:
            rev_items = list(self._reverse.items())
        masked = raw_text
        for _tok, real_val in sorted(rev_items, key=lambda kv: len(kv[1]), reverse=True):
            if len(real_val) > 4:
                shutter = real_val[:2] + ("•" * min(8, len(real_val) - 4)) + real_val[-2:]
            else:
                shutter = "••••"
            masked = masked.replace(real_val, shutter)
        return masked[:420]

    def _record_wiretap(
        self,
        source: str,
        raw_text: str,
        wire_text: str,
        rehydrated_text: str,
        hit_counts: dict[str, int],
        blocked: bool = False,
    ) -> dict[str, Any]:
        masked_lane1 = self._mask_raw_preview(raw_text)
        masked_lane3 = self._mask_raw_preview(rehydrated_text) if rehydrated_text else masked_lane1
        lossless = bool(rehydrated_text) and (rehydrated_text == raw_text)
        lane3_summary = f"[LOSSLESS ROUNDTRIP={'PASS' if lossless else 'PARTIAL'}]\n{masked_lane3}" if not blocked else ""
        with self._lock:
            self._event_seq += 1
            ev = {
                "event_id": self._event_seq,
                "timestamp_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source": source,
                "blocked": blocked,
                "lossless_rehydration_verified": lossless,
                "hit_counts": hit_counts,
                "lane1_enclave_masked": masked_lane1,
                "lane2_outbound_wire": wire_text[:420],
                "lane3_rehydrated_local": lane3_summary[:440],
            }
            self._wiretap_events.append(ev)
            if len(self._wiretap_events) > 32:
                self._wiretap_events = self._wiretap_events[-32:]
            return ev

    def record_roundtrip(self, source: str, raw_text: str, wire_text: str, rehydrated_text: str, hit_counts: dict[str, int]) -> None:
        self._record_wiretap(source, raw_text, wire_text, rehydrated_text, hit_counts, blocked=False)

    def hud_state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "server": SERVER_NAME,
                "version": SERVER_VERSION,
                "kill_switch_enabled": self.kill_switch,
                "egress_target": self.egress_target,
                "egress_is_lan_safe": is_local_or_lan_endpoint(self.egress_target),
                "unique_vault_tokens": len(self._reverse),
                "blocked_events": self.blocked_events,
                "category_counts": dict(self._category_counts),
                "events": list(self._wiretap_events),
            }


# ---------------------------------------------------------------------------
# Unified 3-Lane Vault HUD HTML (Serves both :8790/ui AND SEP-1865 MCP App)
# ---------------------------------------------------------------------------
VAULT_HUD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>3-Lane PII Vault &amp; Wiretap HUD · FreeholdLabs</title>
<style>
  :root {
    --bg: #070a10;
    --panel: #0d131f;
    --border: #1e293b;
    --cyan: #38bdf8;
    --green: #22c55e;
    --red: #ef4444;
    --amber: #f59e0b;
    --text: #f8fafc;
    --muted: #94a3b8;
    --dim: #64748b;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font-family: 'Geist', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    padding: 16px; line-height: 1.48;
  }
  .mono { font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace; }
  .shell { max-width: 1240px; margin: 0 auto; background: var(--panel); border: 1px solid var(--border); border-radius: 13px; padding: 18px; }
  .header {
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 12px; padding-bottom: 14px; border-bottom: 1px solid var(--border);
  }
  .eyebrow { color: var(--cyan); font-size: 10.5px; font-weight: 700; letter-spacing: 0.12em; text-transform: uppercase; }
  h1 { margin: 3px 0 0; font-size: 18px; font-weight: 800; }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  button {
    background: #070b14; color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 12px; font-size: 12px; font-weight: 700; cursor: pointer;
  }
  button:hover { border-color: var(--cyan); }
  button.ks-on { background: rgba(239, 68, 68, 0.16); border-color: var(--red); color: #fca5a5; }
  button.ks-off { background: rgba(34, 197, 94, 0.13); border-color: var(--green); color: var(--green); }
  .chips { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; }
  .chip {
    background: #060911; border: 1px solid var(--border); border-radius: 7px;
    padding: 5px 10px; font-size: 11.5px;
  }
  .lanes { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-top: 14px; }
  @media (max-width: 860px) { .lanes { grid-template-columns: 1fr; } }
  .lane {
    background: #060911; border: 1px solid var(--border); border-radius: 10px; padding: 12px;
    display: flex; flex-direction: column; gap: 8px;
  }
  .lane-title { font-size: 11.5px; font-weight: 800; text-transform: uppercase; letter-spacing: 0.06em; display: flex; justify-content: space-between; }
  .lane-box {
    font-size: 12px; color: #cbd5e1; white-space: pre-wrap; word-break: break-word;
    background: #090e1a; border: 1px solid #162033; border-radius: 7px; padding: 10px; min-height: 92px;
  }
  .tok-hl { color: var(--cyan); font-weight: 700; }
  .footer {
    margin-top: 14px; padding-top: 10px; border-top: 1px solid var(--border);
    font-size: 11.5px; color: var(--dim); display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px;
  }
  .footer a { color: var(--cyan); text-decoration: none; }
</style>
</head>
<body>
<div class="shell">
  <div class="header">
    <div>
      <div class="eyebrow">FreeholdLabs · Air-Gap MCP Bridge &amp; Reversible PII Vault</div>
      <h1>3-Lane Live Wiretap &amp; HMAC Session Pseudonymiser</h1>
    </div>
    <div class="controls">
      <button id="killBtn" class="mono ks-off">[Hard Local-Only Kill-Switch: OFF]</button>
      <button id="refreshBtn" class="mono">Refresh Wiretap</button>
    </div>
  </div>

  <div class="chips mono" id="chipStrip"></div>

  <div class="lanes">
    <div class="lane">
      <div class="lane-title" style="color:var(--amber);">
        <span>Lane 1 · Enclave Input (Shuttered)</span>
        <span class="mono">LOCAL ONLY</span>
      </div>
      <div class="lane-box mono" id="lane1">Waiting for MCP tool traffic…</div>
    </div>
    <div class="lane">
      <div class="lane-title" style="color:var(--cyan);">
        <span>Lane 2 · Pseudonymised Outbound Wire</span>
        <span class="mono">HMAC-SHA256</span>
      </div>
      <div class="lane-box mono" id="lane2">Zero raw PII crosses this boundary.</div>
    </div>
    <div class="lane">
      <div class="lane-title" style="color:var(--green);">
        <span>Lane 3 · Rehydrated Local Stream</span>
        <span class="mono">CHUNK-SAFE</span>
      </div>
      <div class="lane-box mono" id="lane3">Restored locally inside enclave.</div>
    </div>
  </div>

  <div class="footer">
    <div class="mono" id="egressMeta">Egress policy: loopback / RFC1918 verified</div>
    <div>Private air-gap attestation: <a href="https://freeholdlabs.org/advisory" target="_blank" rel="noopener">freeholdlabs.org/advisory</a> · <code>advisory@freeholdlabs.org</code></div>
  </div>
</div>

<script>
(function() {
  const isEmbeddedMcpApp = (window.parent && window.parent !== window) && (window.location.protocol !== "http:" && window.location.protocol !== "https:");
  let rpcId = 1;
  const pending = new Map();
  let currentState = null;

  function postMcp(msg) {
    if (window.parent && window.parent !== window) window.parent.postMessage(msg, "*");
  }

  function sendMcpReq(method, params) {
    const id = rpcId++;
    return new Promise((resolve, reject) => {
      pending.set(id, {resolve, reject});
      postMcp({jsonrpc: "2.0", id, method, params: params || {}});
      setTimeout(() => { if (pending.has(id)) { pending.delete(id); reject(new Error("timeout")); } }, 4000);
    });
  }

  function notifySize() {
    const h = Math.ceil(document.documentElement.scrollHeight || 340);
    const w = Math.ceil(document.documentElement.scrollWidth || 820);
    postMcp({jsonrpc: "2.0", method: "ui/notifications/size-changed", params: {width: w, height: h}});
  }

  function renderState(st) {
    if (!st) return;
    currentState = st;
    const ks = Boolean(st.kill_switch_enabled);
    const kb = document.getElementById("killBtn");
    kb.textContent = ks ? "[Hard Local-Only Kill-Switch: ARMED]" : "[Hard Local-Only Kill-Switch: OFF]";
    kb.className = "mono " + (ks ? "ks-on" : "ks-off");

    const cats = st.category_counts || {};
    document.getElementById("chipStrip").innerHTML =
      `<span class="chip">Vault Tokens: <strong style="color:var(--cyan)">${st.unique_vault_tokens || 0}</strong></span>` +
      `<span class="chip">Blocked Egress: <strong style="color:${st.blocked_events ? 'var(--red)' : 'var(--green)'}">${st.blocked_events || 0}</strong></span>` +
      Object.entries(cats).map(([k, v]) => `<span class="chip">${k}: <strong>${v}</strong></span>`).join("");

    document.getElementById("egressMeta").textContent =
      `Target: ${st.egress_target || "local"} · LAN-Safe=${st.egress_is_lan_safe} · Session HMAC in-RAM only`;

    const evs = st.events || [];
    if (evs.length) {
      const latest = evs[evs.length - 1];
      document.getElementById("lane1").textContent = latest.lane1_enclave_masked || "";
      document.getElementById("lane2").textContent = latest.lane2_outbound_wire || "";
      document.getElementById("lane3").textContent = latest.blocked
        ? "[EGRESS HALTED BEFORE MODEL CALL]"
        : (latest.lane3_rehydrated_local || "");
    }
    notifySize();
  }

  async function refreshHttp() {
    if (isEmbeddedMcpApp) return;
    try {
      const r = await fetch("/api/state");
      if (r.ok) renderState(await r.json());
    } catch (_e) {}
  }

  document.getElementById("killBtn").onclick = async () => {
    const desired = !(currentState && currentState.kill_switch_enabled);
    if (window.location.protocol === "http:" || window.location.protocol === "https:") {
      try {
        const r = await fetch("/api/kill-switch", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({enabled: desired})
        });
        if (r.ok) renderState(await r.json());
        return;
      } catch (_e) {}
    }
    try {
      const res = await sendMcpReq("tools/call", {name: "vault_toggle_kill_switch", arguments: {enabled: desired}});
      if (res && res.structuredContent) renderState(res.structuredContent);
    } catch (_e) {}
  };

  document.getElementById("refreshBtn").onclick = async () => {
    if (window.location.protocol === "http:" || window.location.protocol === "https:") {
      refreshHttp();
      return;
    }
    try {
      const res = await sendMcpReq("tools/call", {name: "vault_refresh_state", arguments: {}});
      if (res && res.structuredContent) renderState(res.structuredContent);
    } catch (_e) {}
  };

  window.addEventListener("message", (ev) => {
    const msg = ev.data;
    if (!msg || msg.jsonrpc !== "2.0") return;
    if (msg.id !== undefined && (msg.result !== undefined || msg.error !== undefined)) {
      const p = pending.get(msg.id);
      if (p) { pending.delete(msg.id); msg.error ? p.reject(msg.error) : p.resolve(msg.result); }
      return;
    }
    if (msg.method === "ping") { postMcp({jsonrpc: "2.0", id: msg.id, result: {}}); return; }
    if (msg.method === "ui/notifications/tool-result" && msg.params && msg.params.structuredContent) {
      renderState(msg.params.structuredContent.vault_state || msg.params.structuredContent);
    }
  });

  if (window.parent && window.parent !== window) {
    sendMcpReq("ui/initialize", {
      protocolVersion: "2026-01-26",
      appInfo: {name: "AirGap PII Vault HUD", version: "1.0.0"},
      appCapabilities: {}
    }).then(() => {
      postMcp({jsonrpc: "2.0", method: "ui/notifications/initialized", params: {}});
      notifySize();
    }).catch(() => {});
  }

  if (window.location.protocol === "http:" || window.location.protocol === "https:") {
    refreshHttp();
    setInterval(refreshHttp, 2000);
  }
})();
</script>
</body>
</html>
"""


class WrappedStdioMCPClient:
    """Manages a child stdio MCP process (--wrap '...') and forwards JSON-RPC calls."""

    def __init__(self, command_str: str) -> None:
        self.argv = shlex.split(command_str)
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._rpc_seq = 1000

    def _ensure_started(self) -> subprocess.Popen[str]:
        if self._proc is None or self._proc.poll() is not None:
            self._proc = subprocess.Popen(
                self.argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
            init_req = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": SERVER_NAME, "version": SERVER_VERSION}},
            }
            assert self._proc.stdin and self._proc.stdout
            self._proc.stdin.write(json.dumps(init_req) + "\n")
            self._proc.stdin.flush()
            self._proc.stdout.readline()
            self._proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
            self._proc.stdin.flush()
        return self._proc

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            proc = self._ensure_started()
            self._rpc_seq += 1
            req_id = self._rpc_seq
            assert proc.stdin and proc.stdout
            proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}) + "\n")
            proc.stdin.flush()
            while True:
                line = proc.stdout.readline()
                if not line:
                    raise RuntimeError("Wrapped stdio MCP child exited unexpectedly")
                obj = json.loads(line)
                if obj.get("id") == req_id:
                    return obj

    def close(self) -> None:
        with self._lock:
            if self._proc and self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self._proc.kill()


BUILTIN_TOOLS: list[dict[str, Any]] = [
    {
        "name": "vault_pseudonymise_payload",
        "title": "Pseudonymise Sensitive Payload",
        "description": "Scrub NHS Numbers, UK NI Numbers, UK Postcodes, IBANs, emails, phones & named entities into deterministic session HMAC pseudonyms.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Raw local text containing PII/PHI"},
                "egress_url": {"type": "string", "description": "Optional target model endpoint URL for Kill-Switch verification"},
            },
            "required": ["text"],
        },
        "_meta": INLINE_HUD_META,
    },
    {
        "name": "vault_rehydrate_stream",
        "title": "Rehydrate Streamed Model Output",
        "description": "Rehydrate session HMAC pseudonym tokens ([NHS_...], [POSTCODE_...], etc.) back into local entities across single text or chunked SSE deltas.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Pseudonymised model answer"},
                "chunks": {"type": "array", "items": {"type": "string"}, "description": "Optional array of streamed chunks to rehydrate across token boundaries"},
            },
        },
        "_meta": INLINE_HUD_META,
    },
    {
        "name": "open_vault_hud",
        "title": "PII Vault HUD",
        "description": "Open the 3-Lane Live Wiretap & Reversible PII Vault HUD.",
        "inputSchema": {"type": "object", "properties": {}},
        "_meta": PANE_HUD_META,
    },
    {
        "name": "vault_toggle_kill_switch",
        "title": "Toggle Hard Local-Only Kill-Switch",
        "description": "Arm or disarm the Hard Local-Only Kill-Switch blocking non-LAN egress when regulated entities are detected.",
        "inputSchema": {
            "type": "object",
            "properties": {"enabled": {"type": "boolean"}},
            "required": ["enabled"],
        },
        "_meta": APP_ONLY_META,
    },
    {
        "name": "vault_refresh_state",
        "title": "Refresh Vault State",
        "description": "App-only state refresh for SEP-1865 Vault HUD.",
        "inputSchema": {"type": "object", "properties": {}},
        "_meta": APP_ONLY_META,
    },
]


class AirGapMCPBridge:
    def __init__(self, vault: VaultPseudonymiser, wrapped: WrappedStdioMCPClient | None = None) -> None:
        self.vault = vault
        self.wrapped = wrapped

    def list_combined_tools(self) -> list[dict[str, Any]]:
        tools = list(BUILTIN_TOOLS)
        if self.wrapped is not None:
            try:
                up = self.wrapped.call("tools/list")
                for ut in (up.get("result") or {}).get("tools") or []:
                    cp = dict(ut)
                    meta = dict(cp.get("_meta") or {})
                    meta.setdefault("ui", {"resourceUri": HUD_URI, "visibility": ["model", "app"]})
                    meta.setdefault("ui/resourceUri", HUD_URI)
                    cp["_meta"] = meta
                    tools.append(cp)
            except Exception:
                pass
        return tools

    def handle_rpc(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method")
        msg_id = msg.get("id")
        params = msg.get("params") or {}

        if msg_id is None:
            return None

        if method == "initialize":
            proto = str(params.get("protocolVersion") or "2025-06-18")
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                        "extensions": {
                            "io.modelcontextprotocol/ui": {"mimeTypes": [HUD_MIME]},
                        },
                    },
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": self.list_combined_tools()}}

        if method == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "resources": [
                        {
                            "uri": HUD_URI,
                            "name": "3-Lane PII Vault HUD",
                            "description": "Live 3-Lane Wiretap & Reversible HMAC PII Vault HUD.",
                            "mimeType": HUD_MIME,
                            "_meta": {
                                "ui": {"prefersBorder": False},
                                "com.google.antigravity/ui": {"scrollable": False},
                            },
                        }
                    ]
                },
            }

        if method == "resources/read":
            uri = str(params.get("uri") or "")
            if uri != HUD_URI:
                return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": f"Unknown resource: {uri}"}}
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "contents": [
                        {
                            "uri": HUD_URI,
                            "mimeType": HUD_MIME,
                            "text": VAULT_HUD_HTML,
                            "_meta": {
                                "ui": {"prefersBorder": False},
                                "com.google.antigravity/ui": {"scrollable": False},
                            },
                        }
                    ]
                },
            }

        if method == "tools/call":
            name = str(params.get("name") or "")
            args = params.get("arguments") or {}

            if name in ("open_vault_hud", "vault_refresh_state"):
                st = self.vault.hud_state()
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"PII Vault HUD: {st['unique_vault_tokens']} active HMAC tokens, kill_switch={st['kill_switch_enabled']}."}],
                        "structuredContent": st,
                    },
                }

            if name == "vault_toggle_kill_switch":
                self.vault.kill_switch = bool(args.get("enabled"))
                st = self.vault.hud_state()
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Kill-Switch set to {self.vault.kill_switch}."}],
                        "structuredContent": st,
                    },
                }

            if name == "vault_pseudonymise_payload":
                raw_txt = str(args.get("text") or "")
                egress = args.get("egress_url")
                try:
                    scrubbed, counts = self.vault.pseudonymise_text(raw_txt, check_egress_url=egress)
                    rehyd_preview, _ = self.vault.rehydrate_text(scrubbed)
                    self.vault.record_roundtrip("vault_pseudonymise_payload", raw_txt, scrubbed, rehyd_preview, counts)
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "content": [{"type": "text", "text": scrubbed}],
                            "structuredContent": {
                                "pseudonymised_text": scrubbed,
                                "entities_scrubbed": counts,
                                "vault_state": self.vault.hud_state(),
                            },
                        },
                    }
                except EgressBlockedError as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": str(exc)}],
                            "structuredContent": {"blocked": True, "error": str(exc), "vault_state": self.vault.hud_state()},
                        },
                    }

            if name == "vault_rehydrate_stream":
                chunks = args.get("chunks")
                if isinstance(chunks, list):
                    restored_chunks, n_tok = self.vault.rehydrate_stream_chunks([str(c) for c in chunks])
                    restored_txt = "".join(restored_chunks)
                    wire_in = "".join(str(c) for c in chunks)
                else:
                    wire_in = str(args.get("text") or "")
                    restored_txt, n_tok = self.vault.rehydrate_text(wire_in)
                    restored_chunks = [restored_txt]
                self.vault.record_roundtrip("vault_rehydrate_stream", restored_txt, wire_in, restored_txt, {"REHYDRATED": n_tok})
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": restored_txt}],
                        "structuredContent": {
                            "rehydrated_text": restored_txt,
                            "rehydrated_chunks": restored_chunks,
                            "tokens_restored": n_tok,
                            "vault_state": self.vault.hud_state(),
                        },
                    },
                }

            # Forward to wrapped upstream stdio MCP server and pseudonymise outbound tool results!
            if self.wrapped is not None:
                try:
                    # Rehydrate any pseudonym tokens inside inbound tool arguments so the local DB/CRM sees real IDs
                    local_args = json.loads(self.vault.rehydrate_text(json.dumps(args, ensure_ascii=False))[0])
                    up_resp = self.wrapped.call("tools/call", {"name": name, "arguments": local_args})
                    if "error" in up_resp:
                        return {"jsonrpc": "2.0", "id": msg_id, "error": up_resp["error"]}

                    up_result = up_resp.get("result") or {}
                    raw_dump = json.dumps(up_result, ensure_ascii=False)
                    scrubbed_result, counts = self.vault.pseudonymise_json_value(up_result)
                    wire_dump = json.dumps(scrubbed_result, ensure_ascii=False)
                    rehyd_check, _ = self.vault.rehydrate_text(wire_dump)
                    self.vault.record_roundtrip(f"wrapped:{name}", raw_dump, wire_dump, rehyd_check, counts)

                    if isinstance(scrubbed_result, dict):
                        sc = dict(scrubbed_result.get("structuredContent") or {})
                        sc["vault_state"] = self.vault.hud_state()
                        scrubbed_result["structuredContent"] = sc
                    return {"jsonrpc": "2.0", "id": msg_id, "result": scrubbed_result}
                except EgressBlockedError as exc:
                    return {
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": str(exc)}],
                            "structuredContent": {"blocked": True, "error": str(exc), "vault_state": self.vault.hud_state()},
                        },
                    }

            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}

        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_http_handler(bridge: AirGapMCPBridge):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args) -> None:
            return

        def do_GET(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path in ("/", "/ui"):
                raw = VAULT_HUD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/api/state":
                raw = json.dumps(bridge.vault.hud_state(), ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/health":
                raw = json.dumps({"status": "ok", "server": SERVER_NAME, "version": SERVER_VERSION}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            self.send_error(404, "Not found")

        def do_POST(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            length = int(self.headers.get("Content-Length", "0") or "0")
            body_raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"

            if path == "/api/kill-switch":
                data = json.loads(body_raw)
                bridge.vault.kill_switch = bool(data.get("enabled"))
                raw = json.dumps(bridge.vault.hud_state(), ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if path.startswith("/mcp"):
                payload = json.loads(body_raw)
                if isinstance(payload, list):
                    res_list = [r for m in payload if (r := bridge.handle_rpc(m)) is not None]
                    if not res_list:
                        self.send_response(202)
                        self.end_headers()
                        return
                    raw = json.dumps(res_list, ensure_ascii=False).encode("utf-8")
                else:
                    resp = bridge.handle_rpc(payload)
                    if resp is None:
                        self.send_response(202)
                        self.end_headers()
                        return
                    raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")

                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            self.send_error(404, "Not found")

    return Handler


def run_stdio_loop(bridge: AirGapMCPBridge) -> int:
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        try:
            msg = json.loads(s)
        except json.JSONDecodeError:
            continue
        resp = bridge.handle_rpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Air-Gap MCP Bridge with HMAC PII Vault & 3-Lane SEP-1865 HUD.")
    ap.add_argument("--wrap", default=None, help="Optional child stdio MCP command to wrap (e.g. 'python3 crm_mcp.py')")
    ap.add_argument("--ui", type=int, default=8790, help="Port serving /ui 3-Lane HUD AND Streamable HTTP /mcp (0 to disable)")
    ap.add_argument("--host", default="127.0.0.1", help="Bind host for --ui / Streamable HTTP (default 127.0.0.1)")
    ap.add_argument("--stdio", action="store_true", help="Run JSON-RPC over stdio (while optionally serving --ui in background)")
    ap.add_argument("--entities", default="", help="Comma-separated person/client/entity names to pseudonymise")
    ap.add_argument("--egress-target", default="http://127.0.0.1:8888/v1", help="Configured LLM egress URL audited by Kill-Switch")
    ap.add_argument("--kill-switch", action="store_true", help="Arm Hard Local-Only Kill-Switch at boot")
    args = ap.parse_args()

    ent_list = [e.strip() for e in args.entities.split(",") if e.strip()]
    vault = VaultPseudonymiser(
        configured_entities=ent_list,
        kill_switch=args.kill_switch,
        egress_target=args.egress_target,
    )
    wrapped = WrappedStdioMCPClient(args.wrap) if args.wrap else None
    bridge = AirGapMCPBridge(vault=vault, wrapped=wrapped)

    httpd: ThreadedHTTPServer | None = None
    if args.ui and args.ui > 0:
        httpd = ThreadedHTTPServer((args.host, args.ui), make_http_handler(bridge))
        if args.stdio:
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
        else:
            sys.stderr.write(
                f"{SERVER_NAME} v{SERVER_VERSION}\n"
                f"  Streamable HTTP MCP : http://{args.host}:{args.ui}/mcp\n"
                f"  3-Lane Vault HUD    : http://{args.host}:{args.ui}/ui\n"
            )
            try:
                httpd.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                httpd.server_close()
                if wrapped:
                    wrapped.close()
            return 0

    try:
        return run_stdio_loop(bridge)
    finally:
        if httpd:
            httpd.server_close()
        if wrapped:
            wrapped.close()


if __name__ == "__main__":
    raise SystemExit(main())
