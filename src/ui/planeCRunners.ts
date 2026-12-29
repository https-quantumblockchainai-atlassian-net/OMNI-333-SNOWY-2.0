// Real external Zero-JS Plane C verification runners (TypeScript & Python)
// Resolves S2-11 (CONFLICT_FLAGGED): replaces embedded Postman JS scripts with
// external HTTPS + TLS 1.3 runners reading credentials strictly from env vars.

export function generatePlaneCTypeScriptRunner(): string {
  return `// verify_plane_c.ts — OMNI-333 Snowy 2.0 External Zero-JS Plane C Runner
// Resolves S2-11: replaces embedded Postman JS pre-request/test scripts.
// Run with: node --experimental-strip-types verify_plane_c.ts
// Transport: STRICT HTTPS + TLS 1.3 ONLY. Zero hardcoded secrets.

import https from 'node:https';
import tls from 'node:tls';

tls.DEFAULT_MIN_VERSION = 'TLSv1.3';

const tls13Agent = new https.Agent({
  minVersion: 'TLSv1.3',
  maxVersion: 'TLSv1.3',
  rejectUnauthorized: true,
});

const REQUIRED_ENV = [
  'SUPABASE_URL',
  'SUPABASE_ANON_KEY',
  'EVIDENCE_INGEST_JWT',
  'CAB_ELIGIBLE_JWT',
  'UNAUTHORIZED_JWT',
] as const;

function failClosedCheckEnv(): Record<string, string> {
  const out: Record<string, string> = {};
  const missing: string[] = [];
  for (const key of REQUIRED_ENV) {
    const val = (process.env[key] ?? '').trim();
    if (!val || /placeholder|example|your[_-]/i.test(val)) {
      missing.push(key);
    } else {
      out[key] = val;
    }
  }
  if (missing.length > 0) {
    console.error(JSON.stringify({
      status: 'BLOCKED_FAIL_CLOSED',
      reason: 'Missing or placeholder required environment variables.',
      missing,
      productionAuthority: false,
    }, null, 2));
    process.exit(2);
  }
  if (!out.SUPABASE_URL.startsWith('https://')) {
    console.error(JSON.stringify({
      status: 'BLOCKED_FAIL_CLOSED',
      reason: 'Operational HTTP is prohibited (SEC-001/SEC-002). HTTPS TLS 1.3 required.',
    }, null, 2));
    process.exit(2);
  }
  return out;
}

interface ProbeSpec {
  id: string;
  name: string;
  path: string;
  jwtEnv: keyof ReturnType<typeof failClosedCheckEnv>;
  expectedStatus: number[];
  expectedErrorToken?: string;
  body: Record<string, unknown>;
}

const PROBES: ProbeSpec[] = [
  {
    id: '01',
    name: '01_Ingest_Evidence_Event_Positive',
    path: '/rest/v1/rpc/omni333_ingest_evidence_event',
    jwtEnv: 'EVIDENCE_INGEST_JWT',
    expectedStatus: [200, 201],
    body: { p_event_id: 'EV-000001', p_sequence: 1, p_note: 'DRY_RUN_STAGING_ONLY' },
  },
  {
    id: '02',
    name: '02_Verify_Qubit_Signature_Authenticated',
    path: '/rest/v1/rpc/omni333_verify_qubit_signature',
    jwtEnv: 'CAB_ELIGIBLE_JWT',
    expectedStatus: [200],
    body: { p_event_id: 'EV-000001' },
  },
  {
    id: '03',
    name: '03_Submit_CAB_Vote_Positive',
    path: '/rest/v1/rpc/omni333_submit_cab_vote',
    jwtEnv: 'CAB_ELIGIBLE_JWT',
    expectedStatus: [200],
    body: { p_case_id: 'STAGING_ROLLBACK_CASE_ID', p_decision: 'Withheld' },
  },
  {
    id: '04',
    name: '04_Tampered_Signature (AT-01)',
    path: '/rest/v1/rpc/omni333_ingest_evidence_event',
    jwtEnv: 'EVIDENCE_INGEST_JWT',
    expectedStatus: [400, 401, 403],
    expectedErrorToken: 'SIGNATURE',
    body: { p_event_id: 'EV-AT-01', p_signature_hex: '00'.repeat(64) },
  },
  {
    id: '05',
    name: '05_Stale_Sequence (AT-06)',
    path: '/rest/v1/rpc/omni333_ingest_evidence_event',
    jwtEnv: 'EVIDENCE_INGEST_JWT',
    expectedStatus: [400, 409],
    expectedErrorToken: 'SEQUENCE',
    body: { p_event_id: 'EV-AT-06', p_sequence: 0 },
  },
  {
    id: '06',
    name: '06_Ingest_Evidence_Sequence_Gap (AT-07)',
    path: '/rest/v1/rpc/omni333_ingest_evidence_event',
    jwtEnv: 'EVIDENCE_INGEST_JWT',
    expectedStatus: [400],
    expectedErrorToken: 'SEQUENCE_GAP_REJECTED',
    body: { p_event_id: 'EV-AT-07', p_sequence_offset: 2 },
  },
];

function postTls13(urlStr: string, headers: Record<string, string>, payload: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = https.request(
      {
        hostname: u.hostname,
        port: u.port || 443,
        path: u.pathname + u.search,
        method: 'POST',
        agent: tls13Agent,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
          ...headers,
        },
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => {
          if (data.length < 65536) data += String(chunk);
        });
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body: data }));
      },
    );
    req.setTimeout(10000, () => req.destroy(new Error('TLS 1.3 request timed out')));
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

async function main(): Promise<void> {
  const env = failClosedCheckEnv();
  const baseUrl = env.SUPABASE_URL.replace(/\\/+$/, '');
  const receipts = [];
  for (const probe of PROBES) {
    const res = await postTls13(
      baseUrl + probe.path,
      { apikey: env.SUPABASE_ANON_KEY, Authorization: \`Bearer \${env[probe.jwtEnv]}\` },
      JSON.stringify(probe.body),
    );
    const statusOk = probe.expectedStatus.includes(res.status);
    const tokenOk = !probe.expectedErrorToken || res.body.toUpperCase().includes(probe.expectedErrorToken);
    receipts.push({
      id: probe.id,
      name: probe.name,
      httpStatus: res.status,
      passed: statusOk && tokenOk,
      tlsPolicy: 'TLSv1.3',
    });
  }
  console.log(JSON.stringify({
    timestampUtc: new Date().toISOString(),
    dryRunOnly: false,
    productionAuthority: false,
    approvalAuthority: 'HUMAN_CAB_ONLY',
    receipts,
  }, null, 2));
  process.exit(receipts.every((r) => r.passed) ? 0 : 1);
}

main().catch((err) => {
  console.error(JSON.stringify({ status: 'RUNNER_ERROR', message: String(err) }));
  process.exit(1);
});
`;
}

export function generatePlaneCPythonRunner(): string {
  return `#!/usr/bin/env python3
"""verify_plane_c.py — OMNI-333 Snowy 2.0 External Zero-JS Plane C Runner.

Resolves S2-11: replaces embedded Postman JS pre-request/test scripts with
an external Python HTTPS + TLS 1.3 runner. Zero hardcoded secrets.
"""

import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

REQUIRED_ENV = (
    "SUPABASE_URL",
    "SUPABASE_ANON_KEY",
    "EVIDENCE_INGEST_JWT",
    "CAB_ELIGIBLE_JWT",
    "UNAUTHORIZED_JWT",
)

PROBES = (
    ("01", "01_Ingest_Evidence_Event_Positive", "/rest/v1/rpc/omni333_ingest_evidence_event", "EVIDENCE_INGEST_JWT", {200, 201}, None, {"p_event_id": "EV-000001", "p_sequence": 1, "p_note": "DRY_RUN_STAGING_ONLY"}),
    ("02", "02_Verify_Qubit_Signature_Authenticated", "/rest/v1/rpc/omni333_verify_qubit_signature", "CAB_ELIGIBLE_JWT", {200}, None, {"p_event_id": "EV-000001"}),
    ("03", "03_Submit_CAB_Vote_Positive", "/rest/v1/rpc/omni333_submit_cab_vote", "CAB_ELIGIBLE_JWT", {200}, None, {"p_case_id": "STAGING_ROLLBACK_CASE_ID", "p_decision": "Withheld"}),
    ("04", "04_Tampered_Signature (AT-01)", "/rest/v1/rpc/omni333_ingest_evidence_event", "EVIDENCE_INGEST_JWT", {400, 401, 403}, "SIGNATURE", {"p_event_id": "EV-AT-01", "p_signature_hex": "00" * 64}),
    ("05", "05_Stale_Sequence (AT-06)", "/rest/v1/rpc/omni333_ingest_evidence_event", "EVIDENCE_INGEST_JWT", {400, 409}, "SEQUENCE", {"p_event_id": "EV-AT-06", "p_sequence": 0}),
    ("06", "06_Ingest_Evidence_Sequence_Gap (AT-07)", "/rest/v1/rpc/omni333_ingest_evidence_event", "EVIDENCE_INGEST_JWT", {400}, "SEQUENCE_GAP_REJECTED", {"p_event_id": "EV-AT-07", "p_sequence_offset": 2}),
)


def load_env_fail_closed() -> dict[str, str]:
    env: dict[str, str] = {}
    missing: list[str] = []
    for key in REQUIRED_ENV:
        val = os.environ.get(key, "").strip()
        if not val or re.search(r"placeholder|example|your[_-]", val, re.IGNORECASE):
            missing.append(key)
        else:
            env[key] = val
    if missing:
        print(json.dumps({"status": "BLOCKED_FAIL_CLOSED", "missing": missing, "productionAuthority": False}, indent=2), file=sys.stderr)
        sys.exit(2)
    if not env["SUPABASE_URL"].startswith("https://"):
        print(json.dumps({"status": "BLOCKED_FAIL_CLOSED", "reason": "HTTPS TLS 1.3 mandatory (SEC-001/SEC-002)."}, indent=2), file=sys.stderr)
        sys.exit(2)
    return env


def build_tls13_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def main() -> None:
    env = load_env_fail_closed()
    base = env["SUPABASE_URL"].rstrip("/")
    ctx = build_tls13_context()
    receipts = []

    for pid, name, path, jwt_key, expected_statuses, expected_token, body in PROBES:
        req = urllib.request.Request(
            base + path,
            data=json.dumps(body).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "apikey": env["SUPABASE_ANON_KEY"],
                "Authorization": f"Bearer {env[jwt_key]}",
            },
        )
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
                status = resp.getcode()
                text = resp.read(65536).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as err:
            status = err.code
            text = err.read(65536).decode("utf-8", errors="replace")

        passed = (status in expected_statuses) and (
            expected_token is None or expected_token in text.upper()
        )
        receipts.append({"id": pid, "name": name, "httpStatus": status, "passed": passed, "tlsPolicy": "TLSv1.3"})

    print(json.dumps({
        "timestampUtc": datetime.now(timezone.utc).isoformat(),
        "productionAuthority": False,
        "approvalAuthority": "HUMAN_CAB_ONLY",
        "receipts": receipts,
    }, indent=2))
    sys.exit(0 if all(r["passed"] for r in receipts) else 1)


if __name__ == "__main__":
    main()
`;
}
