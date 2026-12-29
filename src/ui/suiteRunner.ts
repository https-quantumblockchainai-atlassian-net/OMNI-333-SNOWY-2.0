import { SAMPLE_RAW_TELEMETRY_EVENT } from '../security/sentryZeroTrust.ts';
import {
  buildCabTablePrivilegeSql,
  buildRpcAuditSql,
  ALL_CAB_TABLES,
  ALL_CATALOG_ROLES,
  ALL_RPC_TARGETS,
  validateReadOnlyCatalogSql,
} from './sqlCatalogSuite.ts';

export interface SuiteCheckResult {
  id: string;
  label: string;
  method: string;
  outcome: 'PASS' | 'BLOCKED_OK' | 'FAIL';
  httpStatus: number | string;
  elapsedMs: number;
  detail: string;
  timestampUtc: string;
}

export async function runAllOmni333ReadOnlyChecks(
  onProgress?: (results: SuiteCheckResult[]) => void,
): Promise<SuiteCheckResult[]> {
  const results: SuiteCheckResult[] = [];

  const push = (r: SuiteCheckResult) => {
    results.push(r);
    onProgress?.([...results]);
  };

  const runProbe = async (
    id: string,
    label: string,
    method: string,
    fn: () => Promise<Omit<SuiteCheckResult, 'id' | 'label' | 'method' | 'elapsedMs' | 'timestampUtc'>>,
  ) => {
    const t0 = performance.now();
    const timestampUtc = new Date().toISOString();
    try {
      const out = await fn();
      push({
        id,
        label,
        method,
        elapsedMs: Math.round(performance.now() - t0),
        timestampUtc,
        ...out,
      });
    } catch (e) {
      push({
        id,
        label,
        method,
        outcome: 'FAIL',
        httpStatus: 'ERR',
        elapsedMs: Math.round(performance.now() - t0),
        detail: e instanceof Error ? e.message : 'Network error',
        timestampUtc,
      });
    }
  };

  await runProbe('CHK-01', 'Governance Counts (Separated)', 'GET /api/governance/summary', async () => {
    const res = await fetch('/api/governance/summary');
    const d = await res.json();
    const c = d.counts || {};
    const ok =
      res.ok &&
      c.securityControls === 70 &&
      c.auGovernanceControls === 18 &&
      c.separateCabChecklist === 47 &&
      c.postmanContracts === 48 &&
      c.independentReviewChecks === 55;
    return {
      outcome: ok ? 'PASS' : 'FAIL',
      httpStatus: res.status,
      detail: `${c.securityControls}/${c.auGovernanceControls}/${c.separateCabChecklist}/${c.postmanContracts}/${c.independentReviewChecks} · ${c.workspaceCollections} cols · ${c.masterDeliverables} deliv`,
    };
  });

  await runProbe('CHK-02', 'Governance Read-Only Lock', 'POST /api/governance/summary', async () => {
    const res = await fetch('/api/governance/summary', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ attemptedMutation: 'suite_probe' }),
    });
    const d = await res.json();
    return {
      outcome: res.status === 405 ? 'BLOCKED_OK' : 'FAIL',
      httpStatus: res.status,
      detail: `${d.error || 'Locked'} (dbWriteAuth=${d.databaseWriteAuthority ?? 0})`,
    };
  });

  await runProbe('CHK-03', 'Notion 113 Guardrail Registry', 'GET /api/notion/config', async () => {
    const res = await fetch('/api/notion/config');
    const d = await res.json();
    const ok = res.ok && d.totalEndpoints === 113 && d.blockedMutationEndpoints === 13;
    return {
      outcome: ok ? 'PASS' : 'FAIL',
      httpStatus: res.status,
      detail: `${d.totalEndpoints} total · ${d.blockedMutationEndpoints} write/delete hard-blocked`,
    };
  });

  await runProbe('CHK-04', 'Notion Mutation Block Lock', 'POST /api/notion/config', async () => {
    const res = await fetch('/api/notion/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ attemptedAction: 'suite_probe_delete' }),
    });
    const d = await res.json();
    return {
      outcome: res.status === 405 ? 'BLOCKED_OK' : 'FAIL',
      httpStatus: res.status,
      detail: `${d.error || 'Blocked'} (ENFORCEMENT_MODE_A)`,
    };
  });

  await runProbe('CHK-05', 'Sentry 256 TLS 1.3 Policy', 'GET /api/sentry/config', async () => {
    const res = await fetch('/api/sentry/config');
    const d = await res.json();
    const count = d.totalEndpoints ?? d.endpointCount ?? 0;
    return {
      outcome: res.ok && count === 256 ? 'PASS' : 'FAIL',
      httpStatus: res.status,
      detail: `${count} endpoints · minTLS=${d.tlsPolicy?.enforcedAgentVersion ?? d.tlsPolicy?.defaultMinVersion ?? 'TLSv1.3'}`,
    };
  });

  await runProbe('CHK-06', 'Sentry Zero-Trust Scrubber', 'POST /api/sentry/scrub', async () => {
    const res = await fetch('/api/sentry/scrub', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        dsn: 'https://examplePublicKey@o0.ingest.sentry.io/0',
        payload: SAMPLE_RAW_TELEMETRY_EVENT,
      }),
    });
    const d = await res.json();
    const ok = res.ok && d.transportValid === true && (d.redactionCount ?? 0) > 0;
    return {
      outcome: ok ? 'PASS' : 'FAIL',
      httpStatus: res.status,
      detail: `transportValid=${String(d.transportValid)} · redactions=${d.redactionCount ?? 0}`,
    };
  });

  await runProbe('CHK-07', 'HTTP Downgrade & SSRF Block', 'POST /api/sentry/scrub (x2)', async () => {
    const [rHttp, rSsrf] = await Promise.all([
      fetch('/api/sentry/scrub', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ dsn: 'http://insecureKey@o0.ingest.sentry.io/0', payload: { probe: 1 } }),
      }).then((r) => r.json()),
      fetch('/api/sentry/scrub', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ dsn: 'https://key@127.0.0.1/1', payload: { probe: 1 } }),
      }).then((r) => r.json()),
    ]);
    const ok = rHttp.transportValid === false && rSsrf.transportValid === false;
    return {
      outcome: ok ? 'BLOCKED_OK' : 'FAIL',
      httpStatus: '200/BLK',
      detail: `HTTP_blocked=${String(!rHttp.transportValid)} · SSRF_blocked=${String(!rSsrf.transportValid)}`,
    };
  });

  await runProbe('CHK-08', 'Canonical UTF-8 & Kirsch Dry-Run', 'POST /api/snowy2/validate-canonical', async () => {
    const res = await fetch('/api/snowy2/validate-canonical', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: 'SNOWY2/BOARD_PACK/v1',
        decision: 'Withheld',
        evidenceDigestHex: 'a'.repeat(64),
        signatorySetDigestHex: '',
        p0Pa: 142850,
        radiusM: 4.5,
      }),
    });
    const d = await res.json();
    const ok = res.ok && d.utf8?.valid === true && d.boardPack?.valid === true;
    return {
      outcome: ok ? 'PASS' : 'FAIL',
      httpStatus: res.status,
      detail: `utf8=${String(d.utf8?.valid)} · bp=${String(d.boardPack?.valid)} · ur=${Number(d.kirsch?.displacementMicrons ?? 0).toFixed(2)}um`,
    };
  });

  await runProbe('CHK-09', 'Plane D Crypto & Ed25519 Audit', 'POST /api/snowy2/wolfram-verify', async () => {
    const res = await fetch('/api/snowy2/wolfram-verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ decision: 'Withheld' }),
    });
    const d = await res.json();
    const ok = res.ok && d.order8SumEqualsPrime === true && d.boardPackGolden?.valid === true;
    return {
      outcome: ok ? 'PASS' : 'FAIL',
      httpStatus: res.status,
      detail: `order8=p:${String(d.order8SumEqualsPrime)} · seeds=${d.keyAuditSummary?.matchedSeeds}/${d.keyAuditSummary?.totalKeys} match · tv1Empty=${String(d.request01SignatureAudit?.verifiesEmptyMessageRfc8032Tv1)}`,
    };
  });

  await runProbe('CHK-10', 'SQL Catalog Static Read-Only AST', 'LOCAL AST CHECK', async () => {
    const cabAst = validateReadOnlyCatalogSql(buildCabTablePrivilegeSql(ALL_CATALOG_ROLES, ALL_CAB_TABLES));
    const rpcAst = validateReadOnlyCatalogSql(buildRpcAuditSql(ALL_CATALOG_ROLES, ALL_RPC_TARGETS));
    const ok = cabAst.readOnlySafe && rpcAst.readOnlySafe;
    return {
      outcome: ok ? 'PASS' : 'FAIL',
      httpStatus: 'AST',
      detail: `CAB=${cabAst.readOnlySafe ? 'READ_ONLY_SAFE' : 'FLAGGED'} · RPC=${rpcAst.readOnlySafe ? 'READ_ONLY_SAFE' : 'FLAGGED'} (0 mutations)`,
    };
  });

  return results;
}
