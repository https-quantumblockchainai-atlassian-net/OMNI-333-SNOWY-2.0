import 'dotenv/config';
import express from 'express';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer, WebSocket } from 'ws';
import { GoogleGenAI, Modality } from '@google/genai';
import {
  AU_GOVERNANCE_CONTROLS_18,
  CAB_CHECKLIST_47,
  CAB_DECISION_TEMPLATE_FIELDS,
  FRAMEWORK_REFERENCE_KEY,
  GOVERNING_DISPOSITION,
  GUARDIANS,
  INDEPENDENT_REVIEW_55,
  INDEPENDENT_REVIEW_SAMPLE,
  MASTER_DELIVERABLES_12,
  NOTION_ENDPOINT_DOMAINS_113,
  POSTMAN_CONTRACTS_48,
  POSTMAN_WORKSPACE_COLLECTIONS_6,
  READ_ONLY_CAB_TABLE_PRIVILEGE_SQL,
  READ_ONLY_RPC_AUDIT_SQL,
  REMEDIATION_REGISTER_13,
  RPC_BEHAVIORAL_TESTS_15,
  RPC_EVIDENCE_REQUIREMENTS_20,
  SCC_PILLARS,
  SECURITY_CONTROLS_70,
  STEP_10_ACCEPTANCE_GATES,
  STEP_11_ACCEPTANCE_GATES,
  STEP_9_EVIDENCE_REGISTER,
  STEP_TRACKER_12,
  SUPABASE_RPCS,
} from './src/data/omni333Data.ts';
import {
  DECLARATIVE_DASHBOARD_SPEC,
  generateAuMatrixCsvV1_1,
  generateIndependentReview55Text,
  generatePostmanHandoffV1_3Text,
  generatePostmanV2_1CollectionJson,
  generateSecurityCsvV1_1,
} from './src/data/declarativeDashboardSpec.ts';
import {
  DEFAULT_SENTRY_ZERO_TRUST_CONFIG,
  SAMPLE_RAW_TELEMETRY_EVENT,
  SENTRY_ENDPOINT_DOMAINS,
  generateSentryServerConfigSnippet,
  scrubSentryPayload,
  validateSentryDsn,
} from './src/security/sentryZeroTrust.ts';
import {
  SNOWY2_HARDENING_CHECKLIST,
  SNOWY2_METADATA,
  SNOWY2_PLANES,
  SNOWY2_SOURCE_ARTIFACTS,
  evaluateKirschSanity,
  validateBoardPackPairing,
  validateSnowy2CanonicalString,
} from './src/data/snowy2Spec.ts';
import {
  SNOWY2_ALL_ARTIFACTS,
  SNOWY2_CONSOLIDATED_DECLARATION,
  SNOWY2_GATE_STEPS_14,
  SNOWY2_HARDENING_SQL,
  SNOWY2_INGEST_CLEARANCE_RULES,
  SNOWY2_PLANE_B_CATALOG,
  SNOWY2_PLANE_C_ENV_28,
  SNOWY2_PLANE_C_REQUESTS_6,
  SNOWY2_POSTMAN_PROMPT,
  SNOWY2_REGRESSION_MATRIX_63,
  SNOWY2_WOLFRAM_EXPRESSIONS,
} from './src/data/snowy2FullSpec.ts';

// Enforce TLS 1.3 minimum on outbound TLS connections (SEC-001, SEC-002)
tls.DEFAULT_MIN_VERSION = 'TLSv1.3';

export const sentryTls13Agent = new https.Agent({
  minVersion: 'TLSv1.3',
  maxVersion: 'TLSv1.3',
  rejectUnauthorized: true,
  keepAlive: true,
});

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = 3000;
const HOST = '0.0.0.0';

function getApiKey(): string {
  return (process.env.GEMINI_API_KEY || '').trim();
}

function createClients() {
  const apiKey = getApiKey();
  const baseHttp = { headers: { 'User-Agent': 'aistudio-build' } };
  return {
    ai: new GoogleGenAI({ apiKey, httpOptions: baseHttp }),
    ttsAi: new GoogleGenAI({ apiKey, apiVersion: 'v1beta', httpOptions: baseHttp }),
    liveAi: new GoogleGenAI({ apiKey, apiVersion: 'v1beta', httpOptions: baseHttp }),
  };
}

let cachedClients: ReturnType<typeof createClients> | null = null;
function requireAiClients(res: express.Response): ReturnType<typeof createClients> | null {
  if (!getApiKey()) {
    res.status(503).json({
      error: 'GEMINI_API_KEY is not configured on the server.',
      authority: 'Model authority: 0.0 | HUMAN_CAB_ONLY',
    });
    return null;
  }
  if (!cachedClients) {
    cachedClients = createClients();
  }
  return cachedClients;
}

// Append-only in-memory zero-trust scrubbing audit trail (never stores raw secrets or SHA-256 digests)
interface AuditEntry {
  seq: number;
  timestampUtc: string;
  eventType: 'SCRUB_DRY_RUN' | 'ENVELOPE_POLICY_CHECK' | 'MUTATION_BLOCKED';
  tlsPolicy: 'TLSv1.3';
  transportValid: boolean;
  redactionCount: number;
  rulesTriggered: string[];
  note: string;
}

const zeroTrustAuditLog: AuditEntry[] = [
  {
    seq: 1,
    timestampUtc: new Date().toISOString(),
    eventType: 'ENVELOPE_POLICY_CHECK',
    tlsPolicy: 'TLSv1.3',
    transportValid: true,
    redactionCount: 0,
    rulesTriggered: ['TLS_1_3_MIN_VERSION', 'READ_ONLY_GOVERNANCE_LOCK'],
    note: 'OMNI-333 Zero-Trust Sentry gate initialized in fail-closed mode (NO_GO_FOR_PRODUCTION).',
  },
];

let nextAuditSeq = 2;

function appendAuditEntry(entry: Omit<AuditEntry, 'seq' | 'timestampUtc'>) {
  zeroTrustAuditLog.push({
    seq: nextAuditSeq++,
    timestampUtc: new Date().toISOString(),
    ...entry,
  });
  if (zeroTrustAuditLog.length > 200) {
    zeroTrustAuditLog.splice(0, zeroTrustAuditLog.length - 200);
  }
}

// Semantic Search Corpus & Cached Embeddings
interface CorpusDoc {
  id: string;
  category: 'SEC-70' | 'AU-18' | 'R10-13' | 'SENTRY-256' | 'IR-55' | 'NOTION-113';
  owner: string;
  title: string;
  text: string;
}

const SEMANTIC_CORPUS: CorpusDoc[] = [
  ...SECURITY_CONTROLS_70.map((c) => ({
    id: c.checkId,
    category: 'SEC-70' as const,
    owner: c.owner,
    title: `${c.checkId} (${c.domain} · ${c.framework})`,
    text: `${c.checkId} ${c.domain} ${c.verificationRequirement} ${c.framework} ${c.owner} ${c.humanAccountableRole} ${c.requiredEvidence}`,
  })),
  ...AU_GOVERNANCE_CONTROLS_18.map((c) => ({
    id: c.controlId,
    category: 'AU-18' as const,
    owner: c.owner,
    title: `${c.controlId} (${c.jurisdiction} · ${c.instrument})`,
    text: `${c.controlId} ${c.jurisdiction} ${c.instrument} ${c.title} ${c.owner} ${c.humanAccountableRole} ${c.linkedChecks.join(' ')}`,
  })),
  ...REMEDIATION_REGISTER_13.map((r) => ({
    id: r.id,
    category: 'R10-13' as const,
    owner: r.owner,
    title: `${r.id} (${r.control} · ${r.finding})`,
    text: `${r.id} ${r.control} ${r.finding} ${r.objects.join(' ')} ${r.observation} ${r.action} ${r.closureCriteria}`,
  })),
  ...SENTRY_ENDPOINT_DOMAINS.map((s) => ({
    id: s.id,
    category: 'SENTRY-256' as const,
    owner: s.guardianOwner,
    title: `${s.name} (${s.endpointCount} endpoints · ${s.tlsRequirement})`,
    text: `${s.name} ${s.omni333Mapping} ${s.zeroTrustPolicy} ${s.redactionLevel} ${s.tlsRequirement}`,
  })),
  ...INDEPENDENT_REVIEW_55.map((ir) => ({
    id: ir.id,
    category: 'IR-55' as const,
    owner: 'THOTH',
    title: `${ir.id} (${ir.section})`,
    text: `${ir.id} ${ir.section} ${ir.requirement} ${ir.status}`,
  })),
  ...NOTION_ENDPOINT_DOMAINS_113.map((n) => ({
    id: n.id,
    category: 'NOTION-113' as const,
    owner: n.guardianOwner,
    title: `Notion: ${n.name} (${n.endpointCount} endpoints · ${n.accessClass})`,
    text: `Notion ${n.name} ${n.accessClass} ${n.governancePolicy} ${n.tlsRequirement}`,
  })),
];

const ALLOWED_ASPECT_RATIOS = new Set(['16:9', '1:1', '9:16', '3:2', '4:3', '21:9']);
const ALLOWED_IMAGE_SIZES = new Set(['1K', '2K', '4K']);
const ALLOWED_VOICES = new Set(['Kore', 'Charon', 'Fenrir', 'Aoede', 'Puck']);
const ALLOWED_UPLOAD_MIME_PREFIXES = [
  'application/pdf',
  'text/plain',
  'text/csv',
  'application/json',
  'application/vnd.openxmlformats-officedocument.',
  'video/',
  'audio/',
  'image/',
];
const RESEARCH_ID_RE = /^[a-zA-Z0-9_-]{4,128}$/;

function isSameHostOrigin(headers: http.IncomingHttpHeaders): boolean {
  const origin = headers.origin;
  if (!origin) return true; // Non-browser local/CLI or same-origin non-CORS requests
  try {
    const parsedOrigin = new URL(origin);
    const forwardedHost = String(headers['x-forwarded-host'] || headers.host || '')
      .split(',')[0]
      .trim()
      .toLowerCase();
    if (!forwardedHost) return false;
    return parsedOrigin.host.toLowerCase() === forwardedHost;
  } catch {
    return false;
  }
}

function createSlidingWindowLimiter(maxRequests: number, windowMs: number) {
  const hits = new Map<string, number[]>();
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const key = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'local')
      .split(',')[0]
      .trim();
    const now = Date.now();
    const cutoff = now - windowMs;
    const recent = (hits.get(key) || []).filter((ts) => ts > cutoff);
    if (recent.length >= maxRequests) {
      res.status(429).json({
        error: 'RATE_LIMIT_EXCEEDED: Too many requests in window. Please wait briefly before retrying.',
        approvalAuthority: 'HUMAN_CAB_ONLY',
      });
      return;
    }
    recent.push(now);
    hits.set(key, recent);
    if (hits.size > 500) {
      for (const [k, v] of hits.entries()) {
        if (v.every((ts) => ts <= cutoff)) hits.delete(k);
      }
    }
    next();
  };
}

function safeUpstreamError(label: string, err: unknown): string {
  console.error(`[OMNI-333] ${label}:`, err instanceof Error ? err.message : 'Unknown error');
  return `${label} failed safely. Check server logs or API key configuration.`;
}

let corpusEmbeddings: number[][] | null = null;

function cosineSimilarity(a: number[], b: number[]): number {
  let dot = 0;
  let magA = 0;
  let magB = 0;
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    dot += a[i] * b[i];
    magA += a[i] * a[i];
    magB += b[i] * b[i];
  }
  if (magA === 0 || magB === 0) return 0;
  return dot / (Math.sqrt(magA) * Math.sqrt(magB));
}

const GUARDIAN_SYSTEM_PREFIX = `You are operating inside Crystal Alchemist's OMNI-333 Step 12 Sovereign Governance & Sentient Constellation Codex platform (Jurisdiction: AUSTRALIA, Governance: AU_FED_SOVEREIGN, Enforcement: ENFORCEMENT_MODE_A).
NON-NEGOTIABLE RULES:
1. Model authority is 0.0. Database-write authority is 0.0. Deployment authority is 0.0. Approval authority is HUMAN_CAB_ONLY.
2. Current release state is strictly NO_GO_FOR_PRODUCTION | BLOCKED | UNKNOWN | NOT_EXECUTED.
3. NEVER fabricate evidence IDs, SHA-256 hashes, timestamps, cryptographic signatures, or execution outputs.
4. NEVER auto-promote UNKNOWN, NOT_EXECUTED, or BLOCKED to PASS.
5. Keep the 70 SEC controls, 18 AU governance controls, 47 missing CAB checklist items, 48 declarative Postman v2.1 contracts, and 256 Sentry endpoints strictly separated.
6. Never recommend operational HTTP or embedded JavaScript in Postman collections. HTTPS + TLS 1.3 and TypeScript/Python external runners only.
7. Be concise, accurate, and evidence-led.`;

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  const standardJson = express.json({ limit: '1mb' });
  const largeUploadJson = express.json({ limit: '25mb' });
  const geminiRateLimit = createSlidingWindowLimiter(60, 60_000);
  const sentryScrubRateLimit = createSlidingWindowLimiter(120, 60_000);

  app.use((req, res, next) => {
    if (
      req.path === '/api/gemini/analyze-file' ||
      req.path === '/api/gemini/transcribe' ||
      req.path === '/api/gemini/animate-video'
    ) {
      largeUploadJson(req, res, next);
      return;
    }
    standardJson(req, res, next);
  });

  // Security headers across all responses
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
    res.setHeader('Permissions-Policy', 'camera=(self), microphone=(self), xr-spatial-tracking=(self)');
    if (req.path.startsWith('/api/')) {
      res.setHeader('Cache-Control', 'no-store');
    }
    res.setHeader('X-OMNI333-Governance', 'AU_FED_SOVEREIGN');
    res.setHeader('X-OMNI333-Approval-Authority', 'HUMAN_CAB_ONLY');
    res.setHeader('X-OMNI333-Release', 'NO_GO_FOR_PRODUCTION');
    next();
  });

  // Same-origin enforcement on state-invoking API POST routes
  app.use('/api', (req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
      if (!isSameHostOrigin(req.headers)) {
        appendAuditEntry({
          eventType: 'MUTATION_BLOCKED',
          tlsPolicy: 'TLSv1.3',
          transportValid: false,
          redactionCount: 0,
          rulesTriggered: ['CROSS_ORIGIN_API_BLOCK'],
          note: `Blocked cross-origin ${req.method} request to /api${req.path}.`,
        });
        res.status(403).json({
          error: 'FORBIDDEN_ORIGIN: Cross-origin API requests are blocked by OMNI-333 zero-trust policy.',
          approvalAuthority: 'HUMAN_CAB_ONLY',
        });
        return;
      }
    }
    next();
  });

  // -------------------------------------------------------------------------
  // 1. STRICT READ-ONLY OMNI-333 GOVERNANCE & NOTION 113 ROUTES
  // -------------------------------------------------------------------------
  app.use('/api/governance', (req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
      appendAuditEntry({
        eventType: 'MUTATION_BLOCKED',
        tlsPolicy: 'TLSv1.3',
        transportValid: true,
        redactionCount: 0,
        rulesTriggered: ['STRICT_READ_ONLY_ENFORCEMENT', 'DATABASE_WRITE_AUTHORITY_0_0'],
        note: `Blocked unauthorized ${req.method} attempt against /api/governance${req.path}.`,
      });
      res.status(405).json({
        error: 'METHOD_NOT_ALLOWED: OMNI-333 Governance endpoints are strictly read-only.',
        databaseWriteAuthority: 0.0,
        approvalAuthority: 'HUMAN_CAB_ONLY',
        stateTransition: 'NONE',
      });
      return;
    }
    next();
  });

  app.use('/api/notion', (req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
      appendAuditEntry({
        eventType: 'MUTATION_BLOCKED',
        tlsPolicy: 'TLSv1.3',
        transportValid: true,
        redactionCount: 0,
        rulesTriggered: ['NOTION_13_MUTATION_BLOCK_MODE_A', 'STRICT_READ_ONLY_ENFORCEMENT'],
        note: `Blocked unauthorized ${req.method} attempt against /api/notion${req.path} (13 Notion write/delete endpoints locked).`,
      });
      res.status(405).json({
        error: 'METHOD_NOT_ALLOWED: Notion write/delete endpoints (13 endpoints) are hard-blocked under ENFORCEMENT_MODE_A.',
        databaseWriteAuthority: 0.0,
        approvalAuthority: 'HUMAN_CAB_ONLY',
        stateTransition: 'NONE',
      });
      return;
    }
    next();
  });

  app.get('/api/notion/config', (_req, res) => {
    const totalEndpoints = NOTION_ENDPOINT_DOMAINS_113.reduce((acc, d) => acc + d.endpointCount, 0);
    const blockedMutationEndpoints = NOTION_ENDPOINT_DOMAINS_113
      .filter((d) => d.accessClass === 'MUTATION_BLOCKED_MODE_A')
      .reduce((acc, d) => acc + d.endpointCount, 0);

    res.json({
      totalEndpoints,
      blockedMutationEndpoints,
      readOnlyPermittedEndpoints: totalEndpoints - blockedMutationEndpoints,
      tlsPolicy: 'TLSv1.3',
      enforcementMode: 'ENFORCEMENT_MODE_A',
      approvalAuthority: 'HUMAN_CAB_ONLY',
      domains: NOTION_ENDPOINT_DOMAINS_113,
    });
  });

  app.get('/api/governance/summary', (_req, res) => {
    res.json({
      governingDisposition: GOVERNING_DISPOSITION,
      guardians: GUARDIANS,
      stepTracker12: STEP_TRACKER_12,
      supabaseRpcs: SUPABASE_RPCS,
      readOnlyRpcAuditSql: READ_ONLY_RPC_AUDIT_SQL,
      readOnlyCabTablePrivilegeSql: READ_ONLY_CAB_TABLE_PRIVILEGE_SQL,
      frameworkReferenceKey: FRAMEWORK_REFERENCE_KEY,
      counts: {
        securityControls: SECURITY_CONTROLS_70.length,
        auGovernanceControls: AU_GOVERNANCE_CONTROLS_18.length,
        separateCabChecklist: CAB_CHECKLIST_47.length,
        postmanContracts: POSTMAN_CONTRACTS_48.length,
        independentReviewChecks: INDEPENDENT_REVIEW_55.length,
        sentryEndpoints: SENTRY_ENDPOINT_DOMAINS.reduce((acc, d) => acc + d.endpointCount, 0),
        notionEndpoints: NOTION_ENDPOINT_DOMAINS_113.reduce((acc, d) => acc + d.endpointCount, 0),
        workspaceCollections: POSTMAN_WORKSPACE_COLLECTIONS_6.length,
        remediationItems: REMEDIATION_REGISTER_13.length,
        rpcEvidenceRequirements: RPC_EVIDENCE_REQUIREMENTS_20.length,
        rpcBehavioralTests: RPC_BEHAVIORAL_TESTS_15.length,
        step9EvidenceFindings: STEP_9_EVIDENCE_REGISTER.length,
        step11AcceptanceGates: STEP_11_ACCEPTANCE_GATES.length,
        masterDeliverables: MASTER_DELIVERABLES_12.length,
      },
      securityControls70: SECURITY_CONTROLS_70,
      auGovernance18: AU_GOVERNANCE_CONTROLS_18,
      cabChecklist47: CAB_CHECKLIST_47,
      postmanContracts48: POSTMAN_CONTRACTS_48,
      postmanWorkspaceCollections6: POSTMAN_WORKSPACE_COLLECTIONS_6,
      independentReview55: INDEPENDENT_REVIEW_55,
      independentReviewSample: INDEPENDENT_REVIEW_SAMPLE,
      notionDomains113: NOTION_ENDPOINT_DOMAINS_113,
      remediationRegister13: REMEDIATION_REGISTER_13,
      rpcEvidenceRequirements20: RPC_EVIDENCE_REQUIREMENTS_20,
      rpcBehavioralTests15: RPC_BEHAVIORAL_TESTS_15,
      step9EvidenceRegister: STEP_9_EVIDENCE_REGISTER,
      step10AcceptanceGates: STEP_10_ACCEPTANCE_GATES,
      step11AcceptanceGates: STEP_11_ACCEPTANCE_GATES,
      masterDeliverables12: MASTER_DELIVERABLES_12,
      cabDecisionTemplate: CAB_DECISION_TEMPLATE_FIELDS,
      sccPillars: SCC_PILLARS,
    });
  });

  app.get('/api/governance/dashboard-spec', (_req, res) => {
    res.json({
      spec: DECLARATIVE_DASHBOARD_SPEC,
      exports: {
        securityCsvV1_1: generateSecurityCsvV1_1(),
        auMatrixCsvV1_1: generateAuMatrixCsvV1_1(),
        postmanCollectionV2_1Json: generatePostmanV2_1CollectionJson(),
        rpcAuditSql: READ_ONLY_RPC_AUDIT_SQL,
        cabTablePrivilegeSql: READ_ONLY_CAB_TABLE_PRIVILEGE_SQL,
        independentReview55Text: generateIndependentReview55Text(),
        postmanHandoffV1_3Text: generatePostmanHandoffV1_3Text(),
      },
    });
  });

  // -------------------------------------------------------------------------
  // 1B. ISOLATED SNOWY 2.0 / UE 5.9 RECONCILIATION ROUTES (NO CORE COUNT MERGE)
  // -------------------------------------------------------------------------
  app.use('/api/snowy2', (req, res, next) => {
    const isSpecReadOnly = req.path === '/spec' || req.path === '/full-spec';
    const isDryRunPost = req.path === '/validate-canonical' || req.path === '/wolfram-verify';
    if (isSpecReadOnly && req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
      appendAuditEntry({
        eventType: 'MUTATION_BLOCKED',
        tlsPolicy: 'TLSv1.3',
        transportValid: true,
        redactionCount: 0,
        rulesTriggered: ['SNOWY2_ISOLATED_READ_ONLY_LOCK'],
        note: `Blocked unauthorized ${req.method} attempt against /api/snowy2${req.path}.`,
      });
      res.status(405).json({
        error: 'METHOD_NOT_ALLOWED: Snowy 2.0 specification endpoints are strictly read-only.',
        databaseWriteAuthority: 0.0,
        approvalAuthority: 'HUMAN_CAB_ONLY',
      });
      return;
    }
    if (isDryRunPost && req.method !== 'POST' && req.method !== 'OPTIONS') {
      res.status(405).json({
        error: 'METHOD_NOT_ALLOWED: Use POST for dry-run Snowy 2.0 validation and golden-vector verification.',
      });
      return;
    }
    next();
  });

  app.get('/api/snowy2/spec', (_req, res) => {
    res.json({
      metadata: SNOWY2_METADATA,
      planes: SNOWY2_PLANES,
      checklist: SNOWY2_HARDENING_CHECKLIST,
      artifacts: SNOWY2_SOURCE_ARTIFACTS,
    });
  });

  app.get('/api/snowy2/full-spec', (_req, res) => {
    res.json({
      metadata: SNOWY2_METADATA,
      planes: SNOWY2_PLANES,
      checklist: SNOWY2_HARDENING_CHECKLIST,
      gateSteps14: SNOWY2_GATE_STEPS_14,
      clearanceRules: SNOWY2_INGEST_CLEARANCE_RULES,
      planeBCatalog: SNOWY2_PLANE_B_CATALOG,
      planeBHardeningSql: SNOWY2_HARDENING_SQL,
      artifacts: SNOWY2_ALL_ARTIFACTS,
      planeCEnv28: SNOWY2_PLANE_C_ENV_28,
      planeCRequests6: SNOWY2_PLANE_C_REQUESTS_6,
      regressionMatrix63: SNOWY2_REGRESSION_MATRIX_63,
      postmanPrompt: SNOWY2_POSTMAN_PROMPT,
      wolframExpressions: SNOWY2_WOLFRAM_EXPRESSIONS,
      declaration: SNOWY2_CONSOLIDATED_DECLARATION,
    });
  });

  app.post('/api/snowy2/validate-canonical', sentryScrubRateLimit, (req, res) => {
    const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
    const sampleText = typeof body.text === 'string' ? body.text : 'SNOWY2/BOARD_PACK/v1';
    const decision =
      body.decision === 'Approved' || body.decision === 'ApprovedWithQualifications'
        ? body.decision
        : 'Withheld';
    const evidenceDigestHex = typeof body.evidenceDigestHex === 'string' ? body.evidenceDigestHex : '';
    const signatorySetDigestHex = typeof body.signatorySetDigestHex === 'string' ? body.signatorySetDigestHex : '';

    const p0Pa = typeof body.p0Pa === 'number' && Number.isFinite(body.p0Pa) && body.p0Pa > 0 ? body.p0Pa : 142850;
    const radiusM = typeof body.radiusM === 'number' && Number.isFinite(body.radiusM) && body.radiusM > 0 ? body.radiusM : 4.5;
    const poissonNu =
      typeof body.poissonNu === 'number' && Number.isFinite(body.poissonNu) && body.poissonNu >= 0 && body.poissonNu < 0.5
        ? body.poissonNu
        : 0.22;
    const youngsModulusPa =
      typeof body.youngsModulusPa === 'number' && Number.isFinite(body.youngsModulusPa) && body.youngsModulusPa > 0
        ? body.youngsModulusPa
        : 25e9;

    const utf8 = validateSnowy2CanonicalString(sampleText);
    const boardPack = validateBoardPackPairing(decision, evidenceDigestHex, signatorySetDigestHex);
    const kirsch = evaluateKirschSanity(p0Pa, radiusM, poissonNu, youngsModulusPa);

    res.json({
      dryRunOnly: true,
      productionAuthority: false,
      utf8,
      boardPack,
      kirsch,
    });
  });

  // Real cryptographic Plane D Golden-Vector, Ed25519 Torsion, and Board-Pack Wire Parity Verifier
  const ED25519_P = (1n << 255n) - 19n;
  function decodeEd25519FieldLE(hex32: string): bigint {
    const buf = Buffer.from(hex32, 'hex');
    let y = 0n;
    for (let i = 0; i < 32; i++) {
      const b = i === 31 ? buf[i] & 0x7f : buf[i];
      y |= BigInt(b) << BigInt(i * 8);
    }
    return y;
  }
  const ED25519_ORDER_8A = decodeEd25519FieldLE('26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05');
  const ED25519_ORDER_8B = decodeEd25519FieldLE('c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a');
  const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

  const SPEC_TEST_KEY_VECTORS: ReadonlyArray<{
    id: string;
    role: string;
    seedHex: string;
    listedPubHex: string;
  }> = [
    {
      id: 'ROOT_KEY_01',
      role: 'Root Ceremony Authority',
      seedHex: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
      listedPubHex: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
    },
    {
      id: 'KEY_AUDITOR_01',
      role: 'Ledger Auditor',
      seedHex: '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
      listedPubHex: '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
    },
    {
      id: 'KEY_E02_GEOTECH',
      role: 'Principal Geotech Lead',
      seedHex: 'c5aa8be43b9370b17863b04f4159ad50a6b22c4f14e681438a3f666c3ccde677',
      listedPubHex: 'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
    },
    {
      id: 'KEY_CAE_RESOLVER',
      role: 'Chief Audit Executive',
      seedHex: '112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f10',
      listedPubHex: '24c25f41c1d8118023da561a0eb1e8f334a1a337c1fdc1a4034870bfb0f2096e',
    },
    {
      id: 'KEY_GC_RESOLVER',
      role: 'General Counsel Governance',
      seedHex: '2132435465768798a9bacbdcedfe0f101112131415161718191a1b1c1d1e1f20',
      listedPubHex: '8e1b12b5fb3624dc250f28e6c7553f1f7d3a39e992cc86940a402324dc01c38e',
    },
    {
      id: 'KEY_BOARD_CHAIR',
      role: 'Board Chair',
      seedHex: '3141592653589793238462643383279502884197169399375105820974944592',
      listedPubHex: '19bf2e3f4369a4734891b9fa5fc38c7f92e74eb441b0fa3f677d2422c542157a',
    },
    {
      id: 'KEY_COMPANY_SEC',
      role: 'Company Secretary',
      seedHex: '2718281828459045235360287471352662497757247093699959574966967627',
      listedPubHex: 'b56832fb3bb4ef62efbfbf82fb2e46b281f6294cd9eb55b671a53ddcde68c439',
    },
    {
      id: 'KEY_SEC_OFFICER',
      role: 'Security Officer',
      seedHex: '1414213562373095048801688724209698078569671875376948073176679737',
      listedPubHex: '6a4f210e300bdc059c3a3884b6f125a0753f20f83692ec844a49c95b6dd3a921',
    },
  ];

  function checkEd25519PubKeyN1(pubHex: string): { acceptable: boolean; reason: string; yCanonicalLessThanP: boolean } {
    if (!/^[0-9a-fA-F]{64}$/.test(pubHex)) {
      return { acceptable: false, reason: 'Invalid length (must be 32 bytes / 64 hex chars)', yCanonicalLessThanP: false };
    }
    const y = decodeEd25519FieldLE(pubHex);
    if (y >= ED25519_P) {
      return { acceptable: false, reason: 'REJECTED: Non-canonical y >= 2^255 - 19', yCanonicalLessThanP: false };
    }
    if (y === 0n) return { acceptable: false, reason: 'REJECTED: Order-1 small-order point (y=0)', yCanonicalLessThanP: true };
    if (y === 1n) return { acceptable: false, reason: 'REJECTED: Order-2 neutral element (y=1)', yCanonicalLessThanP: true };
    if (y === ED25519_P - 1n) return { acceptable: false, reason: 'REJECTED: Order-4 small-order point (y=p-1)', yCanonicalLessThanP: true };
    if (y === ED25519_ORDER_8A || y === ED25519_ORDER_8B) {
      return { acceptable: false, reason: 'REJECTED: Order-8 torsion point', yCanonicalLessThanP: true };
    }
    return { acceptable: true, reason: 'ACCEPTABLE (y < p, not in N1 small-order set)', yCanonicalLessThanP: true };
  }

  function u32BE(n: number): Buffer {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n >>> 0, 0);
    return b;
  }

  function canonicalBlob(bytes: Buffer): Buffer {
    return Buffer.concat([u32BE(bytes.length), bytes]);
  }

  app.post('/api/snowy2/wolfram-verify', sentryScrubRateLimit, (req, res) => {
    const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
    const ledgerIdHex =
      typeof body.ledgerIdHex === 'string' && /^[0-9a-fA-F]{64}$/.test(body.ledgerIdHex.trim())
        ? body.ledgerIdHex.trim().toLowerCase()
        : 'a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf';
    const evidenceDigestHex =
      typeof body.evidenceDigestHex === 'string' && /^[0-9a-fA-F]{64}$/.test(body.evidenceDigestHex.trim())
        ? body.evidenceDigestHex.trim().toLowerCase()
        : 'd4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35';
    const decision =
      body.decision === 'Approved' || body.decision === 'ApprovedWithQualifications' ? body.decision : 'Withheld';
    const rawSigDigest =
      typeof body.signatorySetDigestHex === 'string' ? body.signatorySetDigestHex.trim().toLowerCase() : '';
    const signatorySetDigestHex =
      decision === 'Withheld'
        ? ''
        : /^[0-9a-fA-F]{64}$/.test(rawSigDigest)
          ? rawSigDigest
          : '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';
    const isoUtc = typeof body.isoUtc === 'string' && body.isoUtc.trim() ? body.isoUtc.trim() : '2026-12-29T00:00:00.000Z';

    const pairing = validateBoardPackPairing(decision, evidenceDigestHex, signatorySetDigestHex);
    let boardPackGolden: {
      valid: boolean;
      reason: string;
      wireByteLength: number;
      wireHex: string;
      sha256Hex: string;
      wolframVerifySnippet: string;
    };

    if (!pairing.valid) {
      boardPackGolden = {
        valid: false,
        reason: pairing.reason,
        wireByteLength: 0,
        wireHex: '',
        sha256Hex: '',
        wolframVerifySnippet: '',
      };
    } else {
      const decByte = decision === 'Withheld' ? 0 : decision === 'ApprovedWithQualifications' ? 1 : 2;
      const wireBytes = Buffer.concat([
        canonicalBlob(Buffer.from('SNOWY2/BOARD_PACK/v1', 'utf8')),
        canonicalBlob(Buffer.from(ledgerIdHex, 'hex')),
        canonicalBlob(Buffer.from(evidenceDigestHex, 'hex')),
        Buffer.from([decByte]),
        canonicalBlob(signatorySetDigestHex ? Buffer.from(signatorySetDigestHex, 'hex') : Buffer.alloc(0)),
      ]);
      const sha256Hex = crypto.createHash('sha256').update(wireBytes).digest('hex');
      const wireHex = wireBytes.toString('hex');
      boardPackGolden = {
        valid: true,
        reason: pairing.reason,
        wireByteLength: wireBytes.length,
        wireHex,
        sha256Hex,
        wolframVerifySnippet: `Hash[ByteArray[FromDigits[#, 16] & /@ StringPartition["${wireHex}", 2]], "SHA256", "HexString"] (* expect: "${sha256Hex}" *)`,
      };
    }

    // Real Ed25519 key derivation + N1 small-order torsion checks
    const keyAudit = SPEC_TEST_KEY_VECTORS.map((k) => {
      const priv = crypto.createPrivateKey({
        key: Buffer.concat([PKCS8_ED25519_PREFIX, Buffer.from(k.seedHex, 'hex')]),
        format: 'der',
        type: 'pkcs8',
      });
      const pubDer = crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' });
      const derivedPubHex = pubDer.subarray(pubDer.length - 32).toString('hex');
      const n1 = checkEd25519PubKeyN1(k.listedPubHex);
      return {
        id: k.id,
        role: k.role,
        listedPubHex: k.listedPubHex,
        derivedPubHex,
        seedMatchesListedPubKey: derivedPubHex === k.listedPubHex.toLowerCase(),
        n1TorsionCheck: n1,
      };
    });

    // Verify Request 01's literal signature e5564300... against ROOT_KEY_01
    const rootPubDer = Buffer.concat([
      Buffer.from('302a300506032b6570032100', 'hex'),
      Buffer.from(SPEC_TEST_KEY_VECTORS[0].listedPubHex, 'hex'),
    ]);
    const rootPub = crypto.createPublicKey({ key: rootPubDer, format: 'der', type: 'spki' });
    const req01SigBuf = Buffer.from(
      'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
      'hex',
    );
    const sigMatchesEmpty = crypto.verify(null, Buffer.alloc(0), rootPub, req01SigBuf);
    const sigMatchesEv000001 = crypto.verify(null, Buffer.from('EV-000001', 'utf8'), rootPub, req01SigBuf);

    // SHA-256 baseline check against Section 5.1 defaults
    const shaChecks = [
      { label: 'SHA-256("")', expectedEnv: 'PREVIOUS_HASH', computed: crypto.createHash('sha256').update('').digest('hex') },
      { label: 'SHA-256("1")', expectedEnv: '(seq 1 ref)', computed: crypto.createHash('sha256').update('1').digest('hex') },
      { label: 'SHA-256("2")', expectedEnv: 'CURRENT_EVIDENCE_DIGEST', computed: crypto.createHash('sha256').update('2').digest('hex') },
      { label: 'SHA-256("test")', expectedEnv: 'SIGNATORY_SET_DIGEST', computed: crypto.createHash('sha256').update('test').digest('hex') },
    ];

    // FDateTime::GetTicks() 100 ns ticks since 0001-01-01T00:00:00Z
    const parsedMs = Date.parse(isoUtc);
    const ticksInfo = Number.isFinite(parsedMs)
      ? {
          isoUtc,
          unixMs: parsedMs,
          unrealTicks100ns: (BigInt(parsedMs) * 10000n + 621355968000000000n).toString(),
          valid: true,
        }
      : { isoUtc, unixMs: 0, unrealTicks100ns: '0', valid: false };

    const p0Pa = typeof body.p0Pa === 'number' && Number.isFinite(body.p0Pa) && body.p0Pa > 0 ? body.p0Pa : 142850;
    const radiusM = typeof body.radiusM === 'number' && Number.isFinite(body.radiusM) && body.radiusM > 0 ? body.radiusM : 4.5;
    const poissonNu =
      typeof body.poissonNu === 'number' && Number.isFinite(body.poissonNu) && body.poissonNu >= 0 && body.poissonNu < 0.5
        ? body.poissonNu
        : 0.22;
    const youngsModulusPa =
      typeof body.youngsModulusPa === 'number' && Number.isFinite(body.youngsModulusPa) && body.youngsModulusPa > 0
        ? body.youngsModulusPa
        : 25e9;

    const remoteAppIdSet = Boolean((process.env.WOLFRAM_APP_ID || '').trim());

    res.json({
      dryRunOnly: true,
      productionAuthority: false,
      engine: 'Node.js node:crypto + BigInt (RFC 8032 Ed25519 / FIPS 180-4 SHA-256)',
      remoteWolframCloud: {
        configured: remoteAppIdSet,
        status: remoteAppIdSet ? 'READY_UNEXECUTED' : 'NOT_CONFIGURED_PENDING_APPID',
      },
      order8SumEqualsPrime: ED25519_ORDER_8A + ED25519_ORDER_8B === ED25519_P,
      boardPackGolden,
      keyAuditSummary: {
        totalKeys: keyAudit.length,
        matchedSeeds: keyAudit.filter((k) => k.seedMatchesListedPubKey).length,
        mismatchedSeeds: keyAudit.filter((k) => !k.seedMatchesListedPubKey).length,
      },
      keyAudit,
      request01SignatureAudit: {
        signaturePrefix: 'e5564300c360ac72...',
        signerTested: 'ROOT_KEY_01',
        verifiesEmptyMessageRfc8032Tv1: sigMatchesEmpty,
        verifiesEv000001Message: sigMatchesEv000001,
        finding: sigMatchesEmpty && !sigMatchesEv000001
          ? 'CONFIRMED: Request 01 signature is RFC 8032 TV1 over 0-byte empty message (""), NOT a signature over EV-000001.'
          : 'Unexpected signature check result.',
      },
      shaChecks,
      ticksInfo,
      kirsch: evaluateKirschSanity(p0Pa, radiusM, poissonNu, youngsModulusPa),
    });
  });

  // -------------------------------------------------------------------------
  // 2. ZERO-TRUST SENTRY MONITORING & TLS 1.3 SCRUBBING ROUTES
  // -------------------------------------------------------------------------
  app.use('/api/sentry', (req, res, next) => {
    const isReadOnlySentryRoute = req.path === '/config' || req.path === '/audit-log';
    const isScrubPostRoute = req.path === '/scrub' || req.path === '/test-envelope';
    if (isReadOnlySentryRoute && req.method !== 'GET' && req.method !== 'HEAD' && req.method !== 'OPTIONS') {
      appendAuditEntry({
        eventType: 'MUTATION_BLOCKED',
        tlsPolicy: 'TLSv1.3',
        transportValid: true,
        redactionCount: 0,
        rulesTriggered: ['SENTRY_CONFIG_READ_ONLY_LOCK'],
        note: `Blocked unauthorized ${req.method} attempt against /api/sentry${req.path}.`,
      });
      res.status(405).json({
        error: 'METHOD_NOT_ALLOWED: Sentry configuration and audit-log endpoints are strictly read-only.',
        databaseWriteAuthority: 0.0,
        approvalAuthority: 'HUMAN_CAB_ONLY',
      });
      return;
    }
    if (isScrubPostRoute && req.method !== 'POST' && req.method !== 'OPTIONS') {
      res.status(405).json({
        error: 'METHOD_NOT_ALLOWED: Use POST for zero-trust dry-run scrubbing probes.',
      });
      return;
    }
    next();
  });

  app.get('/api/sentry/config', (_req, res) => {
    const serverDsn = (process.env.SENTRY_DSN || '').trim();
    const dsnValidation = validateSentryDsn(serverDsn);
    const totalEndpoints = SENTRY_ENDPOINT_DOMAINS.reduce((s, d) => s + d.endpointCount, 0);
    res.json({
      config: {
        ...DEFAULT_SENTRY_ZERO_TRUST_CONFIG,
        environment: process.env.SENTRY_ENVIRONMENT || DEFAULT_SENTRY_ZERO_TRUST_CONFIG.environment,
        release: process.env.SENTRY_RELEASE || DEFAULT_SENTRY_ZERO_TRUST_CONFIG.release,
      },
      totalEndpoints,
      domains: SENTRY_ENDPOINT_DOMAINS,
      sampleRawEvent: SAMPLE_RAW_TELEMETRY_EVENT,
      tlsPolicy: {
        defaultMinVersion: tls.DEFAULT_MIN_VERSION,
        enforcedAgentVersion: 'TLSv1.3',
        rejectUnauthorized: true,
        operationalHttpBlocked: true,
      },
      serverDsnStatus: {
        configured: Boolean(serverDsn),
        valid: dsnValidation.valid,
        protocol: dsnValidation.protocol,
        host: dsnValidation.host,
        reason: dsnValidation.reason,
      },
      configSnippet: generateSentryServerConfigSnippet(DEFAULT_SENTRY_ZERO_TRUST_CONFIG),
    });
  });

  app.post('/api/sentry/scrub', sentryScrubRateLimit, (req, res) => {
    const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
    const payload =
      body.payload && typeof body.payload === 'object' && !Array.isArray(body.payload)
        ? (body.payload as Record<string, unknown>)
        : SAMPLE_RAW_TELEMETRY_EVENT;
    const rawDsn = typeof body.dsn === 'string' ? body.dsn.trim().slice(0, 512) : '';
    const testDsn = rawDsn.length > 0 ? rawDsn : 'https://examplePublicKey@o0.ingest.sentry.io/0';

    const result = scrubSentryPayload(payload, testDsn);
    const uniqueRules = Array.from(new Set(result.matches.map((m) => m.rule)));

    appendAuditEntry({
      eventType: 'SCRUB_DRY_RUN',
      tlsPolicy: 'TLSv1.3',
      transportValid: result.transportValid,
      redactionCount: result.redactionCount,
      rulesTriggered: uniqueRules,
      note: result.transportValid
        ? `Scrubbed ${result.redactionCount} sensitive artifacts; HTTPS/TLS 1.3 egress policy verified (dry-run).`
        : `Blocked egress: ${result.dsnValidation.reason}`,
    });

    res.json(result);
  });

  app.post('/api/sentry/test-envelope', sentryScrubRateLimit, (req, res) => {
    const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
    const payload =
      body.payload && typeof body.payload === 'object' && !Array.isArray(body.payload)
        ? (body.payload as Record<string, unknown>)
        : SAMPLE_RAW_TELEMETRY_EVENT;
    const suppliedDsn =
      typeof body.dsn === 'string' ? body.dsn.trim().slice(0, 512) : (process.env.SENTRY_DSN || '').trim();
    const result = scrubSentryPayload(payload, suppliedDsn);

    appendAuditEntry({
      eventType: 'ENVELOPE_POLICY_CHECK',
      tlsPolicy: 'TLSv1.3',
      transportValid: result.transportValid,
      redactionCount: result.redactionCount,
      rulesTriggered: Array.from(new Set(result.matches.map((m) => m.rule))),
      note: result.transportValid
        ? 'Zero-trust envelope validated for HTTPS + TLS 1.3 transport; live transmission held in staging dry-run.'
        : `Envelope rejected: ${result.dsnValidation.reason}`,
    });

    res.json({
      ...result,
      transmissionMode: 'DRY_RUN_VALIDATED',
      agentMinVersion: 'TLSv1.3',
      agentMaxVersion: 'TLSv1.3',
      rejectUnauthorized: true,
    });
  });

  app.get('/api/sentry/audit-log', (_req, res) => {
    res.json({
      appendOnly: true,
      totalEntries: zeroTrustAuditLog.length,
      entries: [...zeroTrustAuditLog].reverse(),
    });
  });

  // -------------------------------------------------------------------------
  // 3. SERVER-SIDE GEMINI SOVEREIGN AI ROUTES (KEY NEVER LEAVES SERVER)
  // -------------------------------------------------------------------------
  app.use('/api/gemini', geminiRateLimit);
  app.get('/api/gemini/status', (_req, res) => {
    res.json({
      configured: Boolean(getApiKey()),
      modelAuthority: 0.0,
      approvalAuthority: 'HUMAN_CAB_ONLY',
    });
  });

  app.post('/api/gemini/chat', async (req, res) => {
    const clients = requireAiClients(res);
    if (!clients) return;

    let chosenModel = 'gemini-4-hydrogen';
    try {
      const {
        messages,
        model = 'gemini-4-hydrogen',
        guardian = 'ANUBIS',
        thinkingLevel = 'high',
        deepThinking = false,
      } = req.body || {};
      if (!Array.isArray(messages) || messages.length === 0) {
        res.status(400).json({ error: 'messages array is required.' });
        return;
      }

      const allowedModels = new Set([
        'gemini-4-hydrogen',
        'gemini-4-carbon',
        'gemini-4-neon',
        'gemini-3.5-flash-lite',
      ]);
      chosenModel = allowedModels.has(String(model)) ? String(model) : 'gemini-4-hydrogen';

      const requestedLevel = deepThinking
        ? 'xhigh'
        : ['minimal', 'low', 'medium', 'high', 'xhigh'].includes(String(thinkingLevel))
          ? String(thinkingLevel)
          : 'high';

      // Clamp thinking_level strictly to levels supported by each model
      let effectiveThinkingLevel = requestedLevel;
      if (chosenModel === 'gemini-4-hydrogen' || chosenModel === 'gemini-4-neon') {
        if (effectiveThinkingLevel === 'minimal') effectiveThinkingLevel = 'low';
      } else if (chosenModel === 'gemini-4-carbon') {
        if (effectiveThinkingLevel === 'minimal') effectiveThinkingLevel = 'low';
        if (effectiveThinkingLevel === 'xhigh') effectiveThinkingLevel = 'high';
      } else if (chosenModel === 'gemini-3.5-flash-lite') {
        if (effectiveThinkingLevel === 'xhigh') effectiveThinkingLevel = 'high';
      }

      const guardianProfile = GUARDIANS.find((g) => g.id === guardian) || GUARDIANS[0];
      const systemInstruction = `${GUARDIAN_SYSTEM_PREFIX}\nActive Guardian Persona: ${guardianProfile.title}\nDomain: ${guardianProfile.domain}\nCurrent Blocker: ${guardianProfile.currentBlocker}\nNotice: ${guardianProfile.nonAuthorityNotice}`;

      const cleanTurns = messages
        .slice(-16)
        .filter((m): m is { role?: string; text?: string } => Boolean(m) && typeof m === 'object')
        .map((m) => ({
          role: m.role === 'model' ? 'model' : 'user',
          text: String(m.text || '').trim().slice(0, 8000),
        }))
        .filter((m) => m.text.length > 0);

      if (cleanTurns.length === 0) {
        res.status(400).json({ error: 'At least one non-empty message is required.' });
        return;
      }

      const interactionInput =
        cleanTurns.length === 1
          ? cleanTurns[0].text
          : cleanTurns.map((t) =>
              t.role === 'model'
                ? { type: 'model_output' as const, content: [{ type: 'text' as const, text: t.text }] }
                : { type: 'user_input' as const, content: [{ type: 'text' as const, text: t.text }] },
            );

      const interaction = await clients.ai.interactions.create({
        model: chosenModel,
        input: interactionInput,
        system_instruction: systemInstruction,
        generation_config: {
          thinking_level: effectiveThinkingLevel,
        },
        store: false,
      });

      const thoughtChunks: string[] = [];
      for (const step of interaction.steps ?? []) {
        if (step.type === 'thought' && Array.isArray(step.summary)) {
          const textPart = step.summary
            .filter((c): c is { type: 'text'; text: string } => c.type === 'text' && typeof c.text === 'string')
            .map((c) => c.text)
            .join('');
          if (textPart) thoughtChunks.push(textPart);
        }
      }

      res.json({
        model: chosenModel,
        thinkingLevel: effectiveThinkingLevel,
        guardian: guardianProfile.id,
        thoughtSummary: thoughtChunks.join('\n\n').trim() || undefined,
        text: (interaction.output_text || '').trim(),
        authorityNotice: 'Model authority: 0.0 | HUMAN_CAB_ONLY',
      });
    } catch (err) {
      const status =
        typeof (err as { status?: unknown })?.status === 'number'
          ? (err as { status: number }).status
          : 0;
      const msg = err instanceof Error ? err.message : '';
      if (status === 429 || /RESOURCE_EXHAUSTED|429/i.test(msg)) {
        res.status(429).json({
          error: `${chosenModel} exceeded quota on the current API tier. Switch to gemini-4-hydrogen or select a billing-enabled API key in Settings > Secrets.`,
        });
        return;
      }
      res.status(502).json({ error: safeUpstreamError('Gemini chat request', err) });
    }
  });

  app.post('/api/gemini/grounding', async (req, res) => {
    const clients = requireAiClients(res);
    if (!clients) return;

    try {
      const { query, mode = 'search', latitude, longitude } = req.body || {};
      if (!query || typeof query !== 'string' || query.trim().length > 2000) {
        res.status(400).json({ error: 'query string (max 2000 chars) is required.' });
        return;
      }

      const isMaps = mode === 'maps';
      const config: Record<string, unknown> = {
        systemInstruction: `${GUARDIAN_SYSTEM_PREFIX}\nTask: Ground regulatory, technical, or Australian jurisdictional enquiries using verifiable external sources without declaring legal compliance.`,
        tools: isMaps ? [{ googleMaps: {} }] : [{ googleSearch: {} }],
      };

      if (
        isMaps &&
        typeof latitude === 'number' &&
        typeof longitude === 'number' &&
        Number.isFinite(latitude) &&
        Number.isFinite(longitude) &&
        latitude >= -90 &&
        latitude <= 90 &&
        longitude >= -180 &&
        longitude <= 180
      ) {
        config.toolConfig = {
          retrievalConfig: {
            latLng: { latitude, longitude },
          },
        };
      }

      const response = await clients.ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: query.trim(),
        config,
      });

      const rawChunks = response.candidates?.[0]?.groundingMetadata?.groundingChunks || [];
      const sources = rawChunks
        .map((chunk: { web?: { uri?: string; title?: string }; maps?: { uri?: string; title?: string } }) => {
          const uri = chunk.web?.uri || chunk.maps?.uri;
          if (!uri || !/^https?:\/\//i.test(uri)) return null;
          if (chunk.web?.uri) return { title: chunk.web.title || uri, uri, type: 'web' };
          return { title: chunk.maps?.title || uri, uri, type: 'maps' };
        })
        .filter(Boolean);

      res.json({
        mode: isMaps ? 'maps' : 'search',
        text: response.text || '',
        sources,
      });
    } catch (err) {
      res.status(502).json({ error: safeUpstreamError('Grounding request', err) });
    }
  });

  app.post('/api/gemini/semantic-search', async (req, res) => {
    const clients = requireAiClients(res);
    if (!clients) return;

    try {
      const { query, topK = 8 } = req.body || {};
      if (!query || typeof query !== 'string' || query.trim().length > 1000) {
        res.status(400).json({ error: 'query string (max 1000 chars) is required.' });
        return;
      }

      if (!corpusEmbeddings) {
        const batchResult = await clients.ai.models.embedContent({
          model: 'gemini-embedding-2',
          contents: SEMANTIC_CORPUS.map((d) => d.text),
        });
        corpusEmbeddings = (batchResult.embeddings || []).map((e) => e.values || []);
      }

      const queryEmbed = await clients.ai.models.embedContent({
        model: 'gemini-embedding-2',
        contents: query.trim(),
      });
      const qVec = queryEmbed.embeddings?.[0]?.values || [];

      const ranked = SEMANTIC_CORPUS.map((doc, idx) => ({
        ...doc,
        score: corpusEmbeddings && corpusEmbeddings[idx] ? cosineSimilarity(qVec, corpusEmbeddings[idx]) : 0,
      }))
        .sort((a, b) => b.score - a.score)
        .slice(0, Math.min(Math.max(Number(topK) || 8, 1), 20));

      res.json({
        model: 'gemini-embedding-2',
        query: query.trim(),
        results: ranked,
      });
    } catch (err) {
      res.status(502).json({ error: safeUpstreamError('Semantic search', err) });
    }
  });

  app.post('/api/gemini/analyze-file', async (req, res) => {
    const clients = requireAiClients(res);
    if (!clients) return;

    try {
      const { base64Data, mimeType, prompt } = req.body || {};
      const safeMime = String(mimeType || '').trim().toLowerCase();
      if (!base64Data || typeof base64Data !== 'string' || !safeMime) {
        res.status(400).json({ error: 'base64Data and mimeType are required.' });
        return;
      }
      if (!ALLOWED_UPLOAD_MIME_PREFIXES.some((prefix) => safeMime.startsWith(prefix))) {
        res.status(400).json({ error: 'Unsupported file MIME type for evidence analysis.' });
        return;
      }

      const isVideo = safeMime.startsWith('video/');
      const model = isVideo ? 'gemini-4-neon' : 'gemini-4-hydrogen';

      const response = await clients.ai.models.generateContent({
        model,
        contents: [
          {
            role: 'user',
            parts: [
              { inlineData: { data: base64Data, mimeType: safeMime } },
              {
                text:
                  String(prompt || '').trim().slice(0, 2000) ||
                  'Analyse this artifact for OMNI-333 security, evidence provenance, and Australian governance gaps. Never declare compliance or fabricate hashes.',
              },
            ],
          },
        ],
        config: { systemInstruction: GUARDIAN_SYSTEM_PREFIX },
      });

      res.json({
        model,
        text: response.text || '',
      });
    } catch (err) {
      res.status(502).json({ error: safeUpstreamError('File analysis', err) });
    }
  });

  app.post('/api/gemini/transcribe', async (req, res) => {
    const clients = requireAiClients(res);
    if (!clients) return;

    try {
      const { base64Data, mimeType = 'audio/webm' } = req.body || {};
      const safeMime = String(mimeType || 'audio/webm').trim().toLowerCase();
      if (!base64Data || typeof base64Data !== 'string' || !safeMime.startsWith('audio/')) {
        res.status(400).json({ error: 'base64Data and an audio/* mimeType are required.' });
        return;
      }

      const response = await clients.ai.models.generateContent({
        model: 'gemini-3.5-transcribe',
        contents: [
          {
            role: 'user',
            parts: [
              { inlineData: { data: base64Data, mimeType: safeMime } },
              { text: 'Transcribe this audio verbatim for OMNI-333 governance review.' },
            ],
          },
        ],
      });

      res.json({
        model: 'gemini-3.5-transcribe',
        transcript: response.text || '',
      });
    } catch (err) {
      res.status(502).json({ error: safeUpstreamError('Audio transcription', err) });
    }
  });

  app.post('/api/gemini/tts', async (req, res) => {
    const clients = requireAiClients(res);
    if (!clients) return;

    try {
      const { text, mode = 'single', voiceName = 'Kore' } = req.body || {};
      if (!text || typeof text !== 'string' || text.trim().length > 2500) {
        res.status(400).json({ error: 'text string (max 2500 chars) is required.' });
        return;
      }

      const isDialogue = mode === 'dialogue';
      const model = isDialogue ? 'gemini-3.8-flash-tts' : 'gemini-3.8-flash-lite-tts';
      const safeVoice = ALLOWED_VOICES.has(String(voiceName)) ? String(voiceName) : 'Kore';

      const speechConfig = isDialogue
        ? {
            multiSpeakerVoiceConfig: {
              speakerVoiceConfigs: [
                { speaker: 'ANUBIS', voiceConfig: { prebuiltVoiceConfig: { voiceName: 'Charon' } } },
                { speaker: 'MAAT', voiceConfig: { prebuiltVoiceConfig: { voiceName: 'Kore' } } },
              ],
            },
          }
        : {
            voiceConfig: {
              prebuiltVoiceConfig: { voiceName: safeVoice },
            },
          };

      const response = await clients.ttsAi.models.generateContent({
        model,
        contents: text.trim(),
        config: {
          responseModalities: [Modality.AUDIO],
          speechConfig,
        },
      });

      const part = response.candidates?.[0]?.content?.parts?.find((p) => p.inlineData?.data);
      if (!part?.inlineData?.data) {
        res.status(502).json({ error: 'No audio returned by TTS model.' });
        return;
      }

      const mime = part.inlineData.mimeType || 'audio/wav';
      res.json({
        model,
        audioDataUrl: `data:${mime};base64,${part.inlineData.data}`,
      });
    } catch (err) {
      res.status(502).json({ error: safeUpstreamError('TTS synthesis', err) });
    }
  });

  app.post('/api/gemini/generate-image', async (req, res) => {
    const clients = requireAiClients(res);
    if (!clients) return;

    try {
      const { prompt, aspectRatio = '16:9', imageSize = '1K' } = req.body || {};
      if (!prompt || typeof prompt !== 'string' || prompt.trim().length > 2000) {
        res.status(400).json({ error: 'prompt string (max 2000 chars) is required.' });
        return;
      }

      const safeRatio = ALLOWED_ASPECT_RATIOS.has(String(aspectRatio)) ? String(aspectRatio) : '16:9';
      const safeSize = ALLOWED_IMAGE_SIZES.has(String(imageSize)) ? String(imageSize) : '1K';

      const response = await clients.ai.models.generateContent({
        model: 'gemini-nano-banana-3',
        contents: prompt.trim(),
        config: {
          responseModalities: ['TEXT', 'IMAGE'],
          imageConfig: {
            aspectRatio: safeRatio,
            imageSize: safeSize,
          },
        },
      });

      const parts = response.candidates?.[0]?.content?.parts || [];
      let imageDataUrl = '';
      let caption = '';
      for (const part of parts) {
        if ((part as { thought?: boolean }).thought) continue;
        if (part.inlineData?.data && !imageDataUrl) {
          const mime = part.inlineData.mimeType || 'image/png';
          imageDataUrl = `data:${mime};base64,${part.inlineData.data}`;
        } else if (part.text) {
          caption += part.text;
        }
      }

      if (!imageDataUrl) {
        res.status(502).json({ error: 'No image generated.' });
        return;
      }

      res.json({
        model: 'gemini-nano-banana-3',
        imageDataUrl,
        caption: caption.trim(),
      });
    } catch (err) {
      res.status(502).json({ error: safeUpstreamError('Image generation', err) });
    }
  });

  app.post('/api/gemini/animate-video', async (req, res) => {
    const clients = requireAiClients(res);
    if (!clients) return;

    try {
      const { base64Image, mimeType = 'image/png', prompt, aspectRatio = '16:9' } = req.body || {};
      const safeMime = String(mimeType || 'image/png').trim().toLowerCase();
      if (!base64Image || typeof base64Image !== 'string' || !safeMime.startsWith('image/')) {
        res.status(400).json({ error: 'base64Image and image/* mimeType are required.' });
        return;
      }

      const interaction = await (clients.ai as unknown as {
        interactions: {
          create: (args: Record<string, unknown>) => Promise<{
            outputs?: Array<{ type?: string; data?: string; mime_type?: string }>;
          }>;
        };
      }).interactions.create({
        model: 'gemini-omni-1.2-flash',
        input: [
          {
            type: 'image',
            data: base64Image,
            mime_type: safeMime,
          },
          {
            type: 'text',
            text:
              String(prompt || '').trim().slice(0, 1000) ||
              'Slow cinematic orbital camera pan across the luminous sovereign security constellation with subtle golden light particles.',
          },
        ],
        response_modalities: ['video'],
        response_format: {
          type: 'video',
          aspect_ratio: aspectRatio === '9:16' ? '9:16' : '16:9',
        },
      });

      const videoOut = interaction.outputs?.find((o) => o.type === 'video' && o.data);
      if (!videoOut?.data) {
        res.status(502).json({ error: 'No video output returned by gemini-omni-1.2-flash.' });
        return;
      }

      const mime = videoOut.mime_type || 'video/mp4';
      res.json({
        model: 'gemini-omni-1.2-flash',
        videoDataUrl: `data:${mime};base64,${videoOut.data}`,
      });
    } catch (err) {
      res.status(502).json({ error: safeUpstreamError('Video animation', err) });
    }
  });

  app.post('/api/gemini/generate-music', async (req, res) => {
    const clients = requireAiClients(res);
    if (!clients) return;

    try {
      const { prompt, model = 'lyria-3-clip-preview' } = req.body || {};
      if (!prompt || typeof prompt !== 'string' || prompt.trim().length > 1500) {
        res.status(400).json({ error: 'prompt string (max 1500 chars) is required.' });
        return;
      }

      const chosenModel = model === 'lyria-3-pro-preview' ? 'lyria-3-pro-preview' : 'lyria-3-clip-preview';
      const stream = await clients.ai.models.generateContentStream({
        model: chosenModel,
        contents: prompt.trim(),
        config: {
          responseModalities: ['AUDIO', 'TEXT'],
        },
      });

      const audioBuffers: Buffer[] = [];
      let lyrics = '';
      let mimeType = 'audio/mpeg';

      for await (const chunk of stream) {
        const parts = chunk.candidates?.[0]?.content?.parts || [];
        for (const part of parts) {
          if (part.inlineData?.data) {
            audioBuffers.push(Buffer.from(part.inlineData.data, 'base64'));
            if (part.inlineData.mimeType) mimeType = part.inlineData.mimeType;
          } else if (part.text) {
            lyrics += part.text;
          }
        }
      }

      if (audioBuffers.length === 0) {
        res.status(502).json({ error: 'No audio chunks returned by Lyria.' });
        return;
      }

      const combined = Buffer.concat(audioBuffers).toString('base64');
      res.json({
        model: chosenModel,
        audioDataUrl: `data:${mimeType};base64,${combined}`,
        lyrics: lyrics.trim(),
      });
    } catch (err) {
      res.status(502).json({ error: safeUpstreamError('Music generation', err) });
    }
  });

  app.post('/api/gemini/deep-research', async (req, res) => {
    const clients = requireAiClients(res);
    if (!clients) return;

    try {
      const { prompt } = req.body || {};
      if (!prompt || typeof prompt !== 'string' || prompt.trim().length > 2000) {
        res.status(400).json({ error: 'prompt string (max 2000 chars) is required.' });
        return;
      }

      const interaction = await (clients.ai as unknown as {
        interactions: {
          create: (args: Record<string, unknown>) => Promise<{ id: string; status?: string }>;
        };
      }).interactions.create({
        input: `${prompt.trim()}\n\nNote: This is an Australian sovereign cybersecurity research briefing for OMNI-333. Never declare legal compliance or production approval.`,
        agent: 'deep-research-preview-04-2026',
        background: true,
        agent_config: {
          type: 'deep-research',
          thinking_summaries: 'auto',
        },
      });

      res.json({
        id: interaction.id,
        status: interaction.status || 'in_progress',
      });
    } catch (err) {
      res.status(502).json({ error: safeUpstreamError('Deep Research launch', err) });
    }
  });

  app.get('/api/gemini/deep-research/:id', async (req, res) => {
    const clients = requireAiClients(res);
    if (!clients) return;

    if (!RESEARCH_ID_RE.test(req.params.id)) {
      res.status(400).json({ error: 'Invalid research interaction ID format.' });
      return;
    }

    try {
      const interaction = await (clients.ai as unknown as {
        interactions: {
          get: (id: string) => Promise<{
            id: string;
            status: string;
            outputs?: Array<{ type?: string; text?: string }>;
            error?: { message?: string };
          }>;
        };
      }).interactions.get(req.params.id);

      const outputs = interaction.outputs || [];
      const thoughts = outputs
        .filter((o) => o.type === 'thought' && o.text)
        .map((o) => o.text as string);
      const reportText = outputs
        .filter((o) => o.type !== 'thought' && o.text)
        .map((o) => o.text as string)
        .join('\n\n');

      res.json({
        id: interaction.id,
        status: interaction.status,
        thoughts,
        reportText,
        error: interaction.error?.message,
      });
    } catch (err) {
      res.status(502).json({ error: safeUpstreamError('Deep Research poll', err) });
    }
  });

  // -------------------------------------------------------------------------
  // 4. SAFE JSON ERROR HANDLER FOR MALFORMED / OVERSIZED API REQUESTS
  // -------------------------------------------------------------------------
  app.use((err: { status?: number; type?: string }, req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (!err) {
      next();
      return;
    }
    if (err.type === 'entity.too.large') {
      res.status(413).json({ error: 'PAYLOAD_TOO_LARGE: Request body exceeds route limit.' });
      return;
    }
    if (err.status === 400 || err.type === 'entity.parse.failed') {
      res.status(400).json({ error: 'INVALID_JSON: Malformed JSON request payload.' });
      return;
    }
    if (req.path.startsWith('/api/')) {
      res.status(500).json({ error: 'INTERNAL_SERVER_ERROR: Request failed safely.' });
      return;
    }
    next(err);
  });

  // -------------------------------------------------------------------------
  // 5. VITE DEV MIDDLEWARE OR PRODUCTION STATIC ASSETS
  // -------------------------------------------------------------------------
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.use((_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  // -------------------------------------------------------------------------
  // 6. HTTP SERVER + WEBSOCKET PROXY FOR GEMINI LIVE VOICE & LIVE TRANSCRIBE
  // -------------------------------------------------------------------------
  const server = http.createServer(app);
  const wss = new WebSocketServer({ noServer: true, maxPayload: 512 * 1024 });
  const MAX_LIVE_CONNECTIONS = 16;

  server.on('upgrade', (request, socket, head) => {
    const urlPath = (request.url || '').split('?')[0];
    if (
      (urlPath === '/ws/live' || urlPath === '/ws/transcribe') &&
      isSameHostOrigin(request.headers) &&
      wss.clients.size < MAX_LIVE_CONNECTIONS
    ) {
      wss.handleUpgrade(request, socket, head, (ws) => {
        wss.emit('connection', ws, request);
      });
    } else {
      socket.destroy();
    }
  });

  wss.on('connection', async (ws: WebSocket, request: http.IncomingMessage) => {
    const urlPath = (request.url || '').split('?')[0];
    const isTranscribe = urlPath === '/ws/transcribe';

    ws.on('error', () => {
      try {
        ws.close();
      } catch {
        // ignore close error
      }
    });

    const idleTimer = setTimeout(() => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ type: 'error', message: 'Live session idle timeout reached.' }));
        ws.close();
      }
    }, 10 * 60 * 1000);

    if (!getApiKey()) {
      clearTimeout(idleTimer);
      ws.send(JSON.stringify({ type: 'error', message: 'GEMINI_API_KEY is not configured on the server.' }));
      ws.close();
      return;
    }

    if (!cachedClients) {
      cachedClients = createClients();
    }
    const { liveAi } = cachedClients;

    try {
      const session = await liveAi.live.connect({
        model: isTranscribe ? 'gemini-3.5-transcribe-live' : 'gemini-4-live',
        config: isTranscribe
          ? {
              responseModalities: [Modality.TEXT],
              inputAudioTranscription: {},
            }
          : {
              responseModalities: [Modality.AUDIO],
              systemInstruction: `${GUARDIAN_SYSTEM_PREFIX}\nYou are speaking live with Crystal Alchemist as the OMNI-333 Constellation Guardian briefing assistant.`,
              speechConfig: {
                voiceConfig: { prebuiltVoiceConfig: { voiceName: 'Kore' } },
              },
              inputAudioTranscription: {},
              outputAudioTranscription: {},
            },
        callbacks: {
          onopen: () => {
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({ type: 'ready', mode: isTranscribe ? 'transcribe' : 'live' }));
            }
          },
          onmessage: (msg: {
            serverContent?: {
              modelTurn?: { parts?: Array<{ inlineData?: { data?: string; mimeType?: string }; text?: string }> };
              inputTranscription?: { text?: string };
              outputTranscription?: { text?: string };
              interrupted?: boolean;
              turnComplete?: boolean;
            };
          }) => {
            if (ws.readyState !== WebSocket.OPEN) return;
            const sc = msg.serverContent;
            if (!sc) return;
            if (sc.inputTranscription?.text) {
              ws.send(JSON.stringify({ type: 'input_transcript', text: sc.inputTranscription.text }));
            }
            if (sc.outputTranscription?.text) {
              ws.send(JSON.stringify({ type: 'output_transcript', text: sc.outputTranscription.text }));
            }
            if (sc.modelTurn?.parts) {
              for (const part of sc.modelTurn.parts) {
                if (part.inlineData?.data) {
                  ws.send(
                    JSON.stringify({
                      type: 'audio',
                      data: part.inlineData.data,
                      mimeType: part.inlineData.mimeType || 'audio/pcm;rate=24000',
                    }),
                  );
                } else if (part.text) {
                  ws.send(JSON.stringify({ type: 'text', text: part.text }));
                }
              }
            }
            if (sc.interrupted) {
              ws.send(JSON.stringify({ type: 'interrupted' }));
            }
            if (sc.turnComplete) {
              ws.send(JSON.stringify({ type: 'turn_complete' }));
            }
          },
          onerror: (err: { message?: string }) => {
            safeUpstreamError('Gemini Live session', err);
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({ type: 'error', message: 'Live session encountered an upstream error.' }));
            }
          },
          onclose: () => {
            clearTimeout(idleTimer);
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(JSON.stringify({ type: 'closed' }));
              ws.close();
            }
          },
        },
      });

      ws.on('message', (raw) => {
        try {
          const msg = JSON.parse(raw.toString());
          if (msg.type === 'audio' && typeof msg.data === 'string' && msg.data.length <= 131072) {
            session.sendRealtimeInput({
              media: {
                data: msg.data,
                mimeType: 'audio/pcm;rate=16000',
              },
            });
          } else if (msg.type === 'text' && typeof msg.text === 'string' && msg.text.length <= 4000) {
            session.sendClientContent({
              turns: [{ role: 'user', parts: [{ text: msg.text }] }],
              turnComplete: true,
            });
          }
        } catch {
          // ignore malformed client frame
        }
      });

      ws.on('close', () => {
        clearTimeout(idleTimer);
        try {
          session.close();
        } catch {
          // ignore close error
        }
      });
    } catch (err) {
      clearTimeout(idleTimer);
      safeUpstreamError('Gemini Live connect', err);
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(
          JSON.stringify({
            type: 'error',
            message: 'Failed to connect to Gemini Live session. Verify server API key configuration.',
          }),
        );
        ws.close();
      }
    }
  });

  server.listen(PORT, HOST, () => {
    console.log(`[OMNI-333] Sovereign Governance & Sentry Zero-Trust XR listening on http://${HOST}:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('[OMNI-333] Server startup failed:', err);
  process.exit(1);
});
