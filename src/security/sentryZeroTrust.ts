import type {
  RedactionMatch,
  SentryEndpointDomain,
  SentryRedactionResult,
  SentryZeroTrustConfig,
} from '../types.ts';

export const SENTRY_ENDPOINT_DOMAINS: SentryEndpointDomain[] = [
  {
    id: 'issues-events',
    name: 'Issues & Events',
    endpointCount: 34,
    omni333Mapping: 'ANUBIS Incident Triage & SEC-042/045 Error Verification',
    guardianOwner: 'ANUBIS',
    allowedMethods: ['GET', 'POST'],
    zeroTrustPolicy: 'Scrub stack locals, SQL error bindings, SHA-256 evidence digests, and private table names before ingest.',
    redactionLevel: 'STRICT_MAXIMUM',
    tlsRequirement: 'HTTPS_TLS_1_3_ONLY',
  },
  {
    id: 'explore-traces-dashboards',
    name: 'Explore, Traces & Dashboards',
    endpointCount: 29,
    omni333Mapping: 'SCC Harmonic Balancing Latency Telemetry & SEC-056 Monitoring',
    guardianOwner: 'THEOA',
    allowedMethods: ['GET', 'POST'],
    zeroTrustPolicy: 'Strip db.statement spans, RPC parameters, and Authorization headers; retain latency histograms only.',
    redactionLevel: 'METADATA_ONLY',
    tlsRequirement: 'HTTPS_TLS_1_3_ONLY',
  },
  {
    id: 'session-replays',
    name: 'Session Replays',
    endpointCount: 8,
    omni333Mapping: 'HFITL Operator Audit Guardrail (Disabled by Default in Mode A)',
    guardianOwner: 'MAAT',
    allowedMethods: ['GET'],
    zeroTrustPolicy: 'Sample rate locked to 0.0 under ENFORCEMENT_MODE_A; if explicitly authorised in isolated staging, enforce maskAllText and blockAllMedia.',
    redactionLevel: 'STRICT_MASKED',
    tlsRequirement: 'HTTPS_TLS_1_3_ONLY',
  },
  {
    id: 'releases-builds-debug',
    name: 'Releases, Builds & Debug Files',
    endpointCount: 41,
    omni333Mapping: 'THOTH Provenance Release Tagging (NO_GO_FOR_PRODUCTION Gate)',
    guardianOwner: 'THOTH',
    allowedMethods: ['GET', 'POST'],
    zeroTrustPolicy: 'Associate release tags with non-secret build metadata only; forbid uploading private CAB evidence bundles or unredacted sourcemaps.',
    redactionLevel: 'METADATA_ONLY',
    tlsRequirement: 'HTTPS_TLS_1_3_ONLY',
  },
  {
    id: 'monitors-alerts-crons',
    name: 'Monitors, Alerts & Crons',
    endpointCount: 32,
    omni333Mapping: 'ANUBIS SEC-057/058 Alert Routing & OGP Circuit Breakers',
    guardianOwner: 'ANUBIS',
    allowedMethods: ['GET', 'POST', 'PUT'],
    zeroTrustPolicy: 'Route alerts strictly over TLS 1.3; zero payload leakage of CAB case IDs, reviewer identities, or DB ACL definitions.',
    redactionLevel: 'STRICT_MAXIMUM',
    tlsRequirement: 'HTTPS_TLS_1_3_ONLY',
  },
  {
    id: 'projects-environments',
    name: 'Projects & Environments',
    endpointCount: 22,
    omni333Mapping: 'THEOA Environment Separation (Isolated Staging vs Production)',
    guardianOwner: 'THEOA',
    allowedMethods: ['GET'],
    zeroTrustPolicy: 'Enforce strict project isolation; never cross-stream isolated negative-test traces into production Sentry projects.',
    redactionLevel: 'METADATA_ONLY',
    tlsRequirement: 'HTTPS_TLS_1_3_ONLY',
  },
  {
    id: 'source-code-ownership',
    name: 'Source Code & Ownership',
    endpointCount: 23,
    omni333Mapping: 'THEOA Code Ownership & Guardian Accountability Mapping',
    guardianOwner: 'THEOA',
    allowedMethods: ['GET'],
    zeroTrustPolicy: 'Map stack frames to Guardian ownership tags without exposing repository credentials or private infrastructure manifests.',
    redactionLevel: 'METADATA_ONLY',
    tlsRequirement: 'HTTPS_TLS_1_3_ONLY',
  },
  {
    id: 'org-teams-usage',
    name: 'Organization, Teams & Usage',
    endpointCount: 14,
    omni333Mapping: 'MAAT Sovereign Tenancy & AU Data Residency Verification',
    guardianOwner: 'MAAT',
    allowedMethods: ['GET'],
    zeroTrustPolicy: 'Verify regional data residency and quota boundaries; mask operator PII in usage reports.',
    redactionLevel: 'STRICT_MASKED',
    tlsRequirement: 'HTTPS_TLS_1_3_ONLY',
  },
  {
    id: 'members-settings',
    name: 'Members, Teams & Organization Settings',
    endpointCount: 12,
    omni333Mapping: 'MAAT Separation of Duties & Least-Privilege Access Audit',
    guardianOwner: 'MAAT',
    allowedMethods: ['GET'],
    zeroTrustPolicy: 'Read-only verification of RBAC boundaries; never auto-mutate org roles or invite principals via API automation.',
    redactionLevel: 'STRICT_MASKED',
    tlsRequirement: 'HTTPS_TLS_1_3_ONLY',
  },
  {
    id: 'integrations-webhooks',
    name: 'Integrations, Data Forwarding & Webhooks',
    endpointCount: 28,
    omni333Mapping: 'ANUBIS + THEOA Zero-Trust Outbound Forwarding & HMAC Verification',
    guardianOwner: 'ANUBIS',
    allowedMethods: ['GET', 'POST'],
    zeroTrustPolicy: 'Verify HMAC-SHA256 webhook signatures, enforce HTTPS TLS 1.3 allowlisted origins, and block forwarding of raw evidence payloads.',
    redactionLevel: 'STRICT_MAXIMUM',
    tlsRequirement: 'HTTPS_TLS_1_3_ONLY',
  },
  {
    id: 'omni333-sovereign-guardrails',
    name: 'OMNI-333 Sovereign Envelope Guardrails',
    endpointCount: 13,
    omni333Mapping: 'THOTH + ANUBIS Zero-Trust Ingest Scrubbing & TLS 1.3 Enforcement',
    guardianOwner: 'THOTH',
    allowedMethods: ['POST'],
    zeroTrustPolicy: 'Final cryptographic digest filter, private schema strip, and TLS 1.3 cipher verification across all 256 Sentry endpoints.',
    redactionLevel: 'STRICT_MAXIMUM',
    tlsRequirement: 'HTTPS_TLS_1_3_ONLY',
  },
];

export const DEFAULT_SENTRY_ZERO_TRUST_CONFIG: SentryZeroTrustConfig = {
  environment: 'staging-isolated',
  release: 'omni333-step12-v1.0',
  enforceHttps: true,
  minTlsVersion: 'TLSv1.3',
  sendDefaultPii: false,
  attachStacktrace: true,
  maxBreadcrumbs: 25,
  tracesSampleRate: 0.1,
  replaysSessionSampleRate: 0,
  replaysOnErrorSampleRate: 0,
  allowUrls: [
    'https://*.ingest.sentry.io',
    'https://*.ingest.us.sentry.io',
    'https://*.ingest.de.sentry.io',
    'https://sentry.io/api/0/',
  ],
  denyPatterns: [
    'private.omni333_cab_cases',
    'private.omni333_cab_reviewers',
    'private.omni333_cab_votes',
    'evidence.rpc_record_human_approval',
    'evidence.is_human_authority',
    'public.omni333_submit_cab_vote',
    'pg_catalog',
    'SECURITY DEFINER',
    'Evidence_Bundle_SHA256',
    'Artifact_SHA256',
  ],
  scrubbedHeaders: [
    'authorization',
    'cookie',
    'set-cookie',
    'x-api-key',
    'apikey',
    'x-supabase-auth',
    'x-forwarded-for',
    'x-real-ip',
  ],
  protectedSchemas: [
    'private.omni333_cab_cases',
    'private.omni333_cab_reviewers',
    'private.omni333_cab_votes',
    'private.*',
    'evidence.*',
    'pg_catalog.*',
  ],
  protectedRpcs: [
    'public.omni333_submit_cab_vote',
    'evidence.rpc_record_human_approval',
    'evidence.is_human_authority',
  ],
  governanceTag: 'AU_FED_SOVEREIGN',
  enforcementMode: 'ENFORCEMENT_MODE_A',
  approvalAuthority: 'HUMAN_CAB_ONLY',
};

const SENSITIVE_KEY_PATTERNS: Array<{
  regex: RegExp;
  category: RedactionMatch['category'];
  rule: string;
  replacement: string;
}> = [
  {
    regex: /sha256|sha512|digest|bundle_hash|artifact_hash|evidence_hash|merkle|signature_ref|approval_signature/i,
    category: 'EVIDENCE_DIGEST',
    rule: 'THOTH_EVIDENCE_DIGEST_KEY',
    replacement: '[REDACTED_EVIDENCE_DIGEST]',
  },
  {
    regex: /authorization|cookie|token|secret|password|apikey|api_key|service_role|jwt|bearer|credential|dsn/i,
    category: 'CREDENTIAL_TOKEN',
    rule: 'ANUBIS_CREDENTIAL_KEY',
    replacement: '[REDACTED_CREDENTIAL]',
  },
  {
    regex: /email|ip_address|phone|tfn|medicare|reviewer_identity|reviewer_auth|address|user_id/i,
    category: 'PII_IDENTIFIER',
    rule: 'MAAT_APP_PII_KEY',
    replacement: '[REDACTED_PII]',
  },
  {
    regex: /function_definition|function_acl|proacl|proconfig|prosecdef|db\.statement|sql_query|raw_sql/i,
    category: 'PRIVATE_SCHEMA',
    rule: 'ANUBIS_PG_CATALOG_KEY',
    replacement: '[REDACTED_PRIVATE_SCHEMA]',
  },
];

const SENSITIVE_VALUE_PATTERNS: Array<{
  regex: RegExp;
  category: RedactionMatch['category'];
  rule: string;
  replacement: string;
}> = [
  {
    regex: /\b(?:sha256:|sha-256:)?[a-fA-F0-9]{64,128}\b/g,
    category: 'EVIDENCE_DIGEST',
    rule: 'THOTH_SHA256_HEX_PATTERN',
    replacement: '[REDACTED_EVIDENCE_DIGEST]',
  },
  {
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    category: 'CREDENTIAL_TOKEN',
    rule: 'ANUBIS_PEM_PRIVATE_KEY',
    replacement: '[REDACTED_PRIVATE_KEY]',
  },
  {
    regex: /\bpostgres(?:ql)?:\/\/[^\s"'<>]+/gi,
    category: 'CREDENTIAL_TOKEN',
    rule: 'ANUBIS_POSTGRES_URI',
    replacement: '[REDACTED_DB_URI]',
  },
  {
    regex: /\b(?:AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}|secret_[A-Za-z0-9]{20,}|ntn_[A-Za-z0-9]{20,})\b/g,
    category: 'CREDENTIAL_TOKEN',
    rule: 'ANUBIS_SECRET_TOKEN_PATTERN',
    replacement: '[REDACTED_API_KEY]',
  },
  {
    regex: /\b(?:evidence\.(?:rpc_record_human_approval|is_human_authority)|public\.omni333_submit_cab_vote)(?:\([^)]*\))?/gi,
    category: 'PRIVILEGED_RPC',
    rule: 'ANUBIS_CAB_RPC_SIGNATURE',
    replacement: '[REDACTED_PRIVILEGED_RPC]',
  },
  {
    regex: /\b(?:private|evidence)\.[a-zA-Z0-9_]+\b/gi,
    category: 'PRIVATE_SCHEMA',
    rule: 'ANUBIS_PRIVATE_SCHEMA_REF',
    replacement: '[REDACTED_PRIVATE_SCHEMA]',
  },
  {
    regex: /\b(?:pg_catalog\.[a-zA-Z0-9_]+|pg_proc|pg_roles|pg_namespace|prosecdef|proacl|proconfig|SECURITY\s+DEFINER|FORCE\s+ROW\s+LEVEL\s+SECURITY)\b/gi,
    category: 'PRIVATE_SCHEMA',
    rule: 'ANUBIS_PG_INTERNALS',
    replacement: '[REDACTED_DB_INTERNAL]',
  },
  {
    regex: /\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|TRUNCATE\s+TABLE|ALTER\s+TABLE|DROP\s+TABLE)\b[^;\n]*/gi,
    category: 'SQL_FRAGMENT',
    rule: 'ANUBIS_SQL_STATEMENT_STRIP',
    replacement: '[REDACTED_SQL_FRAGMENT]',
  },
  {
    regex: /\beyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b/g,
    category: 'CREDENTIAL_TOKEN',
    rule: 'ANUBIS_JWT_TOKEN',
    replacement: '[REDACTED_JWT]',
  },
  {
    regex: /\b(?:Bearer\s+[A-Za-z0-9\-._~+/]+=*|service_role|bjtppqdhxqetzwyyxjaz)\b/gi,
    category: 'CREDENTIAL_TOKEN',
    rule: 'ANUBIS_PRIVILEGED_TOKEN_OR_REF',
    replacement: '[REDACTED_CREDENTIAL]',
  },
  {
    regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
    category: 'PII_IDENTIFIER',
    rule: 'MAAT_EMAIL_PII',
    replacement: '[REDACTED_EMAIL]',
  },
];

const PRIVATE_OR_LOOPBACK_HOSTS = [
  /^localhost$/i,
  /\.localhost$/i,
  /^127\./,
  /^0\.0\.0\.0$/,
  /^0\./,
  /^::1$/,
  /^::$/,
  /^::ffff:/i,
  /^fc[0-9a-f]{2}:/i,
  /^fd[0-9a-f]{2}:/i,
  /^fe[89ab][0-9a-f]:/i,
  /^10\./,
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
  /^192\.168\./,
  /^169\.254\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
];

const UNSAFE_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function validateSentryDsn(dsn: string): SentryRedactionResult['dsnValidation'] {
  const trimmed = (dsn || '').trim();
  if (!trimmed) {
    return {
      valid: false,
      protocol: 'NONE',
      host: 'UNCONFIGURED',
      reason: 'SENTRY_DSN not supplied; telemetry remains locally buffered in zero-trust dry-run mode.',
    };
  }
  try {
    const parsed = new URL(trimmed);
    const normalizedHost = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();

    if (parsed.protocol !== 'https:') {
      return {
        valid: false,
        protocol: parsed.protocol,
        host: normalizedHost,
        reason: 'BLOCKED: Operational HTTP is prohibited by SEC-001/SEC-002. Strict HTTPS with TLS 1.3 is mandatory.',
      };
    }
    if (parsed.port && parsed.port !== '443') {
      return {
        valid: false,
        protocol: parsed.protocol,
        host: normalizedHost,
        reason: `BLOCKED: Non-standard port "${parsed.port}" is rejected; only standard HTTPS port 443 is permitted.`,
      };
    }
    if (parsed.password) {
      return {
        valid: false,
        protocol: parsed.protocol,
        host: normalizedHost,
        reason: 'BLOCKED: Embedded password credentials in DSN URIs are prohibited.',
      };
    }
    if (normalizedHost.endsWith('.')) {
      return {
        valid: false,
        protocol: parsed.protocol,
        host: normalizedHost,
        reason: 'BLOCKED: Trailing-dot hostnames are rejected by strict allowlist normalization.',
      };
    }
    if (PRIVATE_OR_LOOPBACK_HOSTS.some((pattern) => pattern.test(normalizedHost))) {
      return {
        valid: false,
        protocol: parsed.protocol,
        host: normalizedHost,
        reason: 'BLOCKED: Loopback, link-local, IPv6 private, or RFC1918 targets are rejected by zero-trust egress guard.',
      };
    }
    const isAllowedSentryHost =
      /(?:^|\.)sentry\.io$/i.test(normalizedHost) ||
      /(?:^|\.)ingest\.[a-z0-9-]+\.sentry\.io$/i.test(normalizedHost) ||
      /(?:^|\.)au\.sentry\.sovereign\.gov\.au$/i.test(normalizedHost);

    if (!isAllowedSentryHost) {
      return {
        valid: false,
        protocol: parsed.protocol,
        host: normalizedHost,
        reason: `BLOCKED: Host "${normalizedHost}" is not on the approved HTTPS Sentry ingest allowlist.`,
      };
    }
    if (!parsed.username || !/^\/\d+$/.test(parsed.pathname)) {
      return {
        valid: false,
        protocol: parsed.protocol,
        host: normalizedHost,
        reason: 'INVALID_DSN_FORMAT: Missing public key or numeric Sentry project ID path.',
      };
    }
    return {
      valid: true,
      protocol: 'https:',
      host: normalizedHost,
      reason: 'VERIFIED_FORMAT: Approved HTTPS origin eligible for TLS 1.3 transport (runtime handshake still requires live verification).',
    };
  } catch {
    return {
      valid: false,
      protocol: 'INVALID',
      host: 'INVALID',
      reason: 'MALFORMED_URL: DSN could not be parsed as a valid HTTPS URI.',
    };
  }
}

function scrubString(value: string, path: string, matches: RedactionMatch[]): string {
  let result = value;
  for (const rule of SENSITIVE_VALUE_PATTERNS) {
    rule.regex.lastIndex = 0;
    if (rule.regex.test(result)) {
      rule.regex.lastIndex = 0;
      matches.push({
        category: rule.category,
        path,
        rule: rule.rule,
        replacement: rule.replacement,
      });
      result = result.replace(rule.regex, rule.replacement);
    }
  }
  return result;
}

const MAX_SCRUB_NODES = 2500;
const MAX_OBJECT_KEYS = 150;

function scrubRecursive(
  node: unknown,
  path: string,
  matches: RedactionMatch[],
  depth = 0,
  budget = { remaining: MAX_SCRUB_NODES },
): unknown {
  if (budget.remaining <= 0) return '[TRUNCATED_NODE_BUDGET]';
  budget.remaining -= 1;
  if (depth > 12) return '[TRUNCATED_DEPTH_LIMIT]';
  if (node === null || node === undefined) return node;
  if (typeof node === 'string') {
    return scrubString(node, path, matches);
  }
  if (typeof node === 'number' || typeof node === 'boolean') {
    return node;
  }
  if (Array.isArray(node)) {
    return node.slice(0, 200).map((item, idx) => scrubRecursive(item, `${path}[${idx}]`, matches, depth + 1, budget));
  }
  if (typeof node === 'object') {
    const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    const entries = Object.entries(node as Record<string, unknown>);
    let keyCount = 0;
    for (const [rawKey, val] of entries) {
      if (UNSAFE_OBJECT_KEYS.has(rawKey)) {
        continue;
      }
      if (keyCount >= MAX_OBJECT_KEYS) {
        out.__truncated_keys__ = `${entries.length - keyCount} additional keys omitted`;
        break;
      }
      keyCount += 1;
      const nextPath = path ? `${path}.${rawKey}` : rawKey;
      const safeKey = scrubString(rawKey, `${nextPath}#key`, matches);
      const keyMatch = SENSITIVE_KEY_PATTERNS.find((rule) => rule.regex.test(rawKey));
      if (keyMatch) {
        matches.push({
          category: keyMatch.category,
          path: nextPath,
          rule: keyMatch.rule,
          replacement: keyMatch.replacement,
        });
        out[safeKey] = keyMatch.replacement;
      } else {
        out[safeKey] = scrubRecursive(val, nextPath, matches, depth + 1, budget);
      }
    }
    return { ...out };
  }
  return '[UNSUPPORTED_TYPE]';
}

export function scrubSentryPayload(
  rawPayload: Record<string, unknown>,
  dsn = 'https://examplePublicKey@o0.ingest.sentry.io/0',
): SentryRedactionResult {
  const matches: RedactionMatch[] = [];
  const sanitized = scrubRecursive(rawPayload, '', matches, 0, { remaining: MAX_SCRUB_NODES }) as Record<string, unknown>;

  // Inject immutable OMNI-333 governance context without leaking private metadata
  const existingTags =
    sanitized.tags && typeof sanitized.tags === 'object' && !Array.isArray(sanitized.tags)
      ? (sanitized.tags as Record<string, unknown>)
      : {};

  sanitized.tags = {
    ...existingTags,
    governance: 'AU_FED_SOVEREIGN',
    enforcement: 'ENFORCEMENT_MODE_A',
    approval_authority: 'HUMAN_CAB_ONLY',
    release_state: 'NO_GO_FOR_PRODUCTION',
    transport_policy: 'HTTPS_TLS_1_3',
    zero_trust_scrubbed: true,
  };

  if (sanitized.user && typeof sanitized.user === 'object' && !Array.isArray(sanitized.user)) {
    delete (sanitized.user as Record<string, unknown>).email;
    delete (sanitized.user as Record<string, unknown>).ip_address;
  }

  const dsnValidation = validateSentryDsn(dsn);
  return {
    safeToTransmit: dsnValidation.valid,
    transportValid: dsnValidation.valid,
    tlsPolicy: 'TLS_1_3_ENFORCED',
    redactionCount: matches.length,
    matches,
    sanitizedPayload: sanitized,
    dsnValidation,
  };
}

export const SAMPLE_RAW_TELEMETRY_EVENT: Record<string, unknown> = {
  event_id: 'omni333-telemetry-probe-001',
  level: 'error',
  environment: 'staging-isolated',
  endpoint: '/api/governance/reconcile-rpc',
  message:
    'Read-only inspection warning on evidence.rpc_record_human_approval(uuid, text) referencing private.omni333_cab_votes via service_role',
  request: {
    url: 'https://bjtppqdhxqetzwyyxjaz.supabase.co/rest/v1/rpc/omni333_submit_cab_vote',
    headers: {
      Authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.syntheticProbeSignature000',
      'x-api-key': 'synthetic-redaction-probe-header-value',
    },
  },
  extra: {
    Evidence_Bundle_SHA256:
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    sql_query:
      'SELECT prosecdef, proconfig FROM pg_catalog.pg_proc WHERE proname = omni333_submit_cab_vote;',
    reviewer_email: 'reviewer@sovereign.gov.au',
    schema_ref: 'private.omni333_cab_cases',
    security_mode: 'SECURITY DEFINER',
    safe_metric_latency_ms: 42.7,
    control_id: 'SEC-037',
  },
};

export function generateSentryServerConfigSnippet(config: SentryZeroTrustConfig): string {
  return `// OMNI-333 Zero-Trust Sentry Server Configuration (TypeScript Only · No JS)
// Governance: ${config.governanceTag} | Enforcement: ${config.enforcementMode} | Authority: ${config.approvalAuthority}
import https from 'node:https';
import tls from 'node:tls';
import { scrubSentryPayload, validateSentryDsn } from './src/security/sentryZeroTrust.ts';

// 1. Enforce TLS 1.3 minimum across all outbound Sentry telemetry sockets (SEC-001, SEC-002)
tls.DEFAULT_MIN_VERSION = 'TLSv1.3';

export const sentryTls13Agent = new https.Agent({
  minVersion: 'TLSv1.3',
  maxVersion: 'TLSv1.3',
  rejectUnauthorized: true,
  keepAlive: true,
});

export function buildZeroTrustSentryOptions(dsn: string) {
  const check = validateSentryDsn(dsn);
  if (!check.valid) {
    throw new Error(\`[OMNI-333 ZERO-TRUST BLOCK] \${check.reason}\`);
  }

  return {
    dsn,
    environment: '${config.environment}',
    release: '${config.release}',
    sendDefaultPii: false,
    attachStacktrace: ${config.attachStacktrace},
    maxBreadcrumbs: ${config.maxBreadcrumbs},
    tracesSampleRate: ${config.tracesSampleRate},
    transportOptions: {
      httpAgent: sentryTls13Agent,
    },
    beforeSend(event: Record<string, unknown>) {
      return scrubSentryPayload(event, dsn).sanitizedPayload;
    },
    beforeSendTransaction(tx: Record<string, unknown>) {
      return scrubSentryPayload(tx, dsn).sanitizedPayload;
    },
    beforeBreadcrumb(breadcrumb: Record<string, unknown>) {
      if (breadcrumb.category === 'query' || breadcrumb.category === 'sql') {
        return null; // Drop raw SQL breadcrumbs completely
      }
      return scrubSentryPayload(breadcrumb, dsn).sanitizedPayload;
    },
  };
}
`;
}
