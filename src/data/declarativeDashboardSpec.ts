import type { DeclarativeDashboardSpec } from '../types.ts';
import {
  AU_GOVERNANCE_CONTROLS_18,
  GOVERNING_DISPOSITION,
  INDEPENDENT_REVIEW_55,
  NOTION_ENDPOINT_DOMAINS_113,
  POSTMAN_CONTRACTS_48,
  SECURITY_CONTROLS_70,
  SECURITY_CSV_CONTRACT_V1_1_COLUMNS,
} from './omni333Data.ts';
import { SENTRY_ENDPOINT_DOMAINS } from '../security/sentryZeroTrust.ts';

export const DECLARATIVE_DASHBOARD_SPEC: DeclarativeDashboardSpec = {
  schemaVersion: 'OMNI333_DECLARATIVE_DASHBOARD_SPEC_V1.1',
  documentId: 'OMNI333-DASHBOARD-READONLY-V1.1',
  owner: 'Crystal Alchemist',
  jurisdiction: 'AUSTRALIA',
  governance: 'AU_FED_SOVEREIGN',
  enforcement: 'ENFORCEMENT_MODE_A',
  accessPolicy: {
    mode: 'STRICT_READ_ONLY',
    allowedHttpMethods: ['GET'],
    blockedMutationMethods: ['POST', 'PUT', 'PATCH', 'DELETE'],
    databaseWriteAuthority: 0.0,
    modelAuthority: 0.0,
    deploymentAuthority: 0.0,
    approvalAuthority: 'HUMAN_CAB_ONLY',
    preventAutoPromoteUnknownToPass: true,
    preserveAppendOnlyHistory: true,
    prohibitEmbeddedJavaScript: true,
    transportPolicy: 'HTTPS_TLS_1_3_ONLY',
  },
  inventories: {
    strictSeparationRule:
      '70 SEC verification controls, 18 Australian governance controls, 47 missing CAB checklist items, 48 declarative Postman v2.1 contracts, 55 independent review checks, 256 Sentry monitoring endpoints, and 113 Notion workspace endpoints MUST remain structurally distinct inventories and never be merged.',
    securityVerificationControls: { count: 70, range: 'SEC-001..SEC-070', version: 'V1.1' },
    australianGovernanceControls: { count: 18, range: 'AU-001..AU-018', version: 'V1.1' },
    separateCabChecklistItems: {
      count: 47,
      range: 'CAB-CHK-001..CAB-CHK-047',
      mergedWithSecOrAu: false,
    },
    postmanVerificationContracts: {
      count: 48,
      range: 'OMNI333-001..OMNI333-048',
      scriptRuntime: 'NONE_DECLARATIVE_ONLY',
    },
    independentReviewChecklist: {
      count: 55,
      range: 'IR-001..IR-055',
      execution: 'NOT_EXECUTED',
    },
    sentryMonitoringEndpoints: {
      count: 256,
      domains: 11,
      transport: 'HTTPS_TLS_1_3_ONLY',
    },
    notionGovernanceEndpoints: {
      count: 113,
      domains: 10,
      mutationEndpointsBlocked: 13,
      transport: 'HTTPS_TLS_1_3_ONLY',
    },
    registeredWorkspaceCollections: {
      count: 6,
      ue5IsolatedCount: 3,
    },
  },
  provenanceContract: {
    requiredFields: SECURITY_CSV_CONTRACT_V1_1_COLUMNS,
    historicalPreservationRules: [
      'Append-only reassessment history: prior FAIL, UNKNOWN, and BLOCKED outcomes MUST never be overwritten or truncated.',
      'Corrections and re-assessments MUST be linked as new evidence records with authentic UTC capture timestamps and SHA-256 digests computed from actual artifact bytes.',
      'Framework candidate mappings (ISM, E8, PSPF, APP, NDB, SOCI, ARCH, FOI, AU-STATE, AU-GOV) do not establish legal applicability or compliance without qualified human review.',
      'Technical PASS results never grant CAB approval or production release authority.',
      'Named human reviewers remain NOT_ASSIGNED until formally appointed with separation-of-duties evidence.',
      'Unreal Engine 5.9, UE6, and MetaHuman simulation collections remain strictly isolated with zero production security authority.',
    ],
    telemetryScrubbingInvariants: [
      'Operational HTTP is strictly blocked; HTTPS with TLS 1.3 minimum is mandatory on all Sentry and Notion endpoints.',
      'Raw SHA-256 evidence digests, private.* table schemas, pg_catalog internals, SECURITY DEFINER SQL fragments, JWTs, API keys, and PII MUST be redacted prior to Sentry transmission.',
      'Session Replays remain locked to 0.0 sample rate and Notion write/delete endpoints (13 endpoints) remain locked under ENFORCEMENT_MODE_A.',
    ],
  },
  panels: [
    {
      id: 'panel-sec-70',
      title: 'ANUBIS 70 Security Verification Controls (V1.1 Crosswalk)',
      guardianOwner: 'ANUBIS',
      dataSource: 'GET /api/governance/summary -> securityControls70',
      readOnly: true,
      mutationControlsEnabled: false,
      trackedCount: SECURITY_CONTROLS_70.length,
      keyColumns: [
        'Check_ID',
        'Domain',
        'Verification_Requirement',
        'Australian_Framework',
        'Control_Owner',
        'Human_Accountable_Role',
        'Execution_State',
        'Assessment_Result',
        'Gate_State',
        'Evidence_ID',
      ],
      failClosedInvariants: [
        'SEC-001..SEC-070 each appear exactly once',
        'Execution_State remains NOT_EXECUTED and Assessment_Result remains UNKNOWN until authentic evidence is registered',
        'SEC-064..SEC-070 remain Gate_State=BLOCKED until human CAB prerequisites are satisfied',
      ],
    },
    {
      id: 'panel-au-18',
      title: "MA'AT 18 Australian Compliance Controls Matrix (V1.1)",
      guardianOwner: 'MAAT',
      dataSource: 'GET /api/governance/summary -> auGovernance18',
      readOnly: true,
      mutationControlsEnabled: false,
      trackedCount: AU_GOVERNANCE_CONTROLS_18.length,
      keyColumns: [
        'Control_ID',
        'Jurisdiction',
        'Framework',
        'Functional_Owner',
        'Human_Accountable_Role',
        'Linked_Checks',
        'Evidence_ID',
        'Reviewer',
        'Execution_State',
        'Assessment_Result',
      ],
      failClosedInvariants: [
        'Covers Commonwealth, ACT, NSW, NT, QLD, SA, TAS, VIC, WA, First Nations, and IP/Licensing',
        'legalComplianceDeclared locked to false; qualified human legal review mandatory',
        'Reviewer remains NOT_ASSIGNED until formally appointed',
      ],
    },
    {
      id: 'panel-sentry-256',
      title: 'Zero-Trust Sentry Monitoring Endpoints (256 Endpoints · TLS 1.3)',
      guardianOwner: 'ANUBIS',
      dataSource: 'GET /api/sentry/config -> domains',
      readOnly: true,
      mutationControlsEnabled: false,
      trackedCount: SENTRY_ENDPOINT_DOMAINS.reduce((acc, d) => acc + d.endpointCount, 0),
      keyColumns: [
        'Domain',
        'Endpoint_Count',
        'OMNI333_Mapping',
        'Guardian_Owner',
        'Allowed_Methods',
        'Redaction_Level',
        'TLS_Requirement',
      ],
      failClosedInvariants: [
        'HTTPS_TLS_1_3_ONLY enforced across all 11 domains (256 endpoints)',
        'Zero-trust scrubber drops SHA-256 digests, private.* schemas, RPC signatures, SQL, and credentials',
        'No raw SENTRY_DSN exposed to browser clients',
      ],
    },
    {
      id: 'panel-notion-113',
      title: 'Notion Sovereign Workspace Guardrails (113 Endpoints · 13 Mutations Blocked)',
      guardianOwner: 'THOTH',
      dataSource: 'GET /api/notion/config -> domains',
      readOnly: true,
      mutationControlsEnabled: false,
      trackedCount: NOTION_ENDPOINT_DOMAINS_113.reduce((acc, d) => acc + d.endpointCount, 0),
      keyColumns: ['Domain', 'Endpoint_Count', 'Access_Class', 'Guardian_Owner', 'TLS_Requirement', 'Governance_Policy'],
      failClosedInvariants: [
        'Edit pages (6), Deletions (3), and Database changes (4) are hard-blocked under ENFORCEMENT_MODE_A',
        'Read-only search, views, databases, and enterprise audit logs operate strictly over HTTPS + TLS 1.3',
      ],
    },
    {
      id: 'panel-cab-47',
      title: 'THOTH Separate 47-Item CAB Checklist & IR-001..055 Register',
      guardianOwner: 'THOTH',
      dataSource: 'GET /api/governance/summary -> cabChecklist47 & independentReview55',
      readOnly: true,
      mutationControlsEnabled: false,
      trackedCount: 47,
      keyColumns: ['Item_ID', 'Category', 'Requirement', 'Owner', 'Status', 'Blocking_Dependency'],
      failClosedInvariants: [
        'Never merged into the 70 SEC checks or 18 AU controls',
        'All 47 CAB items remain MISSING_NOT_EVIDENCED and all 55 IR checks remain NOT_EXECUTED',
      ],
    },
    {
      id: 'panel-postman-48',
      title: 'THEOA 48 Declarative Postman v2.1 Contracts & 6 Workspace Collections',
      guardianOwner: 'THEOA',
      dataSource: 'GET /api/governance/summary -> postmanContracts48 & workspaceCollections6',
      readOnly: true,
      mutationControlsEnabled: false,
      trackedCount: POSTMAN_CONTRACTS_48.length,
      keyColumns: ['Contract_ID', 'Folder', 'Contract_Name', 'Transport', 'Method_Policy', 'Script_Policy', 'Status'],
      failClosedInvariants: [
        'Declarative contract specification only — zero embedded JavaScript or pre-request/test scripts',
        '3 UE5.9/UE6 Brainmapper collections remain strictly isolated from production security authority',
      ],
    },
  ],
  governingDisposition: GOVERNING_DISPOSITION,
};

function csvEscape(value: string): string {
  if (/[",\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

export function generateSecurityCsvV1_1(): string {
  const header = SECURITY_CSV_CONTRACT_V1_1_COLUMNS.join(',');
  const rows = SECURITY_CONTROLS_70.map((c) =>
    [
      c.checkId,
      c.domain,
      c.verificationRequirement,
      c.framework,
      c.frameworkControlId,
      c.owner,
      c.humanAccountableRole,
      c.applicability,
      'PENDING_QUALIFIED_REVIEW',
      'PENDING_SOURCE_RECONCILIATION',
      'UNVERIFIED',
      c.executionState,
      c.assessmentResult,
      c.gateState,
      c.requiredEvidence,
      'NONE',
      c.evidenceId,
      'NONE',
      'NONE',
      'NOT_RECORDED',
      'NONE',
      'ISOLATED_STAGING_ONLY',
      'NOT_COMPUTED',
      'NOT_EVIDENCED',
      c.independentVerification,
      'NOT_EXECUTED',
      'Reconcile authoritative source and execute authorised isolated verification',
      c.reviewer,
      'NOT_RECORDED',
      c.cabDecision,
      c.approvalAuthority,
    ]
      .map(csvEscape)
      .join(','),
  );
  return [header, ...rows].join('\n');
}

export function generateAuMatrixCsvV1_1(): string {
  const header =
    'Control_ID,Jurisdiction,Framework,Functional_Owner,Human_Accountable_Role,Linked_Checks,Evidence_ID,Reviewer,Execution_State,Assessment_Result';
  const rows = AU_GOVERNANCE_CONTROLS_18.map((c) =>
    [
      c.controlId,
      c.jurisdiction,
      c.instrument,
      c.owner,
      c.humanAccountableRole,
      c.linkedChecks.join(';'),
      c.evidenceId,
      c.reviewer,
      c.executionState,
      c.assessmentResult,
    ]
      .map(csvEscape)
      .join(','),
  );
  return [header, ...rows].join('\n');
}

export function generatePostmanV2_1CollectionJson(): string {
  const grouped = new Map<string, Array<{ name: string }>>();
  for (const item of POSTMAN_CONTRACTS_48) {
    const arr = grouped.get(item.folder) ?? [];
    arr.push({ name: `${item.id} ${item.name}` });
    grouped.set(item.folder, arr);
  }
  const collection = {
    info: {
      name: 'OMNI333_AU_SOVEREIGN_SECURITY_VERIFICATION',
      description:
        'OMNI-333 Australian Sovereignty Security Verification. Contract-only collection. No executable requests until authoritative endpoints and permissions are verified. No JavaScript. HTTPS-only operational transport. HUMAN_CAB_ONLY approval. NOT_EXECUTED / UNKNOWN / BLOCKED / NO_GO_FOR_PRODUCTION.',
      schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json',
    },
    item: Array.from(grouped.entries()).map(([name, items]) => ({ name, item: items })),
    event: [],
  };
  return JSON.stringify(collection, null, 2);
}

export function generateIndependentReview55Text(): string {
  const lines = [
    'OMNI-333 INDEPENDENT SECURITY REVIEW CHECKLIST (IR-001 THROUGH IR-055)',
    'GOVERNANCE: AU_FED_SOVEREIGN | ENFORCEMENT: ENFORCEMENT_MODE_A | APPROVAL: HUMAN_CAB_ONLY',
    'CURRENT STATUS: NOT_EXECUTED | UNKNOWN | BLOCKED | NO_GO_FOR_PRODUCTION',
    '',
  ];
  let currentSection = '';
  for (const item of INDEPENDENT_REVIEW_55) {
    if (item.section !== currentSection) {
      currentSection = item.section;
      lines.push(`--- ${currentSection} ---`);
    }
    lines.push(`${item.id} | ${item.status} | ${item.requirement}`);
  }
  return lines.join('\n');
}

export function generatePostmanHandoffV1_3Text(): string {
  return `OMNI-333 | POSTMAN AI HANDOFF V1.3
OWNER: Crystal Alchemist
GOVERNANCE: AU_FED_SOVEREIGN
ENFORCEMENT: ENFORCEMENT_MODE_A
APPROVAL: HUMAN_CAB_ONLY

MISSION
Perform read-only security reconciliation of the OMNI-333 Supabase CAB approval system.

PRIORITY OBJECTS
private.omni333_cab_cases
private.omni333_cab_reviewers
private.omni333_cab_votes
public.omni333_submit_cab_vote(...)
evidence.rpc_record_human_approval(uuid, text)
evidence.rpc_record_human_approval(uuid, jsonb)
evidence.is_human_authority()

TASKS
1. Inspect exact RPC signatures and definitions (D03).
2. Verify function owners, SECURITY DEFINER and search_path (D03).
3. Inspect effective EXECUTE and schema USAGE privileges (D04).
4. Reconcile role memberships and legitimate callers.
5. Verify trusted human-authority claim provenance (D05).
6. Identify potential alternative approval paths.
7. Reconcile 70 security checks (V1.1), 18 Australian governance controls (V1.1), 47 separate CAB requirements, and 55 IR checks.
8. Enforce zero-trust read-only visibility across Sentry (256 endpoints, TLS 1.3) and Notion (113 endpoints, 13 mutation endpoints blocked).

RESTRICTIONS
Read-only discovery only. No approval or voting RPC execution. No privilege changes. No database mutations. No JavaScript. No operational HTTP. No fabricated results. No automatic CAB approval.

FINAL STATE
Execution: NOT_EXECUTED | Runtime: UNKNOWN | Independent verification: NOT_EVIDENCED | Required gates: BLOCKED | CAB decision: NOT_EVIDENCED | Production authority: false | Release: NO_GO_FOR_PRODUCTION`;
}
