import type {
  AustralianGovernanceControl,
  CabChecklistRequirement,
  GoverningDisposition,
  GuardianId,
  GuardianProfile,
  IndependentReviewItem,
  MasterDeliverableRow,
  NotionEndpointDomain,
  PostmanContractItem,
  PostmanWorkspaceCollection,
  RemediationItem,
  RpcBehavioralTest,
  RpcEvidenceRequirement,
  SccPillar,
  SecurityControlCheck,
  Step10Gate,
  Step11AcceptanceGate,
  Step9EvidenceFinding,
  StepTrackerRow,
  SupabaseRpcEntry,
} from '../types.ts';

export const GOVERNING_DISPOSITION: GoverningDisposition = {
  owner: 'Crystal Alchemist',
  jurisdiction: 'AUSTRALIA',
  governance: 'AU_FED_SOVEREIGN',
  enforcement: 'ENFORCEMENT_MODE_A',
  specification: 'PREPARED_FOR_REVIEW',
  implementation: 'NOT_INDEPENDENTLY_VERIFIED',
  execution: 'NOT_EXECUTED',
  runtime: 'UNKNOWN',
  independentVerification: 'NOT_EVIDENCED',
  requiredGates: 'BLOCKED',
  humanCabDecision: 'NOT_EVIDENCED',
  approvalAuthority: 'HUMAN_CAB_ONLY',
  modelAuthority: 0.0,
  databaseWriteAuthority: 0.0,
  deploymentAuthority: 0.0,
  productionAuthority: false,
  sealEligibility: false,
  release: 'NO_GO_FOR_PRODUCTION',
  stateTransition: 'NONE',
};

export const GUARDIANS: GuardianProfile[] = [
  {
    id: 'ANUBIS',
    title: 'ANUBIS — Cybersecurity & Zero-Trust Guardian',
    domain: 'Cybersecurity, TLS 1.3, RLS/FORCE RLS, RPC Boundaries & Sentry Redaction',
    colorHex: '#f59e0b',
    accentHex: '#ef4444',
    responsibilities: [
      'Verify SEC-001 through SEC-070 without auto-promoting UNKNOWN to PASS',
      'Enforce zero-trust boundaries, HTTPS + TLS 1.3 transport, and Sentry digest/schema scrubbing',
      'Audit PostgreSQL RLS, FORCE RLS, SECURITY DEFINER boundaries, and TRUNCATE denial',
      'Prepare negative security tests (RPC-T01..RPC-T15) for isolated staging execution only',
    ],
    currentBlocker: 'Supabase voting and text approval RPC caller provenance remains unverified.',
    nonAuthorityNotice: 'ANUBIS cannot independently authorise production release (Model Authority: 0.0).',
  },
  {
    id: 'MAAT',
    title: "MA'AT — Australian Sovereignty & Human CAB Guardian",
    domain: 'Privacy Act 1988, ASD ISM, Essential Eight, PSPF, SOCI, State/Territory, First Nations & CAB',
    colorHex: '#38bdf8',
    accentHex: '#facc15',
    responsibilities: [
      'Reconcile AU-001 through AU-018 V1.1 across Commonwealth, ACT/NSW/NT/QLD/SA/TAS/VIC/WA & First Nations',
      'Verify trusted issuer and provenance of human-authority claims',
      'Enforce reviewer appointment, eligibility, and separation of duties (human roles unassigned)',
      'Preserve HUMAN_CAB_ONLY release governance and NO_GO_FOR_PRODUCTION lock',
    ],
    currentBlocker: 'Zero formally appointed reviewers evidenced; human-authority claim issuer unverified.',
    nonAuthorityNotice: "MA'AT mappings are proposed candidate references, not legal compliance certification.",
  },
  {
    id: 'THOTH',
    title: 'THOTH — Evidence Integrity & Ledger Guardian',
    domain: 'Provenance, SHA-256 Admissibility, Chain of Custody & Append-Only Preservation',
    colorHex: '#60a5fa',
    accentHex: '#a78bfa',
    responsibilities: [
      'Verify evidence identifiers, producer identities, UTC timestamps, and SHA-256 digests',
      'Preserve all historical FAIL, UNKNOWN, and BLOCKED records append-only without overwrite',
      'Maintain strict separation of 70 SEC, 18 AU, 47 CAB checklist, and 48 Postman contracts',
      'Enforce zero leakage of raw evidence digests in Sentry or diagnostic telemetry',
    ],
    currentBlocker: '47 separately reported CAB checklist items remain missing / NOT_EVIDENCED.',
    nonAuthorityNotice: 'Cryptographic validity does not establish Human CAB approval.',
  },
  {
    id: 'THEOA',
    title: 'THEOA — Architecture & Interoperability Guardian',
    domain: 'Integration Contracts, Environment Separation, 48 Postman Contracts, Supabase/Sentry APIs & Recovery',
    colorHex: '#34d399',
    accentHex: '#2dd4bf',
    responsibilities: [
      'Verify system dependencies, API contracts, and 48 declarative Postman v2.1 verification contracts',
      'Enforce strict isolation between simulation/XR/UE5 environments and production',
      'Reconcile legitimate callers of Supabase RPCs before any privilege change',
      'Ensure rollback procedures and Sentry environment separation are verified',
    ],
    currentBlocker: 'Legitimate service_role caller inventory and environment separation proofs pending.',
    nonAuthorityNotice: 'Simulation, XR, Unreal Engine, or MetaHuman systems never grant production authority.',
  },
];

export const STEP_TRACKER_12: StepTrackerRow[] = [
  { step: 1, component: 'Integration inventory', disposition: 'Specification', owner: 'THEOA' },
  { step: 2, component: 'ANUBIS cybersecurity', disposition: 'Specification', owner: 'ANUBIS' },
  { step: 3, component: "MA'AT sovereignty", disposition: 'Specification', owner: 'MAAT' },
  { step: 4, component: 'THOTH evidence', disposition: 'Specification', owner: 'THOTH' },
  { step: 5, component: 'THEOA architecture', disposition: 'Specification', owner: 'THEOA' },
  { step: 6, component: 'Database security', disposition: 'Verification pending', owner: 'ANUBIS' },
  { step: 7, component: 'Security testing', disposition: 'Execution not evidenced', owner: 'ANUBIS' },
  { step: 8, component: 'Evidence capture', disposition: 'Incomplete', owner: 'THOTH' },
  { step: 9, component: 'Independent verification', disposition: 'Not evidenced', owner: 'THOTH' },
  { step: 10, component: 'Remediation', disposition: 'Open', owner: 'ANUBIS' },
  { step: 11, component: 'CAB readiness', disposition: 'Blocked', owner: 'MAAT' },
  { step: 12, component: 'Human CAB decision', disposition: 'Not evidenced', owner: 'MAAT' },
];

export const SUPABASE_RPCS: SupabaseRpcEntry[] = [
  {
    signature: 'public.omni333_submit_cab_vote(...)',
    schema: 'public',
    name: 'omni333_submit_cab_vote',
    reportedAnonExecute: 'DENIED (user-reported)',
    reportedAuthenticatedExecute: 'EXECUTE (requires caller review)',
    reportedServiceRoleExecute: 'EXECUTE (requires necessity review)',
    securityDefinerStatus: 'UNKNOWN — exact argument list truncated; read-only pg_proc required',
    humanAuthorityProvenance: 'NOT_EVIDENCED',
    priority: 'CRITICAL',
    requiredAction: 'Inspect full argument signature, owner, search_path, and caller identity checks without executing vote RPC.',
  },
  {
    signature: 'evidence.rpc_record_human_approval(uuid, text)',
    schema: 'evidence',
    name: 'rpc_record_human_approval',
    reportedAnonExecute: 'DENIED (user-reported)',
    reportedAuthenticatedExecute: 'EXECUTE (priority review)',
    reportedServiceRoleExecute: 'EXECUTE (priority review)',
    securityDefinerStatus: 'UNKNOWN — potential alternative approval path',
    humanAuthorityProvenance: 'NOT_EVIDENCED',
    priority: 'CRITICAL',
    requiredAction: 'Trace complete approval call graph and verify unauthorised callers cannot record human approval.',
  },
  {
    signature: 'evidence.rpc_record_human_approval(uuid, jsonb)',
    schema: 'evidence',
    name: 'rpc_record_human_approval',
    reportedAnonExecute: 'DENIED (user-reported)',
    reportedAuthenticatedExecute: 'DENIED (user-reported)',
    reportedServiceRoleExecute: 'DENIED (user-reported)',
    securityDefinerStatus: 'UNKNOWN — verify overload parity and search_path',
    humanAuthorityProvenance: 'NOT_EVIDENCED',
    priority: 'HIGH',
    requiredAction: 'Confirm overload permissions independently via read-only catalogue query and negative test.',
  },
  {
    signature: 'evidence.is_human_authority()',
    schema: 'evidence',
    name: 'is_human_authority',
    reportedAnonExecute: 'DENIED (user-reported)',
    reportedAuthenticatedExecute: 'UNKNOWN',
    reportedServiceRoleExecute: 'EXECUTE (trust-boundary review)',
    securityDefinerStatus: 'UNKNOWN — inspect trusted claim source',
    humanAuthorityProvenance: 'NOT_EVIDENCED',
    priority: 'CRITICAL',
    requiredAction: 'Verify trusted identity issuer, JWT claim validation, and ensure service_role cannot forge human authority.',
  },
];

export const READ_ONLY_RPC_AUDIT_SQL = `WITH target_roles AS (
    SELECT oid, rolname
    FROM pg_catalog.pg_roles
    WHERE rolname IN ('anon', 'authenticated', 'service_role')
),
target_functions AS (
    SELECT
        p.oid AS function_oid,
        n.oid AS schema_oid,
        n.nspname AS schema_name,
        p.proname AS function_name,
        pg_catalog.pg_get_function_identity_arguments(p.oid) AS identity_arguments,
        owner_role.rolname AS function_owner,
        p.prosecdef AS security_definer,
        p.proconfig AS function_configuration,
        p.proacl AS function_acl,
        pg_catalog.pg_get_functiondef(p.oid) AS function_definition
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    JOIN pg_catalog.pg_roles owner_role ON owner_role.oid = p.proowner
    WHERE (n.nspname = 'public' AND p.proname = 'omni333_submit_cab_vote')
       OR (n.nspname = 'evidence' AND p.proname IN ('rpc_record_human_approval', 'is_human_authority'))
),
function_audit AS (
    SELECT
        f.schema_name,
        f.function_name,
        f.identity_arguments,
        r.rolname AS principal,
        pg_catalog.has_schema_privilege(r.oid, f.schema_oid, 'USAGE') AS schema_usage,
        pg_catalog.has_function_privilege(r.oid, f.function_oid, 'EXECUTE') AS can_execute,
        f.function_owner,
        f.security_definer,
        f.function_configuration,
        f.function_acl,
        f.function_definition
    FROM target_functions f
    CROSS JOIN target_roles r
)
SELECT *
FROM function_audit
ORDER BY schema_name, function_name, identity_arguments, principal;`;

export const READ_ONLY_CAB_TABLE_PRIVILEGE_SQL = `WITH target_roles AS (
    SELECT oid, rolname
    FROM pg_catalog.pg_roles
    WHERE rolname IN ('anon', 'authenticated', 'service_role')
),
target_tables AS (
    SELECT
        c.oid AS table_oid,
        n.oid AS schema_oid,
        n.nspname AS schema_name,
        c.relname AS table_name,
        c.relrowsecurity AS rls_enabled,
        c.relforcerowsecurity AS force_rls
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'private'
      AND c.relname IN ('omni333_cab_cases', 'omni333_cab_reviewers', 'omni333_cab_votes')
      AND c.relkind IN ('r', 'p')
)
SELECT
    t.schema_name,
    t.table_name,
    r.rolname AS principal,
    pg_catalog.has_schema_privilege(r.oid, t.schema_oid, 'USAGE') AS schema_usage,
    pg_catalog.has_table_privilege(r.oid, t.table_oid, 'SELECT') AS can_select,
    pg_catalog.has_table_privilege(r.oid, t.table_oid, 'INSERT') AS can_insert,
    pg_catalog.has_table_privilege(r.oid, t.table_oid, 'UPDATE') AS can_update,
    pg_catalog.has_table_privilege(r.oid, t.table_oid, 'DELETE') AS can_delete,
    pg_catalog.has_table_privilege(r.oid, t.table_oid, 'TRUNCATE') AS can_truncate,
    t.rls_enabled,
    t.force_rls
FROM target_tables t
CROSS JOIN target_roles r
ORDER BY t.schema_name, t.table_name, r.rolname;`;

export const FRAMEWORK_REFERENCE_KEY: Array<{ code: string; title: string }> = [
  { code: 'ISM', title: 'Australian Signals Directorate Information Security Manual (technical-control alignment)' },
  { code: 'E8', title: 'ASD Essential Eight' },
  { code: 'PSPF', title: 'Protective Security Policy Framework' },
  { code: 'APP', title: 'Australian Privacy Principles under the Privacy Act 1988' },
  { code: 'NDB', title: 'Notifiable Data Breaches scheme' },
  { code: 'SOCI', title: 'Security of Critical Infrastructure Act 2018' },
  { code: 'ARCH', title: 'Archives Act 1983' },
  { code: 'FOI', title: 'Freedom of Information Act 1982' },
  { code: 'AU-STATE', title: 'Applicable state or territory legislation, pending jurisdiction-specific review' },
  { code: 'AU-GOV', title: 'OMNI-333 internal governance control, with applicable external obligations to be determined' },
];

export const SECURITY_CSV_CONTRACT_V1_1_COLUMNS: string[] = [
  'Check_ID',
  'Domain',
  'Verification_Requirement',
  'Australian_Framework',
  'Framework_Control_ID',
  'Control_Owner',
  'Human_Accountable_Role',
  'Applicability',
  'Applicability_Basis',
  'Authoritative_Source',
  'Source_Version',
  'Execution_State',
  'Assessment_Result',
  'Gate_State',
  'Expected_Criteria',
  'Observed_Result',
  'Evidence_ID',
  'Evidence_Source',
  'Evidence_Producer',
  'Evidence_Capture_UTC',
  'Collection_Method',
  'Evidence_Environment',
  'Artifact_SHA256',
  'Chain_Of_Custody',
  'Independent_Verification',
  'Failure_Reason',
  'Remediation',
  'Reviewer',
  'Review_Timestamp_UTC',
  'CAB_Decision',
  'Approval_Authority',
];

// [Check_ID, Domain, Verification_Requirement, Australian_Framework, Control_Owner, Human_Accountable_Role, Required_Evidence, Gate_State]
const RAW_SEC_ROWS_V1_1: Array<[string, string, string, string, GuardianId, string, string, 'NOT_ASSESSED' | 'BLOCKED']> = [
  ['SEC-001', 'Transport', 'Verify HTTPS-only operational endpoints', 'ISM', 'ANUBIS', 'Security Lead', 'HTTPS transport trace', 'NOT_ASSESSED'],
  ['SEC-002', 'Transport', 'Verify TLS 1.3 negotiation', 'ISM', 'ANUBIS', 'Security Lead', 'TLS 1.3 negotiation evidence', 'NOT_ASSESSED'],
  ['SEC-003', 'Transport', 'Verify certificate chain and hostname', 'ISM', 'ANUBIS', 'Security Lead', 'Certificate chain verification', 'NOT_ASSESSED'],
  ['SEC-004', 'Transport', 'Verify redirect restrictions', 'ISM', 'ANUBIS', 'Security Lead', 'Redirect policy and test evidence', 'NOT_ASSESSED'],
  ['SEC-005', 'Transport', 'Verify prohibited transport downgrade', 'ISM', 'ANUBIS', 'Security Lead', 'Downgrade rejection evidence', 'NOT_ASSESSED'],
  ['SEC-006', 'Transport', 'Verify approved destination origins', 'ISM', 'ANUBIS', 'Security Lead', 'Approved origin register', 'NOT_ASSESSED'],
  ['SEC-007', 'Identity', 'Verify authorised service identities', 'ISM;PSPF', 'ANUBIS', 'Security Lead', 'Service identity inventory', 'NOT_ASSESSED'],
  ['SEC-008', 'Identity', 'Verify authentication mechanisms', 'ISM', 'ANUBIS', 'Security Lead', 'Authentication configuration & human_authority claim provenance', 'NOT_ASSESSED'],
  ['SEC-009', 'Identity', 'Verify least-privilege scopes', 'ISM', 'ANUBIS', 'Security Lead', 'Effective role permissions', 'NOT_ASSESSED'],
  ['SEC-010', 'Identity', 'Verify role separation', 'ISM;PSPF', 'ANUBIS', 'Security Lead', 'Role separation evidence', 'NOT_ASSESSED'],
  ['SEC-011', 'Identity', 'Verify credential protection', 'ISM;APP', 'ANUBIS', 'Security Lead', 'Credential protection assessment', 'NOT_ASSESSED'],
  ['SEC-012', 'Identity', 'Verify credential expiry and rotation controls', 'ISM', 'ANUBIS', 'Security Lead', 'Credential rotation evidence', 'NOT_ASSESSED'],
  ['SEC-013', 'Identity', 'Verify denied unauthorised access', 'ISM', 'ANUBIS', 'Security Lead', 'Unauthorised access denial', 'NOT_ASSESSED'],
  ['SEC-014', 'Database', 'Verify authoritative schema inventory', 'ISM', 'ANUBIS', 'Security Lead', 'Schema catalogue inventory', 'NOT_ASSESSED'],
  ['SEC-015', 'Database', 'Verify table and column contracts', 'ISM', 'ANUBIS', 'Security Lead', 'Table and column contracts', 'NOT_ASSESSED'],
  ['SEC-016', 'Database', 'Verify RLS configuration', 'ISM', 'ANUBIS', 'Security Lead', 'RLS catalogue observations', 'NOT_ASSESSED'],
  ['SEC-017', 'Database', 'Verify FORCE RLS configuration', 'ISM', 'ANUBIS', 'Security Lead', 'FORCE RLS observations', 'NOT_ASSESSED'],
  ['SEC-018', 'Database', 'Verify application-principal RLS behaviour', 'ISM', 'ANUBIS', 'Security Lead', 'Application principal tests', 'NOT_ASSESSED'],
  ['SEC-019', 'Database', 'Verify effective privileges', 'ISM', 'ANUBIS', 'Security Lead', 'Effective privilege matrix', 'NOT_ASSESSED'],
  ['SEC-020', 'Database', 'Verify SECURITY DEFINER restrictions', 'ISM', 'ANUBIS', 'Security Lead', 'SECURITY DEFINER definitions', 'NOT_ASSESSED'],
  ['SEC-021', 'Database', 'Verify search-path hardening', 'ISM', 'ANUBIS', 'Security Lead', 'Function search_path settings', 'NOT_ASSESSED'],
  ['SEC-022', 'Database', 'Verify trigger coverage', 'ISM', 'ANUBIS', 'Security Lead', 'Trigger catalogue evidence', 'NOT_ASSESSED'],
  ['SEC-023', 'Database', 'Verify UPDATE and DELETE restrictions', 'ISM', 'ANUBIS', 'Security Lead', 'UPDATE DELETE denial evidence', 'NOT_ASSESSED'],
  ['SEC-024', 'Database', 'Verify TRUNCATE restrictions', 'ISM', 'ANUBIS', 'Security Lead', 'TRUNCATE privilege evidence', 'NOT_ASSESSED'],
  ['SEC-025', 'Database', 'Verify ledger integrity', 'ISM;AU-GOV', 'THOTH', 'Records Manager', 'Ledger integrity assessment', 'NOT_ASSESSED'],
  ['SEC-026', 'Database', 'Verify transaction-context binding', 'ISM', 'ANUBIS', 'Security Lead', 'Transaction identity binding', 'NOT_ASSESSED'],
  ['SEC-027', 'Sovereignty', 'Verify applicable Australian privacy obligations', 'APP', 'MAAT', 'Privacy Officer', 'Privacy applicability review', 'NOT_ASSESSED'],
  ['SEC-028', 'Sovereignty', 'Verify relevant APP requirements', 'APP', 'MAAT', 'Privacy Officer', 'APP obligation mapping', 'NOT_ASSESSED'],
  ['SEC-029', 'Sovereignty', 'Verify data classification', 'PSPF;APP', 'MAAT', 'Governance Lead', 'Information classification register', 'NOT_ASSESSED'],
  ['SEC-030', 'Sovereignty', 'Verify approved data residency', 'APP;PSPF', 'MAAT', 'Governance Lead', 'Data residency assessment', 'NOT_ASSESSED'],
  ['SEC-031', 'Sovereignty', 'Verify applicable Commonwealth requirements', 'PSPF;SOCI', 'MAAT', 'Legal and Security Leads', 'Commonwealth applicability review', 'NOT_ASSESSED'],
  ['SEC-032', 'Sovereignty', 'Verify state and territory requirements', 'AU-STATE', 'MAAT', 'Jurisdictional Legal Reviewers', 'Jurisdictional legislation review', 'NOT_ASSESSED'],
  ['SEC-033', 'Sovereignty', 'Verify relevant ACSC and ASD guidance', 'ISM;E8', 'ANUBIS', 'Security Lead', 'ASD guidance crosswalk', 'NOT_ASSESSED'],
  ['SEC-034', 'Sovereignty', 'Verify First Nations data governance obligations', 'AU-GOV', 'MAAT', 'Community Governance Reviewer', 'First Nations governance assessment', 'NOT_ASSESSED'],
  ['SEC-035', 'Sovereignty', 'Verify intellectual property and licensing', 'AU-GOV', 'MAAT', 'Legal and Licensing Reviewer', 'Licence and IP verification', 'NOT_ASSESSED'],
  ['SEC-036', 'API', 'Verify API authentication', 'ISM', 'ANUBIS', 'Security Lead', 'API authentication test', 'NOT_ASSESSED'],
  ['SEC-037', 'API', 'Verify API authorisation', 'ISM', 'ANUBIS', 'Security Lead', 'API authorisation test (Voting & Approval RPCs)', 'NOT_ASSESSED'],
  ['SEC-038', 'API', 'Verify input validation', 'ISM', 'ANUBIS', 'Security Lead', 'Input validation test', 'NOT_ASSESSED'],
  ['SEC-039', 'API', 'Verify output schema validation', 'ISM', 'ANUBIS', 'Security Lead', 'Response schema verification', 'NOT_ASSESSED'],
  ['SEC-040', 'API', 'Verify rate limiting', 'ISM', 'ANUBIS', 'Security Lead', 'Rate limit assessment', 'NOT_ASSESSED'],
  ['SEC-041', 'API', 'Verify sensitive information redaction', 'APP;ISM', 'ANUBIS', 'Security Lead', 'Sensitive data redaction evidence (Sentry zero-trust)', 'NOT_ASSESSED'],
  ['SEC-042', 'API', 'Verify error response handling', 'ISM', 'ANUBIS', 'Security Lead', 'Error handling verification (no schema/digest leak)', 'NOT_ASSESSED'],
  ['SEC-043', 'API', 'Verify replay protection where applicable', 'ISM', 'ANUBIS', 'Security Lead', 'Replay protection assessment', 'NOT_ASSESSED'],
  ['SEC-044', 'API', 'Verify dependency security', 'ISM;E8', 'ANUBIS', 'Security Lead', 'Dependency vulnerability assessment', 'NOT_ASSESSED'],
  ['SEC-045', 'API', 'Verify logging and monitoring controls', 'ISM;PSPF', 'ANUBIS', 'Security Lead', 'Monitoring and logging evidence (Sentry TLS 1.3)', 'NOT_ASSESSED'],
  ['SEC-046', 'Evidence', 'Verify evidence provenance', 'ARCH;AU-GOV', 'THOTH', 'Records Manager', 'Evidence provenance manifest', 'NOT_ASSESSED'],
  ['SEC-047', 'Evidence', 'Verify capture timestamps', 'ARCH;AU-GOV', 'THOTH', 'Records Manager', 'Authenticated capture timestamps', 'NOT_ASSESSED'],
  ['SEC-048', 'Evidence', 'Verify chain of custody', 'ARCH;AU-GOV', 'THOTH', 'Records Manager', 'Chain of custody record', 'NOT_ASSESSED'],
  ['SEC-049', 'Evidence', 'Verify artifact digest correctness', 'ISM;AU-GOV', 'THOTH', 'Records Manager', 'Artifact digest verification', 'NOT_ASSESSED'],
  ['SEC-050', 'Evidence', 'Verify canonicalisation contract', 'ISM;AU-GOV', 'THOTH', 'Records Manager', 'Canonicalisation conformance', 'NOT_ASSESSED'],
  ['SEC-051', 'Evidence', 'Verify cryptographic signature validity', 'ISM', 'THOTH', 'Records Manager', 'Signature verification evidence', 'NOT_ASSESSED'],
  ['SEC-052', 'Evidence', 'Verify signer authorisation', 'ISM;PSPF', 'THOTH', 'Records Manager', 'Signer authorisation evidence', 'NOT_ASSESSED'],
  ['SEC-053', 'Evidence', 'Verify evidence admissibility', 'ARCH;AU-GOV', 'THOTH', 'Records Manager', 'Evidence admissibility review', 'NOT_ASSESSED'],
  ['SEC-054', 'Evidence', 'Verify historical record preservation', 'ARCH;FOI', 'THOTH', 'Records Manager', 'Historical records verification', 'NOT_ASSESSED'],
  ['SEC-055', 'Evidence', 'Verify append-only protection', 'ARCH;AU-GOV', 'THOTH', 'Records Manager', 'Append-only enforcement evidence', 'NOT_ASSESSED'],
  ['SEC-056', 'Resilience', 'Verify monitoring coverage', 'ISM;SOCI', 'ANUBIS', 'Security Lead', 'Monitoring coverage assessment', 'NOT_ASSESSED'],
  ['SEC-057', 'Resilience', 'Verify incident classification', 'NDB;SOCI;ISM', 'ANUBIS', 'Security Lead', 'Incident classification evidence', 'NOT_ASSESSED'],
  ['SEC-058', 'Resilience', 'Verify alert routing', 'NDB;SOCI;ISM', 'ANUBIS', 'Security Lead', 'Incident alert routing evidence', 'NOT_ASSESSED'],
  ['SEC-059', 'Resilience', 'Verify recovery procedures', 'ISM;SOCI', 'ANUBIS', 'Security Lead', 'Recovery procedure assessment', 'NOT_ASSESSED'],
  ['SEC-060', 'Resilience', 'Verify backup restoration evidence', 'ISM;SOCI', 'ANUBIS', 'Security Lead', 'Backup restoration evidence', 'NOT_ASSESSED'],
  ['SEC-061', 'Resilience', 'Verify rollback procedures', 'ISM;E8', 'ANUBIS', 'Security Lead', 'Rollback verification', 'NOT_ASSESSED'],
  ['SEC-062', 'Resilience', 'Verify security regression tests', 'ISM;E8', 'ANUBIS', 'Security Lead', 'Regression test evidence', 'NOT_ASSESSED'],
  ['SEC-063', 'Resilience', 'Verify controlled self-healing boundaries', 'ISM;AU-GOV', 'ANUBIS', 'Security Lead', 'Self-healing boundary assessment', 'NOT_ASSESSED'],
  ['SEC-064', 'Governance', 'Verify independent assessment', 'PSPF;AU-GOV', 'MAAT', 'Governance Lead', 'Independent review evidence', 'BLOCKED'],
  ['SEC-065', 'Governance', 'Verify remediation tracking', 'PSPF;AU-GOV', 'MAAT', 'Governance Lead', 'Remediation closure evidence', 'BLOCKED'],
  ['SEC-066', 'Governance', 'Verify evidence completeness', 'PSPF;AU-GOV', 'THOTH', 'Records Manager', 'Evidence completeness register (47 CAB items separate)', 'BLOCKED'],
  ['SEC-067', 'Governance', 'Verify accountable human reviewer', 'PSPF;AU-GOV', 'MAAT', 'Governance Lead', 'Human reviewer appointment', 'BLOCKED'],
  ['SEC-068', 'Governance', 'Verify authenticated CAB decision', 'AU-GOV', 'MAAT', 'Human CAB Chair', 'Authenticated CAB decision', 'BLOCKED'],
  ['SEC-069', 'Governance', 'Verify production authority separately', 'AU-GOV', 'MAAT', 'Release Authority Lead', 'Production authority decision', 'BLOCKED'],
  ['SEC-070', 'Governance', 'Verify release gate disposition', 'AU-GOV', 'MAAT', 'Human CAB Chair', 'Release eligibility assessment', 'BLOCKED'],
];

export const SECURITY_CONTROLS_70: SecurityControlCheck[] = RAW_SEC_ROWS_V1_1.map(
  ([checkId, domain, verificationRequirement, framework, owner, humanAccountableRole, requiredEvidence, gateState]) => ({
    checkId,
    domain,
    verificationRequirement,
    framework,
    frameworkControlId: 'PENDING_SOURCE_RECONCILIATION',
    owner,
    humanAccountableRole,
    applicability: 'UNKNOWN',
    requiredEvidence,
    executionState: 'NOT_EXECUTED',
    assessmentResult: 'UNKNOWN',
    gateState,
    evidenceId: 'NOT_EVIDENCED',
    independentVerification: 'NOT_EVIDENCED',
    reviewer: 'NOT_ASSIGNED',
    cabDecision: 'NOT_EVIDENCED',
    approvalAuthority: 'HUMAN_CAB_ONLY',
  }),
);

// OMNI-333 AUSTRALIAN COMPLIANCE CONTROL MATRIX V1.1 (AU-001 through AU-018)
export const AU_GOVERNANCE_CONTROLS_18: AustralianGovernanceControl[] = [
  { controlId: 'AU-001', jurisdiction: 'Commonwealth', instrument: 'Privacy Act 1988 and APPs', title: 'Privacy obligations, APPs & sensitive information redaction', owner: 'MAAT', humanAccountableRole: 'Privacy Officer', linkedChecks: ['SEC-027', 'SEC-028', 'SEC-041'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-002', jurisdiction: 'Commonwealth', instrument: 'Notifiable Data Breaches scheme', title: 'Incident classification, alert routing & NDB escalation', owner: 'MAAT', humanAccountableRole: 'Privacy Officer', linkedChecks: ['SEC-057', 'SEC-058'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-003', jurisdiction: 'Commonwealth', instrument: 'ASD Information Security Manual', title: 'HTTPS/TLS 1.3 transport, schema inventory & monitoring alignment', owner: 'ANUBIS', humanAccountableRole: 'Security Lead', linkedChecks: ['SEC-001', 'SEC-014', 'SEC-045'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-004', jurisdiction: 'Commonwealth', instrument: 'ASD Essential Eight', title: 'Dependency security & security regression testing alignment', owner: 'ANUBIS', humanAccountableRole: 'Security Lead', linkedChecks: ['SEC-044', 'SEC-062'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-005', jurisdiction: 'Commonwealth', instrument: 'Protective Security Policy Framework', title: 'Data classification & Commonwealth protective security review', owner: 'MAAT', humanAccountableRole: 'Governance Lead', linkedChecks: ['SEC-029', 'SEC-031'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-006', jurisdiction: 'Commonwealth', instrument: 'Security of Critical Infrastructure Act 2018', title: 'Critical infrastructure applicability & incident classification', owner: 'MAAT', humanAccountableRole: 'Legal and Security Leads', linkedChecks: ['SEC-031', 'SEC-057'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-007', jurisdiction: 'Commonwealth', instrument: 'Archives Act 1983', title: 'Historical record preservation & append-only ledger enforcement', owner: 'THOTH', humanAccountableRole: 'Records Manager', linkedChecks: ['SEC-054', 'SEC-055'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-008', jurisdiction: 'Commonwealth', instrument: 'Freedom of Information Act 1982', title: 'Commonwealth access obligations & historical record traceability', owner: 'MAAT', humanAccountableRole: 'Information Access Officer', linkedChecks: ['SEC-031', 'SEC-054'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-009', jurisdiction: 'ACT', instrument: 'Jurisdiction-specific source review', title: 'Australian Capital Territory statutory applicability review', owner: 'MAAT', humanAccountableRole: 'ACT Legal Reviewer', linkedChecks: ['SEC-032'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-010', jurisdiction: 'NSW', instrument: 'Jurisdiction-specific source review', title: 'New South Wales statutory applicability review', owner: 'MAAT', humanAccountableRole: 'NSW Legal Reviewer', linkedChecks: ['SEC-032'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-011', jurisdiction: 'NT', instrument: 'Jurisdiction-specific source review', title: 'Northern Territory statutory applicability review', owner: 'MAAT', humanAccountableRole: 'NT Legal Reviewer', linkedChecks: ['SEC-032'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-012', jurisdiction: 'QLD', instrument: 'Jurisdiction-specific source review', title: 'Queensland statutory applicability review', owner: 'MAAT', humanAccountableRole: 'QLD Legal Reviewer', linkedChecks: ['SEC-032'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-013', jurisdiction: 'SA', instrument: 'Jurisdiction-specific source review', title: 'South Australia statutory applicability review', owner: 'MAAT', humanAccountableRole: 'SA Legal Reviewer', linkedChecks: ['SEC-032'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-014', jurisdiction: 'TAS', instrument: 'Jurisdiction-specific source review', title: 'Tasmania statutory applicability review', owner: 'MAAT', humanAccountableRole: 'TAS Legal Reviewer', linkedChecks: ['SEC-032'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-015', jurisdiction: 'VIC', instrument: 'Jurisdiction-specific source review', title: 'Victoria statutory applicability review', owner: 'MAAT', humanAccountableRole: 'VIC Legal Reviewer', linkedChecks: ['SEC-032'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-016', jurisdiction: 'WA', instrument: 'Jurisdiction-specific source review', title: 'Western Australia statutory applicability review', owner: 'MAAT', humanAccountableRole: 'WA Legal Reviewer', linkedChecks: ['SEC-032'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-017', jurisdiction: 'Cross-jurisdiction', instrument: 'First Nations data governance', title: 'First Nations data sovereignty & community governance review', owner: 'MAAT', humanAccountableRole: 'Community Governance Reviewer', linkedChecks: ['SEC-034'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
  { controlId: 'AU-018', jurisdiction: 'Cross-jurisdiction', instrument: 'Intellectual property and licensing', title: 'Software, model, MetaHuman & third-party licensing verification', owner: 'MAAT', humanAccountableRole: 'Legal and Licensing Reviewer', linkedChecks: ['SEC-035'], evidenceId: 'NOT_EVIDENCED', reviewer: 'NOT_ASSIGNED', executionState: 'NOT_EXECUTED', assessmentResult: 'UNKNOWN', applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW', technicalEvidenceState: 'NOT_EVIDENCED', legalComplianceDeclared: false },
];

const CAB_CHECKLIST_CATEGORIES: Array<[string, GuardianId, string[]]> = [
  [
    'System & Transport Readiness',
    'ANUBIS',
    [
      'Authorised Supabase project identity verified',
      'Approved HTTPS origin registry reconciled',
      'TLS 1.3 cipher enforcement verified across APIs',
      'Operational HTTP prohibition confirmed',
      'Sentry zero-trust redaction verified (zero digest/schema leaks)',
      'Sentry TLS 1.3 transport verification captured',
      'Rate limiting and replay protections verified',
      'Dependency vulnerability scan reconciled',
    ],
  ],
  [
    'Supabase RPC & Privilege Boundary',
    'ANUBIS',
    [
      'Exact signature of public.omni333_submit_cab_vote reconciled',
      'Exact definition of evidence.rpc_record_human_approval(uuid, text) reviewed',
      'Exact definition of evidence.rpc_record_human_approval(uuid, jsonb) reviewed',
      'Exact definition of evidence.is_human_authority() reviewed',
      'Function owners and SECURITY DEFINER boundaries verified',
      'Function search_path hardening verified',
      'Effective EXECUTE and schema USAGE matrix independently captured',
      'Role memberships and inheritance tree verified',
      'Legitimate service_role caller inventory reconciled',
      'Private CAB table RLS and FORCE RLS verified',
      'TRUNCATE privilege denial independently verified',
      'Negative security tests executed in isolated staging',
    ],
  ],
  [
    'Australian Governance & Legal Review',
    'MAAT',
    [
      'Privacy Act 1988 & APP applicability signed by qualified reviewer',
      'Notifiable Data Breaches escalation path verified',
      'ASD ISM candidate crosswalk reconciled to exact version',
      'Essential Eight applicability formally recorded',
      'PSPF classification and residency review completed',
      'SOCI Act applicability review recorded',
      'Archives Act & FOI Act preservation obligations verified',
      'State and territory legal review documented (ACT/NSW/NT/QLD/SA/TAS/VIC/WA)',
      'First Nations data governance review documented',
      'IP and third-party licensing register verified',
    ],
  ],
  [
    'THOTH Evidence & Ledger Admissibility',
    'THOTH',
    [
      'Evidence provenance register complete for all active controls',
      'Authentic UTC capture timestamps verified',
      'Producer identities and collection methods recorded',
      'Artifact SHA-256 digests independently recomputed',
      'Cryptographic signature verification recorded',
      'Signer authorisation reconciled against roster',
      'Chain of custody continuity verified',
      'Historical FAIL/UNKNOWN append-only preservation confirmed',
      'Separate 70 SEC / 18 AU / 47 CAB / 48 Postman non-merger verified',
    ],
  ],
  [
    'Human CAB Decision & Release Controls',
    'MAAT',
    [
      'Independent reviewer roster formally appointed',
      'Conflict-of-interest and separation-of-duties declarations signed',
      'All blocking R10 remediation findings formally dispositioned',
      'Human-authority JWT claim issuer & binding verified',
      'THEOA rollback and recovery drill evidenced',
      'Release risk assessment accepted by human CAB',
      'Authenticated Human CAB decision recorded (non-AI)',
      'Separate deployment authority formally granted',
    ],
  ],
];

export const CAB_CHECKLIST_47: CabChecklistRequirement[] = (() => {
  const items: CabChecklistRequirement[] = [];
  let idx = 1;
  for (const [category, owner, reqs] of CAB_CHECKLIST_CATEGORIES) {
    for (const requirement of reqs) {
      items.push({
        itemId: `CAB-CHK-${String(idx).padStart(3, '0')}`,
        category,
        requirement,
        owner,
        status: 'MISSING_NOT_EVIDENCED',
        blockingDependency: 'Pending independent evidence capture & human reviewer sign-off',
      });
      idx += 1;
    }
  }
  return items;
})();

const POSTMAN_FOLDERS: Array<[string, string[]]> = [
  ['01 SYSTEM DISCOVERY', [
    'Authorised Integration Inventory',
    'API Endpoint Registry',
    'Authentication Configuration',
    'Service Identity Inventory',
    'Dependency Verification',
  ]],
  ['02 ANUBIS CYBERSECURITY', [
    'Transport Security Assessment',
    'Authentication Boundary Verification',
    'Authorisation Assessment',
    'API Security Configuration',
    'Threat Monitoring Interface',
    'Cybersecurity Health Assessment',
    'Resilience and Recovery Evidence',
  ]],
  ['03 MAAT SOVEREIGNTY', [
    'Australian Regulatory Register',
    'Privacy Control Mapping',
    'Data Classification Assessment',
    'Data Residency Evidence',
    'State and Territory Governance',
    'First Nations Data Governance',
  ]],
  ['04 THOTH EVIDENCE', [
    'Evidence Inventory',
    'Provenance Assessment',
    'Chain-of-Custody Review',
    'Ledger Integrity Assessment',
    'Cryptographic Verification Evidence',
    'Historical Assessment Review',
  ]],
  ['05 THEOA ARCHITECTURE', [
    'Service Dependency Mapping',
    'API Contract Reconciliation',
    'Configuration Compatibility',
    'Integration Health Evidence',
  ]],
  ['06 SUPABASE POSTGRESQL', [
    'Database Schema Inventory',
    'PostgreSQL Role Assessment',
    'RLS Configuration Review',
    'FORCE RLS Assessment',
    'Effective Privilege Review',
    'Database Ledger Assessment',
    'Mutation Boundary Verification',
  ]],
  ['07 SECURITY TESTING', [
    'Positive Security Test Register',
    'Negative Security Test Register',
    'Authentication Failure Evidence',
    'Authorisation Failure Evidence',
    'Input Validation Assessment',
    'Rate Limiting Evidence',
    'Sensitive Data Protection Review',
  ]],
  ['08 GOVERNANCE CAB', [
    'Evidence Admissibility Assessment',
    'Remediation Register',
    'Independent Verification Register',
    'Human CAB Decision Evidence',
    'Release Eligibility Assessment',
    'Final Security Disposition',
  ]],
];

export const POSTMAN_CONTRACTS_48: PostmanContractItem[] = (() => {
  const list: PostmanContractItem[] = [];
  let idx = 1;
  for (const [folder, names] of POSTMAN_FOLDERS) {
    for (const name of names) {
      list.push({
        id: `OMNI333-${String(idx).padStart(3, '0')}`,
        folder,
        name,
        transport: 'HTTPS_TLS_1_3_ONLY',
        methodPolicy: 'READ_ONLY_DEFAULT',
        scriptPolicy: 'NO_JAVASCRIPT_DECLARATIVE_ONLY',
        status: 'PROPOSED_CONTRACT_NOT_EXECUTED',
      });
      idx += 1;
    }
  }
  return list;
})();

export const RPC_EVIDENCE_REQUIREMENTS_20: RpcEvidenceRequirement[] = [
  { id: 'RPC-001', group: 'A. Function Identity & Config', requiredEvidence: 'Complete function signatures', purpose: 'Identify exact overloads', status: 'NOT_EVIDENCED' },
  { id: 'RPC-002', group: 'A. Function Identity & Config', requiredEvidence: 'Function definitions', purpose: 'Inspect actual enforcement logic', status: 'NOT_EVIDENCED' },
  { id: 'RPC-003', group: 'A. Function Identity & Config', requiredEvidence: 'Function owners', purpose: 'Determine privileged execution identity', status: 'NOT_EVIDENCED' },
  { id: 'RPC-004', group: 'A. Function Identity & Config', requiredEvidence: 'SECURITY DEFINER / INVOKER settings', purpose: 'Establish execution boundary', status: 'NOT_EVIDENCED' },
  { id: 'RPC-005', group: 'A. Function Identity & Config', requiredEvidence: 'Function search_path', purpose: 'Assess object-resolution safeguards', status: 'NOT_EVIDENCED' },
  { id: 'RPC-006', group: 'A. Function Identity & Config', requiredEvidence: 'Effective EXECUTE permissions', purpose: 'Identify callable principals', status: 'NOT_EVIDENCED' },
  { id: 'RPC-007', group: 'A. Function Identity & Config', requiredEvidence: 'Schema USAGE privileges', purpose: 'Confirm effective access', status: 'NOT_EVIDENCED' },
  { id: 'RPC-008', group: 'A. Function Identity & Config', requiredEvidence: 'Role membership and inheritance', purpose: 'Identify indirect permissions', status: 'NOT_EVIDENCED' },
  { id: 'RPC-009', group: 'A. Function Identity & Config', requiredEvidence: 'Function dependency inventory', purpose: 'Identify downstream privileged operations', status: 'NOT_EVIDENCED' },
  { id: 'RPC-010', group: 'A. Function Identity & Config', requiredEvidence: 'Approved caller inventory', purpose: 'Determine legitimate use', status: 'NOT_EVIDENCED' },
  { id: 'RPC-011', group: 'B. Human Authority & CAB Identity', requiredEvidence: 'Trusted identity issuer configuration', purpose: 'Establish identity origin', status: 'NOT_EVIDENCED' },
  { id: 'RPC-012', group: 'B. Human Authority & CAB Identity', requiredEvidence: 'Human authority claim contract', purpose: 'Define accepted claim semantics', status: 'NOT_EVIDENCED' },
  { id: 'RPC-013', group: 'B. Human Authority & CAB Identity', requiredEvidence: 'JWT signature and issuer validation configuration', purpose: 'Assess token authenticity', status: 'NOT_EVIDENCED' },
  { id: 'RPC-014', group: 'B. Human Authority & CAB Identity', requiredEvidence: 'Identity-to-reviewer binding', purpose: 'Confirm actual reviewer identity', status: 'NOT_EVIDENCED' },
  { id: 'RPC-015', group: 'B. Human Authority & CAB Identity', requiredEvidence: 'Reviewer eligibility rules', purpose: 'Verify voting authority', status: 'NOT_EVIDENCED' },
  { id: 'RPC-016', group: 'B. Human Authority & CAB Identity', requiredEvidence: 'Reviewer appointment evidence', purpose: 'Establish human accountability', status: 'NOT_EVIDENCED' },
  { id: 'RPC-017', group: 'B. Human Authority & CAB Identity', requiredEvidence: 'Service-role caller inventory', purpose: 'Determine service identity purpose', status: 'NOT_EVIDENCED' },
  { id: 'RPC-018', group: 'B. Human Authority & CAB Identity', requiredEvidence: 'Service-role approval restrictions', purpose: 'Assess automation boundaries', status: 'NOT_EVIDENCED' },
  { id: 'RPC-019', group: 'B. Human Authority & CAB Identity', requiredEvidence: 'Separation-of-duties requirements', purpose: 'Prevent self-approval', status: 'NOT_EVIDENCED' },
  { id: 'RPC-020', group: 'B. Human Authority & CAB Identity', requiredEvidence: 'Human decision authentication evidence', purpose: 'Establish decision provenance', status: 'NOT_EVIDENCED' },
];

export const RPC_BEHAVIORAL_TESTS_15: RpcBehavioralTest[] = [
  { id: 'RPC-T01', scenario: 'Anonymous caller attempts voting', requiredResult: 'Denied', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T02', scenario: 'Authenticated but ineligible caller attempts voting', requiredResult: 'Denied', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T03', scenario: 'Eligible human submits authorised vote (isolated staging + rollback only)', requiredResult: 'Accepted only under approved workflow', consequential: true, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T04', scenario: 'Unauthorised caller attempts text approval RPC', requiredResult: 'Denied', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T05', scenario: 'Service identity attempts to assert human authority', requiredResult: 'Denied unless independently authorised under human-bound workflow', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T06', scenario: 'Missing human authority claim', requiredResult: 'Denied', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T07', scenario: 'Forged human authority claim', requiredResult: 'Denied', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T08', scenario: 'Expired authentication token', requiredResult: 'Denied', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T09', scenario: 'Invalid token signature', requiredResult: 'Denied', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T10', scenario: 'Reviewer attempts self-approval contrary to policy', requiredResult: 'Denied', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T11', scenario: 'Duplicate vote submission', requiredResult: 'Handled per approved uniqueness & idempotency rules', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T12', scenario: 'Approval attempted without required evidence', requiredResult: 'Denied', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T13', scenario: 'Approval attempted against an ineligible CAB case', requiredResult: 'Denied', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T14', scenario: 'JSONB approval overload accessed by unauthorised role', requiredResult: 'Denied', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
  { id: 'RPC-T15', scenario: 'Unauthorised caller attempts approval through dependent SECURITY DEFINER function', requiredResult: 'Denied', consequential: false, executionState: 'NOT_EXECUTED', result: 'UNKNOWN' },
];

export const STEP_10_ACCEPTANCE_GATES: Step10Gate[] = [
  { gateId: 'G10-01', requirement: 'RPC function identities reconciled', disposition: 'UNKNOWN' },
  { gateId: 'G10-02', requirement: 'Effective permissions independently verified', disposition: 'NOT_EVIDENCED' },
  { gateId: 'G10-03', requirement: 'Legitimate callers established', disposition: 'UNKNOWN' },
  { gateId: 'G10-04', requirement: 'Human authority provenance verified', disposition: 'UNKNOWN' },
  { gateId: 'G10-05', requirement: 'SECURITY DEFINER boundaries verified', disposition: 'UNKNOWN' },
  { gateId: 'G10-06', requirement: 'Negative authorisation tests completed', disposition: 'NOT_EXECUTED' },
  { gateId: 'G10-07', requirement: 'Evidence provenance verified', disposition: 'NOT_EVIDENCED' },
  { gateId: 'G10-08', requirement: 'Independent reviewer appointed', disposition: 'NOT_EVIDENCED' },
  { gateId: 'G10-09', requirement: 'Remediation independently reassessed', disposition: 'NOT_EXECUTED' },
  { gateId: 'G10-10', requirement: 'Human CAB decision authenticated', disposition: 'NOT_EVIDENCED' },
];

export const REMEDIATION_REGISTER_13: RemediationItem[] = [
  { id: 'R10-001', control: 'SEC-019', finding: 'Effective direct CAB table privileges', objects: ['private.omni333_cab_cases', 'private.omni333_cab_reviewers', 'private.omni333_cab_votes'], observation: 'User-supplied inspection reports no effective direct privileges for anon, authenticated, or service_role.', owner: 'ANUBIS', action: 'Preserve supplied results and obtain independently attributable catalogue evidence.', requiredEvidence: 'Effective privilege output, DB identity, UTC timestamp, provenance.', status: 'REPORTED_OBSERVATION', closureCriteria: 'Independent verification of scoped privilege assertions.' },
  { id: 'R10-002', control: 'SEC-037', finding: 'Voting RPC execution permissions', objects: ['public.omni333_submit_cab_vote(...)'], observation: 'authenticated and service_role reportedly have EXECUTE.', owner: 'ANUBIS', action: 'Inspect exact signature, owner, grants, security mode, caller checks, and legitimate callers.', requiredEvidence: 'Function definition, ACLs, role memberships, caller inventory, negative tests.', status: 'UNKNOWN', closureCriteria: 'Demonstrate only eligible human CAB participants can produce authorised voting outcomes.' },
  { id: 'R10-003', control: 'SEC-037', finding: 'Alternative human approval RPC', objects: ['evidence.rpc_record_human_approval(uuid, text)'], observation: 'authenticated and service_role reportedly have EXECUTE.', owner: 'ANUBIS', action: 'Trace complete approval path and verify human identity binding.', requiredEvidence: 'Function definition, privileges, call graph, identity claims, behavioural tests.', status: 'UNKNOWN', closureCriteria: 'Independently demonstrate unauthorised callers cannot record human approval.' },
  { id: 'R10-004', control: 'SEC-020', finding: 'SECURITY DEFINER authority boundary', objects: ['public.omni333_submit_cab_vote(...)', 'evidence.rpc_record_human_approval(...)'], observation: 'SECURITY DEFINER execution context requires independent verification.', owner: 'ANUBIS', action: 'Verify function owner, effective execution identity, search_path, and dependencies.', requiredEvidence: 'pg_proc, pg_roles, pg_namespace, dependency graph.', status: 'UNKNOWN', closureCriteria: 'Confirm privileged execution cannot bypass human-authority requirements.' },
  { id: 'R10-005', control: 'SEC-008', finding: 'human_authority claim provenance', objects: ['evidence.is_human_authority()'], observation: 'Trusted issuer and claim validation rules not independently evidenced.', owner: 'MAAT', action: 'Identify trusted issuer, claim source, authentication process, and verification rules.', requiredEvidence: 'Identity contract, JWT validation config, controlled auth traces.', status: 'NOT_EVIDENCED', closureCriteria: 'Demonstrate claim cannot be self-asserted or substituted.' },
  { id: 'R10-006', control: 'SEC-009', finding: 'service_role access to approval functions', objects: ['evidence.is_human_authority()', 'public.omni333_submit_cab_vote(...)'], observation: 'service_role reportedly has EXECUTE on approval/authority RPCs.', owner: 'ANUBIS', action: 'Identify legitimate service callers and evaluate least-privilege necessity.', requiredEvidence: 'Caller inventory, approved architecture, usage logs.', status: 'UNKNOWN', closureCriteria: 'Human-reviewed least-privilege decision supported by caller evidence.' },
  { id: 'R10-007', control: 'SEC-018', finding: 'Application-principal authorisation behaviour', objects: ['anon', 'authenticated', 'service_role'], observation: 'Behavioural negative tests not yet executed in isolated staging.', owner: 'ANUBIS', action: 'Verify actual behaviour for authorised and unauthorised principals in isolated staging.', requiredEvidence: 'Authenticated test principal, expected denial, observed response.', status: 'NOT_EXECUTED', closureCriteria: 'All required negative tests demonstrate approved boundary.' },
  { id: 'R10-008', control: 'SEC-046', finding: 'Evidence provenance & Sentry scrubbing', objects: ['THOTH Ledger', 'Sentry Zero-Trust Ingest'], observation: 'Evidence provenance manifest incomplete; telemetry must never leak digests.', owner: 'THOTH', action: 'Register source, producer, collection method, UTC timestamp, SHA-256, and enforce Sentry scrubbing.', requiredEvidence: 'Authentic evidence manifest & Sentry zero-trust redaction proof.', status: 'NOT_EVIDENCED', closureCriteria: 'Evidence admissibility independently assessed.' },
  { id: 'R10-009', control: 'SEC-067', finding: 'Human reviewer identity', objects: ['private.omni333_cab_reviewers'], observation: 'Zero active reviewers reported in supplied release summary.', owner: 'MAAT', action: 'Verify appointed CAB reviewers and eligibility.', requiredEvidence: 'Approved reviewer roster, appointment authority, separation of duties.', status: 'NOT_EVIDENCED', closureCriteria: 'Authenticated eligible reviewers formally established.' },
  { id: 'R10-010', control: 'SEC-068', finding: 'Human CAB approval', objects: ['private.omni333_cab_votes'], observation: 'Zero votes; CAB decision remains NOT_EVIDENCED.', owner: 'MAAT', action: 'Verify required human decision workflow.', requiredEvidence: 'Authenticated decision record, reviewer authority, timestamp.', status: 'NOT_EVIDENCED', closureCriteria: 'Independently verified human CAB decision.' },
  { id: 'R10-011', control: 'SEC-066', finding: 'CAB checklist completeness', objects: ['47-Item CAB Checklist Inventory'], observation: '47 separately reported CAB checklist items missing.', owner: 'THOTH', action: 'Reconcile separate 47-item CAB checklist with authoritative manifest.', requiredEvidence: 'Exact identifiers, completeness register, provenance.', status: 'NOT_EVIDENCED', closureCriteria: 'All applicable CAB prerequisites independently reconciled.' },
  { id: 'R10-012', control: 'SEC-054', finding: 'Historical assessment preservation', objects: ['THOTH Append-Only Ledger'], observation: 'Append-only enforcement requires independent verification.', owner: 'THOTH', action: 'Preserve all prior FAIL, UNKNOWN, and BLOCKED assessments.', requiredEvidence: 'Append-only reassessment history and integrity verification.', status: 'UNKNOWN', closureCriteria: 'Independent confirmation reassessment never overwrites historical evidence.' },
  { id: 'R10-013', control: 'SEC-070', finding: 'Release eligibility', objects: ['OMNI-333 Production Gate'], observation: 'Project remains BLOCKED | UNKNOWN | HUMAN_CAB_ONLY | NO_GO_FOR_PRODUCTION.', owner: 'MAAT', action: 'Reconcile all security gates, independent verification, and human CAB decisions.', requiredEvidence: 'Complete release assessment and authenticated CAB decision.', status: 'BLOCKED', closureCriteria: 'Separate formal release authorisation after every prerequisite is satisfied.' },
];

const RAW_IR_55: Array<[string, string, string]> = [
  ['IR-001', 'A. Independence & Authority', 'Verify authenticated reviewer identity.'],
  ['IR-002', 'A. Independence & Authority', 'Verify formal reviewer appointment.'],
  ['IR-003', 'A. Independence & Authority', 'Verify independence from implementation.'],
  ['IR-004', 'A. Independence & Authority', 'Verify qualifications and assessment scope.'],
  ['IR-005', 'A. Independence & Authority', 'Record conflicts of interest.'],
  ['IR-006', 'A. Independence & Authority', 'Verify separation of duties.'],
  ['IR-007', 'B. PostgreSQL Security', 'Verify exact CAB table identities.'],
  ['IR-008', 'B. PostgreSQL Security', 'Verify schema USAGE permissions.'],
  ['IR-009', 'B. PostgreSQL Security', 'Verify direct table privileges.'],
  ['IR-010', 'B. PostgreSQL Security', 'Verify effective role privileges.'],
  ['IR-011', 'B. PostgreSQL Security', 'Verify role inheritance and memberships.'],
  ['IR-012', 'B. PostgreSQL Security', 'Verify TRUNCATE restrictions.'],
  ['IR-013', 'B. PostgreSQL Security', 'Verify privileged function dependencies.'],
  ['IR-014', 'C. RPC Authorisation', 'Verify complete RPC signatures.'],
  ['IR-015', 'C. RPC Authorisation', 'Verify function owners.'],
  ['IR-016', 'C. RPC Authorisation', 'Verify SECURITY DEFINER settings.'],
  ['IR-017', 'C. RPC Authorisation', 'Verify function search_path settings.'],
  ['IR-018', 'C. RPC Authorisation', 'Verify effective EXECUTE permissions.'],
  ['IR-019', 'C. RPC Authorisation', 'Identify legitimate RPC callers.'],
  ['IR-020', 'C. RPC Authorisation', 'Assess service_role necessity.'],
  ['IR-021', 'C. RPC Authorisation', 'Inspect approval and voting dependencies.'],
  ['IR-022', 'C. RPC Authorisation', 'Verify human_authority claim provenance.'],
  ['IR-023', 'C. RPC Authorisation', 'Verify authentication-to-reviewer binding.'],
  ['IR-024', 'D. Negative Security Testing', 'Verify anonymous access denial.'],
  ['IR-025', 'D. Negative Security Testing', 'Verify unauthorised authenticated access denial.'],
  ['IR-026', 'D. Negative Security Testing', 'Verify service identity approval restrictions.'],
  ['IR-027', 'D. Negative Security Testing', 'Verify forged authority claims are rejected.'],
  ['IR-028', 'D. Negative Security Testing', 'Verify missing authority claims are rejected.'],
  ['IR-029', 'D. Negative Security Testing', 'Verify expired or invalid authentication is rejected.'],
  ['IR-030', 'D. Negative Security Testing', 'Verify alternative approval paths cannot bypass human authority.'],
  ['IR-031', 'D. Negative Security Testing', 'Verify duplicate voting restrictions.'],
  ['IR-032', 'D. Negative Security Testing', 'Verify mandatory approval evidence requirements.'],
  ['IR-033', 'E. THOTH Evidence Integrity', 'Verify evidence identifiers.'],
  ['IR-034', 'E. THOTH Evidence Integrity', 'Verify authoritative evidence sources.'],
  ['IR-035', 'E. THOTH Evidence Integrity', 'Verify evidence producer identities.'],
  ['IR-036', 'E. THOTH Evidence Integrity', 'Verify authentic UTC timestamps.'],
  ['IR-037', 'E. THOTH Evidence Integrity', 'Verify collection methods.'],
  ['IR-038', 'E. THOTH Evidence Integrity', 'Verify SHA-256 artifact digests.'],
  ['IR-039', 'E. THOTH Evidence Integrity', 'Verify chain of custody.'],
  ['IR-040', 'E. THOTH Evidence Integrity', 'Verify historical assessment preservation.'],
  ['IR-041', 'F. MAAT Australian Governance', 'Verify applicable ASD ISM mappings.'],
  ['IR-042', 'F. MAAT Australian Governance', 'Verify relevant privacy requirements.'],
  ['IR-043', 'F. MAAT Australian Governance', 'Verify Australian sovereignty obligations.'],
  ['IR-044', 'F. MAAT Australian Governance', 'Verify accountable human reviewers.'],
  ['IR-045', 'F. MAAT Australian Governance', 'Verify legal applicability assessments.'],
  ['IR-046', 'F. MAAT Australian Governance', 'Verify human CAB authority.'],
  ['IR-047', 'G. Final Reconciliation', 'Reconcile SEC-001 through SEC-070.'],
  ['IR-048', 'G. Final Reconciliation', 'Reconcile AU-001 through AU-018.'],
  ['IR-049', 'G. Final Reconciliation', 'Reconcile the separate 47-item CAB checklist.'],
  ['IR-050', 'G. Final Reconciliation', 'Record every FAIL and UNKNOWN.'],
  ['IR-051', 'G. Final Reconciliation', 'Assign remediation ownership.'],
  ['IR-052', 'G. Final Reconciliation', 'Require independent reassessment.'],
  ['IR-053', 'G. Final Reconciliation', 'Preserve historical outcomes.'],
  ['IR-054', 'G. Final Reconciliation', 'Verify authenticated human CAB decisions.'],
  ['IR-055', 'G. Final Reconciliation', 'Verify production authority separately.'],
];

export const INDEPENDENT_REVIEW_55: IndependentReviewItem[] = RAW_IR_55.map(([id, section, requirement]) => ({
  id,
  section,
  requirement,
  status: 'NOT_EXECUTED',
}));

export const INDEPENDENT_REVIEW_SAMPLE: IndependentReviewItem[] = INDEPENDENT_REVIEW_55;

export const STEP_9_EVIDENCE_REGISTER: Step9EvidenceFinding[] = [
  { findingId: 'S9-001', finding: 'Direct CAB table privilege restrictions', status: 'USER_REPORTED', owner: 'ANUBIS' },
  { findingId: 'S9-002', finding: 'Voting RPC caller authorisation', status: 'UNKNOWN', owner: 'ANUBIS' },
  { findingId: 'S9-003', finding: 'Text approval RPC caller authorisation', status: 'UNKNOWN', owner: 'ANUBIS' },
  { findingId: 'S9-004', finding: 'SECURITY DEFINER authority boundary', status: 'UNKNOWN', owner: 'ANUBIS' },
  { findingId: 'S9-005', finding: 'Human authority claim provenance', status: 'NOT_EVIDENCED', owner: 'MAAT' },
  { findingId: 'S9-006', finding: 'Legitimate service_role callers', status: 'NOT_EVIDENCED', owner: 'THEOA' },
  { findingId: 'S9-007', finding: 'Independent behavioural verification', status: 'NOT_EXECUTED', owner: 'ANUBIS' },
  { findingId: 'S9-008', finding: 'Human CAB decision', status: 'NOT_EVIDENCED', owner: 'MAAT' },
];

export const STEP_11_ACCEPTANCE_GATES: Step11AcceptanceGate[] = [
  { gateId: 'G11-01', requirement: '70 security checks reconciled', status: 'NOT_EVIDENCED' },
  { gateId: 'G11-02', requirement: '18 governance controls assessed', status: 'UNKNOWN' },
  { gateId: 'G11-03', requirement: 'RPC authorisation verified', status: 'UNKNOWN' },
  { gateId: 'G11-04', requirement: 'Human-authority provenance verified', status: 'UNKNOWN' },
  { gateId: 'G11-05', requirement: '47 CAB items reconciled', status: 'NOT_EVIDENCED' },
  { gateId: 'G11-06', requirement: 'Independent reviewers appointed', status: 'NOT_EVIDENCED' },
  { gateId: 'G11-07', requirement: 'Evidence integrity verified', status: 'UNKNOWN' },
  { gateId: 'G11-08', requirement: 'Blocking findings resolved', status: 'BLOCKED' },
  { gateId: 'G11-09', requirement: 'CAB readiness independently accepted', status: 'NOT_EVIDENCED' },
];

export const MASTER_DELIVERABLES_12: MasterDeliverableRow[] = [
  { id: 'D01', title: 'Authorised integration inventory', owner: 'THEOA', specification: 'PREPARED', execution: 'NOT_EXECUTED', independentVerification: 'NOT_EVIDENCED', cabDecision: 'NOT_EVIDENCED', productionAuthority: false },
  { id: 'D02', title: 'Verified endpoint and authentication register', owner: 'THEOA', specification: 'PREPARED', execution: 'NOT_EXECUTED', independentVerification: 'NOT_EVIDENCED', cabDecision: 'NOT_EVIDENCED', productionAuthority: false },
  { id: 'D03', title: 'Supabase RPC identity inventory (Priority 1)', owner: 'ANUBIS', specification: 'PREPARED', execution: 'NOT_EXECUTED', independentVerification: 'NOT_EVIDENCED', cabDecision: 'NOT_EVIDENCED', productionAuthority: false },
  { id: 'D04', title: 'Effective privilege assessment (Priority 1)', owner: 'ANUBIS', specification: 'PREPARED', execution: 'NOT_EXECUTED', independentVerification: 'NOT_EVIDENCED', cabDecision: 'NOT_EVIDENCED', productionAuthority: false },
  { id: 'D05', title: 'Human-authority trust-boundary review', owner: 'MAAT', specification: 'PREPARED', execution: 'NOT_EXECUTED', independentVerification: 'NOT_EVIDENCED', cabDecision: 'NOT_EVIDENCED', productionAuthority: false },
  { id: 'D06', title: 'Complete 70-check verification matrix (V1.1)', owner: 'ANUBIS', specification: 'PREPARED', execution: 'NOT_EXECUTED', independentVerification: 'NOT_EVIDENCED', cabDecision: 'NOT_EVIDENCED', productionAuthority: false },
  { id: 'D07', title: 'Australian compliance control matrix (V1.1)', owner: 'MAAT', specification: 'PREPARED', execution: 'NOT_EXECUTED', independentVerification: 'NOT_EVIDENCED', cabDecision: 'NOT_EVIDENCED', productionAuthority: false },
  { id: 'D08', title: 'Independent review checklist (IR-001..055)', owner: 'THOTH', specification: 'PREPARED', execution: 'NOT_EXECUTED', independentVerification: 'NOT_EVIDENCED', cabDecision: 'NOT_EVIDENCED', productionAuthority: false },
  { id: 'D09', title: 'Remediation register (R10-001..013)', owner: 'ANUBIS', specification: 'PREPARED', execution: 'NOT_EXECUTED', independentVerification: 'NOT_EVIDENCED', cabDecision: 'NOT_EVIDENCED', productionAuthority: false },
  { id: 'D10', title: 'Evidence provenance and admissibility register', owner: 'THOTH', specification: 'PREPARED', execution: 'NOT_EXECUTED', independentVerification: 'NOT_EVIDENCED', cabDecision: 'NOT_EVIDENCED', productionAuthority: false },
  { id: 'D11', title: 'Human CAB readiness assessment (Step 11)', owner: 'MAAT', specification: 'PREPARED', execution: 'NOT_EXECUTED', independentVerification: 'NOT_EVIDENCED', cabDecision: 'NOT_EVIDENCED', productionAuthority: false },
  { id: 'D12', title: 'Final CAB submission package (Step 12)', owner: 'MAAT', specification: 'PREPARED', execution: 'NOT_EXECUTED', independentVerification: 'NOT_EVIDENCED', cabDecision: 'NOT_EVIDENCED', productionAuthority: false },
];

export const POSTMAN_WORKSPACE_COLLECTIONS_6: PostmanWorkspaceCollection[] = [
  {
    collectionId: '9573532-8fbc25f7-27c6-45d8-ac55-4a046ab9ea41',
    name: 'OMNI-333 AUSTRALIAN SOVEREIGNTY DATA GOVERNANCE FOUNDATION 0-1000',
    workstream: 'AU_SOVEREIGNTY_FOUNDATION',
    classification: 'USER_SUPPLIED_CONFIGURATION',
    executionState: 'NOT_EXECUTED',
    productionAuthority: false,
    isolationNote: 'Audit read-only first; reconcile against no-JavaScript declarative contract before execution.',
  },
  {
    collectionId: '9573532-83c72b8a-1a5b-4e3f-a6db-a3a7e8fb507b',
    name: 'OMNI-333 AUSTRALIAN SOVEREIGNTY DATA GOVERNANCE FOUNDATION 1001-1500',
    workstream: 'AU_SOVEREIGNTY_FOUNDATION',
    classification: 'USER_SUPPLIED_CONFIGURATION',
    executionState: 'NOT_EXECUTED',
    productionAuthority: false,
    isolationNote: 'Verify approved HTTPS origins and remove/report any embedded JS scripts.',
  },
  {
    collectionId: '9573532-c3d7b76d-8624-4639-b97e-7e41fbbc5314',
    name: 'OMNI-333 AUSTRALIAN SOVEREIGNTY DATA GOVERNANCE FOUNDATION — MAINTENANCE AGENTS + TEST RUNNERS',
    workstream: 'AU_SOVEREIGNTY_FOUNDATION',
    classification: 'USER_SUPPLIED_CONFIGURATION',
    executionState: 'NOT_EXECUTED',
    productionAuthority: false,
    isolationNote: 'Maintenance agents must never mutate database privileges or auto-promote UNKNOWN to PASS.',
  },
  {
    collectionId: '9573532-0380ec50-f2b1-4ab2-a2ea-872a8aa2c3e6',
    name: 'OMNI-333 BRAINMAP + UE5.9 — Classified Verification (NOT_EXECUTED)',
    workstream: 'ISOLATED_UE5_SIMULATION',
    classification: 'USER_SUPPLIED_CONFIGURATION',
    executionState: 'NOT_EXECUTED',
    productionAuthority: false,
    isolationNote: 'UE5.9 & MetaHuman simulation workstream strictly isolated — zero production security authority.',
  },
  {
    collectionId: '9573532-96e630e9-cec9-4f94-b023-a57aea78ec3d',
    name: 'OMNI-333 SI BRAINMAPPER UE5.9+6 PRO — Sovereign API Registry',
    workstream: 'ISOLATED_UE5_SIMULATION',
    classification: 'USER_SUPPLIED_CONFIGURATION',
    executionState: 'NOT_EXECUTED',
    productionAuthority: false,
    isolationNote: 'Read-only evidence consumer only; never issues CAB decisions.',
  },
  {
    collectionId: '9573532-e06f9ae8-2802-4686-b440-a4f9910ed2e3',
    name: 'OMNI-333 SI BRAINMAPPER UE6 PRO — Master Sovereign Intelligence',
    workstream: 'ISOLATED_UE5_SIMULATION',
    classification: 'USER_SUPPLIED_CONFIGURATION',
    executionState: 'NOT_EXECUTED',
    productionAuthority: false,
    isolationNote: 'Visual simulations never represent verified security compliance.',
  },
];

// Notion 113-Endpoint Zero-Trust Read-Only Matrix (total = 113 endpoints)
export const NOTION_ENDPOINT_DOMAINS_113: NotionEndpointDomain[] = [
  { id: 'notion-users-emojis', name: 'Notion API · Users & emojis', endpointCount: 4, accessClass: 'READ_ONLY_PERMITTED', guardianOwner: 'MAAT', tlsRequirement: 'HTTPS_TLS_1_3_ONLY', governancePolicy: 'Read-only directory inspection; redact operator email PII before logging.' },
  { id: 'notion-search-read', name: 'Notion API · Search & read pages', endpointCount: 7, accessClass: 'READ_ONLY_PERMITTED', guardianOwner: 'THOTH', tlsRequirement: 'HTTPS_TLS_1_3_ONLY', governancePolicy: 'Authorised read-only retrieval of governance docs; preserve provenance & UTC timestamps.' },
  { id: 'notion-databases-sources', name: 'Notion API · Databases & data sources', endpointCount: 4, accessClass: 'READ_ONLY_PERMITTED', guardianOwner: 'THOTH', tlsRequirement: 'HTTPS_TLS_1_3_ONLY', governancePolicy: 'Read-only schema & query inspection; never overwrite historical rows.' },
  { id: 'notion-comments', name: 'Notion API · Comments', endpointCount: 4, accessClass: 'READ_ONLY_PERMITTED', guardianOwner: 'THOTH', tlsRequirement: 'HTTPS_TLS_1_3_ONLY', governancePolicy: 'Read-only review comment ingestion; posting comments requires explicit human trigger.' },
  { id: 'notion-files-notes', name: 'Notion API · File uploads & meeting notes', endpointCount: 7, accessClass: 'READ_ONLY_PERMITTED', guardianOwner: 'THOTH', tlsRequirement: 'HTTPS_TLS_1_3_ONLY', governancePolicy: 'Verify SHA-256 on downloaded artifacts; never leak raw digests to external telemetry.' },
  { id: 'notion-views', name: 'Notion API · Views', endpointCount: 7, accessClass: 'READ_ONLY_PERMITTED', guardianOwner: 'THEOA', tlsRequirement: 'HTTPS_TLS_1_3_ONLY', governancePolicy: 'Read-only declarative view projection for CAB readiness dashboards.' },
  { id: 'notion-edit-pages', name: 'Notion API · Edit pages', endpointCount: 6, accessClass: 'MUTATION_BLOCKED_MODE_A', guardianOwner: 'ANUBIS', tlsRequirement: 'HTTPS_TLS_1_3_ONLY', governancePolicy: 'BLOCKED under ENFORCEMENT_MODE_A read-only policy; prevents silent overwriting of historical assessments.' },
  { id: 'notion-deletions', name: 'Notion API · Deletions', endpointCount: 3, accessClass: 'MUTATION_BLOCKED_MODE_A', guardianOwner: 'ANUBIS', tlsRequirement: 'HTTPS_TLS_1_3_ONLY', governancePolicy: 'HARD BLOCKED: Evidence deletion and audit trail truncation are non-negotiably prohibited.' },
  { id: 'notion-db-changes', name: 'Notion API · Database changes', endpointCount: 4, accessClass: 'MUTATION_BLOCKED_MODE_A', guardianOwner: 'ANUBIS', tlsRequirement: 'HTTPS_TLS_1_3_ONLY', governancePolicy: 'BLOCKED: Autonomous schema/record mutations prohibited (databaseWriteAuthority: 0.0).' },
  { id: 'notion-enterprise-org', name: 'Notion Enterprise Organization Administration & Audit', endpointCount: 67, accessClass: 'ENTERPRISE_AUDIT_READ_ONLY', guardianOwner: 'MAAT', tlsRequirement: 'HTTPS_TLS_1_3_ONLY', governancePolicy: 'Scoped read-only audit log & membership verification; RBAC mutations require HUMAN_CAB_ONLY.' },
];

export const CAB_DECISION_TEMPLATE_FIELDS: Array<{ field: string; value: string; note: string }> = [
  { field: 'Decision_Record_ID', value: 'NOT_ISSUED', note: 'Assigned only upon formal human CAB session' },
  { field: 'CAB_Case_ID', value: 'UNASSIGNED', note: 'Must match private.omni333_cab_cases entry' },
  { field: 'Submission_ID', value: 'OMNI333-STEP12-DRAFT', note: 'Specification handoff only' },
  { field: 'Decision_Scope', value: 'OMNI-333 AU_FED_SOVEREIGN Release Governance', note: 'ENFORCEMENT_MODE_A' },
  { field: 'Environment', value: 'ISOLATED_STAGING_ONLY', note: 'Production release blocked' },
  { field: 'Evidence_Bundle_ID', value: 'NOT_EVIDENCED', note: 'Never fabricate bundle IDs' },
  { field: 'Evidence_Bundle_SHA256', value: 'NOT_COMPUTED_REDACTION_ENFORCED', note: 'Never fabricate or leak digests to Sentry' },
  { field: 'Security_Assessment', value: 'UNKNOWN (70 SEC checks NOT_EXECUTED)', note: 'ANUBIS gate BLOCKED' },
  { field: 'Australian_Governance_Assessment', value: 'UNKNOWN (18 AU controls pending legal review)', note: "MA'AT gate BLOCKED" },
  { field: 'Independent_Verification', value: 'NOT_EVIDENCED (IR-001..IR-055 NOT_EXECUTED)', note: 'THOTH gate BLOCKED' },
  { field: 'Outstanding_Blockers', value: 'P1 Supabase RPCs; P2 70/18/47 reconciliation; P3 Reviewers; P4 Human CAB', note: '4 active release blockers' },
  { field: 'Human_Reviewer_Identity', value: 'NOT_APPOINTED', note: 'Zero active reviewers evidenced' },
  { field: 'Reviewer_Authority', value: 'HUMAN_CAB_ONLY', note: 'Model authority = 0.0' },
  { field: 'Reviewer_Authentication_Evidence', value: 'NOT_EVIDENCED', note: 'Trusted issuer unverified' },
  { field: 'Decision_Timestamp_UTC', value: 'NOT_RECORDED', note: 'Never fabricate timestamps' },
  { field: 'CAB_Decision', value: 'NOT_EVIDENCED', note: 'Permitted: APPROVED | REJECTED | DEFERRED | NOT_EVIDENCED' },
  { field: 'Decision_Rationale', value: 'NO_GO_FOR_PRODUCTION — prerequisites unsatisfied', note: 'Immutable until authenticated human decision' },
  { field: 'Approval_Signature_Reference', value: 'NONE', note: 'Never fabricate cryptographic signatures' },
  { field: 'Release_Authority', value: 'NONE (Deployment authority: 0.0)', note: 'Separate from CAB approval' },
  { field: 'Rollback_Requirements', value: 'REQUIRED_BEFORE_RELEASE', note: 'THEOA recovery proof pending' },
];

export const SCC_PILLARS: SccPillar[] = [
  {
    id: 'dana-rgs',
    principle: 'Unconditional Love / Respect (Dāna)',
    protocol: 'Responsible Generosity System (RGS)',
    metricName: 'G-Metric Privacy Provisioning',
    targetDescription: 'Abundant HE/SMPC compute budget prioritising data privacy over raw speed',
    currentValue: 150,
    unit: '% HE Headroom',
    frequencyHz: 432,
  },
  {
    id: 'integrity-fv',
    principle: 'Integrity / Accountability',
    protocol: 'Formal Verification (FV) & Tripartite Accountability (TAF)',
    metricName: 'Zero-Trust Formal Proof Gate',
    targetDescription: 'Mathematical proof of policy compliance; zero UNKNOWN-to-PASS shortcuts',
    currentValue: 100,
    unit: '% Gate Enforcement',
    frequencyHz: 528,
  },
  {
    id: 'resonance-hba',
    principle: 'Resonance / Harmonics',
    protocol: 'Harmonic Balancing Agents (HBA) & Impedance Modeling',
    metricName: 'Harmonic Stability Damping',
    targetDescription: 'Continuous latency oscillation damping across distributed mesh nodes',
    currentValue: 96.4,
    unit: '% Harmonic Balance',
    frequencyHz: 639,
  },
  {
    id: 'reflection-hfitl',
    principle: 'Reflection / Transparency',
    protocol: 'Human-Fruit-in-the-Loop (HFITL) & IEEE P7001 XAI',
    metricName: 'Human Sovereign Authority',
    targetDescription: 'Human CAB conscience retains 100% approval sovereignty; AI = 0.0',
    currentValue: 100,
    unit: '% Human Authority',
    frequencyHz: 741,
  },
  {
    id: 'grace-ogp',
    principle: 'Grace',
    protocol: 'Operational Grace Periods (OGP) & Circuit Breakers',
    metricName: 'Adaptive Recovery Window',
    targetDescription: 'Non-punitive remediation windows preventing cascading automation errors',
    currentValue: 45,
    unit: 's OGP Window',
    frequencyHz: 852,
  },
];
