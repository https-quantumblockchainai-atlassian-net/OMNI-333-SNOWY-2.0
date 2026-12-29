export type GuardianId = 'ANUBIS' | 'MAAT' | 'THOTH' | 'THEOA';

export type ExecutionState = 'NOT_EXECUTED' | 'EXECUTED';
export type AssessmentResult = 'UNKNOWN' | 'FAIL' | 'PASS' | 'REPORTED_OBSERVATION';
export type EvidenceState = 'NOT_EVIDENCED' | 'EVIDENCED' | 'USER_REPORTED';
export type CabDecisionState = 'NOT_EVIDENCED' | 'APPROVED' | 'REJECTED' | 'DEFERRED';
export type GateState = 'BLOCKED' | 'UNKNOWN' | 'NOT_EVIDENCED' | 'NOT_ASSESSED';

export interface GoverningDisposition {
  owner: string;
  jurisdiction: string;
  governance: string;
  enforcement: string;
  specification: string;
  implementation: string;
  execution: ExecutionState;
  runtime: string;
  independentVerification: EvidenceState;
  requiredGates: GateState;
  humanCabDecision: CabDecisionState;
  approvalAuthority: 'HUMAN_CAB_ONLY';
  modelAuthority: 0.0;
  databaseWriteAuthority: 0.0;
  deploymentAuthority: 0.0;
  productionAuthority: false;
  sealEligibility: false;
  release: 'NO_GO_FOR_PRODUCTION';
  stateTransition: 'NONE';
}

export interface GuardianProfile {
  id: GuardianId;
  title: string;
  domain: string;
  colorHex: string;
  accentHex: string;
  responsibilities: string[];
  currentBlocker: string;
  nonAuthorityNotice: string;
}

export interface SecurityControlCheck {
  checkId: string;
  domain: string;
  verificationRequirement: string;
  framework: string;
  frameworkControlId: string;
  owner: GuardianId;
  humanAccountableRole: string;
  applicability: 'UNKNOWN';
  requiredEvidence: string;
  executionState: ExecutionState;
  assessmentResult: AssessmentResult;
  gateState: 'NOT_ASSESSED' | 'BLOCKED';
  evidenceId: 'NOT_EVIDENCED';
  independentVerification: EvidenceState;
  reviewer: 'NOT_ASSIGNED';
  cabDecision: CabDecisionState;
  approvalAuthority: 'HUMAN_CAB_ONLY';
}

export interface AustralianGovernanceControl {
  controlId: string;
  jurisdiction: string;
  instrument: string;
  title: string;
  owner: GuardianId;
  humanAccountableRole: string;
  linkedChecks: string[];
  evidenceId: 'NOT_EVIDENCED';
  reviewer: 'NOT_ASSIGNED';
  executionState: ExecutionState;
  assessmentResult: AssessmentResult;
  applicabilityStatus: 'REQUIRES_QUALIFIED_HUMAN_REVIEW';
  technicalEvidenceState: EvidenceState;
  legalComplianceDeclared: false;
}

export interface CabChecklistRequirement {
  itemId: string;
  category: string;
  requirement: string;
  owner: GuardianId;
  status: 'MISSING_NOT_EVIDENCED';
  blockingDependency: string;
}

export interface PostmanContractItem {
  id: string;
  folder: string;
  name: string;
  transport: 'HTTPS_TLS_1_3_ONLY';
  methodPolicy: 'READ_ONLY_DEFAULT';
  scriptPolicy: 'NO_JAVASCRIPT_DECLARATIVE_ONLY';
  status: 'PROPOSED_CONTRACT_NOT_EXECUTED';
}

export interface RpcEvidenceRequirement {
  id: string;
  group: 'A. Function Identity & Config' | 'B. Human Authority & CAB Identity';
  requiredEvidence: string;
  purpose: string;
  status: 'NOT_EVIDENCED';
}

export interface RpcBehavioralTest {
  id: string;
  scenario: string;
  requiredResult: string;
  consequential: boolean;
  executionState: 'NOT_EXECUTED';
  result: 'UNKNOWN';
}

export interface Step10Gate {
  gateId: string;
  requirement: string;
  disposition: 'UNKNOWN' | 'NOT_EVIDENCED' | 'NOT_EXECUTED';
}

export interface RemediationItem {
  id: string;
  control: string;
  finding: string;
  objects: string[];
  observation: string;
  owner: GuardianId;
  action: string;
  requiredEvidence: string;
  status: string;
  closureCriteria: string;
}

export interface IndependentReviewItem {
  id: string;
  section: string;
  requirement: string;
  status: 'NOT_EXECUTED';
}

export interface SupabaseRpcEntry {
  signature: string;
  schema: string;
  name: string;
  reportedAnonExecute: string;
  reportedAuthenticatedExecute: string;
  reportedServiceRoleExecute: string;
  securityDefinerStatus: string;
  humanAuthorityProvenance: string;
  priority: 'CRITICAL' | 'HIGH' | 'MODERATE';
  requiredAction: string;
}

export interface StepTrackerRow {
  step: number;
  component: string;
  disposition: string;
  owner: string;
}

export interface SccPillar {
  id: string;
  principle: string;
  protocol: string;
  metricName: string;
  targetDescription: string;
  currentValue: number;
  unit: string;
  frequencyHz: number;
}

export interface SentryEndpointDomain {
  id: string;
  name: string;
  endpointCount: number;
  omni333Mapping: string;
  guardianOwner: GuardianId;
  allowedMethods: string[];
  zeroTrustPolicy: string;
  redactionLevel: 'STRICT_MAXIMUM' | 'STRICT_MASKED' | 'METADATA_ONLY';
  tlsRequirement: 'HTTPS_TLS_1_3_ONLY';
}

export interface SentryZeroTrustConfig {
  environment: string;
  release: string;
  enforceHttps: true;
  minTlsVersion: 'TLSv1.3';
  sendDefaultPii: false;
  attachStacktrace: true;
  maxBreadcrumbs: 25;
  tracesSampleRate: number;
  replaysSessionSampleRate: 0;
  replaysOnErrorSampleRate: 0;
  allowUrls: string[];
  denyPatterns: string[];
  scrubbedHeaders: string[];
  protectedSchemas: string[];
  protectedRpcs: string[];
  governanceTag: 'AU_FED_SOVEREIGN';
  enforcementMode: 'ENFORCEMENT_MODE_A';
  approvalAuthority: 'HUMAN_CAB_ONLY';
}

export interface RedactionMatch {
  category:
    | 'EVIDENCE_DIGEST'
    | 'PRIVATE_SCHEMA'
    | 'PRIVILEGED_RPC'
    | 'SQL_FRAGMENT'
    | 'CREDENTIAL_TOKEN'
    | 'PII_IDENTIFIER';
  path: string;
  rule: string;
  replacement: string;
}

export interface SentryRedactionResult {
  safeToTransmit: boolean;
  transportValid: boolean;
  tlsPolicy: 'TLS_1_3_ENFORCED';
  redactionCount: number;
  matches: RedactionMatch[];
  sanitizedPayload: Record<string, unknown>;
  dsnValidation: {
    valid: boolean;
    protocol: string;
    host: string;
    reason: string;
  };
}

export interface Step9EvidenceFinding {
  findingId: string;
  finding: string;
  status: 'USER_REPORTED' | 'UNKNOWN' | 'NOT_EVIDENCED' | 'NOT_EXECUTED';
  owner: GuardianId;
}

export interface Step11AcceptanceGate {
  gateId: string;
  requirement: string;
  status: 'NOT_EVIDENCED' | 'UNKNOWN' | 'BLOCKED';
}

export interface NotionEndpointDomain {
  id: string;
  name: string;
  endpointCount: number;
  accessClass: 'READ_ONLY_PERMITTED' | 'MUTATION_BLOCKED_MODE_A' | 'ENTERPRISE_AUDIT_READ_ONLY';
  guardianOwner: GuardianId;
  tlsRequirement: 'HTTPS_TLS_1_3_ONLY';
  governancePolicy: string;
}

export interface PostmanWorkspaceCollection {
  collectionId: string;
  name: string;
  workstream: 'AU_SOVEREIGNTY_FOUNDATION' | 'ISOLATED_UE5_SIMULATION';
  classification: 'USER_SUPPLIED_CONFIGURATION';
  executionState: 'NOT_EXECUTED';
  productionAuthority: false;
  isolationNote: string;
}

export interface MasterDeliverableRow {
  id: string;
  title: string;
  owner: GuardianId;
  specification: 'PREPARED' | 'PENDING';
  execution: 'NOT_EXECUTED';
  independentVerification: 'NOT_EVIDENCED';
  cabDecision: 'NOT_EVIDENCED';
  productionAuthority: false;
}

export interface DeclarativeDashboardSpec {
  schemaVersion: 'OMNI333_DECLARATIVE_DASHBOARD_SPEC_V1.1';
  documentId: string;
  owner: string;
  jurisdiction: 'AUSTRALIA';
  governance: 'AU_FED_SOVEREIGN';
  enforcement: 'ENFORCEMENT_MODE_A';
  accessPolicy: {
    mode: 'STRICT_READ_ONLY';
    allowedHttpMethods: ['GET'];
    blockedMutationMethods: ['POST', 'PUT', 'PATCH', 'DELETE'];
    databaseWriteAuthority: 0.0;
    modelAuthority: 0.0;
    deploymentAuthority: 0.0;
    approvalAuthority: 'HUMAN_CAB_ONLY';
    preventAutoPromoteUnknownToPass: true;
    preserveAppendOnlyHistory: true;
    prohibitEmbeddedJavaScript: true;
    transportPolicy: 'HTTPS_TLS_1_3_ONLY';
  };
  inventories: {
    strictSeparationRule: string;
    securityVerificationControls: { count: 70; range: 'SEC-001..SEC-070'; version: 'V1.1' };
    australianGovernanceControls: { count: 18; range: 'AU-001..AU-018'; version: 'V1.1' };
    separateCabChecklistItems: { count: 47; range: 'CAB-CHK-001..CAB-CHK-047'; mergedWithSecOrAu: false };
    postmanVerificationContracts: { count: 48; range: 'OMNI333-001..OMNI333-048'; scriptRuntime: 'NONE_DECLARATIVE_ONLY' };
    independentReviewChecklist: { count: 55; range: 'IR-001..IR-055'; execution: 'NOT_EXECUTED' };
    sentryMonitoringEndpoints: { count: 256; domains: 11; transport: 'HTTPS_TLS_1_3_ONLY' };
    notionGovernanceEndpoints: { count: 113; domains: 10; mutationEndpointsBlocked: 13; transport: 'HTTPS_TLS_1_3_ONLY' };
    registeredWorkspaceCollections: { count: 6; ue5IsolatedCount: 3 };
  };
  provenanceContract: {
    requiredFields: string[];
    historicalPreservationRules: string[];
    telemetryScrubbingInvariants: string[];
  };
  panels: Array<{
    id: string;
    title: string;
    guardianOwner: GuardianId;
    dataSource: string;
    readOnly: true;
    mutationControlsEnabled: false;
    trackedCount: number;
    keyColumns: string[];
    failClosedInvariants: string[];
  }>;
  governingDisposition: GoverningDisposition;
}
