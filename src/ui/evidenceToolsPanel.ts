import {
  AU_GOVERNANCE_CONTROLS_18,
  CAB_CHECKLIST_47,
  INDEPENDENT_REVIEW_55,
  MASTER_DELIVERABLES_12,
  NOTION_ENDPOINT_DOMAINS_113,
  POSTMAN_CONTRACTS_48,
  POSTMAN_WORKSPACE_COLLECTIONS_6,
  REMEDIATION_REGISTER_13,
  RPC_BEHAVIORAL_TESTS_15,
  RPC_EVIDENCE_REQUIREMENTS_20,
  SECURITY_CONTROLS_70,
  SECURITY_CSV_CONTRACT_V1_1_COLUMNS,
  STEP_11_ACCEPTANCE_GATES,
  STEP_9_EVIDENCE_REGISTER,
} from '../data/omni333Data.ts';
import { SENTRY_ENDPOINT_DOMAINS } from '../security/sentryZeroTrust.ts';
import {
  buildCsv,
  copyToClipboardWithFeedback,
  createEl as el,
  downloadTextFile,
  makeActionButton,
} from './consoleHelpers.ts';

export interface EvidenceToolsState {
  sourceLabel: string;
  inputText: string;
  expectedSha256: string;
  computedSha256: string;
  byteLength: number | null;
  captureUtc: string;
  selectedControlId: string;
  compareResult: 'NONE' | 'MATCH' | 'MISMATCH' | 'INVALID_EXPECTED';
  driftStatus: string;
  driftRows: Array<{ label: string; localCount: number; serverCount: number | string; ok: boolean }>;
  errorText: string;
  hashing: boolean;
}

export function createInitialEvidenceToolsState(): EvidenceToolsState {
  return {
    sourceLabel: 'pasted-utf8-artifact.txt',
    inputText: '',
    expectedSha256: '',
    computedSha256: '',
    byteLength: null,
    captureUtc: '',
    selectedControlId: 'SEC-001',
    compareResult: 'NONE',
    driftStatus: '',
    driftRows: [],
    errorText: '',
    hashing: false,
  };
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function constantTimeHexEqual(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function digestSha256Bytes(data: Uint8Array): Promise<string> {
  if (!globalThis.crypto?.subtle) {
    throw new Error('Web Crypto SubtleCrypto unavailable in this context.');
  }
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const hashBuf = await globalThis.crypto.subtle.digest('SHA-256', copy.buffer);
  return bytesToHex(new Uint8Array(hashBuf));
}

function evaluateComparison(computed: string, expectedRaw: string): EvidenceToolsState['compareResult'] {
  const expected = expectedRaw.trim().toLowerCase();
  if (!expected) return 'NONE';
  if (!/^[0-9a-f]{64}$/.test(expected)) return 'INVALID_EXPECTED';
  if (!computed) return 'NONE';
  return constantTimeHexEqual(computed, expected) ? 'MATCH' : 'MISMATCH';
}

function buildRecord31(state: EvidenceToolsState): Record<string, string> {
  const ctrl = SECURITY_CONTROLS_70.find((c) => c.checkId === state.selectedControlId) ?? SECURITY_CONTROLS_70[0];
  const hasRealHash = /^[0-9a-f]{64}$/.test(state.computedSha256);
  return {
    Check_ID: ctrl.checkId,
    Domain: ctrl.domain,
    Verification_Requirement: ctrl.verificationRequirement,
    Australian_Framework: ctrl.framework,
    Framework_Control_ID: ctrl.frameworkControlId,
    Control_Owner: ctrl.owner,
    Human_Accountable_Role: ctrl.humanAccountableRole,
    Applicability: ctrl.applicability,
    Applicability_Basis: 'REQUIRES_QUALIFIED_HUMAN_REVIEW',
    Authoritative_Source: 'NOT_PROVIDED',
    Source_Version: 'V1.1',
    Execution_State: 'NOT_EXECUTED',
    Assessment_Result: 'UNKNOWN',
    Gate_State: ctrl.gateState,
    Expected_Criteria: ctrl.requiredEvidence,
    Observed_Result: hasRealHash ? `SHA-256 computed client-side over ${state.byteLength} real bytes (${state.sourceLabel}).` : 'NOT_OBSERVED',
    Evidence_ID: 'NOT_EVIDENCED',
    Evidence_Source: hasRealHash ? state.sourceLabel : 'NOT_PROVIDED',
    Evidence_Producer: hasRealHash ? 'WEB_CRYPTO_SHA256_CLIENT_HASHER' : 'NOT_PROVIDED',
    Evidence_Capture_UTC: hasRealHash ? state.captureUtc : 'NOT_CAPTURED',
    Collection_Method: hasRealHash ? 'LOCAL_BROWSER_BYTE_DIGEST' : 'NOT_EXECUTED',
    Evidence_Environment: 'LOCAL_STAGING_READ_ONLY',
    Artifact_SHA256: hasRealHash ? state.computedSha256 : 'NOT_COMPUTED',
    Chain_Of_Custody: 'UNVERIFIED_DRAFT_REQUIRES_HUMAN_CAB_INTAKE',
    Independent_Verification: 'NOT_EVIDENCED',
    Failure_Reason: 'NONE_RECORDED',
    Remediation: 'Attach authentic signed artifact & appoint independent reviewer.',
    Reviewer: 'NOT_ASSIGNED',
    Review_Timestamp_UTC: 'NOT_REVIEWED',
    CAB_Decision: 'NOT_EVIDENCED',
    Approval_Authority: 'HUMAN_CAB_ONLY',
  };
}

export function renderEvidenceToolsCard(
  state: EvidenceToolsState,
  onRerender: () => void,
): HTMLElement {
  const card = el('div', 'omni-card omni-card--accent');
  const head = el('div', 'omni-row-between');
  const titleWrap = el('div', 'omni-stack-sm');
  titleWrap.append(
    el('h4', 'omni-h4', 'THOTH Authentic SHA-256 Byte Hasher · 31-Col Evidence Drafter · Live Drift Audit'),
    el(
      'p',
      'omni-muted-xs',
      'Computes real FIPS 180-4 SHA-256 digests via Web Crypto over actual pasted or uploaded artifact bytes. Never fabricates Evidence IDs, reviewers, or approvals (NO_GO_FOR_PRODUCTION).',
    ),
  );
  head.appendChild(titleWrap);
  card.appendChild(head);

  // Row 1: Control selector + file upload + expected hash
  const controlsRow = el('div', 'omni-input-row');
  const sel = document.createElement('select');
  sel.className = 'omni-select';
  sel.setAttribute('aria-label', 'Target security control for 31-column draft');
  for (const c of SECURITY_CONTROLS_70) {
    const opt = document.createElement('option');
    opt.value = c.checkId;
    opt.textContent = `${c.checkId} · ${c.domain} (${c.owner})`;
    opt.selected = c.checkId === state.selectedControlId;
    sel.appendChild(opt);
  }
  sel.addEventListener('change', () => {
    state.selectedControlId = sel.value;
    onRerender();
  });

  const fileInput = document.createElement('input');
  fileInput.type = 'file';
  fileInput.className = 'omni-file-input';
  fileInput.setAttribute('aria-label', 'Choose local artifact file to hash');
  fileInput.addEventListener('change', async () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    state.hashing = true;
    state.errorText = '';
    onRerender();
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      state.sourceLabel = file.name;
      state.byteLength = buf.byteLength;
      state.computedSha256 = await digestSha256Bytes(buf);
      state.captureUtc = new Date().toISOString();
      state.compareResult = evaluateComparison(state.computedSha256, state.expectedSha256);
    } catch (e) {
      state.errorText = e instanceof Error ? e.message : 'File hashing failed';
    } finally {
      state.hashing = false;
      onRerender();
    }
  });

  controlsRow.append(sel, fileInput);
  card.appendChild(controlsRow);

  // Row 2: Textarea for pasting bytes
  const ta = el('textarea', 'omni-textarea omni-textarea--sm') as HTMLTextAreaElement;
  ta.value = state.inputText;
  ta.placeholder = 'Paste raw artifact text (UTF-8) to compute its real SHA-256 digest, or pick a local file above...';
  ta.addEventListener('input', () => {
    state.inputText = ta.value;
  });
  card.appendChild(ta);

  // Row 3: Expected digest compare input + action buttons
  const expRow = el('div', 'omni-input-row');
  const expInput = el('input', 'omni-input') as HTMLInputElement;
  expInput.value = state.expectedSha256;
  expInput.placeholder = 'Optional expected 64-hex SHA-256 digest to compare (constant-time XOR check)';
  expInput.addEventListener('input', () => {
    state.expectedSha256 = expInput.value;
  });
  const hashBtn = makeActionButton(state.hashing ? 'Hashing...' : 'Compute Real SHA-256', 'emerald', async () => {
    state.hashing = true;
    state.errorText = '';
    onRerender();
    try {
      const bytes = new TextEncoder().encode(ta.value);
      state.sourceLabel = 'pasted-utf8-artifact.txt';
      state.byteLength = bytes.byteLength;
      state.computedSha256 = await digestSha256Bytes(bytes);
      state.captureUtc = new Date().toISOString();
      state.expectedSha256 = expInput.value;
      state.compareResult = evaluateComparison(state.computedSha256, state.expectedSha256);
    } catch (e) {
      state.errorText = e instanceof Error ? e.message : 'Hashing failed';
    } finally {
      state.hashing = false;
      onRerender();
    }
  });
  const clearBtn = makeActionButton('Clear', 'ghost', () => {
    state.inputText = '';
    state.expectedSha256 = '';
    state.computedSha256 = '';
    state.byteLength = null;
    state.captureUtc = '';
    state.compareResult = 'NONE';
    state.errorText = '';
    onRerender();
  });
  expRow.append(expInput, hashBtn, clearBtn);
  card.appendChild(expRow);

  if (state.errorText) {
    card.appendChild(el('div', 'omni-alert omni-alert--danger', state.errorText));
  }

  if (state.computedSha256) {
    const tone =
      state.compareResult === 'MATCH'
        ? 'omni-alert--emerald'
        : state.compareResult === 'MISMATCH' || state.compareResult === 'INVALID_EXPECTED'
          ? 'omni-alert--danger'
          : 'omni-alert--cyan';
    const cmpLabel =
      state.compareResult === 'MATCH'
        ? ' · DIGEST MATCH'
        : state.compareResult === 'MISMATCH'
          ? ' · DIGEST MISMATCH'
          : state.compareResult === 'INVALID_EXPECTED'
            ? ' · EXPECTED MUST BE 64 HEX CHARS'
            : '';
    card.appendChild(
      el(
        'div',
        `omni-alert ${tone}`,
        `SHA-256 (${state.sourceLabel}, ${state.byteLength} bytes, ${state.captureUtc}): ${state.computedSha256}${cmpLabel}`,
      ),
    );
  }

  // Export & Drift Check Row
  const actionsRow = el('div', 'omni-chip-row');
  const cpDraft = el('button', 'omni-btn omni-btn--ghost', 'Copy 31-Col Draft JSON');
  cpDraft.type = 'button';
  cpDraft.addEventListener('click', () => {
    void copyToClipboardWithFeedback(
      JSON.stringify(buildRecord31(state), null, 2),
      cpDraft,
      'Copy 31-Col Draft JSON',
    );
  });
  const dlDraftCsv = makeActionButton('Download 31-Col CSV', 'cyan', () => {
    const rec = buildRecord31(state);
    const csv = buildCsv(
      SECURITY_CSV_CONTRACT_V1_1_COLUMNS,
      [SECURITY_CSV_CONTRACT_V1_1_COLUMNS.map((k) => rec[k] ?? '')],
    );
    downloadTextFile(`omni333_${state.selectedControlId.toLowerCase()}_evidence_draft_31col.csv`, csv, 'text/csv;charset=utf-8');
  });
  const driftBtn = makeActionButton('Run Live Drift Audit', 'gold', async () => {
    state.driftStatus = 'Auditing live server vs local counts...';
    onRerender();
    try {
      const [govRes, notionRes, sentryRes] = await Promise.all([
        fetch('/api/governance/summary').then((r) => r.json()),
        fetch('/api/notion/config').then((r) => r.json()),
        fetch('/api/sentry/config').then((r) => r.json()),
      ]);
      const c = govRes.counts || {};
      const localSentry = SENTRY_ENDPOINT_DOMAINS.reduce((s, d) => s + d.endpointCount, 0);
      const localNotion = NOTION_ENDPOINT_DOMAINS_113.reduce((s, d) => s + d.endpointCount, 0);
      const localNotionBlocked = NOTION_ENDPOINT_DOMAINS_113
        .filter((d) => d.accessClass === 'MUTATION_BLOCKED_MODE_A')
        .reduce((s, d) => s + d.endpointCount, 0);
      const pairs: Array<[string, number, number | undefined]> = [
        ['SEC Controls', SECURITY_CONTROLS_70.length, c.securityControls],
        ['AU Governance', AU_GOVERNANCE_CONTROLS_18.length, c.auGovernanceControls],
        ['CAB Checklist (Separate)', CAB_CHECKLIST_47.length, c.separateCabChecklist],
        ['Postman v2.1', POSTMAN_CONTRACTS_48.length, c.postmanContracts],
        ['Independent Review (IR)', INDEPENDENT_REVIEW_55.length, c.independentReviewChecks],
        ['Workspace Collections', POSTMAN_WORKSPACE_COLLECTIONS_6.length, c.workspaceCollections],
        ['Remediation (R10)', REMEDIATION_REGISTER_13.length, c.remediationItems],
        ['RPC Evidence (RPC)', RPC_EVIDENCE_REQUIREMENTS_20.length, c.rpcEvidenceRequirements],
        ['RPC Tests (RPC-T)', RPC_BEHAVIORAL_TESTS_15.length, c.rpcBehavioralTests],
        ['Step 9 Findings', STEP_9_EVIDENCE_REGISTER.length, c.step9EvidenceFindings],
        ['Step 11 Gates', STEP_11_ACCEPTANCE_GATES.length, c.step11AcceptanceGates],
        ['Master Deliverables', MASTER_DELIVERABLES_12.length, c.masterDeliverables],
        ['Sentry Endpoints', localSentry, sentryRes.totalEndpoints],
        ['Notion Total', localNotion, notionRes.totalEndpoints],
        ['Notion Blocked', localNotionBlocked, notionRes.blockedMutationEndpoints],
      ];
      state.driftRows = pairs.map(([label, localCount, serverCount]) => ({
        label,
        localCount,
        serverCount: serverCount ?? 'MISSING',
        ok: serverCount === localCount,
      }));
      const mismatches = state.driftRows.filter((r) => !r.ok).length;
      state.driftStatus =
        mismatches === 0
          ? `ZERO DRIFT — ${state.driftRows.length}/${state.driftRows.length} separated inventories match live server exactly.`
          : `DRIFT DETECTED — ${mismatches} inventory count mismatch(es) require reconciliation.`;
    } catch (e) {
      state.driftStatus = `Drift audit failed: ${e instanceof Error ? e.message : 'Network error'}`;
      state.driftRows = [];
    }
    onRerender();
  });

  actionsRow.append(cpDraft, dlDraftCsv, driftBtn);
  card.appendChild(actionsRow);

  if (state.driftStatus) {
    const allOk = state.driftRows.length > 0 && state.driftRows.every((r) => r.ok);
    card.appendChild(el('div', `omni-alert ${allOk ? 'omni-alert--emerald' : 'omni-alert--danger'}`, state.driftStatus));
    if (state.driftRows.length > 0) {
      const grid = el('div', 'omni-suite-grid');
      for (const row of state.driftRows) {
        const item = el('div', `omni-suite-item ${row.ok ? 'omni-suite-item--ok' : 'omni-suite-item--fail'}`);
        const top = el('div', 'omni-row-between');
        top.append(
          el('span', 'omni-strong', row.label),
          el('span', row.ok ? 'omni-text-emerald' : 'omni-text-danger', row.ok ? 'MATCH' : 'DRIFT'),
        );
        item.append(top, el('div', 'omni-muted-xs', `Local: ${row.localCount} · Server: ${row.serverCount}`));
        grid.appendChild(item);
      }
      card.appendChild(grid);
    }
  }

  return card;
}
