import {
  AU_GOVERNANCE_CONTROLS_18,
  CAB_CHECKLIST_47,
  CAB_DECISION_TEMPLATE_FIELDS,
  FRAMEWORK_REFERENCE_KEY,
  GOVERNING_DISPOSITION,
  GUARDIANS,
  INDEPENDENT_REVIEW_55,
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
} from '../data/omni333Data.ts';
import {
  DECLARATIVE_DASHBOARD_SPEC,
  generateAuMatrixCsvV1_1,
  generateIndependentReview55Text,
  generatePostmanHandoffV1_3Text,
  generatePostmanV2_1CollectionJson,
  generateSecurityCsvV1_1,
} from '../data/declarativeDashboardSpec.ts';
import {
  DEFAULT_SENTRY_ZERO_TRUST_CONFIG,
  SAMPLE_RAW_TELEMETRY_EVENT,
  SENTRY_ENDPOINT_DOMAINS,
  generateSentryServerConfigSnippet,
} from '../security/sentryZeroTrust.ts';
import {
  SNOWY2_HARDENING_CHECKLIST,
  SNOWY2_METADATA,
  SNOWY2_PLANES,
} from '../data/snowy2Spec.ts';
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
} from '../data/snowy2FullSpec.ts';
import type { GuardianId, SentryRedactionResult } from '../types.ts';
import type { OmniConstellationScene } from '../scene/OmniConstellationScene.ts';
import {
  buildCsv,
  downloadTextFile,
  makeActionButton,
  makeChipButton,
} from './consoleHelpers.ts';
import {
  createInitialSqlSuiteState,
  renderSqlCatalogSuiteCard,
} from './sqlCatalogSuitePanel.ts';
import {
  runAllOmni333ReadOnlyChecks,
  type SuiteCheckResult,
} from './suiteRunner.ts';
import { validateReadOnlyCatalogSql, type RpcTargetId } from './sqlCatalogSuite.ts';
import {
  createInitialEvidenceToolsState,
  renderEvidenceToolsCard,
} from './evidenceToolsPanel.ts';
import {
  generatePlaneCPythonRunner,
  generatePlaneCTypeScriptRunner,
} from './planeCRunners.ts';
import {
  searchAllOmni333Inventories,
  type GlobalSearchHit,
} from './globalSearch.ts';

export type ConsoleTabId = 'dashboard' | 'sentry' | 'governance' | 'ue5wolfram' | 'scc' | 'ai';

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function makeBadge(text: string, tone: 'danger' | 'gold' | 'emerald' | 'cyan' | 'muted' = 'muted'): HTMLElement {
  return el('span', `omni-badge omni-badge--${tone}`, text);
}

function isSafeExternalUrl(raw: unknown): raw is string {
  if (typeof raw !== 'string') return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function isSafeMediaDataUrl(raw: unknown, prefix: 'image/' | 'audio/' | 'video/'): raw is string {
  if (typeof raw !== 'string') return false;
  return raw.startsWith(`data:${prefix}`) && raw.includes(';base64,');
}

async function copyText(text: string, btn: HTMLButtonElement, defaultLabel: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
    window.setTimeout(() => {
      btn.textContent = defaultLabel;
    }, 1600);
  } catch {
    btn.textContent = 'Copy Failed';
    window.setTimeout(() => {
      btn.textContent = defaultLabel;
    }, 1600);
  }
}

export class CommandConsole {
  private scene: OmniConstellationScene;
  private root: HTMLElement;
  private dockEl!: HTMLElement;
  private dockBody!: HTMLElement;
  private toggleBtn!: HTMLButtonElement;
  private audioBtn!: HTMLButtonElement;
  private tabButtons = new Map<ConsoleTabId, HTMLButtonElement>();

  private isOpen = false;
  private activeTab: ConsoleTabId = 'dashboard';
  private activeGuardian: GuardianId = 'ANUBIS';
  private activeTelemetrySubTab: 'sentry' | 'notion' = 'sentry';
  private activeInventoryView:
    | 'sec70'
    | 'au18'
    | 'cab47'
    | 'postman48'
    | 'ir55'
    | 'collections'
    | 'rpcs'
    | 'snowy2'
    | 'disposition' = 'sec70';
  private activeSnowyArtifactId = SNOWY2_ALL_ARTIFACTS[0].id;
  private activeUe5SubTab: 'overview' | 'planeA' | 'planeB' | 'planeC' | 'planeD' = 'overview';
  private isExpandedDock = false;
  private wolframDecision: 'Withheld' | 'ApprovedWithQualifications' | 'Approved' = 'Withheld';
  private wolframIsoUtc = '2026-12-29T00:00:00.000Z';
  private wolframResult: Record<string, unknown> | null = null;
  private wolframPending = false;
  private wolframError = '';
  private activeAiSubTab: 'chat' | 'semantic' | 'grounding' | 'research' | 'media' = 'chat';
  private activeExportKey:
    | 'spec'
    | 'secCsv'
    | 'auCsv'
    | 'postmanJson'
    | 'rpcSql'
    | 'cabSql'
    | 'ir55'
    | 'handoffV13' = 'spec';

  // Persistent interactive state across re-renders
  private sentryDsnInput = 'https://examplePublicKey@o0.ingest.sentry.io/0';
  private sentryPayloadText = JSON.stringify(SAMPLE_RAW_TELEMETRY_EVENT, null, 2);
  private lastScrubResult: SentryRedactionResult | null = null;
  private auditEntries: Array<{
    seq: number;
    timestampUtc: string;
    eventType: string;
    tlsPolicy: string;
    transportValid: boolean;
    redactionCount: number;
    rulesTriggered: string[];
    note: string;
  }> = [];
  private mutationBlockProof = '';
  private notionBlockProof = '';
  private liveContractProof = '';

  // Real Selection & Activation Suite state
  private suiteResults: SuiteCheckResult[] = [];
  private suiteRunning = false;
  private sqlSuite = createInitialSqlSuiteState();
  private evidenceTools = createInitialEvidenceToolsState();
  private auditFilter: 'ALL' | 'SCRUB_DRY_RUN' | 'ENVELOPE_POLICY_CHECK' | 'MUTATION_BLOCKED' = 'ALL';
  private activePlaneCRunnerLang: 'ts' | 'py' = 'ts';
  private globalSearchOpen = false;
  private globalSearchQuery = '';
  private searchModalEl: HTMLElement | null = null;

  private sentryFilter: 'ALL' | 'STRICT_MAXIMUM' | 'METADATA_ONLY' | 'STRICT_MASKED' = 'ALL';
  private sentryOwnerFilter: 'ALL' | 'ANUBIS' | 'THEOA' | 'MAAT' | 'THOTH' = 'ALL';
  private notionFilter: 'ALL' | 'READ_ONLY_PERMITTED' | 'MUTATION_BLOCKED_MODE_A' | 'ENTERPRISE_AUDIT_READ_ONLY' = 'ALL';

  private secSearch = '';
  private secOwnerFilter: 'ALL' | 'ANUBIS' | 'MAAT' | 'THOTH' = 'ALL';
  private secDomainFilter = 'ALL';
  private secGateFilter: 'ALL' | 'BLOCKED' | 'NOT_ASSESSED' = 'ALL';
  private secSelected = new Set<string>();
  private secInspectId: string | null = null;

  private auJurisdictionFilter: 'ALL' | 'Commonwealth' | 'States/Territories' | 'Cross-jurisdiction' = 'ALL';
  private auOwnerFilter: 'ALL' | 'MAAT' | 'ANUBIS' | 'THOTH' = 'ALL';
  private auSelected = new Set<string>();

  private cabCategoryFilter = 'ALL';
  private cabOwnerFilter: 'ALL' | 'ANUBIS' | 'MAAT' | 'THOTH' = 'ALL';
  private cabSelected = new Set<string>();

  private postmanFolderFilter = 'ALL';
  private postmanSelected = new Set<string>();

  private irSearch = '';
  private irSectionFilter = 'ALL';
  private irSelected = new Set<string>();

  private collectionWorkstreamFilter: 'ALL' | 'AU_SOVEREIGNTY_FOUNDATION' | 'ISOLATED_UE5_SIMULATION' = 'ALL';
  private delivOwnerFilter: 'ALL' | 'THEOA' | 'ANUBIS' | 'MAAT' | 'THOTH' = 'ALL';

  private rpcPriorityFilter: 'ALL' | 'CRITICAL' | 'HIGH' = 'ALL';
  private r10StatusFilter: 'ALL' | 'UNKNOWN' | 'BLOCKED' | 'NOT_EXECUTED' | 'NOT_EVIDENCED' | 'REPORTED_OBSERVATION' = 'ALL';

  private planeBStaticAuditMsg = '';
  private planeCMatrixCategory: 'ALL' | 'RG' | 'M7' | 'AT' = 'ALL';
  private planeCMatrixSearch = '';

  // AI chat & research state
  private chatHistory: Array<{ role: 'user' | 'model'; text: string; thought?: string; model?: string; thinkingLevel?: string }> = [];
  private chatModel = 'gemini-4-hydrogen';
  private chatThinkingLevel: 'low' | 'medium' | 'high' | 'xhigh' = 'high';
  private chatPending = false;
  private researchId: string | null = null;
  private researchStatus = '';
  private researchThoughts: string[] = [];
  private researchReport = '';
  private researchPollTimer: number | null = null;
  private generatedImageDataUrl = '';
  private liveWs: WebSocket | null = null;
  private liveAudioCtx: AudioContext | null = null;
  private liveMicCtx: AudioContext | null = null;
  private liveMediaStream: MediaStream | null = null;
  private liveProcessor: ScriptProcessorNode | null = null;

  private readonly keyHandler: (e: KeyboardEvent) => void;

  constructor(scene: OmniConstellationScene) {
    this.scene = scene;
    this.root = el('div', 'omni-hud-root');
    document.body.appendChild(this.root);

    this.buildTopBar();
    this.buildBottomDock();
    this.renderActiveTab();

    this.keyHandler = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && this.globalSearchOpen) {
        this.setGlobalSearchOpen(false);
        return;
      }
      const target = e.target as HTMLElement | null;
      if (target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT')) {
        return;
      }
      if (e.key === 'h' || e.key === 'H') {
        this.setOpen(!this.isOpen);
      } else if (e.key === '/') {
        e.preventDefault();
        this.setGlobalSearchOpen(true);
      }
    };
    window.addEventListener('keydown', this.keyHandler);

    void this.refreshAuditLog();
  }

  private buildTopBar(): void {
    const bar = el('header', 'omni-topbar');

    const titleWrap = el('div', 'omni-topbar-left');
    titleWrap.appendChild(el('span', 'omni-brand', 'OMNI-333 · STEP 12/12'));
    titleWrap.appendChild(makeBadge('READ-ONLY', 'cyan'));
    titleWrap.appendChild(makeBadge('NO_GO_FOR_PRODUCTION', 'danger'));
    titleWrap.appendChild(makeBadge('HUMAN_CAB_ONLY', 'gold'));
    titleWrap.appendChild(makeBadge('HTTPS TLS 1.3', 'emerald'));
    bar.appendChild(titleWrap);

    const actions = el('div', 'omni-topbar-right');

    this.audioBtn = el('button', 'omni-btn omni-btn--ghost', 'Audio: Muted');
    this.audioBtn.type = 'button';
    this.audioBtn.addEventListener('click', () => {
      const on = this.scene.audio.toggle();
      this.audioBtn.textContent = on ? 'Audio: Active' : 'Audio: Muted';
      this.audioBtn.classList.toggle('omni-btn--active', on);
    });

    const suiteQuickBtn = makeActionButton(
      this.suiteRunning ? 'Running Suite...' : 'Run All 10 Checks',
      'emerald',
      async () => {
        this.openTab('dashboard');
        await this.executeFullVerificationSuite();
      },
    );

    const searchQuickBtn = makeActionButton('Search [/]', 'cyan', () => {
      this.setGlobalSearchOpen(true);
    });

    this.toggleBtn = el('button', 'omni-btn omni-btn--primary', 'Command Console [H]');
    this.toggleBtn.type = 'button';
    this.toggleBtn.addEventListener('click', () => this.setOpen(!this.isOpen));

    actions.append(this.audioBtn, searchQuickBtn, suiteQuickBtn, this.toggleBtn);
    bar.appendChild(actions);
    this.root.appendChild(bar);
  }

  private buildBottomDock(): void {
    this.dockEl = el('section', 'omni-dock omni-dock--collapsed');
    this.dockEl.setAttribute('aria-label', 'OMNI-333 Read-Only Governance Console');

    const header = el('div', 'omni-dock-header');
    const tabBar = el('nav', 'omni-tabs');

    const tabs: Array<[ConsoleTabId, string]> = [
      ['dashboard', 'Declarative Spec (V1.1)'],
      ['sentry', 'Sentry (256) & Notion (113)'],
      ['governance', 'Inventories (70/18/47/48/55)'],
      ['ue5wolfram', 'UE 5.9 & Wolfram (Isolated)'],
      ['scc', 'SCC Harmonics'],
      ['ai', 'Gemini Sovereign AI'],
    ];

    for (const [id, label] of tabs) {
      const btn = el('button', 'omni-tab', label);
      btn.type = 'button';
      btn.addEventListener('click', () => {
        this.activeTab = id;
        this.setOpen(true);
        this.renderActiveTab();
      });
      this.tabButtons.set(id, btn);
      tabBar.appendChild(btn);
    }

    const ctrlWrap = el('div', 'omni-topbar-right');
    const expandBtn = el('button', 'omni-btn omni-btn--ghost', 'Expand View');
    expandBtn.type = 'button';
    expandBtn.addEventListener('click', () => {
      this.isExpandedDock = !this.isExpandedDock;
      this.dockEl.classList.toggle('omni-dock--expanded', this.isExpandedDock);
      expandBtn.textContent = this.isExpandedDock ? 'Standard View' : 'Expand View';
    });

    const closeBtn = el('button', 'omni-btn omni-btn--ghost', 'Minimize [H]');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', () => this.setOpen(false));
    ctrlWrap.append(expandBtn, closeBtn);

    header.append(tabBar, ctrlWrap);
    this.dockBody = el('div', 'omni-dock-body');
    this.dockEl.append(header, this.dockBody);
    this.root.appendChild(this.dockEl);
  }

  public setOpen(open: boolean): void {
    this.isOpen = open;
    this.dockEl.classList.toggle('omni-dock--collapsed', !open);
    this.toggleBtn.textContent = open ? 'Hide Console [H]' : 'Command Console [H]';
  }

  private setGlobalSearchOpen(open: boolean): void {
    this.globalSearchOpen = open;
    if (!open) {
      if (this.searchModalEl) {
        this.searchModalEl.remove();
        this.searchModalEl = null;
      }
      return;
    }
    this.renderGlobalSearchModal();
  }

  private renderGlobalSearchModal(): void {
    if (this.searchModalEl) {
      this.searchModalEl.remove();
      this.searchModalEl = null;
    }
    const backdrop = el('div', 'omni-search-backdrop');
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) this.setGlobalSearchOpen(false);
    });
    const modal = el('div', 'omni-search-modal');
    modal.setAttribute('role', 'dialog');
    modal.setAttribute('aria-label', 'Global OMNI-333 Cross-Inventory Search');

    const head = el('div', 'omni-row-between');
    head.append(
      el('h4', 'omni-h4', 'Global Cross-Inventory Search (Strictly Separated Badges)'),
      makeActionButton('Close [Esc]', 'ghost', () => this.setGlobalSearchOpen(false)),
    );

    const input = el('input', 'omni-input') as HTMLInputElement;
    input.type = 'search';
    input.value = this.globalSearchQuery;
    input.placeholder = 'Search SEC-037, AU-012, CAB-CHK-001, OMNI333-024, IR-041, R10-004, AT-07, S2-09, Notion, Sentry...';

    const resultsBox = el('div', 'omni-search-results');
    const populateResults = () => {
      resultsBox.textContent = '';
      const q = input.value;
      this.globalSearchQuery = q;
      const hits: GlobalSearchHit[] = searchAllOmni333Inventories(q, 50);
      if (!q.trim()) {
        resultsBox.appendChild(
          el('div', 'omni-muted-xs', 'Try: SEC-037, AT-07, S2-09, R10-004, RPC-T05, Deletions, TLS, or AU-001.'),
        );
        return;
      }
      if (hits.length === 0) {
        resultsBox.appendChild(el('div', 'omni-muted-xs', `No entries matched "${q.trim()}".`));
        return;
      }
      for (const hit of hits) {
        const btn = el('button', 'omni-search-hit');
        btn.type = 'button';
        const top = el('div', 'omni-search-hit-top');
        top.append(makeBadge(hit.inventory, hit.tone), el('strong', 'omni-text-cyan', hit.id), el('span', 'omni-strong', hit.title));
        btn.append(top, el('span', 'omni-muted-xs', hit.detail));
        btn.addEventListener('click', () => {
          this.setGlobalSearchOpen(false);
          if (hit.tab === 'sentry' && (hit.subView === 'sentry' || hit.subView === 'notion')) {
            this.activeTelemetrySubTab = hit.subView;
          } else if (hit.tab === 'governance' && hit.subView) {
            this.activeInventoryView = hit.subView as typeof this.activeInventoryView;
            if (hit.inspectSecId) this.secInspectId = hit.inspectSecId;
          } else if (hit.tab === 'ue5wolfram' && hit.subView) {
            this.activeUe5SubTab = hit.subView as typeof this.activeUe5SubTab;
          }
          this.openTab(hit.tab);
        });
        resultsBox.appendChild(btn);
      }
    };
    input.addEventListener('input', populateResults);

    modal.append(head, input, resultsBox);
    backdrop.appendChild(modal);
    this.root.appendChild(backdrop);
    this.searchModalEl = backdrop;
    populateResults();
    window.setTimeout(() => input.focus(), 0);
  }

  public openTab(tab: ConsoleTabId): void {
    this.activeTab = tab;
    this.setOpen(true);
    this.renderActiveTab();
  }

  public setSelectedGuardian(id: GuardianId): void {
    this.activeGuardian = id;
    if (this.activeTab === 'governance' || this.activeTab === 'ai') {
      this.renderActiveTab();
    }
  }

  public async triggerQuickSentryScrub(): Promise<void> {
    await this.runSentryScrub();
    this.openTab('sentry');
  }

  private renderActiveTab(): void {
    for (const [id, btn] of this.tabButtons.entries()) {
      btn.classList.toggle('omni-tab--active', id === this.activeTab);
    }
    this.dockBody.replaceChildren();

    if (this.activeTab === 'dashboard') {
      this.renderDeclarativeDashboardTab();
    } else if (this.activeTab === 'sentry') {
      this.renderSentryTab();
    } else if (this.activeTab === 'governance') {
      this.renderGovernanceTab();
    } else if (this.activeTab === 'ue5wolfram') {
      this.renderUe5WolframHub();
    } else if (this.activeTab === 'scc') {
      this.renderSccTab();
    } else {
      this.renderAiTab();
    }
  }

  // =========================================================================
  // TAB 1: DECLARATIVE READ-ONLY DASHBOARD SPECIFICATION (V1.1)
  // =========================================================================
  private async executeFullVerificationSuite(): Promise<void> {
    if (this.suiteRunning) return;
    this.suiteRunning = true;
    this.suiteResults = [];
    this.renderActiveTab();
    await runAllOmni333ReadOnlyChecks((partial) => {
      this.suiteResults = partial;
      if (this.activeTab === 'dashboard') {
        this.renderActiveTab();
      }
    });
    this.suiteRunning = false;
    await this.refreshAuditLog();
    if (this.activeTab === 'dashboard') {
      this.renderActiveTab();
    }
  }

  private renderDeclarativeDashboardTab(): void {
    const spec = DECLARATIVE_DASHBOARD_SPEC;
    const container = el('div', 'omni-stack');

    // Guardrail banner + live read-only enforcement probe
    const banner = el('div', 'omni-card omni-card--accent');
    const bTop = el('div', 'omni-row-between');
    const bTitle = el('div', 'omni-stack-sm');
    bTitle.append(
      el('h3', 'omni-h3', `${spec.schemaVersion} · Strict Read-Only Visibility`),
      el(
        'p',
        'omni-muted',
        'Tracks 70 SEC checks (V1.1), 18 Australian governance controls (V1.1), 47 separate CAB checklist items, 48 declarative Postman v2.1 contracts, 55 independent review checks (IR-001..055), 256 Sentry TLS 1.3 endpoints, and 113 Notion endpoints with zero automated mutation authority.',
      ),
    );

    const actionWrap = el('div', 'omni-pill-row');

    const runSuiteBtn = makeActionButton(
      this.suiteRunning ? 'Running 10 Checks...' : 'Run Full 10-Check Suite',
      'emerald',
      () => this.executeFullVerificationSuite(),
      this.suiteRunning,
    );

    const verifyContractsBtn = el('button', 'omni-btn omni-btn--cyan', 'Verify Live Server Contracts');
    verifyContractsBtn.type = 'button';
    verifyContractsBtn.addEventListener('click', async () => {
      verifyContractsBtn.disabled = true;
      verifyContractsBtn.textContent = 'Checking...';
      try {
        const [govRes, notionRes] = await Promise.all([
          fetch('/api/governance/summary'),
          fetch('/api/notion/config'),
        ]);
        const gov = await govRes.json();
        const notion = await notionRes.json();
        const counts = gov.counts || {};
        this.liveContractProof =
          `LIVE SERVER VERIFIED (HTTP ${govRes.status}/${notionRes.status}) — ` +
          `${counts.securityControls ?? 0} SEC · ${counts.auGovernanceControls ?? 0} AU · ${counts.separateCabChecklist ?? 0} CAB · ` +
          `${counts.postmanContracts ?? 0} Postman · ${counts.independentReviewChecks ?? 0} IR · ` +
          `${counts.sentryEndpoints ?? 0} Sentry · ${notion.totalEndpoints ?? counts.notionEndpoints ?? 0} Notion (${notion.blockedMutationEndpoints ?? 0} blocked) · ` +
          `${counts.workspaceCollections ?? 0} Collections · ${counts.masterDeliverables ?? 0} Deliverables`;
      } catch (e) {
        this.liveContractProof = `Contract verification failed: ${e instanceof Error ? e.message : 'Network error'}`;
      }
      this.renderActiveTab();
    });

    const testBlockBtn = el('button', 'omni-btn omni-btn--gold', 'Verify Read-Only Lock (Test POST)');
    testBlockBtn.type = 'button';
    testBlockBtn.addEventListener('click', async () => {
      testBlockBtn.disabled = true;
      testBlockBtn.textContent = 'Probing...';
      try {
        const res = await fetch('/api/governance/summary', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ attemptedMutation: 'promote_unknown_to_pass' }),
        });
        const data = await res.json();
        this.mutationBlockProof = `HTTP ${res.status} — ${data.error || 'Blocked'} (databaseWriteAuthority: ${data.databaseWriteAuthority ?? 0.0}, stateTransition: ${data.stateTransition ?? 'NONE'})`;
        await this.refreshAuditLog();
      } catch (e) {
        this.mutationBlockProof = `Request blocked: ${e instanceof Error ? e.message : 'Network error'}`;
      }
      this.renderActiveTab();
    });
    actionWrap.append(runSuiteBtn, verifyContractsBtn, testBlockBtn);
    bTop.append(bTitle, actionWrap);
    banner.appendChild(bTop);

    const policyPills = el('div', 'omni-pill-row');
    policyPills.append(
      makeBadge(`Access: ${spec.accessPolicy.mode}`, 'cyan'),
      makeBadge(`Allowed: ${spec.accessPolicy.allowedHttpMethods.join(', ')}`, 'emerald'),
      makeBadge(`Blocked: ${spec.accessPolicy.blockedMutationMethods.join('/')}`, 'danger'),
      makeBadge(`Model Authority: ${spec.accessPolicy.modelAuthority.toFixed(1)}`, 'gold'),
      makeBadge(`DB Write Authority: ${spec.accessPolicy.databaseWriteAuthority.toFixed(1)}`, 'gold'),
      makeBadge(`Transport: ${spec.accessPolicy.transportPolicy}`, 'emerald'),
    );
    banner.appendChild(policyPills);

    if (this.liveContractProof) {
      banner.appendChild(el('div', 'omni-alert omni-alert--cyan', this.liveContractProof));
    }
    if (this.mutationBlockProof) {
      banner.appendChild(el('div', 'omni-alert omni-alert--emerald', this.mutationBlockProof));
    }
    container.appendChild(banner);

    // Live 10-Check Verification Suite Receipt Panel
    if (this.suiteResults.length > 0) {
      const suiteCard = el('div', 'omni-card omni-card--emerald');
      const sHead = el('div', 'omni-row-between');
      const passCount = this.suiteResults.filter((r) => r.outcome === 'PASS' || r.outcome === 'BLOCKED_OK').length;
      const failCount = this.suiteResults.filter((r) => r.outcome === 'FAIL').length;
      sHead.appendChild(
        el(
          'h4',
          'omni-h4',
          `Live Verification Suite Receipt — ${passCount}/${this.suiteResults.length} Verified${failCount > 0 ? ` · ${failCount} Failed` : ''}`,
        ),
      );
      const sBtns = el('div', 'omni-pill-row');
      const reportJson = JSON.stringify(
        {
          suite: 'OMNI-333_READ_ONLY_VERIFICATION_SUITE',
          productionAuthority: false,
          databaseWriteAuthority: 0.0,
          checks: this.suiteResults,
        },
        null,
        2,
      );
      const copyRep = el('button', 'omni-btn omni-btn--ghost', 'Copy Report');
      copyRep.type = 'button';
      copyRep.addEventListener('click', () => void copyText(reportJson, copyRep, 'Copy Report'));
      const dlRep = makeActionButton('Download JSON', 'cyan', () =>
        downloadTextFile('omni333_live_verification_receipt.json', reportJson, 'application/json'),
      );
      const clearRep = makeActionButton('Clear', 'ghost', () => {
        this.suiteResults = [];
        this.renderActiveTab();
      });
      sBtns.append(copyRep, dlRep, clearRep);
      sHead.appendChild(sBtns);
      suiteCard.appendChild(sHead);

      const sGrid = el('div', 'omni-suite-grid');
      for (const r of this.suiteResults) {
        const cls =
          r.outcome === 'PASS'
            ? 'omni-suite-item omni-suite-item--pass'
            : r.outcome === 'BLOCKED_OK'
              ? 'omni-suite-item omni-suite-item--block'
              : 'omni-suite-item omni-suite-item--fail';
        const item = el('div', cls);
        const top = el('div', 'omni-row-between');
        top.append(
          el('strong', '', `${r.id} · ${r.label}`),
          makeBadge(
            `${r.outcome} (${r.httpStatus})`,
            r.outcome === 'PASS' ? 'emerald' : r.outcome === 'BLOCKED_OK' ? 'gold' : 'danger',
          ),
        );
        item.append(top, el('div', 'omni-muted-xs', `${r.method} · ${r.elapsedMs}ms`), el('div', '', r.detail));
        sGrid.appendChild(item);
      }
      suiteCard.appendChild(sGrid);
      container.appendChild(suiteCard);
    }

    // 6 Clickable Strictly Separated Inventory Summary Cards
    const grid = el('div', 'omni-grid-6');
    const panelTargets: Array<() => void> = [
      () => {
        this.activeInventoryView = 'sec70';
        this.openTab('governance');
      },
      () => {
        this.activeInventoryView = 'au18';
        this.openTab('governance');
      },
      () => {
        this.activeTelemetrySubTab = 'sentry';
        this.openTab('sentry');
      },
      () => {
        this.activeTelemetrySubTab = 'notion';
        this.openTab('sentry');
      },
      () => {
        this.activeInventoryView = 'cab47';
        this.openTab('governance');
      },
      () => {
        this.activeInventoryView = 'postman48';
        this.openTab('governance');
      },
    ];
    spec.panels.forEach((panel, idx) => {
      const card = el('button', 'omni-card omni-kpi-card--btn') as HTMLButtonElement;
      card.type = 'button';
      card.addEventListener('click', () => {
        panelTargets[idx]?.();
      });
      card.append(
        el('div', 'omni-kpi-num', String(panel.trackedCount)),
        el('div', 'omni-kpi-title', panel.title),
        el('div', 'omni-muted-xs', `Owner: ${panel.guardianOwner} · Read-Only: true · Mutations: disabled`),
        el('div', 'omni-muted-xs', panel.failClosedInvariants[0]),
        el('span', 'omni-text-cyan omni-muted-xs', 'Open Inventory ->'),
      );
      grid.appendChild(card);
    });
    container.appendChild(grid);

    // Provenance & Historical Preservation Rules
    const provCard = el('div', 'omni-card');
    provCard.appendChild(el('h4', 'omni-h4', 'THOTH Append-Only Provenance & Non-Mutation Invariants'));
    const ul = el('ul', 'omni-list');
    for (const rule of spec.provenanceContract.historicalPreservationRules) {
      ul.appendChild(el('li', '', rule));
    }
    provCard.appendChild(ul);
    container.appendChild(provCard);

    // Copy-Ready & Downloadable Declarative Specifications Viewer (No JS)
    const exportCard = el('div', 'omni-card');
    const expHeader = el('div', 'omni-row-between');
    expHeader.appendChild(el('h4', 'omni-h4', 'Copy-Ready Declarative Specifications (Zero JavaScript · Read-Only)'));

    const exportTabs = el('div', 'omni-subtabs');
    const exportDefs: Array<[typeof this.activeExportKey, string, string, string, () => string]> = [
      ['spec', 'Dashboard Spec JSON', 'omni333_declarative_dashboard_spec_v1.1.json', 'application/json', () => JSON.stringify(DECLARATIVE_DASHBOARD_SPEC, null, 2)],
      ['secCsv', '70 SEC CSV (V1.1 · 31 Cols)', 'omni333_sec_crosswalk_v1.1.csv', 'text/csv;charset=utf-8', generateSecurityCsvV1_1],
      ['auCsv', '18 AU Matrix CSV (V1.1)', 'omni333_au_matrix_v1.1.csv', 'text/csv;charset=utf-8', generateAuMatrixCsvV1_1],
      ['postmanJson', '48 Postman v2.1 JSON', 'omni333_postman_v2.1_zero_js.json', 'application/json', generatePostmanV2_1CollectionJson],
      ['rpcSql', 'Read-Only RPC Audit SQL', 'omni333_rpc_audit.sql', 'application/sql;charset=utf-8', () => READ_ONLY_RPC_AUDIT_SQL],
      ['cabSql', 'CAB Table Privilege SQL', 'omni333_cab_table_privileges.sql', 'application/sql;charset=utf-8', () => READ_ONLY_CAB_TABLE_PRIVILEGE_SQL],
      ['ir55', 'IR-001..055 Checklist', 'omni333_ir_001_055.txt', 'text/plain;charset=utf-8', generateIndependentReview55Text],
      ['handoffV13', 'Postman Handoff V1.3', 'omni333_postman_handoff_v1.3.txt', 'text/plain;charset=utf-8', generatePostmanHandoffV1_3Text],
    ];

    let activeContent = '';
    let activeFilename = 'artifact.txt';
    let activeMime = 'text/plain;charset=utf-8';
    for (const [key, label, fname, mime, gen] of exportDefs) {
      const b = el('button', `omni-subtab ${this.activeExportKey === key ? 'omni-subtab--active' : ''}`, label);
      b.type = 'button';
      if (this.activeExportKey === key) {
        activeContent = gen();
        activeFilename = fname;
        activeMime = mime;
      }
      b.addEventListener('click', () => {
        this.activeExportKey = key;
        if (key === 'cabSql') this.sqlSuite.mode = 'cab_tables';
        if (key === 'rpcSql') this.sqlSuite.mode = 'rpcs';
        this.renderActiveTab();
      });
      exportTabs.appendChild(b);
    }

    const expActions = el('div', 'omni-pill-row');
    const astBtn = makeActionButton('Open SQL Suite', 'gold', () => {
      this.activeInventoryView = 'rpcs';
      this.openTab('governance');
    });
    const copyBtn = el('button', 'omni-btn omni-btn--primary', 'Copy Artifact');
    copyBtn.type = 'button';
    copyBtn.addEventListener('click', () => void copyText(activeContent, copyBtn, 'Copy Artifact'));
    const dlBtn = makeActionButton('Download File', 'cyan', () =>
      downloadTextFile(activeFilename, activeContent, activeMime),
    );
    expActions.append(astBtn, copyBtn, dlBtn);
    expHeader.appendChild(expActions);

    const pre = el('pre', 'omni-code', activeContent);
    exportCard.append(expHeader, exportTabs, pre);
    container.appendChild(exportCard);

    // Inline Interactive SQL Catalog Suite when SQL artifact is active
    if (this.activeExportKey === 'cabSql' || this.activeExportKey === 'rpcSql') {
      container.appendChild(renderSqlCatalogSuiteCard(this.sqlSuite, () => this.renderActiveTab()));
    }

    // Authentic Web Crypto SHA-256 Byte Hasher, 31-Col Drafter & Live Drift Audit
    container.appendChild(renderEvidenceToolsCard(this.evidenceTools, () => this.renderActiveTab()));

    this.dockBody.appendChild(container);
  }

  // =========================================================================
  // TAB 2: SENTRY (256) TLS 1.3 SCRUBBER & NOTION (113) ZERO-TRUST GUARDRAILS
  // =========================================================================
  private renderSentryTab(): void {
    const container = el('div', 'omni-stack');

    const subTabs = el('div', 'omni-subtabs');
    const subDefs: Array<[typeof this.activeTelemetrySubTab, string]> = [
      ['sentry', 'Sentry Zero-Trust (256 Endpoints · TLS 1.3)'],
      ['notion', 'Notion Guardrail Matrix (113 Endpoints · 13 Blocked)'],
    ];
    for (const [id, label] of subDefs) {
      const btn = el(
        'button',
        `omni-subtab ${this.activeTelemetrySubTab === id ? 'omni-subtab--active' : ''}`,
        label,
      );
      btn.type = 'button';
      btn.addEventListener('click', () => {
        this.activeTelemetrySubTab = id;
        this.renderActiveTab();
      });
      subTabs.appendChild(btn);
    }
    container.appendChild(subTabs);

    if (this.activeTelemetrySubTab === 'notion') {
      this.renderNotionGuardrailsView(container);
      this.dockBody.appendChild(container);
      return;
    }

    // Top Summary + DSN HTTPS/TLS 1.3 Validator
    const topCard = el('div', 'omni-card omni-card--emerald');
    topCard.append(
      el('h3', 'omni-h3', 'Sentry Zero-Trust Integration · 256 Endpoints · Strict HTTPS + TLS 1.3'),
      el(
        'p',
        'omni-muted',
        'All telemetry and error tracking passes through deep recursive zero-trust scrubbing (redacting SHA-256 evidence digests, private.* schemas, Supabase CAB RPC signatures, SQL fragments, JWTs & PII) and enforces TLSv1.3 minimum on outbound transport.',
      ),
    );

    const dsnRow = el('div', 'omni-input-row');
    const dsnInput = el('input', 'omni-input') as HTMLInputElement;
    dsnInput.type = 'text';
    dsnInput.value = this.sentryDsnInput;
    dsnInput.placeholder = 'https://<publicKey>@o0.ingest.sentry.io/<projectId>';
    dsnInput.addEventListener('input', () => {
      this.sentryDsnInput = dsnInput.value;
    });

    const scrubBtn = el('button', 'omni-btn omni-btn--emerald', 'Run Zero-Trust Scrub & TLS 1.3 Check');
    scrubBtn.type = 'button';
    scrubBtn.addEventListener('click', () => void this.runSentryScrub());

    const testHttpBtn = el('button', 'omni-btn omni-btn--danger', 'Test HTTP Downgrade Block');
    testHttpBtn.type = 'button';
    testHttpBtn.addEventListener('click', () => {
      this.sentryDsnInput = 'http://insecureKey@o0.ingest.sentry.io/0';
      void this.runSentryScrub();
    });

    const testSsrfBtn = el('button', 'omni-btn omni-btn--ghost', 'Test SSRF Loopback Block');
    testSsrfBtn.type = 'button';
    testSsrfBtn.addEventListener('click', () => {
      this.sentryDsnInput = 'https://key@127.0.0.1/1';
      void this.runSentryScrub();
    });

    const testIpv6Btn = makeActionButton('Test IPv6 [::1] Block', 'ghost', () => {
      this.sentryDsnInput = 'https://key@[::1]/1';
      void this.runSentryScrub();
    });

    const resetBtn = makeActionButton('Reset Sample', 'ghost', () => {
      this.sentryDsnInput = 'https://examplePublicKey@o0.ingest.sentry.io/0';
      this.sentryPayloadText = JSON.stringify(SAMPLE_RAW_TELEMETRY_EVENT, null, 2);
      this.renderActiveTab();
    });

    dsnRow.append(dsnInput, scrubBtn, testHttpBtn, testSsrfBtn, testIpv6Btn, resetBtn);
    topCard.appendChild(dsnRow);

    if (this.lastScrubResult) {
      const r = this.lastScrubResult;
      const statusBox = el('div', `omni-alert ${r.transportValid ? 'omni-alert--emerald' : 'omni-alert--danger'}`);
      statusBox.textContent = `${r.transportValid ? 'TLS 1.3 ELIGIBLE' : 'EGRESS BLOCKED'} · ${r.dsnValidation.reason} · Redactions Applied: ${r.redactionCount}`;
      topCard.appendChild(statusBox);
    }
    container.appendChild(topCard);

    // Two-Column Live Scrubbing Sandbox
    const split = el('div', 'omni-grid-2');

    const rawCard = el('div', 'omni-card');
    rawCard.appendChild(el('h4', 'omni-h4', 'Raw Unredacted Telemetry Input (Contains Digest, Private Schema, RPC, JWT, PII)'));
    const rawArea = el('textarea', 'omni-textarea') as HTMLTextAreaElement;
    rawArea.value = this.sentryPayloadText;
    rawArea.rows = 12;
    rawArea.addEventListener('input', () => {
      this.sentryPayloadText = rawArea.value;
    });
    rawCard.appendChild(rawArea);

    const outCard = el('div', 'omni-card');
    const outHead = el('div', 'omni-row-between');
    outHead.appendChild(el('h4', 'omni-h4', 'Sanitized Zero-Trust Sentry Envelope Output'));
    if (this.lastScrubResult) {
      const sanJson = JSON.stringify(this.lastScrubResult.sanitizedPayload, null, 2);
      const outBtns = el('div', 'omni-pill-row');
      const cpSan = el('button', 'omni-btn omni-btn--ghost', 'Copy Sanitized');
      cpSan.type = 'button';
      cpSan.addEventListener('click', () => void copyText(sanJson, cpSan, 'Copy Sanitized'));
      const dlSan = makeActionButton('Download JSON', 'cyan', () =>
        downloadTextFile('omni333_sentry_sanitized_envelope.json', sanJson, 'application/json'),
      );
      outBtns.append(cpSan, dlSan);
      outHead.appendChild(outBtns);
    }
    outCard.appendChild(outHead);
    if (this.lastScrubResult) {
      const badges = el('div', 'omni-pill-row');
      const counts = new Map<string, number>();
      for (const m of this.lastScrubResult.matches) {
        counts.set(m.category, (counts.get(m.category) || 0) + 1);
      }
      for (const [cat, cnt] of counts.entries()) {
        badges.appendChild(makeBadge(`${cat}: ${cnt}`, 'gold'));
      }
      outCard.appendChild(badges);
      outCard.appendChild(el('pre', 'omni-code omni-code--sm', JSON.stringify(this.lastScrubResult.sanitizedPayload, null, 2)));
    } else {
      outCard.appendChild(
        el(
          'p',
          'omni-muted',
          'Click "Run Zero-Trust Scrub & TLS 1.3 Check" to execute server-side scrubbing via POST /api/sentry/scrub and inspect redacted fields.',
        ),
      );
    }

    split.append(rawCard, outCard);
    container.appendChild(split);

    // 256-Endpoint Category Governance Matrix with Selection Filter Chips
    const tableCard = el('div', 'omni-card');
    const filteredSentry = SENTRY_ENDPOINT_DOMAINS.filter((d) => {
      if (this.sentryFilter !== 'ALL' && d.redactionLevel !== this.sentryFilter) return false;
      if (this.sentryOwnerFilter !== 'ALL' && d.guardianOwner !== this.sentryOwnerFilter) return false;
      return true;
    });
    const totalEndpoints = SENTRY_ENDPOINT_DOMAINS.reduce((sum, d) => sum + d.endpointCount, 0);
    const filteredCount = filteredSentry.reduce((sum, d) => sum + d.endpointCount, 0);

    const sMatHead = el('div', 'omni-row-between');
    sMatHead.appendChild(
      el(
        'h4',
        'omni-h4',
        `Sentry Monitoring Endpoint Matrix (${filteredCount}/${totalEndpoints} Endpoints · ${filteredSentry.length}/11 Domains · TLS 1.3 Only)`,
      ),
    );
    const dlSentryCsv = makeActionButton('Download Matrix CSV', 'cyan', () => {
      const csv = buildCsv(
        ['Domain', 'Endpoints', 'Owner', 'Methods', 'Redaction', 'TLS_Policy', 'Guardrail'],
        filteredSentry.map((d) => [d.name, d.endpointCount, d.guardianOwner, d.allowedMethods.join(';'), d.redactionLevel, d.tlsRequirement, d.zeroTrustPolicy]),
      );
      downloadTextFile('omni333_sentry_256_matrix.csv', csv, 'text/csv;charset=utf-8');
    });
    sMatHead.appendChild(dlSentryCsv);
    tableCard.appendChild(sMatHead);

    const sChipRow = el('div', 'omni-chip-row');
    sChipRow.appendChild(el('span', 'omni-muted-xs', 'Redaction:'));
    for (const lvl of ['ALL', 'STRICT_MAXIMUM', 'METADATA_ONLY', 'STRICT_MASKED'] as const) {
      sChipRow.appendChild(
        makeChipButton(lvl, this.sentryFilter === lvl, () => {
          this.sentryFilter = lvl;
          this.renderActiveTab();
        }, lvl === 'STRICT_MAXIMUM' ? 'danger' : 'cyan'),
      );
    }
    sChipRow.appendChild(el('span', 'omni-muted-xs', 'Owner:'));
    for (const own of ['ALL', 'ANUBIS', 'THEOA', 'MAAT', 'THOTH'] as const) {
      sChipRow.appendChild(
        makeChipButton(own, this.sentryOwnerFilter === own, () => {
          this.sentryOwnerFilter = own;
          this.renderActiveTab();
        }, 'gold'),
      );
    }
    tableCard.appendChild(sChipRow);

    const tableWrap = el('div', 'omni-table-wrap');
    const table = el('table', 'omni-table');
    const thead = el('thead');
    const hr = el('tr');
    for (const h of ['Domain', 'Endpoints', 'Owner', 'Methods', 'Redaction', 'TLS Policy', 'Zero-Trust Guardrail']) {
      hr.appendChild(el('th', '', h));
    }
    thead.appendChild(hr);
    const tbody = el('tbody');
    for (const d of filteredSentry) {
      const tr = el('tr');
      tr.append(
        el('td', 'omni-strong', d.name),
        el('td', '', String(d.endpointCount)),
        el('td', '', d.guardianOwner),
        el('td', '', d.allowedMethods.join(', ')),
        el('td', '', d.redactionLevel),
        el('td', 'omni-text-emerald', d.tlsRequirement),
        el('td', '', d.zeroTrustPolicy),
      );
      tbody.appendChild(tr);
    }
    table.append(thead, tbody);
    tableWrap.appendChild(table);
    tableCard.appendChild(tableWrap);
    container.appendChild(tableCard);

    // Server Config Snippet + Append-Only Audit Log
    const bottomSplit = el('div', 'omni-grid-2');

    const snippetCard = el('div', 'omni-card');
    const snipHead = el('div', 'omni-row-between');
    snipHead.appendChild(el('h4', 'omni-h4', 'TypeScript Server Config (TLS 1.3 Agent + beforeSend Scrubber)'));
    const snippetText = generateSentryServerConfigSnippet(DEFAULT_SENTRY_ZERO_TRUST_CONFIG);
    const copySnipBtn = el('button', 'omni-btn omni-btn--ghost', 'Copy TS Config');
    copySnipBtn.type = 'button';
    copySnipBtn.addEventListener('click', () => void copyText(snippetText, copySnipBtn, 'Copy TS Config'));
    snipHead.appendChild(copySnipBtn);
    snippetCard.append(snipHead, el('pre', 'omni-code omni-code--sm', snippetText));

    const filteredAudit = this.auditEntries.filter((e) =>
      this.auditFilter === 'ALL' ? true : e.eventType === this.auditFilter,
    );
    const auditCard = el('div', 'omni-card');
    const auditHead = el('div', 'omni-row-between');
    auditHead.appendChild(
      el('h4', 'omni-h4', `Append-Only Audit Trail (${filteredAudit.length}/${this.auditEntries.length} Recorded)`),
    );
    const auditBtns = el('div', 'omni-pill-row');
    const cpAudit = el('button', 'omni-btn omni-btn--ghost', 'Copy JSON');
    cpAudit.type = 'button';
    cpAudit.addEventListener('click', () => void copyText(JSON.stringify(filteredAudit, null, 2), cpAudit, 'Copy JSON'));
    const dlAudit = makeActionButton('Download CSV', 'cyan', () => {
      const csv = buildCsv(
        ['Seq', 'Timestamp_UTC', 'Event_Type', 'TLS_Policy', 'Transport_Valid', 'Redactions', 'Rules', 'Note'],
        filteredAudit.map((e) => [
          e.seq,
          e.timestampUtc,
          e.eventType,
          e.tlsPolicy,
          e.transportValid,
          e.redactionCount,
          e.rulesTriggered.join('; '),
          e.note,
        ]),
      );
      downloadTextFile('omni333_sentry_audit_trail.csv', csv, 'text/csv;charset=utf-8');
    });
    const refreshBtn = el('button', 'omni-btn omni-btn--ghost', 'Refresh');
    refreshBtn.type = 'button';
    refreshBtn.addEventListener('click', async () => {
      await this.refreshAuditLog();
      this.renderActiveTab();
    });
    auditBtns.append(cpAudit, dlAudit, refreshBtn);
    auditHead.appendChild(auditBtns);

    const auditChips = el('div', 'omni-chip-row');
    for (const [val, lbl, tone] of [
      ['ALL', 'ALL', 'cyan'],
      ['SCRUB_DRY_RUN', 'SCRUB_DRY_RUN', 'emerald'],
      ['ENVELOPE_POLICY_CHECK', 'ENVELOPE_POLICY_CHECK', 'gold'],
      ['MUTATION_BLOCKED', 'MUTATION_BLOCKED', 'danger'],
    ] as const) {
      auditChips.appendChild(
        makeChipButton(lbl, this.auditFilter === val, () => {
          this.auditFilter = val;
          this.renderActiveTab();
        }, tone),
      );
    }
    auditCard.append(auditHead, auditChips);

    const logList = el('div', 'omni-log-list');
    for (const entry of filteredAudit.slice(0, 20)) {
      const row = el('div', 'omni-log-row');
      row.append(
        el('div', 'omni-log-meta', `#${entry.seq} · ${entry.timestampUtc} · ${entry.eventType} · ${entry.tlsPolicy}`),
        el('div', '', entry.note),
      );
      logList.appendChild(row);
    }
    if (filteredAudit.length === 0) {
      logList.appendChild(el('div', 'omni-muted-xs', 'No audit entries match the selected filter.'));
    }
    auditCard.appendChild(logList);

    bottomSplit.append(snippetCard, auditCard);
    container.appendChild(bottomSplit);
    this.dockBody.appendChild(container);
  }

  private renderNotionGuardrailsView(container: HTMLElement): void {
    const totalNotion = NOTION_ENDPOINT_DOMAINS_113.reduce((s, d) => s + d.endpointCount, 0);
    const blockedCount = NOTION_ENDPOINT_DOMAINS_113
      .filter((d) => d.accessClass === 'MUTATION_BLOCKED_MODE_A')
      .reduce((s, d) => s + d.endpointCount, 0);

    const banner = el('div', 'omni-card omni-card--accent');
    const topRow = el('div', 'omni-row-between');
    const titleWrap = el('div', 'omni-stack-sm');
    titleWrap.append(
      el('h3', 'omni-h3', `Notion Sovereign Workspace Guardrails · ${totalNotion} Endpoints (${blockedCount} Write/Delete Hard-Blocked)`),
      el(
        'p',
        'omni-muted',
        'All Notion endpoints require strict HTTPS + TLS 1.3. Under ENFORCEMENT_MODE_A, Edit pages (6), Deletions (3), and Database changes (4) are hard-blocked with zero database or evidence mutation authority.',
      ),
    );

    const testNotionBtn = el('button', 'omni-btn omni-btn--danger', 'Verify Notion Read-Only Lock (Test POST)');
    testNotionBtn.type = 'button';
    testNotionBtn.addEventListener('click', async () => {
      testNotionBtn.disabled = true;
      testNotionBtn.textContent = 'Probing...';
      try {
        const res = await fetch('/api/notion/config', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ attemptedAction: 'delete_page_or_mutate_database' }),
        });
        const data = await res.json();
        this.notionBlockProof = `HTTP ${res.status} — ${data.error || 'Blocked'} (databaseWriteAuthority: ${data.databaseWriteAuthority ?? 0.0})`;
        await this.refreshAuditLog();
      } catch (e) {
        this.notionBlockProof = `Blocked: ${e instanceof Error ? e.message : 'Network error'}`;
      }
      this.renderActiveTab();
    });
    topRow.append(titleWrap, testNotionBtn);
    banner.appendChild(topRow);

    const roCount = NOTION_ENDPOINT_DOMAINS_113
      .filter((d) => d.accessClass === 'READ_ONLY_PERMITTED')
      .reduce((s, d) => s + d.endpointCount, 0);
    const eaCount = NOTION_ENDPOINT_DOMAINS_113
      .filter((d) => d.accessClass === 'ENTERPRISE_AUDIT_READ_ONLY')
      .reduce((s, d) => s + d.endpointCount, 0);
    const pills = el('div', 'omni-pill-row');
    pills.append(
      makeBadge(`Reconciled: ${roCount} + ${eaCount} + ${blockedCount} = ${totalNotion}`, 'cyan'),
      makeBadge(`Read-Only Permitted: ${totalNotion - blockedCount}`, 'emerald'),
      makeBadge(`Hard-Blocked Mutations: ${blockedCount}`, 'danger'),
      makeBadge('Transport: HTTPS TLS 1.3 Only', 'emerald'),
    );
    banner.appendChild(pills);

    if (this.notionBlockProof) {
      banner.appendChild(el('div', 'omni-alert omni-alert--emerald', this.notionBlockProof));
    }
    container.appendChild(banner);

    const filteredNotion = NOTION_ENDPOINT_DOMAINS_113.filter((d) =>
      this.notionFilter === 'ALL' ? true : d.accessClass === this.notionFilter,
    );
    const filteredNotionTotal = filteredNotion.reduce((s, d) => s + d.endpointCount, 0);

    const tableCard = el('div', 'omni-card');
    const nHead = el('div', 'omni-row-between');
    nHead.appendChild(
      el('h4', 'omni-h4', `Notion 10-Domain Zero-Trust Policy Matrix (${filteredNotionTotal}/${totalNotion} Endpoints)`),
    );
    const nActions = el('div', 'omni-pill-row');
    const blockedJson = JSON.stringify(
      NOTION_ENDPOINT_DOMAINS_113.filter((d) => d.accessClass === 'MUTATION_BLOCKED_MODE_A'),
      null,
      2,
    );
    const cpBlk = el('button', 'omni-btn omni-btn--ghost', 'Copy Blocked (13)');
    cpBlk.type = 'button';
    cpBlk.addEventListener('click', () => void copyText(blockedJson, cpBlk, 'Copy Blocked (13)'));
    const dlNotion = makeActionButton('Download CSV', 'cyan', () => {
      const csv = buildCsv(
        ['Domain', 'Endpoints', 'Access_Class', 'Owner', 'TLS_Policy', 'Governance_Guardrail'],
        filteredNotion.map((d) => [d.name, d.endpointCount, d.accessClass, d.guardianOwner, d.tlsRequirement, d.governancePolicy]),
      );
      downloadTextFile('omni333_notion_113_guardrails.csv', csv, 'text/csv;charset=utf-8');
    });
    nActions.append(cpBlk, dlNotion);
    nHead.appendChild(nActions);
    tableCard.appendChild(nHead);

    const nChips = el('div', 'omni-chip-row');
    for (const [val, lbl, tone] of [
      ['ALL', 'All (113)', 'cyan'],
      ['READ_ONLY_PERMITTED', 'Read-Only Permitted (33)', 'emerald'],
      ['ENTERPRISE_AUDIT_READ_ONLY', 'Enterprise Audit (67)', 'gold'],
      ['MUTATION_BLOCKED_MODE_A', 'Hard-Blocked Mutations (13)', 'danger'],
    ] as const) {
      nChips.appendChild(
        makeChipButton(lbl, this.notionFilter === val, () => {
          this.notionFilter = val;
          this.renderActiveTab();
        }, tone),
      );
    }
    tableCard.appendChild(nChips);

    const tableWrap = el('div', 'omni-table-wrap');
    const table = el('table', 'omni-table');
    const thead = el('thead');
    const hr = el('tr');
    for (const h of ['Domain', 'Endpoints', 'Access Class', 'Guardian', 'TLS Policy', 'Governance Guardrail', 'Probe']) {
      hr.appendChild(el('th', '', h));
    }
    thead.appendChild(hr);
    const tbody = el('tbody');
    for (const d of filteredNotion) {
      const tr = el('tr');
      const isBlocked = d.accessClass === 'MUTATION_BLOCKED_MODE_A';
      const probeTd = el('td');
      if (isBlocked) {
        const probeVerb: 'PATCH' | 'DELETE' | 'POST' = d.name.toLowerCase().includes('deletion')
          ? 'DELETE'
          : d.name.toLowerCase().includes('edit')
            ? 'PATCH'
            : 'POST';
        const pBtn = el('button', 'omni-btn-xs', `Test ${probeVerb}`);
        pBtn.type = 'button';
        pBtn.addEventListener('click', async () => {
          pBtn.disabled = true;
          try {
            const res = await fetch('/api/notion/config', {
              method: probeVerb,
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ attemptedDomain: d.name }),
            });
            const data = await res.json();
            this.notionBlockProof = `[${d.name}] ${probeVerb} -> HTTP ${res.status} — ${data.error || 'Blocked'} (ENFORCEMENT_MODE_A)`;
            await this.refreshAuditLog();
          } catch (e) {
            this.notionBlockProof = `[${d.name}] Blocked: ${e instanceof Error ? e.message : 'Network error'}`;
          }
          this.renderActiveTab();
        });
        probeTd.appendChild(pBtn);
      } else {
        probeTd.appendChild(el('span', 'omni-muted-xs', 'GET only'));
      }
      tr.append(
        el('td', 'omni-strong', d.name),
        el('td', '', String(d.endpointCount)),
        el('td', isBlocked ? 'omni-text-danger' : 'omni-text-emerald', d.accessClass),
        el('td', '', d.guardianOwner),
        el('td', 'omni-text-cyan', d.tlsRequirement),
        el('td', '', d.governancePolicy),
        probeTd,
      );
      tbody.appendChild(tr);
    }
    table.append(thead, tbody);
    tableWrap.appendChild(table);
    tableCard.appendChild(tableWrap);
    container.appendChild(tableCard);
  }

  private async runSentryScrub(): Promise<void> {
    let parsed: Record<string, unknown> = SAMPLE_RAW_TELEMETRY_EVENT;
    try {
      parsed = JSON.parse(this.sentryPayloadText);
    } catch {
      parsed = { raw_unparsed_payload: this.sentryPayloadText };
    }

    try {
      const res = await fetch('/api/sentry/scrub', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ payload: parsed, dsn: this.sentryDsnInput }),
      });
      const result = (await res.json()) as SentryRedactionResult;
      this.lastScrubResult = result;
      this.scene.updateSentrySpatialStatus(result.redactionCount, result.transportValid);
      await this.refreshAuditLog();
      if (this.activeTab === 'sentry') {
        this.renderActiveTab();
      }
    } catch {
      // keep UI resilient
    }
  }

  private async refreshAuditLog(): Promise<void> {
    try {
      const res = await fetch('/api/sentry/audit-log');
      if (res.ok) {
        const data = await res.json();
        this.auditEntries = Array.isArray(data.entries) ? data.entries : [];
      }
    } catch {
      // ignore transient error
    }
  }

  // =========================================================================
  // TAB 3: STRICTLY SEPARATED INVENTORIES (70 SEC / 18 AU / 47 CAB / 48 POSTMAN / RPCS)
  // =========================================================================
  private renderGovernanceTab(): void {
    const container = el('div', 'omni-stack');

    const subTabs = el('div', 'omni-subtabs');
    const views: Array<[typeof this.activeInventoryView, string]> = [
      ['sec70', '70 SEC Controls (V1.1)'],
      ['au18', '18 AU Matrix (V1.1)'],
      ['cab47', '47 Separate CAB Items'],
      ['postman48', '48 Postman Contracts'],
      ['ir55', 'IR-001..055 (55 Checks)'],
      ['collections', '6 Collections & D01..D12'],
      ['rpcs', 'RPCs, R10 & Step 9-11 Gates'],
      ['snowy2', 'Snowy 2.0 (Isolated)'],
      ['disposition', 'Disposition & CAB Template'],
    ];

    for (const [id, label] of views) {
      const btn = el('button', `omni-subtab ${this.activeInventoryView === id ? 'omni-subtab--active' : ''}`, label);
      btn.type = 'button';
      btn.addEventListener('click', () => {
        this.activeInventoryView = id;
        this.renderActiveTab();
      });
      subTabs.appendChild(btn);
    }
    container.appendChild(subTabs);

    const contentHost = el('div', 'omni-stack');

    if (this.activeInventoryView === 'sec70') {
      const domains = ['ALL', ...Array.from(new Set(SECURITY_CONTROLS_70.map((c) => c.domain)))];
      const filtered = SECURITY_CONTROLS_70.filter((c) => {
        if (this.secOwnerFilter !== 'ALL' && c.owner !== this.secOwnerFilter) return false;
        if (this.secDomainFilter !== 'ALL' && c.domain !== this.secDomainFilter) return false;
        if (this.secGateFilter !== 'ALL' && c.gateState !== this.secGateFilter) return false;
        const needle = this.secSearch.trim().toLowerCase();
        if (
          needle &&
          !`${c.checkId} ${c.domain} ${c.verificationRequirement} ${c.framework} ${c.owner} ${c.humanAccountableRole}`
            .toLowerCase()
            .includes(needle)
        ) {
          return false;
        }
        return true;
      });

      const card = el('div', 'omni-card');
      const head = el('div', 'omni-row-between');
      head.append(
        el('h4', 'omni-h4', `OMNI-333 Security Framework Crosswalk V1.1 (${filtered.length}/70 Displayed · Read-Only)`),
        makeActionButton('Reset Filters', 'ghost', () => {
          this.secSearch = '';
          this.secOwnerFilter = 'ALL';
          this.secDomainFilter = 'ALL';
          this.secGateFilter = 'ALL';
          this.renderActiveTab();
        }),
      );
      card.append(
        head,
        el('p', 'omni-muted-xs', 'Candidate alignments only — not legal determinations or verified compliance. SEC-064..SEC-070 remain Gate_State=BLOCKED.'),
      );

      // Search input
      const filterRow = el('div', 'omni-input-row');
      const searchInput = el('input', 'omni-input') as HTMLInputElement;
      searchInput.value = this.secSearch;
      searchInput.placeholder = 'Filter SEC-001..070 by ID, domain, framework (ISM, APP, PSPF, ARCH, SOCI), or owner...';
      searchInput.addEventListener('change', () => {
        this.secSearch = searchInput.value;
        this.renderActiveTab();
      });
      const applySearch = makeActionButton('Apply Filter', 'cyan', () => {
        this.secSearch = searchInput.value;
        this.renderActiveTab();
      });
      filterRow.append(searchInput, applySearch);
      card.appendChild(filterRow);

      // Owner & Gate Selection Chips
      const chipRow1 = el('div', 'omni-chip-row');
      chipRow1.appendChild(el('span', 'omni-muted-xs', 'Owner:'));
      for (const own of ['ALL', 'ANUBIS', 'MAAT', 'THOTH'] as const) {
        chipRow1.appendChild(
          makeChipButton(own, this.secOwnerFilter === own, () => {
            this.secOwnerFilter = own;
            this.renderActiveTab();
          }, 'gold'),
        );
      }
      chipRow1.appendChild(el('span', 'omni-muted-xs', 'Gate:'));
      for (const g of ['ALL', 'BLOCKED', 'NOT_ASSESSED'] as const) {
        chipRow1.appendChild(
          makeChipButton(g === 'BLOCKED' ? 'BLOCKED (7)' : g === 'NOT_ASSESSED' ? 'NOT_ASSESSED (63)' : 'ALL', this.secGateFilter === g, () => {
            this.secGateFilter = g;
            this.renderActiveTab();
          }, g === 'BLOCKED' ? 'danger' : 'cyan'),
        );
      }
      card.appendChild(chipRow1);

      // Domain Selection Chips
      const chipRow2 = el('div', 'omni-chip-row');
      chipRow2.appendChild(el('span', 'omni-muted-xs', 'Domain:'));
      for (const dom of domains) {
        chipRow2.appendChild(
          makeChipButton(dom, this.secDomainFilter === dom, () => {
            this.secDomainFilter = dom;
            this.renderActiveTab();
          }, 'emerald'),
        );
      }
      card.appendChild(chipRow2);

      // Bulk Selection Activation Bar
      const selectedRows = SECURITY_CONTROLS_70.filter((c) => this.secSelected.has(c.checkId));
      const exportRows = selectedRows.length > 0 ? selectedRows : filtered;
      const bulk = el('div', 'omni-bulk-bar');
      bulk.appendChild(el('span', 'omni-muted-xs', `Selected: ${this.secSelected.size} (exports use ${selectedRows.length > 0 ? 'selected' : 'filtered'} ${exportRows.length} rows)`));
      const bulkBtns = el('div', 'omni-pill-row');
      bulkBtns.append(
        makeActionButton('Select Filtered', 'ghost', () => {
          for (const r of filtered) this.secSelected.add(r.checkId);
          this.renderActiveTab();
        }),
        makeActionButton('Clear Selection', 'ghost', () => {
          this.secSelected.clear();
          this.renderActiveTab();
        }),
      );
      const cpIds = el('button', 'omni-btn omni-btn--ghost', 'Copy IDs');
      cpIds.type = 'button';
      cpIds.addEventListener('click', () => void copyText(exportRows.map((r) => r.checkId).join(', '), cpIds, 'Copy IDs'));
      bulkBtns.append(
        cpIds,
        makeActionButton('Download CSV', 'cyan', () => {
          const csv = buildCsv(
            ['Check_ID', 'Domain', 'Requirement', 'Framework', 'Owner', 'Human_Role', 'Execution', 'Result', 'Gate'],
            exportRows.map((c) => [c.checkId, c.domain, c.verificationRequirement, c.framework, c.owner, c.humanAccountableRole, c.executionState, c.assessmentResult, c.gateState]),
          );
          downloadTextFile('omni333_sec_selected.csv', csv, 'text/csv;charset=utf-8');
        }),
        makeActionButton('Download JSON', 'primary', () =>
          downloadTextFile('omni333_sec_selected.json', JSON.stringify(exportRows, null, 2), 'application/json'),
        ),
      );
      bulk.appendChild(bulkBtns);
      card.appendChild(bulk);

      // Inline Detail Inspector when a row is inspected
      if (this.secInspectId) {
        const item = SECURITY_CONTROLS_70.find((c) => c.checkId === this.secInspectId);
        if (item) {
          const linkedAu = AU_GOVERNANCE_CONTROLS_18.filter((a) => a.linkedChecks.includes(item.checkId));
          const linkedR10 = REMEDIATION_REGISTER_13.filter((r) => r.control === item.checkId);
          const insp = el('div', 'omni-inspector');
          const iTop = el('div', 'omni-row-between');
          iTop.append(
            el('h4', 'omni-h4', `Inspector · ${item.checkId} (${item.domain})`),
            makeActionButton('Close', 'ghost', () => {
              this.secInspectId = null;
              this.renderActiveTab();
            }),
          );
          const kv = el('div', 'omni-kv-grid');
          for (const [k, v] of [
            ['Framework', `${item.framework} (${item.frameworkControlId})`],
            ['Owner / Role', `${item.owner} · ${item.humanAccountableRole}`],
            ['Execution / Result', `${item.executionState} / ${item.assessmentResult}`],
            ['Gate State', item.gateState],
            ['Required Evidence', item.requiredEvidence],
            ['Evidence / Indep. Verif.', `${item.evidenceId} / ${item.independentVerification}`],
            ['Reviewer', item.reviewer],
            ['CAB Decision / Auth', `${item.cabDecision} / ${item.approvalAuthority}`],
          ]) {
            const box = el('div', 'omni-kv');
            box.append(el('span', 'omni-muted-xs', k), el('strong', 'omni-text-cyan', v));
            kv.appendChild(box);
          }
          const linkRow = el('div', 'omni-chip-row');
          linkRow.appendChild(el('span', 'omni-muted-xs', 'Cross-Links:'));
          for (const au of linkedAu) {
            const b = el('button', 'omni-inline-link-btn', `${au.controlId} (${au.jurisdiction})`);
            b.type = 'button';
            b.addEventListener('click', () => {
              this.activeInventoryView = 'au18';
              this.renderActiveTab();
            });
            linkRow.appendChild(b);
          }
          for (const r10 of linkedR10) {
            const b = el('button', 'omni-inline-link-btn', `${r10.id} (${r10.status})`);
            b.type = 'button';
            b.addEventListener('click', () => {
              this.activeInventoryView = 'rpcs';
              this.renderActiveTab();
            });
            linkRow.appendChild(b);
          }
          if (linkedAu.length === 0 && linkedR10.length === 0) {
            linkRow.appendChild(el('span', 'omni-muted-xs', 'No direct AU/R10 cross-link'));
          }
          insp.append(iTop, el('div', 'omni-muted', item.verificationRequirement), kv, linkRow);
          card.appendChild(insp);
        }
      }

      const tableWrap = el('div', 'omni-table-wrap');
      const table = el('table', 'omni-table');
      const thead = el('thead');
      const hr = el('tr');
      for (const h of ['Sel', 'Check_ID', 'Domain', 'Requirement', 'Framework', 'Owner', 'Result', 'Gate', 'Action']) {
        hr.appendChild(el('th', '', h));
      }
      thead.appendChild(hr);
      const tbody = el('tbody');
      for (const c of filtered) {
        const isSel = this.secSelected.has(c.checkId);
        const tr = el('tr', isSel ? 'omni-row--selected' : '');
        const cbTd = el('td');
        const cb = el('input', 'omni-checkbox') as HTMLInputElement;
        cb.type = 'checkbox';
        cb.checked = isSel;
        cb.addEventListener('change', () => {
          if (cb.checked) this.secSelected.add(c.checkId);
          else this.secSelected.delete(c.checkId);
          this.renderActiveTab();
        });
        cbTd.appendChild(cb);
        const actTd = el('td');
        const inspBtn = el('button', 'omni-btn-xs', 'Inspect');
        inspBtn.type = 'button';
        inspBtn.addEventListener('click', () => {
          this.secInspectId = c.checkId;
          this.renderActiveTab();
        });
        actTd.appendChild(inspBtn);
        tr.append(
          cbTd,
          el('td', 'omni-strong', c.checkId),
          el('td', '', c.domain),
          el('td', '', c.verificationRequirement),
          el('td', 'omni-text-cyan', c.framework),
          el('td', '', c.owner),
          el('td', 'omni-text-gold', c.assessmentResult),
          el('td', c.gateState === 'BLOCKED' ? 'omni-text-danger' : '', c.gateState),
          actTd,
        );
        tbody.appendChild(tr);
      }
      table.append(thead, tbody);
      tableWrap.appendChild(table);
      card.appendChild(tableWrap);

      const keyRow = el('div', 'omni-pill-row');
      for (const k of FRAMEWORK_REFERENCE_KEY) {
        keyRow.appendChild(
          makeChipButton(`${k.code}: ${k.title}`, this.secSearch.toUpperCase() === k.code, () => {
            this.secSearch = this.secSearch.toUpperCase() === k.code ? '' : k.code;
            this.renderActiveTab();
          }),
        );
      }
      card.appendChild(keyRow);
      contentHost.appendChild(card);
    } else if (this.activeInventoryView === 'au18') {
      const filteredAu = AU_GOVERNANCE_CONTROLS_18.filter((a) => {
        if (this.auOwnerFilter !== 'ALL' && a.owner !== this.auOwnerFilter) return false;
        if (this.auJurisdictionFilter === 'Commonwealth' && a.jurisdiction !== 'Commonwealth') return false;
        if (this.auJurisdictionFilter === 'Cross-jurisdiction' && a.jurisdiction !== 'Cross-jurisdiction') return false;
        if (
          this.auJurisdictionFilter === 'States/Territories' &&
          (a.jurisdiction === 'Commonwealth' || a.jurisdiction === 'Cross-jurisdiction')
        ) {
          return false;
        }
        return true;
      });
      const selAu = AU_GOVERNANCE_CONTROLS_18.filter((a) => this.auSelected.has(a.controlId));
      const expAu = selAu.length > 0 ? selAu : filteredAu;

      const card = el('div', 'omni-card');
      card.append(
        el('h4', 'omni-h4', `OMNI-333 Australian Compliance Control Matrix V1.1 (${filteredAu.length}/18 · Read-Only)`),
        el('p', 'omni-muted-xs', 'Human accountable role names describe required responsibilities, not confirmed appointments. Click any Linked Check to jump to SEC-001..070.'),
      );

      const chips = el('div', 'omni-chip-row');
      chips.appendChild(el('span', 'omni-muted-xs', 'Jurisdiction:'));
      for (const j of ['ALL', 'Commonwealth', 'States/Territories', 'Cross-jurisdiction'] as const) {
        chips.appendChild(
          makeChipButton(j, this.auJurisdictionFilter === j, () => {
            this.auJurisdictionFilter = j;
            this.renderActiveTab();
          }, 'cyan'),
        );
      }
      chips.appendChild(el('span', 'omni-muted-xs', 'Owner:'));
      for (const o of ['ALL', 'MAAT', 'ANUBIS', 'THOTH'] as const) {
        chips.appendChild(
          makeChipButton(o, this.auOwnerFilter === o, () => {
            this.auOwnerFilter = o;
            this.renderActiveTab();
          }, 'gold'),
        );
      }
      card.appendChild(chips);

      const bulk = el('div', 'omni-bulk-bar');
      bulk.appendChild(el('span', 'omni-muted-xs', `Selected: ${this.auSelected.size} (${expAu.length} rows ready)`));
      const bb = el('div', 'omni-pill-row');
      bb.append(
        makeActionButton('Select Filtered', 'ghost', () => {
          for (const a of filteredAu) this.auSelected.add(a.controlId);
          this.renderActiveTab();
        }),
        makeActionButton('Clear', 'ghost', () => {
          this.auSelected.clear();
          this.renderActiveTab();
        }),
        makeActionButton('Download CSV', 'cyan', () => {
          const csv = buildCsv(
            ['Control_ID', 'Jurisdiction', 'Framework', 'Owner', 'Human_Role', 'Linked_Checks', 'Evidence', 'Reviewer', 'Result'],
            expAu.map((a) => [a.controlId, a.jurisdiction, a.instrument, a.owner, a.humanAccountableRole, a.linkedChecks.join(';'), a.evidenceId, a.reviewer, a.assessmentResult]),
          );
          downloadTextFile('omni333_au_selected.csv', csv, 'text/csv;charset=utf-8');
        }),
        makeActionButton('Download JSON', 'primary', () =>
          downloadTextFile('omni333_au_selected.json', JSON.stringify(expAu, null, 2), 'application/json'),
        ),
      );
      bulk.appendChild(bb);
      card.appendChild(bulk);

      const tableWrap = el('div', 'omni-table-wrap');
      const table = el('table', 'omni-table');
      const thead = el('thead');
      const hr = el('tr');
      for (const h of ['Sel', 'Control_ID', 'Jurisdiction', 'Framework', 'Owner', 'Human Accountable Role', 'Linked Checks', 'Evidence', 'Result']) {
        hr.appendChild(el('th', '', h));
      }
      thead.appendChild(hr);
      const tbody = el('tbody');
      for (const a of filteredAu) {
        const isSel = this.auSelected.has(a.controlId);
        const tr = el('tr', isSel ? 'omni-row--selected' : '');
        const cbTd = el('td');
        const cb = el('input', 'omni-checkbox') as HTMLInputElement;
        cb.type = 'checkbox';
        cb.checked = isSel;
        cb.addEventListener('change', () => {
          if (cb.checked) this.auSelected.add(a.controlId);
          else this.auSelected.delete(a.controlId);
          this.renderActiveTab();
        });
        cbTd.appendChild(cb);
        const linkTd = el('td');
        for (const secId of a.linkedChecks) {
          const lb = el('button', 'omni-inline-link-btn', secId);
          lb.type = 'button';
          lb.addEventListener('click', () => {
            this.secSearch = secId;
            this.secInspectId = secId;
            this.secOwnerFilter = 'ALL';
            this.secDomainFilter = 'ALL';
            this.secGateFilter = 'ALL';
            this.activeInventoryView = 'sec70';
            this.renderActiveTab();
          });
          linkTd.appendChild(lb);
        }
        tr.append(
          cbTd,
          el('td', 'omni-strong', a.controlId),
          el('td', 'omni-text-cyan', a.jurisdiction),
          el('td', '', a.instrument),
          el('td', '', a.owner),
          el('td', '', a.humanAccountableRole),
          linkTd,
          el('td', 'omni-text-danger', a.evidenceId),
          el('td', 'omni-text-gold', a.assessmentResult),
        );
        tbody.appendChild(tr);
      }
      table.append(thead, tbody);
      tableWrap.appendChild(table);
      card.appendChild(tableWrap);
      contentHost.appendChild(card);
    } else if (this.activeInventoryView === 'cab47') {
      const cats = ['ALL', ...Array.from(new Set(CAB_CHECKLIST_47.map((i) => i.category)))];
      const filtered = CAB_CHECKLIST_47.filter((i) => {
        if (this.cabCategoryFilter !== 'ALL' && i.category !== this.cabCategoryFilter) return false;
        if (this.cabOwnerFilter !== 'ALL' && i.owner !== this.cabOwnerFilter) return false;
        return true;
      });
      const sel = CAB_CHECKLIST_47.filter((i) => this.cabSelected.has(i.itemId));
      const exp = sel.length > 0 ? sel : filtered;

      const card = el('div', 'omni-card');
      card.append(
        el('h4', 'omni-h4', `Separate 47-Item CAB Checklist Inventory (${filtered.length}/47 · Never Merged)`),
        el('p', 'omni-muted-xs', 'All 47 items remain MISSING_NOT_EVIDENCED until independently reconciled.'),
      );
      const chips = el('div', 'omni-chip-row');
      for (const cat of cats) {
        chips.appendChild(
          makeChipButton(cat, this.cabCategoryFilter === cat, () => {
            this.cabCategoryFilter = cat;
            this.renderActiveTab();
          }, 'cyan'),
        );
      }
      for (const own of ['ALL', 'ANUBIS', 'MAAT', 'THOTH'] as const) {
        chips.appendChild(
          makeChipButton(own === 'ALL' ? 'All Owners' : own, this.cabOwnerFilter === own, () => {
            this.cabOwnerFilter = own;
            this.renderActiveTab();
          }, 'gold'),
        );
      }
      card.appendChild(chips);

      const bulk = el('div', 'omni-bulk-bar');
      bulk.appendChild(el('span', 'omni-muted-xs', `Selected: ${this.cabSelected.size} (${exp.length} rows ready)`));
      const bb = el('div', 'omni-pill-row');
      bb.append(
        makeActionButton('Select Filtered', 'ghost', () => {
          for (const i of filtered) this.cabSelected.add(i.itemId);
          this.renderActiveTab();
        }),
        makeActionButton('Clear', 'ghost', () => {
          this.cabSelected.clear();
          this.renderActiveTab();
        }),
        makeActionButton('Download CSV', 'cyan', () => {
          const csv = buildCsv(
            ['Item_ID', 'Category', 'Requirement', 'Owner', 'Status'],
            exp.map((i) => [i.itemId, i.category, i.requirement, i.owner, i.status]),
          );
          downloadTextFile('omni333_cab_47_checklist.csv', csv, 'text/csv;charset=utf-8');
        }),
        makeActionButton('Download JSON', 'primary', () =>
          downloadTextFile('omni333_cab_47_checklist.json', JSON.stringify(exp, null, 2), 'application/json'),
        ),
      );
      bulk.appendChild(bb);
      card.appendChild(bulk);

      const tableWrap = el('div', 'omni-table-wrap');
      const table = el('table', 'omni-table');
      const thead = el('thead');
      const hr = el('tr');
      for (const h of ['Sel', 'Item_ID', 'Category', 'Requirement', 'Owner', 'Status']) {
        hr.appendChild(el('th', '', h));
      }
      thead.appendChild(hr);
      const tbody = el('tbody');
      for (const item of filtered) {
        const isSel = this.cabSelected.has(item.itemId);
        const tr = el('tr', isSel ? 'omni-row--selected' : '');
        const cbTd = el('td');
        const cb = el('input', 'omni-checkbox') as HTMLInputElement;
        cb.type = 'checkbox';
        cb.checked = isSel;
        cb.addEventListener('change', () => {
          if (cb.checked) this.cabSelected.add(item.itemId);
          else this.cabSelected.delete(item.itemId);
          this.renderActiveTab();
        });
        cbTd.appendChild(cb);
        tr.append(
          cbTd,
          el('td', 'omni-strong', item.itemId),
          el('td', '', item.category),
          el('td', '', item.requirement),
          el('td', '', item.owner),
          el('td', 'omni-text-danger', item.status),
        );
        tbody.appendChild(tr);
      }
      table.append(thead, tbody);
      tableWrap.appendChild(table);
      card.appendChild(tableWrap);
      contentHost.appendChild(card);
    } else if (this.activeInventoryView === 'postman48') {
      const folders = ['ALL', ...Array.from(new Set(POSTMAN_CONTRACTS_48.map((p) => p.folder)))];
      const filtered = POSTMAN_CONTRACTS_48.filter((p) =>
        this.postmanFolderFilter === 'ALL' ? true : p.folder === this.postmanFolderFilter,
      );
      const sel = POSTMAN_CONTRACTS_48.filter((p) => this.postmanSelected.has(p.id));
      const exp = sel.length > 0 ? sel : filtered;

      const card = el('div', 'omni-card');
      card.append(
        el('h4', 'omni-h4', `48 Declarative Postman v2.1 Verification Contracts (${filtered.length}/48 · Zero JavaScript)`),
        el('p', 'omni-muted-xs', 'Proposed request contracts only — no fabricated URLs, no embedded scripts, no executed calls.'),
      );
      const chips = el('div', 'omni-chip-row');
      for (const f of folders) {
        chips.appendChild(
          makeChipButton(f, this.postmanFolderFilter === f, () => {
            this.postmanFolderFilter = f;
            this.renderActiveTab();
          }, 'cyan'),
        );
      }
      card.appendChild(chips);

      const bulk = el('div', 'omni-bulk-bar');
      bulk.appendChild(el('span', 'omni-muted-xs', `Selected: ${this.postmanSelected.size} (${exp.length} contracts ready)`));
      const bb = el('div', 'omni-pill-row');
      bb.append(
        makeActionButton('Select Folder', 'ghost', () => {
          for (const p of filtered) this.postmanSelected.add(p.id);
          this.renderActiveTab();
        }),
        makeActionButton('Clear', 'ghost', () => {
          this.postmanSelected.clear();
          this.renderActiveTab();
        }),
        makeActionButton('Download CSV', 'cyan', () => {
          const csv = buildCsv(
            ['Contract_ID', 'Folder', 'Name', 'Transport', 'Script_Policy', 'Status'],
            exp.map((p) => [p.id, p.folder, p.name, p.transport, p.scriptPolicy, p.status]),
          );
          downloadTextFile('omni333_postman_48_contracts.csv', csv, 'text/csv;charset=utf-8');
        }),
        makeActionButton('Download JSON', 'primary', () =>
          downloadTextFile('omni333_postman_48_contracts.json', JSON.stringify(exp, null, 2), 'application/json'),
        ),
      );
      bulk.appendChild(bb);
      card.appendChild(bulk);

      const tableWrap = el('div', 'omni-table-wrap');
      const table = el('table', 'omni-table');
      const thead = el('thead');
      const hr = el('tr');
      for (const h of ['Sel', 'Contract_ID', 'Folder', 'Contract Name', 'Transport', 'Script Policy', 'Status']) {
        hr.appendChild(el('th', '', h));
      }
      thead.appendChild(hr);
      const tbody = el('tbody');
      for (const p of filtered) {
        const isSel = this.postmanSelected.has(p.id);
        const tr = el('tr', isSel ? 'omni-row--selected' : '');
        const cbTd = el('td');
        const cb = el('input', 'omni-checkbox') as HTMLInputElement;
        cb.type = 'checkbox';
        cb.checked = isSel;
        cb.addEventListener('change', () => {
          if (cb.checked) this.postmanSelected.add(p.id);
          else this.postmanSelected.delete(p.id);
          this.renderActiveTab();
        });
        cbTd.appendChild(cb);
        tr.append(
          cbTd,
          el('td', 'omni-strong', p.id),
          el('td', 'omni-text-cyan', p.folder),
          el('td', '', p.name),
          el('td', 'omni-text-emerald', p.transport),
          el('td', '', p.scriptPolicy),
          el('td', 'omni-text-gold', p.status),
        );
        tbody.appendChild(tr);
      }
      table.append(thead, tbody);
      tableWrap.appendChild(table);
      card.appendChild(tableWrap);
      contentHost.appendChild(card);
    } else if (this.activeInventoryView === 'ir55') {
      const sections = ['ALL', ...Array.from(new Set(INDEPENDENT_REVIEW_55.map((ir) => ir.section)))];
      const filtered = INDEPENDENT_REVIEW_55.filter((ir) => {
        if (this.irSectionFilter !== 'ALL' && ir.section !== this.irSectionFilter) return false;
        const needle = this.irSearch.trim().toLowerCase();
        if (needle && !`${ir.id} ${ir.section} ${ir.requirement}`.toLowerCase().includes(needle)) return false;
        return true;
      });
      const sel = INDEPENDENT_REVIEW_55.filter((ir) => this.irSelected.has(ir.id));
      const exp = sel.length > 0 ? sel : filtered;

      const card = el('div', 'omni-card');
      card.append(
        el('h4', 'omni-h4', `Independent Security Review Checklist (${filtered.length}/55 · 7 Sections · Read-Only)`),
        el('p', 'omni-muted-xs', 'All 55 independent review checks remain NOT_EXECUTED until reconciled against authoritative evidence.'),
      );

      const filterRow = el('div', 'omni-input-row');
      const searchInput = el('input', 'omni-input') as HTMLInputElement;
      searchInput.value = this.irSearch;
      searchInput.placeholder = 'Filter IR-001..055 by ID, section (A..G), or requirement...';
      searchInput.addEventListener('change', () => {
        this.irSearch = searchInput.value;
        this.renderActiveTab();
      });
      filterRow.append(
        searchInput,
        makeActionButton('Apply Filter', 'cyan', () => {
          this.irSearch = searchInput.value;
          this.renderActiveTab();
        }),
      );
      card.appendChild(filterRow);

      const chips = el('div', 'omni-chip-row');
      for (const sec of sections) {
        chips.appendChild(
          makeChipButton(sec, this.irSectionFilter === sec, () => {
            this.irSectionFilter = sec;
            this.renderActiveTab();
          }, 'emerald'),
        );
      }
      card.appendChild(chips);

      const bulk = el('div', 'omni-bulk-bar');
      bulk.appendChild(el('span', 'omni-muted-xs', `Selected: ${this.irSelected.size} (${exp.length} checks ready)`));
      const bb = el('div', 'omni-pill-row');
      bb.append(
        makeActionButton('Select Filtered', 'ghost', () => {
          for (const ir of filtered) this.irSelected.add(ir.id);
          this.renderActiveTab();
        }),
        makeActionButton('Clear', 'ghost', () => {
          this.irSelected.clear();
          this.renderActiveTab();
        }),
        makeActionButton('Download CSV', 'cyan', () => {
          const csv = buildCsv(
            ['Check_ID', 'Section', 'Requirement', 'Status'],
            exp.map((ir) => [ir.id, ir.section, ir.requirement, ir.status]),
          );
          downloadTextFile('omni333_ir_001_055.csv', csv, 'text/csv;charset=utf-8');
        }),
        makeActionButton('Download TXT', 'primary', () =>
          downloadTextFile(
            'omni333_ir_001_055_selected.txt',
            exp.map((ir) => `${ir.id} | ${ir.section} | ${ir.status} | ${ir.requirement}`).join('\n'),
          ),
        ),
      );
      bulk.appendChild(bb);
      card.appendChild(bulk);

      const tableWrap = el('div', 'omni-table-wrap');
      const table = el('table', 'omni-table');
      const thead = el('thead');
      const hr = el('tr');
      for (const h of ['Sel', 'Check_ID', 'Section', 'Independent Review Requirement', 'Status']) {
        hr.appendChild(el('th', '', h));
      }
      thead.appendChild(hr);
      const tbody = el('tbody');
      for (const ir of filtered) {
        const isSel = this.irSelected.has(ir.id);
        const tr = el('tr', isSel ? 'omni-row--selected' : '');
        const cbTd = el('td');
        const cb = el('input', 'omni-checkbox') as HTMLInputElement;
        cb.type = 'checkbox';
        cb.checked = isSel;
        cb.addEventListener('change', () => {
          if (cb.checked) this.irSelected.add(ir.id);
          else this.irSelected.delete(ir.id);
          this.renderActiveTab();
        });
        cbTd.appendChild(cb);
        tr.append(
          cbTd,
          el('td', 'omni-strong', ir.id),
          el('td', 'omni-text-cyan', ir.section),
          el('td', '', ir.requirement),
          el('td', 'omni-text-gold', ir.status),
        );
        tbody.appendChild(tr);
      }
      table.append(thead, tbody);
      tableWrap.appendChild(table);
      card.appendChild(tableWrap);
      contentHost.appendChild(card);
    } else if (this.activeInventoryView === 'collections') {
      const filteredCols = POSTMAN_WORKSPACE_COLLECTIONS_6.filter((col) =>
        this.collectionWorkstreamFilter === 'ALL' ? true : col.workstream === this.collectionWorkstreamFilter,
      );
      const colCard = el('div', 'omni-card');
      const cTop = el('div', 'omni-row-between');
      cTop.append(
        el('h4', 'omni-h4', `6 Registered Postman Workspace Collections (${filteredCols.length}/6)`),
        makeActionButton('Open UE 5.9 & Wolfram Hub', 'cyan', () => this.openTab('ue5wolfram')),
      );
      colCard.append(
        cTop,
        el('p', 'omni-muted-xs', 'All 6 collections are USER_SUPPLIED_CONFIGURATION with executionState=NOT_EXECUTED and productionAuthority=false.'),
      );
      const cChips = el('div', 'omni-chip-row');
      for (const [val, lbl, tone] of [
        ['ALL', 'All (6)', 'cyan'],
        ['AU_SOVEREIGNTY_FOUNDATION', 'AU Sovereignty (3)', 'emerald'],
        ['ISOLATED_UE5_SIMULATION', 'Isolated UE5.9/UE6 (3)', 'danger'],
      ] as const) {
        cChips.appendChild(
          makeChipButton(lbl, this.collectionWorkstreamFilter === val, () => {
            this.collectionWorkstreamFilter = val;
            this.renderActiveTab();
          }, tone),
        );
      }
      colCard.appendChild(cChips);

      const colWrap = el('div', 'omni-table-wrap');
      const colTable = el('table', 'omni-table');
      const cHead = el('thead');
      const cHr = el('tr');
      for (const h of ['Collection_ID', 'Collection Name', 'Workstream', 'Execution', 'Prod Auth', 'Isolation Guardrail']) {
        cHr.appendChild(el('th', '', h));
      }
      cHead.appendChild(cHr);
      const cBody = el('tbody');
      for (const col of filteredCols) {
        const tr = el('tr');
        const isUe5 = col.workstream === 'ISOLATED_UE5_SIMULATION';
        tr.append(
          el('td', 'omni-strong', col.collectionId),
          el('td', '', col.name),
          el('td', isUe5 ? 'omni-text-danger' : 'omni-text-cyan', col.workstream),
          el('td', 'omni-text-gold', col.executionState),
          el('td', 'omni-text-danger', String(col.productionAuthority)),
          el('td', '', col.isolationNote),
        );
        cBody.appendChild(tr);
      }
      colTable.append(cHead, cBody);
      colWrap.appendChild(colTable);
      colCard.appendChild(colWrap);
      contentHost.appendChild(colCard);

      const filteredDeliv = MASTER_DELIVERABLES_12.filter((d) =>
        this.delivOwnerFilter === 'ALL' ? true : d.owner === this.delivOwnerFilter,
      );
      const delivCard = el('div', 'omni-card');
      const dTop = el('div', 'omni-row-between');
      dTop.append(
        el('h4', 'omni-h4', `Master Deliverables Register (D01 to D12 · ${filteredDeliv.length}/12)`),
        makeActionButton('Download Deliverables JSON', 'cyan', () =>
          downloadTextFile('omni333_deliverables_d01_d12.json', JSON.stringify(filteredDeliv, null, 2), 'application/json'),
        ),
      );
      const dChips = el('div', 'omni-chip-row');
      for (const own of ['ALL', 'THEOA', 'ANUBIS', 'MAAT', 'THOTH'] as const) {
        dChips.appendChild(
          makeChipButton(own, this.delivOwnerFilter === own, () => {
            this.delivOwnerFilter = own;
            this.renderActiveTab();
          }, 'gold'),
        );
      }
      delivCard.append(dTop, dChips);
      const dWrap = el('div', 'omni-table-wrap');
      const dTable = el('table', 'omni-table');
      const dHead = el('thead');
      const dHr = el('tr');
      for (const h of ['ID', 'Deliverable', 'Owner', 'Spec', 'Execution', 'Independent Verification', 'CAB Decision']) {
        dHr.appendChild(el('th', '', h));
      }
      dHead.appendChild(dHr);
      const dBody = el('tbody');
      for (const d of filteredDeliv) {
        const tr = el('tr');
        tr.append(
          el('td', 'omni-strong', d.id),
          el('td', '', d.title),
          el('td', 'omni-text-cyan', d.owner),
          el('td', d.specification === 'PREPARED' ? 'omni-text-emerald' : 'omni-text-gold', d.specification),
          el('td', '', d.execution),
          el('td', 'omni-text-danger', d.independentVerification),
          el('td', 'omni-text-danger', d.cabDecision),
        );
        dBody.appendChild(tr);
      }
      dTable.append(dHead, dBody);
      dWrap.appendChild(dTable);
      delivCard.appendChild(dWrap);
      contentHost.appendChild(delivCard);
    } else if (this.activeInventoryView === 'rpcs') {
      // Embedded Interactive Read-Only PostgreSQL Catalog Audit SQL Suite
      contentHost.appendChild(renderSqlCatalogSuiteCard(this.sqlSuite, () => this.renderActiveTab()));

      // Priority Supabase RPCs with Priority Chips & Inspect SQL button
      const filteredRpcs = SUPABASE_RPCS.filter((r) =>
        this.rpcPriorityFilter === 'ALL' ? true : r.priority === this.rpcPriorityFilter,
      );
      const rpcCard = el('div', 'omni-card');
      const rTop = el('div', 'omni-row-between');
      rTop.appendChild(el('h4', 'omni-h4', `Priority Supabase CAB Authority RPCs (${filteredRpcs.length}/${SUPABASE_RPCS.length})`));
      const rChips = el('div', 'omni-chip-row');
      for (const p of ['ALL', 'CRITICAL', 'HIGH'] as const) {
        rChips.appendChild(
          makeChipButton(p, this.rpcPriorityFilter === p, () => {
            this.rpcPriorityFilter = p;
            this.renderActiveTab();
          }, p === 'CRITICAL' ? 'danger' : 'gold'),
        );
      }
      rTop.appendChild(rChips);
      rpcCard.appendChild(rTop);

      const rpcTable = el('table', 'omni-table');
      const rHead = el('thead');
      const rRow = el('tr');
      for (const h of ['Signature', 'Priority', 'anon', 'authenticated', 'service_role', 'Required Action', 'SQL']) {
        rRow.appendChild(el('th', '', h));
      }
      rHead.appendChild(rRow);
      const rBody = el('tbody');
      for (const r of filteredRpcs) {
        const tr = el('tr');
        const sqlTd = el('td');
        const sqBtn = el('button', 'omni-btn-xs', 'Inspect SQL');
        sqBtn.type = 'button';
        sqBtn.addEventListener('click', () => {
          const targetId: RpcTargetId = r.signature.includes('omni333_submit_cab_vote')
            ? 'public.omni333_submit_cab_vote'
            : r.signature.includes('is_human_authority')
              ? 'evidence.is_human_authority'
              : 'evidence.rpc_record_human_approval';
          this.sqlSuite.mode = 'rpcs';
          this.sqlSuite.rpcs = new Set([targetId]);
          this.sqlSuite.astMessage = '';
          this.renderActiveTab();
        });
        sqlTd.appendChild(sqBtn);
        tr.append(
          el('td', 'omni-strong', r.signature),
          el('td', r.priority === 'CRITICAL' ? 'omni-text-danger' : 'omni-text-gold', r.priority),
          el('td', '', r.reportedAnonExecute),
          el('td', '', r.reportedAuthenticatedExecute),
          el('td', '', r.reportedServiceRoleExecute),
          el('td', '', r.requiredAction),
          sqlTd,
        );
        rBody.appendChild(tr);
      }
      rpcTable.append(rHead, rBody);
      const rpcWrap = el('div', 'omni-table-wrap');
      rpcWrap.appendChild(rpcTable);
      rpcCard.appendChild(rpcWrap);
      contentHost.appendChild(rpcCard);

      // Step 10 Remediation Register R10-001..R10-013 with Status Chips
      const filteredR10 = REMEDIATION_REGISTER_13.filter((item) =>
        this.r10StatusFilter === 'ALL' ? true : item.status === this.r10StatusFilter,
      );
      const remCard = el('div', 'omni-card');
      const remTop = el('div', 'omni-row-between');
      remTop.append(
        el('h4', 'omni-h4', `Step 10 Remediation Register (${filteredR10.length}/13)`),
        makeActionButton('Download R10 CSV', 'cyan', () => {
          const csv = buildCsv(
            ['ID', 'Control', 'Finding', 'Owner', 'Status', 'Closure_Criteria'],
            filteredR10.map((i) => [i.id, i.control, i.finding, i.owner, i.status, i.closureCriteria]),
          );
          downloadTextFile('omni333_r10_remediation.csv', csv, 'text/csv;charset=utf-8');
        }),
      );
      const remChips = el('div', 'omni-chip-row');
      for (const st of ['ALL', 'UNKNOWN', 'BLOCKED', 'NOT_EXECUTED', 'NOT_EVIDENCED', 'REPORTED_OBSERVATION'] as const) {
        remChips.appendChild(
          makeChipButton(st, this.r10StatusFilter === st, () => {
            this.r10StatusFilter = st;
            this.renderActiveTab();
          }, st === 'BLOCKED' ? 'danger' : 'gold'),
        );
      }
      remCard.append(remTop, remChips);
      const remWrap = el('div', 'omni-table-wrap');
      const remTable = el('table', 'omni-table');
      const remHead = el('thead');
      const remHr = el('tr');
      for (const h of ['ID', 'Control', 'Finding', 'Owner', 'Status', 'Closure Criteria']) {
        remHr.appendChild(el('th', '', h));
      }
      remHead.appendChild(remHr);
      const remBody = el('tbody');
      for (const item of filteredR10) {
        const tr = el('tr');
        const ctrlTd = el('td');
        const cb = el('button', 'omni-inline-link-btn', item.control);
        cb.type = 'button';
        cb.addEventListener('click', () => {
          this.secSearch = item.control;
          this.secInspectId = item.control;
          this.activeInventoryView = 'sec70';
          this.renderActiveTab();
        });
        ctrlTd.appendChild(cb);
        tr.append(
          el('td', 'omni-strong', item.id),
          ctrlTd,
          el('td', '', item.finding),
          el('td', '', item.owner),
          el('td', 'omni-text-gold', item.status),
          el('td', '', item.closureCriteria),
        );
        remBody.appendChild(tr);
      }
      remTable.append(remHead, remBody);
      remWrap.appendChild(remTable);
      remCard.appendChild(remWrap);
      contentHost.appendChild(remCard);

      const split = el('div', 'omni-grid-2');
      const gateCard = el('div', 'omni-card');
      gateCard.appendChild(el('h4', 'omni-h4', 'Step 9 Evidence (S9-001..008), Step 10 Gates (G10) & Step 11 Gates (G11)'));
      const gList = el('ul', 'omni-list');
      for (const f of STEP_9_EVIDENCE_REGISTER) {
        gList.appendChild(el('li', '', `${f.findingId} [${f.owner}]: ${f.finding} — [${f.status}]`));
      }
      for (const g of STEP_10_ACCEPTANCE_GATES) {
        gList.appendChild(el('li', '', `${g.gateId}: ${g.requirement} — [${g.disposition}]`));
      }
      for (const g11 of STEP_11_ACCEPTANCE_GATES) {
        gList.appendChild(el('li', '', `${g11.gateId}: ${g11.requirement} — [${g11.status}]`));
      }
      gateCard.appendChild(gList);

      const testCard = el('div', 'omni-card');
      testCard.appendChild(el('h4', 'omni-h4', 'RPC Evidence (RPC-001..020) & Behavioural Tests (RPC-T01..T15)'));
      const tList = el('ul', 'omni-list');
      for (const r of RPC_EVIDENCE_REQUIREMENTS_20) {
        tList.appendChild(el('li', '', `${r.id}: ${r.requiredEvidence} (${r.purpose}) — [${r.status}]`));
      }
      for (const t of RPC_BEHAVIORAL_TESTS_15) {
        tList.appendChild(
          el(
            'li',
            '',
            `${t.id}${t.consequential ? ' [CONSEQUENTIAL]' : ''}: ${t.scenario} -> ${t.requiredResult} (${t.executionState}/${t.result})`,
          ),
        );
      }
      testCard.appendChild(tList);
      split.append(gateCard, testCard);
      contentHost.appendChild(split);
    } else if (this.activeInventoryView === 'snowy2') {
      this.renderSnowy2IsolatedView(contentHost);
    } else {
      const dispCard = el('div', 'omni-card');
      const dispTop = el('div', 'omni-row-between');
      dispTop.appendChild(el('h4', 'omni-h4', 'Immutable Governing Disposition (Read-Only Lock)'));
      const dispJson = JSON.stringify({ disposition: GOVERNING_DISPOSITION, stepTracker: STEP_TRACKER_12, cabTemplate: CAB_DECISION_TEMPLATE_FIELDS }, null, 2);
      const dispBtns = el('div', 'omni-pill-row');
      const cpDisp = el('button', 'omni-btn omni-btn--ghost', 'Copy Package JSON');
      cpDisp.type = 'button';
      cpDisp.addEventListener('click', () => void copyText(dispJson, cpDisp, 'Copy Package JSON'));
      dispBtns.append(
        cpDisp,
        makeActionButton('Download JSON', 'cyan', () =>
          downloadTextFile('omni333_disposition_cab_template.json', dispJson, 'application/json'),
        ),
        makeActionButton('Run Live 10-Check Suite', 'emerald', () => {
          this.openTab('dashboard');
          void this.executeFullVerificationSuite();
        }),
      );
      dispTop.appendChild(dispBtns);
      dispCard.appendChild(dispTop);

      const kvGrid = el('div', 'omni-kv-grid');
      for (const [k, v] of Object.entries(GOVERNING_DISPOSITION)) {
        const kv = el('div', 'omni-kv');
        kv.append(el('span', 'omni-muted-xs', k), el('strong', 'omni-text-gold', String(v)));
        kvGrid.appendChild(kv);
      }
      dispCard.appendChild(kvGrid);
      contentHost.appendChild(dispCard);

      const split = el('div', 'omni-grid-2');
      const stepCard = el('div', 'omni-card');
      stepCard.appendChild(el('h4', 'omni-h4', '12-Step Sovereign Governance Tracker'));
      const sList = el('ul', 'omni-list');
      for (const s of STEP_TRACKER_12) {
        sList.appendChild(el('li', '', `Step ${s.step}: ${s.component} — ${s.disposition} (${s.owner})`));
      }
      stepCard.appendChild(sList);

      const tplCard = el('div', 'omni-card');
      tplCard.appendChild(el('h4', 'omni-h4', 'Human CAB Decision Record Template (20 Fields · Unissued)'));
      const tList = el('ul', 'omni-list');
      for (const f of CAB_DECISION_TEMPLATE_FIELDS) {
        tList.appendChild(el('li', '', `${f.field}: ${f.value} — ${f.note}`));
      }
      tplCard.appendChild(tList);

      split.append(stepCard, tplCard);
      contentHost.appendChild(split);
    }

    container.appendChild(contentHost);
    this.dockBody.appendChild(container);
  }

  private renderSnowy2IsolatedView(contentHost: HTMLElement): void {
    const redirect = el('div', 'omni-card omni-card--accent');
    const row = el('div', 'omni-row-between');
    const copy = el('div', 'omni-stack-sm');
    copy.append(
      el('h4', 'omni-h4', 'Snowy 2.0 / UE 5.9 / Plane B DDL / Plane C 63-Test Matrix / Plane D Wolfram Hub'),
      el('p', 'omni-muted-xs', SNOWY2_METADATA.isolationPolicy),
    );
    const openHubBtn = el('button', 'omni-btn omni-btn--cyan', 'Open Full UE 5.9 & Wolfram Hub');
    openHubBtn.type = 'button';
    openHubBtn.addEventListener('click', () => this.openTab('ue5wolfram'));
    row.append(copy, openHubBtn);
    redirect.appendChild(row);
    contentHost.appendChild(redirect);
    this.renderUe5OverviewSubTab(contentHost);
  }

  private renderUe5WolframHub(): void {
    const container = el('div', 'omni-stack');

    const banner = el('div', 'omni-card omni-card--accent');
    const bTop = el('div', 'omni-row-between');
    const bCopy = el('div', 'omni-stack-sm');
    bCopy.append(
      el('h3', 'omni-h3', 'Multi-Dimensional Hub · Snowy 2.0 · UE 5.9 C++20 · Supabase DDL · Postman (63) · Wolfram'),
      el('p', 'omni-muted-xs', SNOWY2_METADATA.isolationPolicy),
    );
    const quickVerifyBtn = el('button', 'omni-btn omni-btn--gold', this.wolframPending ? 'Verifying...' : 'Run Plane D Crypto Audit');
    quickVerifyBtn.type = 'button';
    quickVerifyBtn.disabled = this.wolframPending;
    quickVerifyBtn.addEventListener('click', async () => {
      this.activeUe5SubTab = 'planeD';
      await this.runWolframVerify();
    });
    bTop.append(bCopy, quickVerifyBtn);
    banner.appendChild(bTop);

    const pills = el('div', 'omni-pill-row');
    pills.append(
      makeBadge(`Status: ${SNOWY2_METADATA.overallStatus}`, 'gold'),
      makeBadge(`Workstream: ${SNOWY2_METADATA.workstream}`, 'danger'),
      makeBadge('Core OMNI-333 Counts: UNMERGED', 'cyan'),
      makeBadge('JWT Secrets: EMPTY_NOT_FABRICATED', 'emerald'),
      makeBadge('Plane C Zero-JS: CONFLICT_FLAGGED', 'danger'),
      makeBadge('6/8 Ed25519 Seeds: MISMATCH_FLAGGED', 'danger'),
    );
    banner.appendChild(pills);
    container.appendChild(banner);

    const subTabs = el('div', 'omni-subtabs');
    const defs: Array<[typeof this.activeUe5SubTab, string]> = [
      ['overview', '4-Plane Matrix & 14-Step Gate'],
      ['planeA', 'Plane A · UE 5.9 C++ (8 Files)'],
      ['planeB', 'Plane B · Supabase DDL (SQL)'],
      ['planeC', 'Plane C · Postman (6 + 63 Matrix)'],
      ['planeD', 'Plane D · Wolfram & Ed25519 Verifier'],
    ];
    for (const [id, label] of defs) {
      const btn = el('button', `omni-subtab ${this.activeUe5SubTab === id ? 'omni-subtab--active' : ''}`, label);
      btn.type = 'button';
      btn.addEventListener('click', () => {
        this.activeUe5SubTab = id;
        this.renderActiveTab();
      });
      subTabs.appendChild(btn);
    }
    container.appendChild(subTabs);

    const host = el('div', 'omni-stack');
    if (this.activeUe5SubTab === 'overview') {
      this.renderUe5OverviewSubTab(host);
    } else if (this.activeUe5SubTab === 'planeA') {
      this.renderUe5PlaneASubTab(host);
    } else if (this.activeUe5SubTab === 'planeB') {
      this.renderUe5PlaneBSubTab(host);
    } else if (this.activeUe5SubTab === 'planeC') {
      this.renderUe5PlaneCSubTab(host);
    } else {
      this.renderUe5PlaneDSubTab(host);
    }

    container.appendChild(host);
    this.dockBody.appendChild(container);
  }

  private renderUe5OverviewSubTab(host: HTMLElement): void {
    const planeCard = el('div', 'omni-card');
    planeCard.appendChild(el('h4', 'omni-h4', '4-Plane Execution & Isolation Matrix'));
    const pWrap = el('div', 'omni-table-wrap');
    const pTable = el('table', 'omni-table');
    const pHead = el('thead');
    const pHr = el('tr');
    for (const h of ['Plane', 'Name', 'Technology', 'Execution State', 'Prod Auth', 'Key Audit Finding']) {
      pHr.appendChild(el('th', '', h));
    }
    pHead.appendChild(pHr);
    const pBody = el('tbody');
    for (const p of SNOWY2_PLANES) {
      const tr = el('tr');
      tr.append(
        el('td', 'omni-strong', p.plane),
        el('td', '', p.name),
        el('td', 'omni-muted-xs', p.technology),
        el('td', p.executionState === 'RECONCILED_UNCOMPILED' ? 'omni-text-gold' : 'omni-text-danger', p.executionState),
        el('td', 'omni-text-danger', String(p.productionAuthority)),
        el('td', '', p.keyFindings[0]),
      );
      pBody.appendChild(tr);
    }
    pTable.append(pHead, pBody);
    pWrap.appendChild(pTable);
    planeCard.appendChild(pWrap);
    host.appendChild(planeCard);

    const gateCard = el('div', 'omni-card');
    gateCard.appendChild(el('h4', 'omni-h4', 'Section 2.3 — PreviewReleaseGate Fail-Closed Order (14 Steps)'));
    const gWrap = el('div', 'omni-table-wrap');
    const gTable = el('table', 'omni-table');
    const gHead = el('thead');
    const gHr = el('tr');
    for (const h of ['#', 'Gate ID', 'Verification Condition', 'Fail-Closed Reason']) {
      gHr.appendChild(el('th', '', h));
    }
    gHead.appendChild(gHr);
    const gBody = el('tbody');
    for (const step of SNOWY2_GATE_STEPS_14) {
      const tr = el('tr');
      tr.append(
        el('td', 'omni-strong', String(step.order)),
        el('td', 'omni-text-cyan', step.gateId),
        el('td', '', step.check),
        el('td', 'omni-text-danger', step.failureReason),
      );
      gBody.appendChild(tr);
    }
    gTable.append(gHead, gBody);
    gWrap.appendChild(gTable);
    gateCard.appendChild(gWrap);
    host.appendChild(gateCard);

    const split = el('div', 'omni-grid-2');
    const checkCard = el('div', 'omni-card');
    checkCard.appendChild(el('h4', 'omni-h4', 'Reconciliation & Hardening Checklist (S2-01..S2-12)'));
    const cList = el('ul', 'omni-list');
    for (const item of SNOWY2_HARDENING_CHECKLIST) {
      cList.appendChild(el('li', '', `${item.id} [${item.status}] ${item.area}: ${item.summary}`));
    }
    checkCard.appendChild(cList);

    const declCard = el('div', 'omni-card');
    declCard.appendChild(el('h4', 'omni-h4', 'Section 2.4 IngestClearanceGrant & Section 8 Declaration'));
    const dList = el('ul', 'omni-list');
    for (const r of SNOWY2_INGEST_CLEARANCE_RULES) {
      dList.appendChild(el('li', '', r));
    }
    declCard.appendChild(dList);
    const kvGrid = el('div', 'omni-kv-grid');
    for (const [k, v] of Object.entries(SNOWY2_CONSOLIDATED_DECLARATION)) {
      const kv = el('div', 'omni-kv');
      kv.append(el('span', 'omni-muted-xs', k), el('strong', 'omni-text-gold', String(v)));
      kvGrid.appendChild(kv);
    }
    declCard.appendChild(kvGrid);
    split.append(checkCard, declCard);
    host.appendChild(split);
  }

  private renderUe5PlaneASubTab(host: HTMLElement): void {
    const alertCard = el('div', 'omni-alert omni-alert--gold');
    alertCard.textContent =
      'RECONCILED_UNCOMPILED: UBT & Catch2 have NOT been executed in this browser workspace. Snowy2Canonical.cpp is preserved verbatim up to the submitted paste truncation point inside BuildCanonicalEventBytes — nothing beyond it is fabricated.';
    host.appendChild(alertCard);

    const artCard = el('div', 'omni-card');
    const artHead = el('div', 'omni-row-between');
    artHead.appendChild(el('h4', 'omni-h4', 'Plane A — UE 5.9 C++20 Reconciled Source Artifacts (8 Files)'));
    const artTabs = el('div', 'omni-subtabs');
    let selectedArt = SNOWY2_ALL_ARTIFACTS[0];
    for (const art of SNOWY2_ALL_ARTIFACTS) {
      if (art.id === this.activeSnowyArtifactId) selectedArt = art;
      const b = el(
        'button',
        `omni-subtab ${this.activeSnowyArtifactId === art.id ? 'omni-subtab--active' : ''}`,
        art.fileName,
      );
      b.type = 'button';
      b.addEventListener('click', () => {
        this.activeSnowyArtifactId = art.id;
        this.renderActiveTab();
      });
      artTabs.appendChild(b);
    }
    const artBtnRow = el('div', 'omni-pill-row');
    const copyArtBtn = el('button', 'omni-btn omni-btn--primary', 'Copy File');
    copyArtBtn.type = 'button';
    copyArtBtn.addEventListener('click', () => void copyText(selectedArt.content, copyArtBtn, 'Copy File'));
    const dlArtBtn = makeActionButton('Download File', 'cyan', () =>
      downloadTextFile(selectedArt.fileName, selectedArt.content, 'text/plain;charset=utf-8'),
    );
    artBtnRow.append(copyArtBtn, dlArtBtn);
    artHead.appendChild(artBtnRow);
    artCard.append(
      artHead,
      artTabs,
      el('div', 'omni-muted-xs', `${selectedArt.path} · ${selectedArt.notes}`),
      el('pre', 'omni-code', selectedArt.content),
    );
    host.appendChild(artCard);

    const valCard = el('div', 'omni-card');
    valCard.append(
      el('h4', 'omni-h4', 'Live Canonical UTF-8, Board Pack & Kirsch Sanity Check'),
      el('p', 'omni-muted-xs', 'Runs POST /api/snowy2/validate-canonical (dry-run only; zero fabricated hashes or DB writes).'),
    );

    const strInput = el('input', 'omni-input') as HTMLInputElement;
    strInput.value = 'SNOWY2/BOARD_PACK/v1';
    strInput.placeholder = 'Test canonical UTF-8 string (rejects BOM, CR, NUL, lone surrogates)';

    const decSel = el('select', 'omni-select') as HTMLSelectElement;
    for (const d of ['Withheld', 'ApprovedWithQualifications', 'Approved']) {
      decSel.appendChild(Object.assign(el('option', '', d), { value: d }));
    }

    const evDigestInput = el('input', 'omni-input') as HTMLInputElement;
    evDigestInput.placeholder = 'EvidenceDigest (64 hex chars; leave blank to test fail-closed reject)';

    const sigDigestInput = el('input', 'omni-input') as HTMLInputElement;
    sigDigestInput.placeholder = 'SignatorySetDigest (empty for Withheld; 64 hex chars otherwise)';

    const p0Input = el('input', 'omni-input') as HTMLInputElement;
    p0Input.type = 'number';
    p0Input.value = '142850';
    p0Input.title = 'P0 stress (Pa)';

    const radiusInput = el('input', 'omni-input') as HTMLInputElement;
    radiusInput.type = 'number';
    radiusInput.step = '0.1';
    radiusInput.value = '4.5';
    radiusInput.title = 'Tunnel radius R (m)';

    const runBtn = el('button', 'omni-btn omni-btn--cyan', 'Run Dry-Run Validation');
    runBtn.type = 'button';
    const valOut = el('pre', 'omni-code omni-code--xs', 'Click "Run Dry-Run Validation" to test canonical framing and Kirsch elasticity.');

    runBtn.addEventListener('click', async () => {
      runBtn.disabled = true;
      try {
        const res = await fetch('/api/snowy2/validate-canonical', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            text: strInput.value,
            decision: decSel.value,
            evidenceDigestHex: evDigestInput.value,
            signatorySetDigestHex: sigDigestInput.value,
            p0Pa: Number(p0Input.value),
            radiusM: Number(radiusInput.value),
          }),
        });
        const data = await res.json();
        valOut.textContent = JSON.stringify(data, null, 2);
      } catch (e) {
        valOut.textContent = `Validation error: ${e instanceof Error ? e.message : 'failed'}`;
      } finally {
        runBtn.disabled = false;
      }
    });

    const presetRow = el('div', 'omni-chip-row');
    presetRow.appendChild(el('span', 'omni-muted-xs', 'Presets:'));
    const presets: Array<[string, () => void, 'emerald' | 'danger' | 'gold' | 'cyan']> = [
      ['Valid Withheld', () => {
        strInput.value = 'SNOWY2/BOARD_PACK/v1';
        decSel.value = 'Withheld';
        evDigestInput.value = 'a'.repeat(64);
        sigDigestInput.value = '';
        p0Input.value = '142850';
        radiusInput.value = '4.5';
      }, 'emerald'],
      ['Valid Approved', () => {
        strInput.value = 'SNOWY2/BOARD_PACK/v1';
        decSel.value = 'Approved';
        evDigestInput.value = 'b'.repeat(64);
        sigDigestInput.value = 'c'.repeat(64);
      }, 'emerald'],
      ['Bad Digest Len', () => {
        decSel.value = 'Withheld';
        evDigestInput.value = 'deadbeef';
        sigDigestInput.value = '';
      }, 'danger'],
      ['NUL Byte Attack', () => {
        strInput.value = 'SNOWY2\u0000TAMPER';
        evDigestInput.value = 'a'.repeat(64);
      }, 'danger'],
      ['BOM Attack', () => {
        strInput.value = '\uFEFFSNOWY2/BOARD_PACK/v1';
        evDigestInput.value = 'a'.repeat(64);
      }, 'danger'],
      ['Kirsch Deep Check', () => {
        strInput.value = 'SNOWY2/BOARD_PACK/v1';
        decSel.value = 'Withheld';
        evDigestInput.value = 'a'.repeat(64);
        sigDigestInput.value = '';
        p0Input.value = '142850';
        radiusInput.value = '4.5';
      }, 'gold'],
    ];
    for (const [label, apply, tone] of presets) {
      presetRow.appendChild(
        makeChipButton(label, false, () => {
          apply();
          runBtn.click();
        }, tone),
      );
    }

    const row1 = el('div', 'omni-input-row');
    row1.append(decSel, p0Input, radiusInput, runBtn);
    valCard.append(presetRow, strInput, evDigestInput, sigDigestInput, row1, valOut);
    host.appendChild(valCard);
  }

  private renderUe5PlaneBSubTab(host: HTMLElement): void {
    const cat = SNOWY2_PLANE_B_CATALOG;
    const catCard = el('div', 'omni-card');
    catCard.append(
      el('h4', 'omni-h4', 'Plane B — Supabase / PostgreSQL Live Catalog Audit Baseline'),
      el('p', 'omni-muted-xs', `Execution posture: ${cat.ddlExecutionState} | databaseWriteAuthority: 0.0`),
    );
    const kv = el('div', 'omni-kv-grid');
    for (const [k, v] of [
      ['Active Canonical Ledger', cat.activeTable],
      ['Legacy Deprecated Table', cat.legacyDeprecatedTable],
      ['RLS Posture', cat.rlsStatus],
      ['Owner', cat.owner],
      ['Grants', cat.grants],
      ['DDL Status', cat.ddlExecutionState],
    ]) {
      const box = el('div', 'omni-kv');
      box.append(el('span', 'omni-muted-xs', k), el('strong', 'omni-text-cyan', v));
      kv.appendChild(box);
    }
    catCard.appendChild(kv);

    const metaRow = el('div', 'omni-grid-2');
    const consBox = el('div', 'omni-card');
    consBox.appendChild(el('h4', 'omni-h4', 'Verified Constraints'));
    const cUl = el('ul', 'omni-list');
    for (const c of cat.constraints) cUl.appendChild(el('li', '', c));
    consBox.appendChild(cUl);

    const trigBox = el('div', 'omni-card');
    trigBox.appendChild(el('h4', 'omni-h4', 'Registered Triggers'));
    const tUl = el('ul', 'omni-list');
    for (const t of cat.triggers) tUl.appendChild(el('li', '', t));
    trigBox.appendChild(tUl);
    metaRow.append(consBox, trigBox);

    const sqlCard = el('div', 'omni-card');
    const sHead = el('div', 'omni-row-between');
    sHead.appendChild(el('h4', 'omni-h4', 'Copy-Ready Hardening DDL — omni333_hardening.sql (NOT_EXECUTED)'));
    const sBtns = el('div', 'omni-pill-row');
    const auditDdlBtn = makeActionButton('Audit DDL Posture (Static)', 'gold', () => {
      const check = validateReadOnlyCatalogSql(SNOWY2_HARDENING_SQL);
      this.planeBStaticAuditMsg = check.readOnlySafe
        ? check.summary
        : `CONFIRMED DDL (NOT_EXECUTED): Contains privileged statements (${check.blockedKeywordsFound.join(', ')}). Requires authorized human DB admin review before execution.`;
      this.renderActiveTab();
    });
    const copySqlBtn = el('button', 'omni-btn omni-btn--primary', 'Copy SQL');
    copySqlBtn.type = 'button';
    copySqlBtn.addEventListener('click', () => void copyText(SNOWY2_HARDENING_SQL, copySqlBtn, 'Copy SQL'));
    const dlSqlBtn = makeActionButton('Download .sql', 'cyan', () =>
      downloadTextFile('omni333_hardening.sql', SNOWY2_HARDENING_SQL, 'application/sql;charset=utf-8'),
    );
    sBtns.append(auditDdlBtn, copySqlBtn, dlSqlBtn);
    sHead.appendChild(sBtns);
    sqlCard.append(sHead);
    if (this.planeBStaticAuditMsg) {
      sqlCard.appendChild(el('div', 'omni-alert omni-alert--gold', this.planeBStaticAuditMsg));
    }
    sqlCard.appendChild(el('pre', 'omni-code', SNOWY2_HARDENING_SQL));

    host.append(catCard, metaRow, sqlCard);
  }

  private renderUe5PlaneCSubTab(host: HTMLElement): void {
    const warn = el('div', 'omni-alert omni-alert--danger');
    warn.textContent =
      'BLOCKED_FAIL_CLOSED: Three credential JWTs remain intentionally empty, SUPABASE_URL is an unverified placeholder ref, Zero-JS Postman policy forbids embedded JS scripts, and real Ed25519 derivation flagged 6 of 8 test seeds mismatched against their listed public keys.';
    host.appendChild(warn);

    // 6 Requests
    const reqCard = el('div', 'omni-card');
    reqCard.appendChild(el('h4', 'omni-h4', 'Plane C — 6 Harness Requests (incl. AT-01 / AT-06 / AT-07 · Zero Embedded JS)'));
    const rWrap = el('div', 'omni-table-wrap');
    const rTable = el('table', 'omni-table');
    const rHead = el('thead');
    const rHr = el('tr');
    for (const h of ['#', 'Request Name', 'Path', 'Auth Mode', 'Expected Status', 'Policy / Audit Note']) {
      rHr.appendChild(el('th', '', h));
    }
    rHead.appendChild(rHr);
    const rBody = el('tbody');
    for (const req of SNOWY2_PLANE_C_REQUESTS_6) {
      const tr = el('tr');
      tr.append(
        el('td', 'omni-strong', req.id),
        el('td', req.category === 'NEGATIVE_AT' ? 'omni-text-danger' : 'omni-text-cyan', req.name),
        el('td', '', `${req.method} ${req.path}`),
        el('td', '', req.authMode),
        el('td', 'omni-text-gold', req.expectedErrorCode ? `${req.expectedStatus} · ${req.expectedErrorCode}` : req.expectedStatus),
        el('td', '', `${req.summary} ${req.scriptPolicyNote}`),
      );
      rBody.appendChild(tr);
    }
    rTable.append(rHead, rBody);
    rWrap.appendChild(rTable);
    reqCard.appendChild(rWrap);
    host.appendChild(reqCard);

    // 28 Env Variables with Export
    const envCard = el('div', 'omni-card');
    const envHead = el('div', 'omni-row-between');
    envHead.appendChild(el('h4', 'omni-h4', 'Environment Variable Audit (28 Variables · Zero Fabricated JWTs)'));
    const dlEnvBtn = makeActionButton('Download Env Schema JSON', 'cyan', () =>
      downloadTextFile('snowy2_plane_c_env_28.json', JSON.stringify(SNOWY2_PLANE_C_ENV_28, null, 2), 'application/json'),
    );
    envHead.appendChild(dlEnvBtn);
    envCard.appendChild(envHead);
    const eWrap = el('div', 'omni-table-wrap');
    const eTable = el('table', 'omni-table');
    const eHead = el('thead');
    const eHr = el('tr');
    for (const h of ['Variable', 'Group', 'Type', 'Status', 'Value / Audit', 'Note']) {
      eHr.appendChild(el('th', '', h));
    }
    eHead.appendChild(eHr);
    const eBody = el('tbody');
    for (const v of SNOWY2_PLANE_C_ENV_28) {
      const tr = el('tr');
      const toneClass =
        v.status === 'EMPTY_HUMAN_REQUIRED' || v.status === 'PLACEHOLDER_UNVERIFIED'
          ? 'omni-text-danger'
          : 'omni-text-emerald';
      tr.append(
        el('td', 'omni-strong', v.name),
        el('td', '', v.group),
        el('td', '', v.type),
        el('td', toneClass, v.status),
        el('td', 'omni-muted-xs', v.valueDisplay),
        el('td', '', v.note),
      );
      eBody.appendChild(tr);
    }
    eTable.append(eHead, eBody);
    eWrap.appendChild(eTable);
    envCard.appendChild(eWrap);
    host.appendChild(envCard);

    // 63-Row Regression Test Matrix with Category Chips, Live Filter & Export
    const filteredMatrix = SNOWY2_REGRESSION_MATRIX_63.filter((row) => {
      if (this.planeCMatrixCategory === 'RG' && !row.id.startsWith('RG-')) return false;
      if (this.planeCMatrixCategory === 'M7' && !row.id.startsWith('M7-')) return false;
      if (this.planeCMatrixCategory === 'AT' && !row.id.startsWith('AT-')) return false;
      const needle = this.planeCMatrixSearch.trim().toLowerCase();
      if (needle && !`${row.id} ${row.category} ${row.condition} ${row.expectedAssertion}`.toLowerCase().includes(needle)) {
        return false;
      }
      return true;
    });

    const regCard = el('div', 'omni-card');
    const regHead = el('div', 'omni-row-between');
    regHead.appendChild(el('h4', 'omni-h4', `Full 63-Test Regression Mapping Matrix (${filteredMatrix.length}/63)`));
    const dlMat = makeActionButton('Download Matrix CSV', 'cyan', () => {
      const csv = buildCsv(
        ['Test_ID', 'Category', 'Condition', 'Expected_Assertion'],
        filteredMatrix.map((r) => [r.id, r.category, r.condition, r.expectedAssertion]),
      );
      downloadTextFile('snowy2_regression_matrix_63.csv', csv, 'text/csv;charset=utf-8');
    });
    regHead.appendChild(dlMat);
    const matChips = el('div', 'omni-chip-row');
    for (const [val, lbl, tone] of [
      ['ALL', 'All (63)', 'cyan'],
      ['RG', 'RG-001..044 (44)', 'emerald'],
      ['M7', 'M7-001..016 (16)', 'gold'],
      ['AT', 'AT-01/06/07 (3)', 'danger'],
    ] as const) {
      matChips.appendChild(
        makeChipButton(lbl, this.planeCMatrixCategory === val, () => {
          this.planeCMatrixCategory = val;
          this.renderActiveTab();
        }, tone),
      );
    }
    const filterRow = el('div', 'omni-input-row');
    const filterInput = el('input', 'omni-input') as HTMLInputElement;
    filterInput.value = this.planeCMatrixSearch;
    filterInput.placeholder = 'Filter by ID (RG-043, M7-006, AT-07), category, condition, or expected assertion...';
    filterInput.addEventListener('change', () => {
      this.planeCMatrixSearch = filterInput.value;
      this.renderActiveTab();
    });
    filterRow.append(
      filterInput,
      makeActionButton('Apply Filter', 'cyan', () => {
        this.planeCMatrixSearch = filterInput.value;
        this.renderActiveTab();
      }),
    );
    const mWrap = el('div', 'omni-table-wrap');
    const mTable = el('table', 'omni-table');
    const mHead = el('thead');
    const mHr = el('tr');
    for (const h of ['Test ID', 'Category', 'Verification Condition', 'Expected Assertion']) {
      mHr.appendChild(el('th', '', h));
    }
    mHead.appendChild(mHr);
    const mBody = el('tbody');
    for (const row of filteredMatrix) {
      const tr = el('tr');
      tr.append(
        el('td', 'omni-strong', row.id),
        el('td', 'omni-text-cyan', row.category),
        el('td', '', row.condition),
        el('td', '', row.expectedAssertion),
      );
      mBody.appendChild(tr);
    }
    mTable.append(mHead, mBody);
    mWrap.appendChild(mTable);
    regCard.append(regHead, matChips, filterRow, mWrap);
    host.appendChild(regCard);

    // Section 7 Copy-Ready Prompt
    const pCard = el('div', 'omni-card');
    const pHead = el('div', 'omni-row-between');
    pHead.appendChild(el('h4', 'omni-h4', 'Section 7 — External Runner / Postman AI Operational Prompt'));
    const copyPromptBtn = el('button', 'omni-btn omni-btn--primary', 'Copy Prompt');
    copyPromptBtn.type = 'button';
    copyPromptBtn.addEventListener('click', () => void copyText(SNOWY2_POSTMAN_PROMPT, copyPromptBtn, 'Copy Prompt'));
    pHead.appendChild(copyPromptBtn);
    pCard.append(pHead, el('pre', 'omni-code omni-code--xs', SNOWY2_POSTMAN_PROMPT));
    host.appendChild(pCard);

    // External Zero-JS Runners (Resolves S2-11)
    const runnerCard = el('div', 'omni-card omni-card--emerald');
    const rRunnerHead = el('div', 'omni-row-between');
    rRunnerHead.appendChild(
      el('h4', 'omni-h4', 'External Zero-JS TLS 1.3 Runners (Resolves S2-11 · Zero Hardcoded Secrets)'),
    );
    const runnerCode =
      this.activePlaneCRunnerLang === 'ts'
        ? generatePlaneCTypeScriptRunner()
        : generatePlaneCPythonRunner();
    const runnerFile = this.activePlaneCRunnerLang === 'ts' ? 'verify_plane_c.ts' : 'verify_plane_c.py';
    const runnerMime = this.activePlaneCRunnerLang === 'ts' ? 'text/typescript;charset=utf-8' : 'text/x-python;charset=utf-8';
    const runnerBtns = el('div', 'omni-pill-row');
    const cpRunnerBtn = el('button', 'omni-btn omni-btn--ghost', `Copy ${runnerFile}`);
    cpRunnerBtn.type = 'button';
    cpRunnerBtn.addEventListener('click', () => void copyText(runnerCode, cpRunnerBtn, `Copy ${runnerFile}`));
    const dlRunnerBtn = makeActionButton(`Download ${runnerFile}`, 'cyan', () =>
      downloadTextFile(runnerFile, runnerCode, runnerMime),
    );
    runnerBtns.append(cpRunnerBtn, dlRunnerBtn);
    rRunnerHead.appendChild(runnerBtns);

    const langChips = el('div', 'omni-chip-row');
    langChips.append(
      makeChipButton('TypeScript Runner (TLS 1.3 · Node)', this.activePlaneCRunnerLang === 'ts', () => {
        this.activePlaneCRunnerLang = 'ts';
        this.renderActiveTab();
      }, 'cyan'),
      makeChipButton('Python Runner (TLS 1.3 · stdlib)', this.activePlaneCRunnerLang === 'py', () => {
        this.activePlaneCRunnerLang = 'py';
        this.renderActiveTab();
      }, 'emerald'),
    );
    runnerCard.append(
      rRunnerHead,
      el('div', 'omni-muted-xs', 'Fails closed (exit 2) if SUPABASE_URL, SUPABASE_ANON_KEY, EVIDENCE_INGEST_JWT, CAB_ELIGIBLE_JWT, or UNAUTHORIZED_JWT are missing or placeholders. Enforces strict HTTPS + TLS 1.3 across Requests 01..06 (including AT-01, AT-06, AT-07).'),
      langChips,
      el('pre', 'omni-code omni-code--xs', runnerCode),
    );
    host.appendChild(runnerCard);
  }

  private async runWolframVerify(): Promise<void> {
    this.wolframPending = true;
    this.wolframError = '';
    this.renderActiveTab();
    try {
      const res = await fetch('/api/snowy2/wolfram-verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          decision: this.wolframDecision,
          isoUtc: this.wolframIsoUtc,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        this.wolframError = data.error || `HTTP ${res.status}`;
      } else {
        this.wolframResult = data;
      }
    } catch (e) {
      this.wolframError = e instanceof Error ? e.message : 'Verification request failed';
    } finally {
      this.wolframPending = false;
      this.renderActiveTab();
    }
  }

  private renderUe5PlaneDSubTab(host: HTMLElement): void {
    const ctrlCard = el('div', 'omni-card');
    ctrlCard.append(
      el('h4', 'omni-h4', 'Plane D — Live Cryptographic Parity & Wolfram Language Verifier (RG-043)'),
      el(
        'p',
        'omni-muted-xs',
        'Runs real server-side Node.js node:crypto SHA-256 & Ed25519 checks + BigInt mod 2^255-19 torsion math (zero mocks). Remote Wolfram Cloud / v2/query remains unexecuted until WOLFRAM_APP_ID is configured.',
      ),
    );
    const row = el('div', 'omni-input-row');
    const decSel = el('select', 'omni-select') as HTMLSelectElement;
    for (const d of ['Withheld', 'ApprovedWithQualifications', 'Approved'] as const) {
      const opt = el('option', '', `BoardPack: ${d}`) as HTMLOptionElement;
      opt.value = d;
      if (d === this.wolframDecision) opt.selected = true;
      decSel.appendChild(opt);
    }
    decSel.addEventListener('change', () => {
      this.wolframDecision = decSel.value as typeof this.wolframDecision;
    });

    const isoInput = el('input', 'omni-input') as HTMLInputElement;
    isoInput.value = this.wolframIsoUtc;
    isoInput.placeholder = 'ISO UTC timestamp for FDateTime::GetTicks()';
    isoInput.addEventListener('change', () => {
      this.wolframIsoUtc = isoInput.value.trim();
    });

    const runBtn = el('button', 'omni-btn omni-btn--cyan', this.wolframPending ? 'Computing...' : 'Run Real Crypto & Torsion Audit');
    runBtn.type = 'button';
    runBtn.disabled = this.wolframPending;
    runBtn.addEventListener('click', () => void this.runWolframVerify());

    row.append(decSel, isoInput, runBtn);
    if (this.wolframResult) {
      const wJson = JSON.stringify(this.wolframResult, null, 2);
      const cpRep = el('button', 'omni-btn omni-btn--ghost', 'Copy Audit JSON');
      cpRep.type = 'button';
      cpRep.addEventListener('click', () => void copyText(wJson, cpRep, 'Copy Audit JSON'));
      row.append(
        cpRep,
        makeActionButton('Download Audit JSON', 'emerald', () =>
          downloadTextFile('snowy2_plane_d_crypto_audit.json', wJson, 'application/json'),
        ),
        makeActionButton('Download .wl Pack', 'gold', () => {
          const wl = SNOWY2_WOLFRAM_EXPRESSIONS.map((e) => `(* ${e.title} — ${e.purpose} *)\n${e.wolframCode}`).join('\n\n');
          downloadTextFile('snowy2_plane_d_checks.wl', wl, 'text/plain;charset=utf-8');
        }),
      );
    }
    ctrlCard.appendChild(row);
    if (this.wolframError) {
      ctrlCard.appendChild(el('div', 'omni-alert omni-alert--danger', this.wolframError));
    }
    host.appendChild(ctrlCard);

    if (this.wolframResult) {
      const res = this.wolframResult as {
        remoteWolframCloud?: { configured: boolean; status: string };
        order8SumEqualsPrime?: boolean;
        boardPackGolden?: { valid: boolean; wireByteLength: number; wireHex: string; sha256Hex: string; wolframVerifySnippet: string };
        keyAuditSummary?: { totalKeys: number; matchedSeeds: number; mismatchedSeeds: number };
        keyAudit?: Array<{
          id: string;
          role: string;
          listedPubHex: string;
          derivedPubHex: string;
          seedMatchesListedPubKey: boolean;
          n1TorsionCheck: { acceptable: boolean; reason: string };
        }>;
        request01SignatureAudit?: { finding: string; verifiesEmptyMessageRfc8032Tv1: boolean; verifiesEv000001Message: boolean };
        shaChecks?: Array<{ label: string; expectedEnv: string; computed: string }>;
        ticksInfo?: { isoUtc: string; unrealTicks100ns: string; valid: boolean };
        kirsch?: { displacementMicrons: number; overburdenMinM: number; overburdenMaxM: number; deepTunnelAssumptionHolds: boolean; noiseWarning: string };
      };

      // Summary alerts
      const sumGrid = el('div', 'omni-kv-grid');
      for (const [k, v] of [
        ['Remote Wolfram Cloud', res.remoteWolframCloud?.status || 'UNKNOWN'],
        ['Order-8a + Order-8b == p', String(Boolean(res.order8SumEqualsPrime))],
        ['Ed25519 Seed Matches', `${res.keyAuditSummary?.matchedSeeds ?? 0} / ${res.keyAuditSummary?.totalKeys ?? 8}`],
        ['Ed25519 Seed Mismatches', `${res.keyAuditSummary?.mismatchedSeeds ?? 0} (AUDIT FLAG)`],
        ['Unreal FDateTime Ticks', res.ticksInfo?.unrealTicks100ns || 'INVALID'],
        ['Kirsch u_r (microns)', `${(res.kirsch?.displacementMicrons ?? 0).toFixed(2)} µm (deep=${String(res.kirsch?.deepTunnelAssumptionHolds)})`],
      ]) {
        const kv = el('div', 'omni-kv');
        kv.append(el('span', 'omni-muted-xs', k), el('strong', 'omni-text-gold', v));
        sumGrid.appendChild(kv);
      }
      host.appendChild(sumGrid);

      if (res.request01SignatureAudit) {
        const sigAlert = el('div', 'omni-alert omni-alert--danger');
        sigAlert.textContent = `Request 01 Signature Audit: ${res.request01SignatureAudit.finding}`;
        host.appendChild(sigAlert);
      }

      if (res.boardPackGolden?.valid) {
        const bpCard = el('div', 'omni-card');
        const bpHead = el('div', 'omni-row-between');
        bpHead.appendChild(el('h4', 'omni-h4', `RG-043 Canonical Board-Pack Golden Vector (${res.boardPackGolden.wireByteLength} bytes)`));
        const copyW = el('button', 'omni-btn omni-btn--primary', 'Copy Wolfram Check');
        copyW.type = 'button';
        copyW.addEventListener('click', () => void copyText(res.boardPackGolden!.wolframVerifySnippet, copyW, 'Copy Wolfram Check'));
        bpHead.appendChild(copyW);
        bpCard.append(
          bpHead,
          el('div', 'omni-muted-xs', `SHA-256 Digest: ${res.boardPackGolden.sha256Hex}`),
          el('pre', 'omni-code omni-code--xs', res.boardPackGolden.wolframVerifySnippet),
        );
        host.appendChild(bpCard);
      }

      if (Array.isArray(res.keyAudit)) {
        const kCard = el('div', 'omni-card');
        kCard.appendChild(el('h4', 'omni-h4', 'Live Ed25519 Seed-vs-PubKey & N1 Small-Order Torsion Audit (8 Spec Keys)'));
        const kw = el('div', 'omni-table-wrap');
        const kt = el('table', 'omni-table');
        const kh = el('thead');
        const kr = el('tr');
        for (const h of ['Key ID', 'Role', 'Match?', 'Listed PubKey', 'Derived From Spec Seed', 'N1 Torsion']) {
          kr.appendChild(el('th', '', h));
        }
        kh.appendChild(kr);
        const kb = el('tbody');
        for (const item of res.keyAudit) {
          const tr = el('tr');
          tr.append(
            el('td', 'omni-strong', item.id),
            el('td', '', item.role),
            el('td', item.seedMatchesListedPubKey ? 'omni-text-emerald' : 'omni-text-danger', item.seedMatchesListedPubKey ? 'MATCH' : 'MISMATCH'),
            el('td', 'omni-muted-xs', `${item.listedPubHex.slice(0, 16)}...`),
            el('td', 'omni-muted-xs', `${item.derivedPubHex.slice(0, 16)}...`),
            el('td', item.n1TorsionCheck.acceptable ? 'omni-text-emerald' : 'omni-text-danger', item.n1TorsionCheck.reason),
          );
          kb.appendChild(tr);
        }
        kt.append(kh, kb);
        kw.appendChild(kt);
        kCard.appendChild(kw);
        host.appendChild(kCard);
      }

      if (Array.isArray(res.shaChecks)) {
        const sc = el('div', 'omni-card');
        sc.appendChild(el('h4', 'omni-h4', 'Section 5.1 SHA-256 Baseline Vector Verification'));
        const ul = el('ul', 'omni-list');
        for (const s of res.shaChecks) {
          ul.appendChild(el('li', '', `${s.label} [${s.expectedEnv}] = ${s.computed}`));
        }
        sc.appendChild(ul);
        host.appendChild(sc);
      }
    }

    // Copy-ready Wolfram Language Expressions
    const wCard = el('div', 'omni-card');
    wCard.appendChild(el('h4', 'omni-h4', 'Copy-Ready Wolfram Language Cross-Check Expressions'));
    for (const expr of SNOWY2_WOLFRAM_EXPRESSIONS) {
      const box = el('div', 'omni-stack-sm');
      const eh = el('div', 'omni-row-between');
      eh.appendChild(el('strong', 'omni-text-cyan', expr.title));
      const cp = el('button', 'omni-btn omni-btn--ghost', 'Copy');
      cp.type = 'button';
      cp.addEventListener('click', () => void copyText(expr.wolframCode, cp, 'Copy'));
      eh.appendChild(cp);
      box.append(eh, el('div', 'omni-muted-xs', expr.purpose), el('pre', 'omni-code omni-code--xs', expr.wolframCode));
      wCard.appendChild(box);
    }
    host.appendChild(wCard);
  }

  // =========================================================================
  // TAB 4: SENTIENT CONSTELLATION CODEX (SCC) HARMONICS
  // =========================================================================
  private renderSccTab(): void {
    const container = el('div', 'omni-stack');

    const intro = el('div', 'omni-card');
    const iTop = el('div', 'omni-row-between');
    iTop.appendChild(el('h3', 'omni-h3', 'Sentient Constellation Codex (SCC) · Five Harmonic Pillars'));
    const pBtns = el('div', 'omni-pill-row');
    pBtns.append(
      makeActionButton('Calm Baseline (432 Hz)', 'cyan', () => {
        this.scene.setHarmonicParameters(0.75, 432);
        this.renderActiveTab();
      }),
      makeActionButton('Resonance Check (528 Hz)', 'emerald', () => {
        this.scene.setHarmonicParameters(1.25, 528);
        this.renderActiveTab();
      }),
      makeActionButton('Reset Defaults', 'ghost', () => {
        this.scene.setHarmonicParameters(1.0, 432);
        this.renderActiveTab();
      }),
    );
    iTop.appendChild(pBtns);
    intro.append(
      iTop,
      el(
        'p',
        'omni-muted',
        'Adjusting Dāna provisioning, HBA damping, or OGP grace windows modulates the 3D Constellation Orrery orbital velocity and Web Audio harmonic resonance in real time. HFITL Human Sovereign Authority remains permanently locked at 100% (AI = 0.0).',
      ),
    );
    container.appendChild(intro);

    const grid = el('div', 'omni-grid-2');
    for (const pillar of SCC_PILLARS) {
      const card = el('div', 'omni-card');
      const locked = pillar.id === 'reflection-hfitl' || pillar.id === 'integrity-fv';
      const valLabel = el('strong', 'omni-text-cyan', `${pillar.currentValue} ${pillar.unit}`);

      const top = el('div', 'omni-row-between');
      top.append(el('h4', 'omni-h4', pillar.principle), valLabel);

      card.append(
        top,
        el('div', 'omni-muted-xs', `${pillar.protocol} · ${pillar.frequencyHz} Hz`),
        el('p', 'omni-muted', pillar.targetDescription),
      );

      if (locked) {
        card.appendChild(makeBadge('IMMUTABLE LOCK — HUMAN_CAB_ONLY', 'gold'));
      } else {
        const slider = el('input', 'omni-slider') as HTMLInputElement;
        slider.type = 'range';
        slider.min = pillar.id === 'dana-rgs' ? '100' : pillar.id === 'grace-ogp' ? '15' : '60';
        slider.max = pillar.id === 'dana-rgs' ? '250' : pillar.id === 'grace-ogp' ? '120' : '100';
        slider.value = String(pillar.currentValue);
        slider.addEventListener('input', () => {
          pillar.currentValue = Number(slider.value);
          valLabel.textContent = `${pillar.currentValue} ${pillar.unit}`;
          const speed = 0.5 + (pillar.currentValue / Number(slider.max)) * 1.4;
          this.scene.setHarmonicParameters(speed, pillar.frequencyHz);
        });
        card.appendChild(slider);
      }
      grid.appendChild(card);
    }

    container.appendChild(grid);
    this.dockBody.appendChild(container);
  }

  // =========================================================================
  // TAB 5: GEMINI SOVEREIGN AI (STRICTLY SERVER-SIDE · MODEL AUTHORITY 0.0)
  // =========================================================================
  private renderAiTab(): void {
    const container = el('div', 'omni-stack');

    const subTabs = el('div', 'omni-subtabs');
    const modes: Array<[typeof this.activeAiSubTab, string]> = [
      ['chat', 'Guardian Chat & Deep Thinking'],
      ['semantic', 'Semantic Control Search'],
      ['grounding', 'AU Web & Maps Grounding'],
      ['research', 'Deep Research Agent'],
      ['media', 'Voice, TTS, Docs, Image, Video & Lyria'],
    ];
    for (const [id, label] of modes) {
      const b = el('button', `omni-subtab ${this.activeAiSubTab === id ? 'omni-subtab--active' : ''}`, label);
      b.type = 'button';
      b.addEventListener('click', () => {
        this.activeAiSubTab = id;
        this.renderActiveTab();
      });
      subTabs.appendChild(b);
    }
    container.appendChild(subTabs);

    if (this.activeAiSubTab === 'chat') {
      this.renderAiChatPanel(container);
    } else if (this.activeAiSubTab === 'semantic') {
      this.renderAiSemanticPanel(container);
    } else if (this.activeAiSubTab === 'grounding') {
      this.renderAiGroundingPanel(container);
    } else if (this.activeAiSubTab === 'research') {
      this.renderAiDeepResearchPanel(container);
    } else {
      this.renderAiMediaLabPanel(container);
    }

    this.dockBody.appendChild(container);
  }

  private renderAiChatPanel(container: HTMLElement): void {
    const card = el('div', 'omni-card');
    card.appendChild(
      el('div', 'omni-muted-xs', 'Server-side Gemini proxy (/api/gemini/chat) · Model authority: 0.0 · HUMAN_CAB_ONLY'),
    );

    const ctrlRow = el('div', 'omni-input-row');
    const guardianSel = el('select', 'omni-select') as HTMLSelectElement;
    for (const g of GUARDIANS) {
      const opt = el('option', '', g.id) as HTMLOptionElement;
      opt.value = g.id;
      if (g.id === this.activeGuardian) opt.selected = true;
      guardianSel.appendChild(opt);
    }
    guardianSel.addEventListener('change', () => {
      this.activeGuardian = guardianSel.value as GuardianId;
    });

    const modelSel = el('select', 'omni-select') as HTMLSelectElement;
    for (const [val, label] of [
      ['gemini-4-hydrogen', 'gemini-4-hydrogen (Default · Fast Agentic)'],
      ['gemini-4-neon', 'gemini-4-neon (Frontier · Complex Engineering)'],
      ['gemini-4-carbon', 'gemini-4-carbon (Deep Architecture & Security)'],
      ['gemini-3.5-flash-lite', 'gemini-3.5-flash-lite (Low-Latency)'],
    ]) {
      const opt = el('option', '', label) as HTMLOptionElement;
      opt.value = val;
      if (val === this.chatModel) opt.selected = true;
      modelSel.appendChild(opt);
    }
    modelSel.addEventListener('change', () => {
      this.chatModel = modelSel.value;
    });

    const thinkSel = el('select', 'omni-select') as HTMLSelectElement;
    for (const [val, label] of [
      ['low', 'Thinking: low'],
      ['medium', 'Thinking: medium'],
      ['high', 'Thinking: high (default)'],
      ['xhigh', 'Thinking: xhigh (Hydrogen/Neon)'],
    ]) {
      const opt = el('option', '', label) as HTMLOptionElement;
      opt.value = val;
      if (val === this.chatThinkingLevel) opt.selected = true;
      thinkSel.appendChild(opt);
    }
    thinkSel.addEventListener('change', () => {
      this.chatThinkingLevel = thinkSel.value as typeof this.chatThinkingLevel;
    });

    ctrlRow.append(guardianSel, modelSel, thinkSel);
    card.appendChild(ctrlRow);

    const log = el('div', 'omni-chat-log');
    if (this.chatHistory.length === 0) {
      log.appendChild(
        el(
          'div',
          'omni-muted',
          'Powered by Gemini Hydrogen (gemini-4-hydrogen) with configurable low/medium/high/xhigh thinking levels. Ask ANUBIS, MA\'AT, THOTH, or THEOA about Step 12 blockers, Snowy 2.0 Plane A-D status, or Sentry TLS 1.3 scrubbing.',
        ),
      );
    }
    for (const msg of this.chatHistory) {
      const bubble = el('div', `omni-chat-msg omni-chat-msg--${msg.role}`);
      const metaLabel =
        msg.role === 'user'
          ? 'Crystal Alchemist'
          : `Guardian (${msg.model || 'Gemini'}${msg.thinkingLevel ? ` · ${msg.thinkingLevel}` : ''})`;
      bubble.appendChild(el('div', 'omni-log-meta', metaLabel));
      if (msg.thought) {
        const det = el('details', 'omni-thought');
        det.append(el('summary', '', 'Thinking Summary'), el('pre', 'omni-code omni-code--xs', msg.thought));
        bubble.appendChild(det);
      }
      bubble.appendChild(el('div', 'omni-prewrap', msg.text));
      log.appendChild(bubble);
    }
    card.appendChild(log);

    const inputRow = el('div', 'omni-input-row');
    const promptInput = el('input', 'omni-input') as HTMLInputElement;
    promptInput.placeholder = 'Ask about SEC-001..070, AU-001..018, Snowy 2.0, or Sentry zero-trust...';
    const sendBtn = el('button', 'omni-btn omni-btn--primary', this.chatPending ? 'Thinking...' : 'Send');
    sendBtn.type = 'button';
    sendBtn.disabled = this.chatPending;

    const send = async () => {
      if (this.chatPending) return;
      const text = promptInput.value.trim();
      if (!text) return;
      promptInput.value = '';
      this.chatPending = true;
      this.chatHistory.push({ role: 'user', text });
      this.renderActiveTab();
      try {
        const res = await fetch('/api/gemini/chat', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            guardian: guardianSel.value,
            model: modelSel.value,
            thinkingLevel: thinkSel.value,
            messages: this.chatHistory.map((m) => ({ role: m.role, text: m.text })),
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          this.chatHistory.push({ role: 'model', text: `Error: ${data.error || 'Request failed'}` });
        } else {
          this.chatHistory.push({
            role: 'model',
            text: data.text || '(Empty response)',
            thought: data.thoughtSummary,
            model: data.model,
            thinkingLevel: data.thinkingLevel,
          });
        }
      } catch (e) {
        this.chatHistory.push({ role: 'model', text: `Network error: ${e instanceof Error ? e.message : 'failed'}` });
      } finally {
        this.chatPending = false;
      }
      this.renderActiveTab();
    };

    sendBtn.addEventListener('click', () => void send());
    promptInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') void send();
    });

    inputRow.append(promptInput, sendBtn);
    card.appendChild(inputRow);
    container.appendChild(card);
  }

  private renderAiSemanticPanel(container: HTMLElement): void {
    const card = el('div', 'omni-card');
    card.append(
      el('h4', 'omni-h4', 'Semantic Control Search (gemini-embedding-2)'),
      el('p', 'omni-muted-xs', 'Ranks SEC-001..070, AU-001..018, R10-001..013, and Sentry 256-endpoint domains by vector cosine similarity.'),
    );

    const row = el('div', 'omni-input-row');
    const qInput = el('input', 'omni-input') as HTMLInputElement;
    qInput.placeholder = 'e.g., SECURITY DEFINER human authority JWT provenance or First Nations governance';
    const btn = el('button', 'omni-btn omni-btn--primary', 'Search Controls');
    btn.type = 'button';
    const resultsBox = el('div', 'omni-stack-sm');

    btn.addEventListener('click', async () => {
      if (!qInput.value.trim()) return;
      btn.disabled = true;
      resultsBox.replaceChildren(el('div', 'omni-muted', 'Computing embeddings...'));
      try {
        const res = await fetch('/api/gemini/semantic-search', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ query: qInput.value.trim(), topK: 8 }),
        });
        const data = await res.json();
        resultsBox.replaceChildren();
        if (!res.ok) {
          resultsBox.appendChild(el('div', 'omni-alert omni-alert--danger', data.error || 'Search failed'));
        } else {
          for (const r of data.results || []) {
            const item = el('div', 'omni-log-row');
            item.append(
              el('div', 'omni-strong', `${r.title} · Score: ${(r.score * 100).toFixed(1)}% [${r.category} · ${r.owner}]`),
              el('div', 'omni-muted-xs', r.text),
            );
            resultsBox.appendChild(item);
          }
        }
      } catch (e) {
        resultsBox.replaceChildren(el('div', 'omni-alert omni-alert--danger', e instanceof Error ? e.message : 'Error'));
      } finally {
        btn.disabled = false;
      }
    });

    row.append(qInput, btn);
    card.append(row, resultsBox);
    container.appendChild(card);
  }

  private renderAiGroundingPanel(container: HTMLElement): void {
    const card = el('div', 'omni-card');
    card.append(
      el('h4', 'omni-h4', 'Australian Compliance Search & Maps Grounding (gemini-4-hydrogen)'),
      el('p', 'omni-muted-xs', 'Grounded answers with clickable citations. Never constitutes legal compliance certification.'),
    );

    const row = el('div', 'omni-input-row');
    const modeSel = el('select', 'omni-select') as HTMLSelectElement;
    modeSel.append(
      Object.assign(el('option', '', 'Google Search Grounding'), { value: 'search' }),
      Object.assign(el('option', '', 'Google Maps Grounding (AU Sovereign Sites)'), { value: 'maps' }),
    );
    const qInput = el('input', 'omni-input') as HTMLInputElement;
    qInput.placeholder = 'e.g., Latest ASD Information Security Manual TLS 1.3 control identifiers';
    const btn = el('button', 'omni-btn omni-btn--primary', 'Run Grounded Query');
    btn.type = 'button';
    const out = el('div', 'omni-stack-sm');

    btn.addEventListener('click', async () => {
      if (!qInput.value.trim()) return;
      btn.disabled = true;
      out.replaceChildren(el('div', 'omni-muted', 'Querying grounded sources...'));
      try {
        const res = await fetch('/api/gemini/grounding', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            query: qInput.value.trim(),
            mode: modeSel.value,
            latitude: -35.2809,
            longitude: 149.13,
          }),
        });
        const data = await res.json();
        out.replaceChildren();
        if (!res.ok) {
          out.appendChild(el('div', 'omni-alert omni-alert--danger', data.error || 'Grounding failed'));
        } else {
          out.appendChild(el('div', 'omni-prewrap', data.text || ''));
          if (Array.isArray(data.sources) && data.sources.length > 0) {
            const links = el('div', 'omni-pill-row');
            for (const s of data.sources) {
              if (!isSafeExternalUrl(s?.uri)) continue;
              const a = el('a', 'omni-link', String(s.title || s.uri)) as HTMLAnchorElement;
              a.href = s.uri;
              a.target = '_blank';
              a.rel = 'noopener noreferrer';
              links.appendChild(a);
            }
            if (links.childElementCount > 0) {
              out.appendChild(links);
            }
          }
        }
      } catch (e) {
        out.replaceChildren(el('div', 'omni-alert omni-alert--danger', e instanceof Error ? e.message : 'Error'));
      } finally {
        btn.disabled = false;
      }
    });

    row.append(modeSel, qInput, btn);
    card.append(row, out);
    container.appendChild(card);
  }

  private renderAiDeepResearchPanel(container: HTMLElement): void {
    const card = el('div', 'omni-card');
    card.append(
      el('h4', 'omni-h4', 'Autonomous Deep Research Agent (deep-research-preview-04-2026)'),
      el('p', 'omni-muted-xs', 'Runs background multi-step regulatory or PQC/Sentry architecture research via Interactions API.'),
    );

    const row = el('div', 'omni-input-row');
    const qInput = el('input', 'omni-input') as HTMLInputElement;
    qInput.placeholder = 'e.g., Reconcile ASD ISM TLS 1.3 and Privacy Act 1988 telemetry redaction obligations for Sentry';
    const isRunning =
      this.researchStatus === 'launching' ||
      this.researchStatus === 'in_progress' ||
      this.researchStatus === 'queued';
    const startBtn = el('button', 'omni-btn omni-btn--gold', isRunning ? 'Research Running...' : 'Launch Deep Research');
    startBtn.type = 'button';
    startBtn.disabled = isRunning;

    startBtn.addEventListener('click', async () => {
      if (!qInput.value.trim() || isRunning) return;
      startBtn.disabled = true;
      this.researchStatus = 'launching';
      this.researchThoughts = [];
      this.researchReport = '';
      this.renderActiveTab();
      try {
        const res = await fetch('/api/gemini/deep-research', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ prompt: qInput.value.trim() }),
        });
        const data = await res.json();
        if (res.ok && data.id) {
          this.researchId = data.id;
          this.researchStatus = data.status || 'in_progress';
          this.renderActiveTab();
          this.scheduleResearchPoll(3500);
        } else {
          this.researchStatus = `Error: ${data.error || 'Launch failed'}`;
          this.renderActiveTab();
        }
      } catch (e) {
        this.researchStatus = `Error: ${e instanceof Error ? e.message : 'Failed'}`;
        this.renderActiveTab();
      }
    });

    row.append(qInput, startBtn);
    card.appendChild(row);

    if (this.researchStatus) {
      card.appendChild(el('div', 'omni-alert omni-alert--cyan', `Research Status: ${this.researchStatus}`));
    }
    if (this.researchThoughts.length > 0) {
      card.appendChild(el('pre', 'omni-code omni-code--xs', this.researchThoughts.join('\n---\n')));
    }
    if (this.researchReport) {
      card.appendChild(el('div', 'omni-prewrap', this.researchReport));
    }

    container.appendChild(card);
  }

  private renderAiMediaLabPanel(container: HTMLElement): void {
    const grid = el('div', 'omni-grid-2');

    // 1. Live Voice (gemini-4-live) & TTS (gemini-3.8-flash-lite-tts / gemini-3.8-flash-tts)
    const voiceCard = el('div', 'omni-card');
    voiceCard.appendChild(el('h4', 'omni-h4', 'Live Voice (gemini-4-live) & Sovereign TTS Briefing'));

    const liveStatus = el('div', 'omni-muted-xs', this.liveWs ? 'Live Voice Connected (16kHz PCM -> 24kHz PCM)' : 'Live Voice Idle');
    const liveRow = el('div', 'omni-input-row');
    const liveBtn = el('button', 'omni-btn omni-btn--emerald', this.liveWs ? 'Disconnect Live Voice' : 'Start Live Voice');
    liveBtn.type = 'button';
    liveBtn.addEventListener('click', () => {
      if (this.liveWs) {
        this.stopLiveVoice();
        this.renderActiveTab();
      } else {
        void this.startLiveVoice(liveStatus);
      }
    });
    liveRow.appendChild(liveBtn);

    const ttsInput = el('input', 'omni-input') as HTMLInputElement;
    ttsInput.value = 'OMNI-333 Step 12 governance remains fail-closed. Release is NO_GO_FOR_PRODUCTION with HUMAN_CAB_ONLY approval authority.';
    const ttsMode = el('select', 'omni-select') as HTMLSelectElement;
    ttsMode.append(
      Object.assign(el('option', '', 'Single Speaker (3.8-flash-lite-tts)'), { value: 'single' }),
      Object.assign(el('option', '', 'ANUBIS & MAAT Dialogue (3.8-flash-tts)'), { value: 'dialogue' }),
    );
    const ttsBtn = el('button', 'omni-btn omni-btn--primary', 'Synthesize WAV');
    ttsBtn.type = 'button';
    const ttsOut = el('div', 'omni-stack-sm');

    ttsBtn.addEventListener('click', async () => {
      ttsBtn.disabled = true;
      ttsOut.replaceChildren(el('div', 'omni-muted-xs', 'Synthesizing audio...'));
      try {
        const res = await fetch('/api/gemini/tts', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text: ttsInput.value, mode: ttsMode.value }),
        });
        const data = await res.json();
        ttsOut.replaceChildren();
        if (!res.ok || !isSafeMediaDataUrl(data.audioDataUrl, 'audio/')) {
          ttsOut.appendChild(el('div', 'omni-alert omni-alert--danger', data.error || 'TTS failed'));
        } else {
          const audio = el('audio') as HTMLAudioElement;
          audio.controls = true;
          audio.src = data.audioDataUrl;
          ttsOut.appendChild(audio);
        }
      } catch (e) {
        ttsOut.replaceChildren(el('div', 'omni-alert omni-alert--danger', e instanceof Error ? e.message : 'Error'));
      } finally {
        ttsBtn.disabled = false;
      }
    });

    voiceCard.append(liveStatus, liveRow, ttsInput, ttsMode, ttsBtn, ttsOut);

    // 2. Document / Video / Audio Upload Analyzer & Transcriber
    const docCard = el('div', 'omni-card');
    docCard.appendChild(el('h4', 'omni-h4', 'Document, Video & Audio Evidence Analyzer'));
    const fileInput = el('input', 'omni-input') as HTMLInputElement;
    fileInput.type = 'file';
    fileInput.accept = '.pdf,.docx,.xlsx,.pptx,.txt,video/*,audio/*';
    const filePrompt = el('input', 'omni-input') as HTMLInputElement;
    filePrompt.placeholder = 'Optional analysis prompt (audio files route to gemini-3.5-transcribe)';
    const analyzeBtn = el('button', 'omni-btn omni-btn--primary', 'Analyze / Transcribe File');
    analyzeBtn.type = 'button';
    const docOut = el('div', 'omni-prewrap');

    analyzeBtn.addEventListener('click', async () => {
      const file = fileInput.files?.[0];
      if (!file) {
        docOut.textContent = 'Select a PDF, DOCX, video, or audio file first.';
        return;
      }
      if (file.size > 18 * 1024 * 1024) {
        docOut.textContent = 'File exceeds the 18 MB client safety limit. Choose a smaller file.';
        return;
      }
      analyzeBtn.disabled = true;
      docOut.textContent = 'Uploading to server-side Gemini endpoint...';
      try {
        const base64Data = await new Promise<string>((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => {
            const raw = String(reader.result || '');
            resolve(raw.includes(',') ? raw.split(',')[1] : raw);
          };
          reader.onerror = () => reject(new Error('Failed to read file'));
          reader.readAsDataURL(file);
        });

        const extMimeMap: Record<string, string> = {
          pdf: 'application/pdf',
          txt: 'text/plain',
          csv: 'text/csv',
          json: 'application/json',
          docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
          pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
        };
        const ext = file.name.split('.').pop()?.toLowerCase() || '';
        const resolvedMime = file.type || extMimeMap[ext] || 'application/octet-stream';
        const isAudio = resolvedMime.startsWith('audio/');
        const endpoint = isAudio ? '/api/gemini/transcribe' : '/api/gemini/analyze-file';
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            base64Data,
            mimeType: resolvedMime,
            prompt: filePrompt.value,
          }),
        });
        const data = await res.json();
        docOut.textContent = res.ok ? data.transcript || data.text || '' : `Error: ${data.error || 'Failed'}`;
      } catch (e) {
        docOut.textContent = `Error: ${e instanceof Error ? e.message : 'Failed'}`;
      } finally {
        analyzeBtn.disabled = false;
      }
    });
    docCard.append(fileInput, filePrompt, analyzeBtn, docOut);

    // 3. Nano Banana 3 Image Gen + Omni 1.2 Flash Animate to Video
    const imgCard = el('div', 'omni-card');
    imgCard.appendChild(el('h4', 'omni-h4', 'Visual Concept Studio (nano-banana-3 & omni-1.2-flash)'));
    const imgPrompt = el('input', 'omni-input') as HTMLInputElement;
    imgPrompt.value = 'Architectural sovereign cybersecurity constellation sanctuary in deep sapphire and brushed gold, photorealistic';
    const optRow = el('div', 'omni-input-row');
    const ratioSel = el('select', 'omni-select') as HTMLSelectElement;
    for (const r of ['16:9', '1:1', '9:16', '3:2', '4:3', '21:9']) {
      ratioSel.appendChild(Object.assign(el('option', '', r), { value: r }));
    }
    const sizeSel = el('select', 'omni-select') as HTMLSelectElement;
    for (const s of ['1K', '2K', '4K']) {
      sizeSel.appendChild(Object.assign(el('option', '', s), { value: s }));
    }
    const genImgBtn = el('button', 'omni-btn omni-btn--gold', 'Generate Image');
    genImgBtn.type = 'button';
    const animBtn = el('button', 'omni-btn omni-btn--cyan', 'Animate to Video');
    animBtn.type = 'button';
    optRow.append(ratioSel, sizeSel, genImgBtn, animBtn);

    const mediaPreview = el('div', 'omni-stack-sm');
    if (this.generatedImageDataUrl) {
      const img = el('img', 'omni-preview-media') as HTMLImageElement;
      img.src = this.generatedImageDataUrl;
      img.alt = 'Generated OMNI-333 concept';
      img.setAttribute('referrerpolicy', 'no-referrer');
      mediaPreview.appendChild(img);
    }

    genImgBtn.addEventListener('click', async () => {
      genImgBtn.disabled = true;
      mediaPreview.replaceChildren(el('div', 'omni-muted-xs', 'Generating image...'));
      try {
        const res = await fetch('/api/gemini/generate-image', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ prompt: imgPrompt.value, aspectRatio: ratioSel.value, imageSize: sizeSel.value }),
        });
        const data = await res.json();
        if (res.ok && isSafeMediaDataUrl(data.imageDataUrl, 'image/')) {
          this.generatedImageDataUrl = data.imageDataUrl;
          this.renderActiveTab();
        } else {
          mediaPreview.replaceChildren(el('div', 'omni-alert omni-alert--danger', data.error || 'Failed'));
        }
      } catch (e) {
        mediaPreview.replaceChildren(el('div', 'omni-alert omni-alert--danger', e instanceof Error ? e.message : 'Error'));
      } finally {
        genImgBtn.disabled = false;
      }
    });

    animBtn.addEventListener('click', async () => {
      if (!this.generatedImageDataUrl) {
        mediaPreview.appendChild(el('div', 'omni-muted-xs', 'Generate an image first before animating to video.'));
        return;
      }
      animBtn.disabled = true;
      mediaPreview.appendChild(el('div', 'omni-muted-xs', 'Animating with gemini-omni-1.2-flash...'));
      try {
        const mimeMatch = this.generatedImageDataUrl.match(/^data:(image\/[a-zA-Z0-9.+-]+);base64,/);
        const imageMimeType = mimeMatch ? mimeMatch[1] : 'image/png';
        const base64Image = this.generatedImageDataUrl.split(',')[1] || '';
        const res = await fetch('/api/gemini/animate-video', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            base64Image,
            mimeType: imageMimeType,
            aspectRatio: ratioSel.value === '9:16' ? '9:16' : '16:9',
            prompt: 'Smooth cinematic orbital flight through luminous golden constellation rings.',
          }),
        });
        const data = await res.json();
        if (res.ok && isSafeMediaDataUrl(data.videoDataUrl, 'video/')) {
          const vid = el('video', 'omni-preview-media') as HTMLVideoElement;
          vid.src = data.videoDataUrl;
          vid.controls = true;
          vid.loop = true;
          mediaPreview.appendChild(vid);
        } else {
          mediaPreview.appendChild(el('div', 'omni-alert omni-alert--danger', data.error || 'Video animation failed'));
        }
      } catch (e) {
        mediaPreview.appendChild(el('div', 'omni-alert omni-alert--danger', e instanceof Error ? e.message : 'Error'));
      } finally {
        animBtn.disabled = false;
      }
    });

    imgCard.append(imgPrompt, optRow, mediaPreview);

    // 4. Lyria 3 Harmonic Music Generation
    const musicCard = el('div', 'omni-card');
    musicCard.appendChild(el('h4', 'omni-h4', 'SCC Harmonic Soundscape (lyria-3-clip-preview)'));
    const musicPrompt = el('input', 'omni-input') as HTMLInputElement;
    musicPrompt.value = 'Serene ambient orchestral synthesizer tuned to 432Hz with crystalline chimes and warm cello pads, instrumental';
    const musicBtn = el('button', 'omni-btn omni-btn--primary', 'Compose 30s Clip');
    musicBtn.type = 'button';
    const musicOut = el('div', 'omni-stack-sm');

    musicBtn.addEventListener('click', async () => {
      musicBtn.disabled = true;
      musicOut.replaceChildren(el('div', 'omni-muted-xs', 'Composing with Lyria 3...'));
      try {
        const res = await fetch('/api/gemini/generate-music', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ prompt: musicPrompt.value }),
        });
        const data = await res.json();
        musicOut.replaceChildren();
        if (!res.ok || !isSafeMediaDataUrl(data.audioDataUrl, 'audio/')) {
          musicOut.appendChild(el('div', 'omni-alert omni-alert--danger', data.error || 'Music generation failed'));
        } else {
          const audio = el('audio') as HTMLAudioElement;
          audio.controls = true;
          audio.src = data.audioDataUrl;
          musicOut.appendChild(audio);
        }
      } catch (e) {
        musicOut.replaceChildren(el('div', 'omni-alert omni-alert--danger', e instanceof Error ? e.message : 'Error'));
      } finally {
        musicBtn.disabled = false;
      }
    });
    musicCard.append(musicPrompt, musicBtn, musicOut);

    grid.append(voiceCard, docCard, imgCard, musicCard);
    container.appendChild(grid);
  }

  private scheduleResearchPoll(delayMs: number): void {
    if (this.researchPollTimer !== null) {
      window.clearTimeout(this.researchPollTimer);
      this.researchPollTimer = null;
    }
    this.researchPollTimer = window.setTimeout(() => {
      this.researchPollTimer = null;
      void this.pollDeepResearchOnce();
    }, delayMs);
  }

  private async pollDeepResearchOnce(): Promise<void> {
    if (!this.researchId) return;
    try {
      const res = await fetch(`/api/gemini/deep-research/${encodeURIComponent(this.researchId)}`);
      const data = await res.json();
      if (res.ok) {
        this.researchStatus = data.status || 'in_progress';
        this.researchThoughts = data.thoughts || [];
        this.researchReport = data.reportText || '';
        if (this.activeTab === 'ai' && this.activeAiSubTab === 'research') {
          this.renderActiveTab();
        }
        if (this.researchStatus === 'in_progress' || this.researchStatus === 'queued') {
          this.scheduleResearchPoll(4000);
        }
      }
    } catch {
      // stop polling on error
    }
  }

  private async startLiveVoice(statusEl: HTMLElement): Promise<void> {
    try {
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(`${proto}//${window.location.host}/ws/live`);
      this.liveWs = ws;
      statusEl.textContent = 'Connecting to /ws/live...';

      const playCtx = new AudioContext({ sampleRate: 24000 });
      if (playCtx.state === 'suspended') {
        void playCtx.resume();
      }
      this.liveAudioCtx = playCtx;
      let nextPlayTime = playCtx.currentTime;

      ws.onmessage = (evt) => {
        try {
          const msg = JSON.parse(String(evt.data));
          if (msg.type === 'ready') {
            statusEl.textContent = 'Live Voice Active (Speak into microphone)';
          } else if (msg.type === 'audio' && typeof msg.data === 'string' && msg.data.length > 0) {
            if (playCtx.state === 'suspended') {
              void playCtx.resume();
            }
            const bin = atob(msg.data);
            const sampleCount = Math.floor(bin.length / 2);
            if (sampleCount === 0) return;
            const samples = new Int16Array(sampleCount);
            for (let i = 0; i < samples.length; i++) {
              samples[i] = bin.charCodeAt(i * 2) | (bin.charCodeAt(i * 2 + 1) << 8);
            }
            const floatBuf = playCtx.createBuffer(1, samples.length, 24000);
            const ch = floatBuf.getChannelData(0);
            for (let i = 0; i < samples.length; i++) ch[i] = samples[i] / 32768;
            const src = playCtx.createBufferSource();
            src.buffer = floatBuf;
            src.connect(playCtx.destination);
            const startAt = Math.max(playCtx.currentTime, nextPlayTime);
            src.start(startAt);
            nextPlayTime = startAt + floatBuf.duration;
          } else if (msg.type === 'error') {
            statusEl.textContent = `Live error: ${msg.message}`;
          }
        } catch {
          // ignore frame parse error
        }
      };

      ws.onclose = () => {
        this.stopLiveVoice();
      };

      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      this.liveMediaStream = stream;
      const micCtx = new AudioContext({ sampleRate: 16000 });
      if (micCtx.state === 'suspended') {
        void micCtx.resume();
      }
      this.liveMicCtx = micCtx;
      const source = micCtx.createMediaStreamSource(stream);
      const proc = micCtx.createScriptProcessor(2048, 1, 1);
      this.liveProcessor = proc;

      proc.onaudioprocess = (ev) => {
        if (!this.liveWs || this.liveWs.readyState !== WebSocket.OPEN) return;
        const input = ev.inputBuffer.getChannelData(0);
        const pcm = new Int16Array(input.length);
        for (let i = 0; i < input.length; i++) {
          const clamped = Math.max(-1, Math.min(1, input[i]));
          pcm[i] = clamped < 0 ? clamped * 0x8000 : clamped * 0x7fff;
        }
        const bytes = new Uint8Array(pcm.buffer);
        let binary = '';
        for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
        this.liveWs.send(JSON.stringify({ type: 'audio', data: btoa(binary) }));
      };
      source.connect(proc);
      proc.connect(micCtx.destination);
    } catch (e) {
      statusEl.textContent = `Mic/Live error: ${e instanceof Error ? e.message : 'unavailable'}`;
      this.stopLiveVoice();
    }
  }

  private stopLiveVoice(): void {
    if (this.liveProcessor) {
      this.liveProcessor.onaudioprocess = null;
      this.liveProcessor.disconnect();
      this.liveProcessor = null;
    }
    if (this.liveMediaStream) {
      this.liveMediaStream.getTracks().forEach((t) => t.stop());
      this.liveMediaStream = null;
    }
    if (this.liveMicCtx) {
      void this.liveMicCtx.close();
      this.liveMicCtx = null;
    }
    if (this.liveAudioCtx) {
      void this.liveAudioCtx.close();
      this.liveAudioCtx = null;
    }
    if (this.liveWs) {
      try {
        this.liveWs.close();
      } catch {
        // ignore
      }
      this.liveWs = null;
    }
  }

  public dispose(): void {
    if (this.researchPollTimer !== null) {
      window.clearTimeout(this.researchPollTimer);
      this.researchPollTimer = null;
    }
    this.stopLiveVoice();
    window.removeEventListener('keydown', this.keyHandler);
    this.root.remove();
  }
}
