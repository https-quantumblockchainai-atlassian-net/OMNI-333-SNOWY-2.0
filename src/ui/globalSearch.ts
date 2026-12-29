import {
  AU_GOVERNANCE_CONTROLS_18,
  CAB_CHECKLIST_47,
  INDEPENDENT_REVIEW_55,
  MASTER_DELIVERABLES_12,
  NOTION_ENDPOINT_DOMAINS_113,
  POSTMAN_CONTRACTS_48,
  REMEDIATION_REGISTER_13,
  RPC_BEHAVIORAL_TESTS_15,
  RPC_EVIDENCE_REQUIREMENTS_20,
  SECURITY_CONTROLS_70,
  STEP_10_ACCEPTANCE_GATES,
  STEP_11_ACCEPTANCE_GATES,
  STEP_9_EVIDENCE_REGISTER,
  SUPABASE_RPCS,
} from '../data/omni333Data.ts';
import { SNOWY2_GATE_STEPS_14, SNOWY2_REGRESSION_MATRIX_63 } from '../data/snowy2FullSpec.ts';
import { SNOWY2_HARDENING_CHECKLIST } from '../data/snowy2Spec.ts';
import { SENTRY_ENDPOINT_DOMAINS } from '../security/sentryZeroTrust.ts';

export type SearchTargetTab =
  | 'dashboard'
  | 'sentry'
  | 'governance'
  | 'ue5wolfram'
  | 'scc'
  | 'ai';

export interface GlobalSearchHit {
  inventory: string;
  id: string;
  title: string;
  detail: string;
  tab: SearchTargetTab;
  subView?: string;
  inspectSecId?: string;
  tone: 'cyan' | 'emerald' | 'gold' | 'danger';
}

export function searchAllOmni333Inventories(query: string, limit = 40): GlobalSearchHit[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];

  const hits: GlobalSearchHit[] = [];
  const push = (hit: GlobalSearchHit) => {
    if (hits.length < limit) hits.push(hit);
  };

  for (const c of SECURITY_CONTROLS_70) {
    if (`${c.checkId} ${c.domain} ${c.verificationRequirement} ${c.framework} ${c.owner}`.toLowerCase().includes(q)) {
      push({
        inventory: 'SEC-70',
        id: c.checkId,
        title: c.domain,
        detail: `${c.owner} · ${c.framework} · ${c.verificationRequirement}`,
        tab: 'governance',
        subView: 'sec70',
        inspectSecId: c.checkId,
        tone: c.gateState === 'BLOCKED' ? 'danger' : 'cyan',
      });
    }
  }

  for (const a of AU_GOVERNANCE_CONTROLS_18) {
    if (`${a.controlId} ${a.jurisdiction} ${a.instrument} ${a.title} ${a.owner}`.toLowerCase().includes(q)) {
      push({
        inventory: 'AU-18',
        id: a.controlId,
        title: `${a.jurisdiction} · ${a.title}`,
        detail: `${a.owner} · ${a.instrument}`,
        tab: 'governance',
        subView: 'au18',
        tone: 'emerald',
      });
    }
  }

  for (const c of CAB_CHECKLIST_47) {
    if (`${c.itemId} ${c.category} ${c.requirement} ${c.owner} ${c.blockingDependency}`.toLowerCase().includes(q)) {
      push({
        inventory: 'CAB-47',
        id: c.itemId,
        title: c.category,
        detail: `${c.owner} · ${c.requirement}`,
        tab: 'governance',
        subView: 'cab47',
        tone: 'gold',
      });
    }
  }

  for (const p of POSTMAN_CONTRACTS_48) {
    if (`${p.id} ${p.folder} ${p.name}`.toLowerCase().includes(q)) {
      push({
        inventory: 'POSTMAN-48',
        id: p.id,
        title: p.name,
        detail: `${p.folder} · ${p.transport}`,
        tab: 'governance',
        subView: 'postman48',
        tone: 'cyan',
      });
    }
  }

  for (const ir of INDEPENDENT_REVIEW_55) {
    if (`${ir.id} ${ir.section} ${ir.requirement}`.toLowerCase().includes(q)) {
      push({
        inventory: 'IR-55',
        id: ir.id,
        title: ir.section,
        detail: ir.requirement,
        tab: 'governance',
        subView: 'ir55',
        tone: 'gold',
      });
    }
  }

  for (const r of REMEDIATION_REGISTER_13) {
    if (`${r.id} ${r.control} ${r.finding} ${r.owner} ${r.status}`.toLowerCase().includes(q)) {
      push({
        inventory: 'R10-13',
        id: r.id,
        title: `${r.control} · ${r.finding}`,
        detail: `${r.owner} · ${r.status}`,
        tab: 'governance',
        subView: 'rpcs',
        tone: r.status === 'BLOCKED' ? 'danger' : 'gold',
      });
    }
  }

  for (const rpc of SUPABASE_RPCS) {
    if (`${rpc.signature} ${rpc.priority} ${rpc.requiredAction}`.toLowerCase().includes(q)) {
      push({
        inventory: 'RPC-PRIORITY',
        id: rpc.priority,
        title: rpc.signature,
        detail: rpc.requiredAction,
        tab: 'governance',
        subView: 'rpcs',
        tone: rpc.priority === 'CRITICAL' ? 'danger' : 'gold',
      });
    }
  }

  for (const item of [
    ...RPC_EVIDENCE_REQUIREMENTS_20.map((x) => ({ id: x.id, t: x.requiredEvidence, d: x.purpose })),
    ...RPC_BEHAVIORAL_TESTS_15.map((x) => ({ id: x.id, t: x.scenario, d: x.requiredResult })),
    ...STEP_9_EVIDENCE_REGISTER.map((x) => ({ id: x.findingId, t: x.finding, d: x.status })),
    ...STEP_10_ACCEPTANCE_GATES.map((x) => ({ id: x.gateId, t: x.requirement, d: x.disposition })),
    ...STEP_11_ACCEPTANCE_GATES.map((x) => ({ id: x.gateId, t: x.requirement, d: x.status })),
    ...MASTER_DELIVERABLES_12.map((x) => ({ id: x.id, t: x.title, d: `${x.owner} · ${x.specification}` })),
  ]) {
    if (`${item.id} ${item.t} ${item.d}`.toLowerCase().includes(q)) {
      push({
        inventory: item.id.startsWith('D') ? 'DELIV-12' : 'GATES/RPC',
        id: item.id,
        title: item.t,
        detail: item.d,
        tab: 'governance',
        subView: item.id.startsWith('D') ? 'collections' : 'rpcs',
        tone: 'cyan',
      });
    }
  }

  for (const s of SENTRY_ENDPOINT_DOMAINS) {
    if (`${s.name} ${s.guardianOwner} ${s.zeroTrustPolicy} sentry`.toLowerCase().includes(q)) {
      push({
        inventory: 'SENTRY-256',
        id: `${s.endpointCount} EP`,
        title: s.name,
        detail: `${s.guardianOwner} · ${s.redactionLevel} · ${s.zeroTrustPolicy}`,
        tab: 'sentry',
        subView: 'sentry',
        tone: 'cyan',
      });
    }
  }

  for (const n of NOTION_ENDPOINT_DOMAINS_113) {
    if (`${n.name} ${n.accessClass} ${n.guardianOwner} ${n.governancePolicy} notion`.toLowerCase().includes(q)) {
      push({
        inventory: 'NOTION-113',
        id: `${n.endpointCount} EP`,
        title: n.name,
        detail: `${n.accessClass} · ${n.governancePolicy}`,
        tab: 'sentry',
        subView: 'notion',
        tone: n.accessClass === 'MUTATION_BLOCKED_MODE_A' ? 'danger' : 'emerald',
      });
    }
  }

  for (const s2 of SNOWY2_HARDENING_CHECKLIST) {
    if (`${s2.id} ${s2.area} ${s2.summary} ${s2.status}`.toLowerCase().includes(q)) {
      push({
        inventory: 'SNOWY2-ISO',
        id: s2.id,
        title: s2.area,
        detail: `${s2.status} · ${s2.summary}`,
        tab: 'ue5wolfram',
        subView: 'overview',
        tone: s2.status === 'CONFLICT_FLAGGED' ? 'danger' : 'gold',
      });
    }
  }

  for (const g of SNOWY2_GATE_STEPS_14) {
    if (`${g.gateId} ${g.check} ${g.failureReason}`.toLowerCase().includes(q)) {
      push({
        inventory: 'GATE-14-ISO',
        id: g.gateId,
        title: g.check,
        detail: g.failureReason,
        tab: 'ue5wolfram',
        subView: 'overview',
        tone: 'gold',
      });
    }
  }

  for (const r of SNOWY2_REGRESSION_MATRIX_63) {
    if (`${r.id} ${r.category} ${r.condition} ${r.expectedAssertion}`.toLowerCase().includes(q)) {
      push({
        inventory: 'PLANE-C-63',
        id: r.id,
        title: r.category,
        detail: `${r.condition} -> ${r.expectedAssertion}`,
        tab: 'ue5wolfram',
        subView: 'planeC',
        tone: r.id.startsWith('AT-') ? 'danger' : 'cyan',
      });
    }
  }

  return hits;
}
