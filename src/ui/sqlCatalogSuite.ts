// Interactive Read-Only PostgreSQL Catalog Audit SQL Suite
// Builds strictly read-only pg_catalog inspection queries (zero mutations, zero fabricated grants).

export type CatalogRole = 'anon' | 'authenticated' | 'service_role';
export type CabTableName = 'omni333_cab_cases' | 'omni333_cab_reviewers' | 'omni333_cab_votes';
export type RpcTargetId =
  | 'public.omni333_submit_cab_vote'
  | 'evidence.rpc_record_human_approval'
  | 'evidence.is_human_authority';

export const ALL_CATALOG_ROLES: CatalogRole[] = ['anon', 'authenticated', 'service_role'];
export const ALL_CAB_TABLES: CabTableName[] = [
  'omni333_cab_cases',
  'omni333_cab_reviewers',
  'omni333_cab_votes',
];
export const ALL_RPC_TARGETS: RpcTargetId[] = [
  'public.omni333_submit_cab_vote',
  'evidence.rpc_record_human_approval',
  'evidence.is_human_authority',
];

export const CAB_TABLE_PRIVILEGE_COLUMNS = [
  { name: 'schema_name', type: 'name', meaning: 'Schema identifier (expected: private)' },
  { name: 'table_name', type: 'name', meaning: 'CAB governance table identifier' },
  { name: 'principal', type: 'name', meaning: 'PostgreSQL role evaluated (anon / authenticated / service_role)' },
  { name: 'schema_usage', type: 'boolean', meaning: 'has_schema_privilege(..., USAGE)' },
  { name: 'can_select', type: 'boolean', meaning: 'Direct SELECT privilege on table' },
  { name: 'can_insert', type: 'boolean', meaning: 'Direct INSERT privilege on table' },
  { name: 'can_update', type: 'boolean', meaning: 'Direct UPDATE privilege on table' },
  { name: 'can_delete', type: 'boolean', meaning: 'Direct DELETE privilege on table' },
  { name: 'can_truncate', type: 'boolean', meaning: 'Direct TRUNCATE privilege (SEC-024 / IR-012)' },
  { name: 'rls_enabled', type: 'boolean', meaning: 'pg_class.relrowsecurity (SEC-016)' },
  { name: 'force_rls', type: 'boolean', meaning: 'pg_class.relforcerowsecurity (SEC-017)' },
];

export function buildCabTablePrivilegeSql(roles: CatalogRole[], tables: CabTableName[]): string {
  const safeRoles = roles.length > 0 ? roles : ALL_CATALOG_ROLES;
  const safeTables = tables.length > 0 ? tables : ALL_CAB_TABLES;
  const roleList = safeRoles.map((r) => `'${r}'`).join(', ');
  const tableList = safeTables.map((t) => `'${t}'`).join(', ');

  return `WITH target_roles AS (
    SELECT oid, rolname
    FROM pg_catalog.pg_roles
    WHERE rolname IN (${roleList})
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
      AND c.relname IN (${tableList})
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
}

export function buildRpcAuditSql(roles: CatalogRole[], targets: RpcTargetId[]): string {
  const safeRoles = roles.length > 0 ? roles : ALL_CATALOG_ROLES;
  const safeTargets = targets.length > 0 ? targets : ALL_RPC_TARGETS;
  const roleList = safeRoles.map((r) => `'${r}'`).join(', ');

  const clauses: string[] = [];
  if (safeTargets.includes('public.omni333_submit_cab_vote')) {
    clauses.push("(n.nspname = 'public' AND p.proname = 'omni333_submit_cab_vote')");
  }
  const evNames: string[] = [];
  if (safeTargets.includes('evidence.rpc_record_human_approval')) {
    evNames.push("'rpc_record_human_approval'");
  }
  if (safeTargets.includes('evidence.is_human_authority')) {
    evNames.push("'is_human_authority'");
  }
  if (evNames.length > 0) {
    clauses.push(`(n.nspname = 'evidence' AND p.proname IN (${evNames.join(', ')}))`);
  }

  return `WITH target_roles AS (
    SELECT oid, rolname
    FROM pg_catalog.pg_roles
    WHERE rolname IN (${roleList})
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
    WHERE ${clauses.join('\n       OR ')}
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
}

export interface SqlSafetyCheckResult {
  readOnlySafe: boolean;
  startsWithReadQuery: boolean;
  usesPgCatalog: boolean;
  statementCount: number;
  blockedKeywordsFound: string[];
  summary: string;
}

const MUTATION_KEYWORDS = [
  'INSERT',
  'UPDATE',
  'DELETE',
  'TRUNCATE',
  'ALTER',
  'DROP',
  'GRANT',
  'REVOKE',
  'CREATE',
  'COMMENT',
  'COPY',
  'VACUUM',
  'CALL',
  'DO',
  'MERGE',
  'LOCK',
  'SET',
  'RESET',
  'DISCARD',
  'PREPARE',
  'DEALLOCATE',
];

function stripSqlCommentsAndLiterals(raw: string): string {
  return raw
    .replace(/--[^\n]*/g, ' ')
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/'(?:''|[^'])*'/g, "''");
}

export function validateReadOnlyCatalogSql(rawSql: string): SqlSafetyCheckResult {
  const cleaned = stripSqlCommentsAndLiterals(rawSql).trim();
  const startsWithReadQuery = /^(WITH|SELECT)\b/i.test(cleaned);
  const usesPgCatalog = /\bpg_catalog\./i.test(cleaned);
  const statements = cleaned
    .split(';')
    .map((s) => s.trim())
    .filter(Boolean);

  const blockedKeywordsFound: string[] = [];
  for (const kw of MUTATION_KEYWORDS) {
    const re = new RegExp(`\\b${kw}\\b`, 'i');
    if (re.test(cleaned)) {
      blockedKeywordsFound.push(kw);
    }
  }

  const readOnlySafe =
    startsWithReadQuery &&
    statements.length === 1 &&
    blockedKeywordsFound.length === 0;

  let summary = '';
  if (readOnlySafe) {
    summary = `PASS (STATIC READ-ONLY AST): Single ${/^WITH\b/i.test(cleaned) ? 'WITH/SELECT' : 'SELECT'} statement${usesPgCatalog ? ' scoped to pg_catalog' : ''}. Zero DML/DDL/DCL mutation tokens detected.`;
  } else {
    const reasons: string[] = [];
    if (!startsWithReadQuery) reasons.push('does not start with WITH or SELECT');
    if (statements.length !== 1) reasons.push(`found ${statements.length} statements (expected 1)`);
    if (blockedKeywordsFound.length > 0) {
      reasons.push(`blocked tokens: ${blockedKeywordsFound.join(', ')}`);
    }
    summary = `FLAGGED: ${reasons.join(' · ')}`;
  }

  return {
    readOnlySafe,
    startsWithReadQuery,
    usesPgCatalog,
    statementCount: statements.length,
    blockedKeywordsFound,
    summary,
  };
}
