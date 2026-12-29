import {
  ALL_CAB_TABLES,
  ALL_CATALOG_ROLES,
  ALL_RPC_TARGETS,
  CAB_TABLE_PRIVILEGE_COLUMNS,
  buildCabTablePrivilegeSql,
  buildRpcAuditSql,
  validateReadOnlyCatalogSql,
  type CabTableName,
  type CatalogRole,
  type RpcTargetId,
} from './sqlCatalogSuite.ts';
import {
  copyToClipboardWithFeedback,
  createEl,
  downloadTextFile,
  makeActionButton,
  makeChipButton,
} from './consoleHelpers.ts';

export interface SqlCatalogSuiteState {
  mode: 'cab_tables' | 'rpcs';
  roles: Set<CatalogRole>;
  tables: Set<CabTableName>;
  rpcs: Set<RpcTargetId>;
  showSchema: boolean;
  showEmptyMatrix: boolean;
  astMessage: string;
  astSafe: boolean | null;
}

export function createInitialSqlSuiteState(): SqlCatalogSuiteState {
  return {
    mode: 'cab_tables',
    roles: new Set<CatalogRole>(ALL_CATALOG_ROLES),
    tables: new Set<CabTableName>(ALL_CAB_TABLES),
    rpcs: new Set<RpcTargetId>(ALL_RPC_TARGETS),
    showSchema: false,
    showEmptyMatrix: false,
    astMessage: '',
    astSafe: null,
  };
}

export function renderSqlCatalogSuiteCard(
  state: SqlCatalogSuiteState,
  onRerender: () => void,
): HTMLElement {
  const card = createEl('div', 'omni-card omni-card--accent');
  const head = createEl('div', 'omni-row-between');
  const titleWrap = createEl('div', 'omni-stack-sm');
  titleWrap.append(
    createEl('h4', 'omni-h4', 'Interactive Read-Only PostgreSQL Catalog Audit SQL Suite (pg_catalog Only)'),
    createEl(
      'p',
      'omni-muted-xs',
      'Select roles, target CAB tables, or priority RPCs to compose the exact read-only query. Zero live database execution or fabricated grants.',
    ),
  );
  head.appendChild(titleWrap);

  const modeRow = createEl('div', 'omni-chip-row');
  modeRow.append(
    makeChipButton('CAB Table Privileges (11 Cols)', state.mode === 'cab_tables', () => {
      state.mode = 'cab_tables';
      state.astMessage = '';
      state.astSafe = null;
      onRerender();
    }, 'cyan'),
    makeChipButton('Priority RPC Audit (pg_proc)', state.mode === 'rpcs', () => {
      state.mode = 'rpcs';
      state.astMessage = '';
      state.astSafe = null;
      onRerender();
    }, 'gold'),
  );
  head.appendChild(modeRow);
  card.appendChild(head);

  // Target Role Selection Buttons
  const roleRow = createEl('div', 'omni-chip-row');
  roleRow.appendChild(createEl('span', 'omni-muted-xs', 'Roles:'));
  for (const role of ALL_CATALOG_ROLES) {
    const active = state.roles.has(role);
    roleRow.appendChild(
      makeChipButton(role, active, () => {
        if (state.roles.has(role) && state.roles.size > 1) {
          state.roles.delete(role);
        } else {
          state.roles.add(role);
        }
        onRerender();
      }, 'emerald'),
    );
  }
  roleRow.appendChild(
    makeChipButton('All Roles', state.roles.size === ALL_CATALOG_ROLES.length, () => {
      state.roles = new Set(ALL_CATALOG_ROLES);
      onRerender();
    }),
  );
  card.appendChild(roleRow);

  // Target Table or RPC Selection Buttons
  const objRow = createEl('div', 'omni-chip-row');
  if (state.mode === 'cab_tables') {
    objRow.appendChild(createEl('span', 'omni-muted-xs', 'Tables (private.*):'));
    for (const tbl of ALL_CAB_TABLES) {
      const active = state.tables.has(tbl);
      objRow.appendChild(
        makeChipButton(tbl, active, () => {
          if (state.tables.has(tbl) && state.tables.size > 1) {
            state.tables.delete(tbl);
          } else {
            state.tables.add(tbl);
          }
          onRerender();
        }, 'cyan'),
      );
    }
    objRow.appendChild(
      makeChipButton('All 3 Tables', state.tables.size === ALL_CAB_TABLES.length, () => {
        state.tables = new Set(ALL_CAB_TABLES);
        onRerender();
      }),
    );
  } else {
    objRow.appendChild(createEl('span', 'omni-muted-xs', 'RPCs:'));
    for (const rpc of ALL_RPC_TARGETS) {
      const active = state.rpcs.has(rpc);
      objRow.appendChild(
        makeChipButton(rpc, active, () => {
          if (state.rpcs.has(rpc) && state.rpcs.size > 1) {
            state.rpcs.delete(rpc);
          } else {
            state.rpcs.add(rpc);
          }
          onRerender();
        }, 'gold'),
      );
    }
    objRow.appendChild(
      makeChipButton('All 3 RPCs', state.rpcs.size === ALL_RPC_TARGETS.length, () => {
        state.rpcs = new Set(ALL_RPC_TARGETS);
        onRerender();
      }),
    );
  }
  card.appendChild(objRow);

  const rolesArr = Array.from(state.roles);
  const tablesArr = Array.from(state.tables);
  const rpcsArr = Array.from(state.rpcs);
  const activeSql =
    state.mode === 'cab_tables'
      ? buildCabTablePrivilegeSql(rolesArr, tablesArr)
      : buildRpcAuditSql(rolesArr, rpcsArr);

  // Activation Buttons Row
  const actionRow = createEl('div', 'omni-pill-row');
  const validateBtn = makeActionButton('Validate Read-Only Safety (AST)', 'emerald', () => {
    const res = validateReadOnlyCatalogSql(activeSql);
    state.astSafe = res.readOnlySafe;
    state.astMessage = res.summary;
    onRerender();
  });
  const copyBtn = createEl('button', 'omni-btn omni-btn--primary', 'Copy SQL');
  copyBtn.type = 'button';
  copyBtn.addEventListener('click', () => void copyToClipboardWithFeedback(activeSql, copyBtn, 'Copy SQL'));

  const dlBtn = makeActionButton('Download .sql', 'cyan', () => {
    const fname =
      state.mode === 'cab_tables'
        ? 'omni333_cab_table_privilege_audit.sql'
        : 'omni333_rpc_catalog_audit.sql';
    downloadTextFile(fname, activeSql, 'application/sql;charset=utf-8');
  });

  const schemaBtn = makeActionButton(
    state.showSchema ? 'Hide 11-Col Spec' : 'Inspect 11-Col Spec',
    'ghost',
    () => {
      state.showSchema = !state.showSchema;
      onRerender();
    },
  );
  const matrixBtn = makeActionButton(
    state.showEmptyMatrix ? 'Hide Fail-Closed Preview' : 'Preview Empty Matrix (UNKNOWN)',
    'gold',
    () => {
      state.showEmptyMatrix = !state.showEmptyMatrix;
      onRerender();
    },
  );
  actionRow.append(validateBtn, copyBtn, dlBtn, schemaBtn, matrixBtn);
  card.appendChild(actionRow);

  if (state.astMessage) {
    card.appendChild(
      createEl(
        'div',
        `omni-alert ${state.astSafe ? 'omni-alert--emerald' : 'omni-alert--danger'}`,
        state.astMessage,
      ),
    );
  }

  card.appendChild(createEl('pre', 'omni-code omni-code--sm', activeSql));

  if (state.showSchema && state.mode === 'cab_tables') {
    const wrap = createEl('div', 'omni-table-wrap');
    const tbl = createEl('table', 'omni-table');
    const thead = createEl('thead');
    const hr = createEl('tr');
    for (const h of ['Column', 'Type', 'Audit Meaning']) hr.appendChild(createEl('th', '', h));
    thead.appendChild(hr);
    const tbody = createEl('tbody');
    for (const col of CAB_TABLE_PRIVILEGE_COLUMNS) {
      const tr = createEl('tr');
      tr.append(
        createEl('td', 'omni-strong', col.name),
        createEl('td', 'omni-text-cyan', col.type),
        createEl('td', '', col.meaning),
      );
      tbody.appendChild(tr);
    }
    tbl.append(thead, tbody);
    wrap.appendChild(tbl);
    card.appendChild(wrap);
  }

  if (state.showEmptyMatrix) {
    const notice = createEl(
      'div',
      'omni-muted-xs',
      'Fail-closed template only — all privilege flags remain UNKNOWN / NOT_EXECUTED until executed by an authorised human DB admin against Supabase.',
    );
    const wrap = createEl('div', 'omni-table-wrap');
    const tbl = createEl('table', 'omni-table');
    const thead = createEl('thead');
    const hr = createEl('tr');
    const cols =
      state.mode === 'cab_tables'
        ? ['schema', 'table', 'principal', 'usage', 'sel', 'ins', 'upd', 'del', 'trunc', 'rls', 'force_rls']
        : ['schema', 'function', 'principal', 'usage', 'execute', 'sec_definer', 'search_path'];
    for (const c of cols) hr.appendChild(createEl('th', '', c));
    thead.appendChild(hr);
    const tbody = createEl('tbody');
    if (state.mode === 'cab_tables') {
      for (const table of tablesArr) {
        for (const role of rolesArr) {
          const tr = createEl('tr');
          tr.append(
            createEl('td', '', 'private'),
            createEl('td', 'omni-strong', table),
            createEl('td', 'omni-text-cyan', role),
            createEl('td', 'omni-text-gold', 'UNKNOWN'),
            createEl('td', 'omni-text-gold', 'UNKNOWN'),
            createEl('td', 'omni-text-gold', 'UNKNOWN'),
            createEl('td', 'omni-text-gold', 'UNKNOWN'),
            createEl('td', 'omni-text-gold', 'UNKNOWN'),
            createEl('td', 'omni-text-danger', 'UNKNOWN'),
            createEl('td', 'omni-text-gold', 'UNKNOWN'),
            createEl('td', 'omni-text-gold', 'UNKNOWN'),
          );
          tbody.appendChild(tr);
        }
      }
    } else {
      for (const rpc of rpcsArr) {
        const [schema, fn] = rpc.split('.');
        for (const role of rolesArr) {
          const tr = createEl('tr');
          tr.append(
            createEl('td', '', schema),
            createEl('td', 'omni-strong', fn),
            createEl('td', 'omni-text-cyan', role),
            createEl('td', 'omni-text-gold', 'UNKNOWN'),
            createEl('td', 'omni-text-gold', 'UNKNOWN'),
            createEl('td', 'omni-text-danger', 'UNKNOWN'),
            createEl('td', 'omni-text-gold', 'UNKNOWN'),
          );
          tbody.appendChild(tr);
        }
      }
    }
    tbl.append(thead, tbody);
    wrap.appendChild(tbl);
    card.append(notice, wrap);
  }

  return card;
}
