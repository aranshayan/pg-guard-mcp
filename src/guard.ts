import { parse } from 'libpg-query';
import { matchesPattern } from './config.js';

/**
 * Static checks on a SQL string, done on the parse tree produced by the real
 * PostgreSQL parser (libpg_query). This is one layer of several; see the
 * threat model in the README. Anything the walker does not understand is
 * refused rather than let through.
 */

export interface RelationRef {
  schema: string | null;
  name: string;
}

export type GuardResult =
  | { ok: true; relations: RelationRef[] }
  | { ok: false; reason: string };

export interface GuardPolicy {
  deniedFunctions: string[];
  allowedFunctions: string[];
  /** Lower-cased column names whose values must never leave the server. */
  maskedColumns: ReadonlySet<string>;
  maxSqlLength: number;
}

class Rejected extends Error {}

function reject(reason: string): never {
  throw new Rejected(reason);
}

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type Obj = { [key: string]: Json };

function isObj(v: Json | undefined): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asArray(v: Json | undefined): Json[] {
  return Array.isArray(v) ? v : [];
}

/** `{ "String": { "sval": "x" } }` -> "x" */
function stringNode(v: Json | undefined): string | null {
  if (!isObj(v)) return null;
  const s = v.String;
  if (isObj(s) && typeof s.sval === 'string') return s.sval;
  return null;
}

/** Returns the single key and body of a wrapped node like `{ "ColumnRef": {...} }`. */
function unwrap(v: Json | undefined): [string, Obj] | null {
  if (!isObj(v)) return null;
  const keys = Object.keys(v);
  if (keys.length !== 1) return null;
  const key = keys[0];
  if (key === undefined || !/^[A-Z]/.test(key)) return null;
  const body = v[key];
  return isObj(body) ? [key, body] : null;
}

// Statement types that change data, schema or session state. Any key ending in
// "Stmt" other than SelectStmt is refused too; this list is only for clearer
// error messages.
const WRITE_STATEMENTS: Record<string, string> = {
  InsertStmt: 'INSERT',
  UpdateStmt: 'UPDATE',
  DeleteStmt: 'DELETE',
  MergeStmt: 'MERGE',
};

interface SelectContext {
  /** Columns in this SELECT's target list are visible in the final result, or
   *  in a FROM subquery / CTE whose columns keep their source table identity. */
  outputTraceable: boolean;
  topLevel: boolean;
  cteScope: ReadonlySet<string>;
}

class Walker {
  readonly relations: RelationRef[] = [];
  private readonly masking: boolean;

  constructor(
    private readonly policy: GuardPolicy,
    private readonly rangeNames: ReadonlySet<string>,
  ) {
    this.masking = policy.maskedColumns.size > 0;
  }

  private isMasked(name: string): boolean {
    return this.policy.maskedColumns.has(name.toLowerCase());
  }

  select(body: Obj, ctx: SelectContext): void {
    if ('intoClause' in body) reject('SELECT ... INTO creates a table and is not allowed.');
    if ('lockingClause' in body) reject('Row locking clauses (FOR UPDATE, FOR SHARE, ...) are not allowed.');

    // WITH: each non-recursive CTE sees only the CTEs before it; a recursive
    // WITH lets every CTE see all of them. The main query sees all.
    let scope = ctx.cteScope;
    const withClause = body.withClause;
    if (isObj(withClause)) {
      const ctes = asArray(withClause.ctes)
        .map((c) => unwrap(c))
        .filter((c): c is [string, Obj] => c !== null && c[0] === 'CommonTableExpr')
        .map(([, b]) => b);
      const names = ctes.map((c) => (typeof c.ctename === 'string' ? c.ctename.toLowerCase() : ''));
      const recursive = withClause.recursive === true;
      ctes.forEach((cte, i) => {
        if (this.masking && asArray(cte.aliascolnames).length > 0) {
          reject('Column alias lists on CTEs are not allowed while column masking is enabled.');
        }
        const visible = new Set([...ctx.cteScope, ...(recursive ? names : names.slice(0, i))]);
        const inner = unwrap(cte.ctequery);
        if (inner?.[0] === 'SelectStmt') {
          this.select(inner[1], {
            outputTraceable: !recursive,
            topLevel: false,
            cteScope: visible,
          });
        } else {
          this.node(cte.ctequery, visible);
        }
      });
      scope = new Set([...ctx.cteScope, ...names]);
    }

    const op = body.op;
    if (op !== undefined && op !== 'SETOP_NONE') {
      // UNION / INTERSECT / EXCEPT: result columns lose their source table, so
      // masked columns and `*` are refused inside the branches.
      for (const branch of [body.larg, body.rarg]) {
        if (isObj(branch)) {
          this.select(branch, { outputTraceable: false, topLevel: false, cteScope: scope });
        }
      }
    }

    const targets = asArray(body.targetList);
    for (const t of targets) {
      const rt = unwrap(t);
      if (rt?.[0] !== 'ResTarget') {
        this.node(t, scope);
        continue;
      }
      const [, res] = rt;
      const col = unwrap(res.val);
      if (this.masking && !ctx.topLevel && typeof res.name === 'string' && this.isMasked(res.name)) {
        // A made-up column named like a masked one, e.g. `SELECT 'x' AS email`
        // in a subquery, could be matched against the real column by name.
        const source = col?.[0] === 'ColumnRef' ? stringNode(asArray(col[1].fields).at(-1)) : null;
        if (source?.toLowerCase() !== res.name.toLowerCase()) {
          reject(`Inside a subquery or CTE, only the masked column itself may be named "${res.name}".`);
        }
      }
      if (ctx.outputTraceable && col?.[0] === 'ColumnRef') {
        this.columnRef(col[1], 'output');
        if (this.masking && !ctx.topLevel && typeof res.name === 'string') {
          const last = asArray(col[1].fields).at(-1);
          const colName = stringNode(last);
          if (colName && this.isMasked(colName) && res.name.toLowerCase() !== colName.toLowerCase()) {
            reject(`Renaming masked column "${colName}" inside a subquery or CTE is not allowed.`);
          }
        }
      } else {
        this.node(res.val, scope);
      }
      if (res.indirection !== undefined) this.node(res.indirection, scope);
    }

    if (this.masking) {
      this.checkPositionalRefs(body, targets);
    }

    for (const from of asArray(body.fromClause)) this.fromItem(from, scope);

    const handled = new Set([
      'withClause', 'op', 'larg', 'rarg', 'targetList', 'fromClause', 'all', 'limitOption',
    ]);
    for (const [key, value] of Object.entries(body)) {
      if (handled.has(key)) continue;
      this.node(value, scope);
    }
  }

  /**
   * ORDER BY / GROUP BY / DISTINCT over a masked output column, whether by
   * position (`ORDER BY 1`) or by output alias (`email AS e ... ORDER BY e`),
   * would leak its ordering or how many rows share a value.
   */
  private checkPositionalRefs(body: Obj, targets: Json[]): void {
    const targetIsSensitive = (t: Json | undefined): boolean => {
      const rt = unwrap(t);
      if (rt?.[0] !== 'ResTarget') return false;
      const col = unwrap(rt[1].val);
      if (col?.[0] !== 'ColumnRef') return false;
      const last = asArray(col[1].fields).at(-1);
      if (unwrap(last)?.[0] === 'A_Star') return true;
      const name = stringNode(last);
      return name !== null && this.isMasked(name);
    };
    const positional = (v: Json | undefined): number | null => {
      const c = unwrap(v);
      if (c?.[0] !== 'A_Const') return null;
      const ival = c[1].ival;
      if (isObj(ival)) return typeof ival.ival === 'number' ? ival.ival : 0;
      return null;
    };
    for (const s of asArray(body.sortClause)) {
      const sb = unwrap(s);
      const pos = sb?.[0] === 'SortBy' ? positional(sb[1].node) : null;
      if (pos !== null && targetIsSensitive(targets[pos - 1])) {
        reject('ORDER BY position refers to a masked column or `*`.');
      }
    }
    for (const g of asArray(body.groupClause)) {
      const pos = positional(g);
      if (pos !== null && targetIsSensitive(targets[pos - 1])) {
        reject('GROUP BY position refers to a masked column or `*`.');
      }
    }
    const sensitiveAliases = new Set(
      targets
        .filter((t) => targetIsSensitive(t))
        .map((t) => unwrap(t)?.[1].name)
        .filter((n): n is string => typeof n === 'string')
        .map((n) => n.toLowerCase()),
    );
    if (sensitiveAliases.size > 0) {
      const usesAlias = (v: Json | undefined): boolean => {
        if (v === null || v === undefined || typeof v !== 'object') return false;
        if (Array.isArray(v)) return v.some(usesAlias);
        const ref = unwrap(v);
        if (ref?.[0] === 'ColumnRef') {
          const fields = asArray(ref[1].fields);
          const name = fields.length === 1 ? stringNode(fields[0]) : null;
          return name !== null && sensitiveAliases.has(name.toLowerCase());
        }
        return Object.values(v).some(usesAlias);
      };
      if (usesAlias(body.sortClause)) reject('ORDER BY refers to a masked column through its alias.');
      if (usesAlias(body.groupClause)) reject('GROUP BY refers to a masked column through its alias.');
    }
    if (body.distinctClause !== undefined && targets.some((t) => targetIsSensitive(t))) {
      reject('DISTINCT over a masked column or `*` is not allowed while column masking is enabled.');
    }
  }

  private fromItem(item: Json, scope: ReadonlySet<string>): void {
    const n = unwrap(item);
    if (n?.[0] === 'RangeSubselect') {
      const [, body] = n;
      this.checkAlias(body.alias);
      const sub = unwrap(body.subquery);
      if (sub?.[0] === 'SelectStmt') {
        this.select(sub[1], { outputTraceable: true, topLevel: false, cteScope: scope });
      } else {
        this.node(body.subquery, scope);
      }
      return;
    }
    if (n?.[0] === 'JoinExpr') {
      const [, body] = n;
      if (this.masking && body.isNatural === true) {
        // NATURAL JOIN matches columns by name without naming them, so it can
        // compare a masked column against a value the query supplies.
        reject('NATURAL JOIN is not allowed while column masking is enabled.');
      }
      this.fromItem(body.larg ?? null, scope);
      this.fromItem(body.rarg ?? null, scope);
      for (const [key, value] of Object.entries(body)) {
        if (key === 'larg' || key === 'rarg') continue;
        this.node(value, scope);
      }
      return;
    }
    this.node(item, scope);
  }

  private checkAlias(alias: Json | undefined): void {
    if (this.masking && isObj(alias) && asArray(alias.colnames).length > 0) {
      reject('Column alias lists (e.g. `t(a, b)`) are not allowed while column masking is enabled.');
    }
  }

  private columnRef(body: Obj, position: 'output' | 'expression'): void {
    const fields = asArray(body.fields);
    const last = fields.at(-1);
    const isStar = unwrap(last)?.[0] === 'A_Star';
    if (isStar) {
      if (this.masking && position !== 'output') {
        reject('`*` is only allowed as a plain output column while column masking is enabled.');
      }
      return;
    }
    const name = stringNode(last);
    if (name === null) return;
    if (this.masking && this.rangeNames.has(name.toLowerCase())) {
      reject(`"${name}" looks like a whole-row reference, which would bypass column masking.`);
    }
    if (this.isMasked(name) && position !== 'output') {
      reject(
        `Column "${name}" is masked. It may only be selected as a plain output column, ` +
          'not used in expressions, filters, joins, sorting, grouping or subqueries.',
      );
    }
  }

  private functionCall(body: Obj): void {
    const parts = asArray(body.funcname).map(stringNode).filter((s): s is string => s !== null);
    const name = (parts.at(-1) ?? '').toLowerCase();
    const allowed = this.policy.allowedFunctions.some((p) => matchesPattern(p, name));
    const denied = this.policy.deniedFunctions.some((p) => matchesPattern(p, name));
    if (denied && !allowed) reject(`Function ${parts.join('.')}() is not allowed.`);
  }

  /** Generic walk for anything that is not a SELECT body. */
  node(value: Json | undefined, scope: ReadonlySet<string>): void {
    if (value === undefined || value === null || typeof value !== 'object') return;
    if (Array.isArray(value)) {
      for (const v of value) this.node(v, scope);
      return;
    }
    for (const [key, body] of Object.entries(value)) {
      if (key in WRITE_STATEMENTS) {
        reject(`${WRITE_STATEMENTS[key] ?? key} is not allowed, including inside a WITH clause.`);
      }
      if (key.endsWith('Stmt') && key !== 'SelectStmt') {
        reject(`${key.replace(/Stmt$/, '')} statements are not allowed.`);
      }
      if (key === 'intoClause') reject('SELECT ... INTO creates a table and is not allowed.');
      if (key === 'lockingClause') reject('Row locking clauses are not allowed.');
      if ((key === 'colnames' || key === 'aliascolnames') && this.masking && asArray(body).length > 0) {
        reject('Column alias lists are not allowed while column masking is enabled.');
      }
      if (!isObj(body)) {
        this.node(body, scope);
        continue;
      }
      switch (key) {
        case 'SelectStmt':
          // Reached outside a FROM item or CTE: a scalar / EXISTS / IN / ARRAY
          // subquery. Its output is folded into an expression, so masked
          // columns are refused inside it.
          this.select(body, { outputTraceable: false, topLevel: false, cteScope: scope });
          break;
        case 'RangeVar': {
          if (typeof body.relname !== 'string') reject('Unrecognised table reference.');
          const name = body.relname;
          const schema = typeof body.schemaname === 'string' ? body.schemaname : null;
          if (schema === null && scope.has(name.toLowerCase())) break;
          if (typeof body.catalogname === 'string') reject('Cross-database references are not allowed.');
          this.relations.push({ schema, name });
          this.checkAlias(body.alias);
          break;
        }
        case 'RangeSubselect':
        case 'JoinExpr':
          this.fromItem({ [key]: body }, scope);
          break;
        case 'ColumnRef':
          this.columnRef(body, 'expression');
          break;
        case 'FuncCall':
          this.functionCall(body);
          this.node(body, scope);
          break;
        case 'String':
          if (typeof body.sval === 'string' && this.isMasked(body.sval)) {
            reject(`Masked column "${body.sval}" cannot be referenced here.`);
          }
          break;
        default:
          this.node(body, scope);
      }
    }
  }
}

/** Every name that could denote a row source: tables, aliases and CTEs. */
function collectRangeNames(value: Json | undefined, out: Set<string>): void {
  if (value === null || value === undefined || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const v of value) collectRangeNames(v, out);
    return;
  }
  for (const [key, body] of Object.entries(value)) {
    if (isObj(body)) {
      if (key === 'RangeVar' && typeof body.relname === 'string') out.add(body.relname.toLowerCase());
      if (key === 'CommonTableExpr' && typeof body.ctename === 'string') out.add(body.ctename.toLowerCase());
      if (key === 'alias' && typeof body.aliasname === 'string') out.add(body.aliasname.toLowerCase());
    }
    collectRangeNames(body, out);
  }
}

export async function checkSql(sql: string, policy: GuardPolicy): Promise<GuardResult> {
  if (sql.trim() === '') return { ok: false, reason: 'Empty query.' };
  if (sql.length > policy.maxSqlLength) {
    return { ok: false, reason: `Query is longer than ${policy.maxSqlLength} characters.` };
  }
  let tree: { stmts?: { stmt: Json }[] };
  try {
    tree = (await parse(sql)) as { stmts?: { stmt: Json }[] };
  } catch (err) {
    return { ok: false, reason: `Could not parse SQL: ${(err as Error).message}` };
  }
  const stmts = tree.stmts ?? [];
  if (stmts.length !== 1) {
    return { ok: false, reason: `Exactly one statement is allowed, got ${stmts.length}.` };
  }
  const top = unwrap(stmts[0]?.stmt);
  if (top?.[0] !== 'SelectStmt') {
    const kind = top?.[0].replace(/Stmt$/, '') ?? 'unknown';
    return { ok: false, reason: `Only SELECT queries are allowed, got ${kind}.` };
  }
  const rangeNames = new Set<string>();
  collectRangeNames(top[1], rangeNames);
  const walker = new Walker(policy, rangeNames);
  try {
    walker.select(top[1], { outputTraceable: true, topLevel: true, cteScope: new Set() });
  } catch (err) {
    if (err instanceof Rejected) return { ok: false, reason: err.message };
    throw err;
  }
  return { ok: true, relations: walker.relations };
}
