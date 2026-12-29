/**
 * The only database calls the server makes, as the part of Cloudflare D1's API it uses. A D1
 * binding is one as it stands. Keeping the list this short keeps the rest of D1's API out of the
 * routes, and what they rely on in one place:
 *   - SQLite's SQL, with `?` placeholders bound in order.
 *   - `batch` is one transaction: every statement takes effect, or none does. The server's
 *     compare-and-swap writes and its throttle rely on that.
 *   - `meta.changes` is the number of rows a write changed (for a write with RETURNING, the
 *     number of rows it returned).
 */
export interface StatementResult<Row = Record<string, unknown>> {
  results: Row[];
  success: boolean;
  meta: { changes: number };
}

export interface Statement {
  bind(...values: unknown[]): Statement;
  /** The first row, or one column of it; null when there is none. */
  first<Row = Record<string, unknown>>(column?: string): Promise<Row | null>;
  all<Row = Record<string, unknown>>(): Promise<StatementResult<Row>>;
  run(): Promise<StatementResult>;
}

export interface Database {
  prepare(sql: string): Statement;
  batch(statements: Statement[]): Promise<StatementResult[]>;
}
