// No production endpoint, password or externally supplied SQL accepted.
import assert from "node:assert/strict";

export async function orderDemo({ openMcp }, id, allowed, audits, upstream, connect) {
  const session = await openMcp();
  try {
    const app = await session.tool("applications_describe", { application_id: id });
    const tunnel = await session.tool("veilway_tunnel_open", { application_id: id });
    assert.equal(tunnel.host, "127.0.0.1");
    assert.equal(app.access_summary.kind, "mysql_query_only");
    assert.deepEqual(app.access_summary, tunnel.parameters.access_summary);
    console.log("MCP  →  MySQL  ·  qa_orders.orders  ·  id, status, amount");
    const client = await connect(tunnel.port, tunnel.parameters.client_config_path);
    try {
      console.log("\nmysql> " + allowed + ";");
      const [rows] = await client.query(allowed);
      assert.deepEqual(rows, [{ id: 1, status: "已付款", amount: "12.34" }]);
      console.table(rows);
      const statement = "SELECT private_note FROM orders WHERE id = 1";
      console.log("\nmysql> " + statement + ";");
      const before = await upstream();
      await assert.rejects(client.query(statement), /VW_RESOURCE_DENIED/);
      assert.deepEqual(await upstream(), before, "denial must issue no upstream commands");
    } finally {
      await client.end();
    }
    const events = (await audits()).filter((row) => row.operation === "query");
    const denied = events.find((row) => row.reason === "RESOURCE_DENIED");
    assert.ok(denied && denied.decision === "deny");
    const approved = events.find((row) => row.outcome === "success" && row.decision === "allow");
    assert.ok(approved && approved.rows === 1);
    assert.equal(approved.session_id, denied.session_id);
    assert.equal(approved.policy_revision, denied.policy_revision);
    assert.ok(approved.sequence < denied.sequence);
    assert.equal(denied.outcome, "not_sent");
    assert.equal(denied.denial_detail.source, "application");
    assert.deepEqual(denied.denial_detail.resource, {
      kind: "column",
      table: "orders",
      name: "private_note",
    });
    const queries = (await upstream()).filter((row) => /FROM `qa_orders`\.`orders`/i.test(row.sql_text));
    assert.equal(queries.length, 1);
    assert.doesNotMatch(queries[0].sql_text, /private_note/i);
    console.log("VW_RESOURCE_DENIED  ·  orders.private_note  ·  not_sent");
    console.log("MySQL general log: 1 approved business query, 0 denied queries");
    console.log("Audit: " + denied.id + "  ·  policy v" + denied.policy_revision);
    await session.tool("veilway_tunnel_close", { handle: tunnel.handle });
  } finally {
    session.host.proc.stdin.end();
    await session.host.done;
  }
}
