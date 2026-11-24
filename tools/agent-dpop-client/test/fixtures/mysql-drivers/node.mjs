import assert from "node:assert/strict";
import mysql from "mysql2/promise";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";

const [directPort, tunnelPort, caPath] = process.argv.slice(2);
const table = "fixture_values";
const query = `SELECT id, time_value, decimal_value, json_value, binary_value, null_value FROM ${table} WHERE id > ? ORDER BY id`;
const base = {
  host: "127.0.0.1", database: "veilway_fixture", connectionLimit: 1,
  multipleStatements: true, dateStrings: true, compress: false,
};

async function exercise(options, tag) {
  const pool = mysql.createPool({ ...base, ...options });
  try {
    const connection = await pool.getConnection();
    let id;
    let snapshot;
    try {
      [[{ id }]] = await connection.query("SELECT CONNECTION_ID() AS id");
      await connection.query("CREATE TEMPORARY TABLE private_values (n INT) ENGINE=InnoDB");
      await connection.query("SET @private_value = 42");
      await connection.beginTransaction();
      await connection.execute("INSERT INTO private_values VALUES (?)", [7]);
      await connection.commit();
      await connection.beginTransaction();
      await connection.execute("INSERT INTO private_values VALUES (?)", [8]);
      await connection.rollback();
      const [results] = await connection.query("SELECT n FROM private_values; SELECT @private_value AS n");
      assert.deepEqual(results, [[{ n: 7 }], [{ n: 42 }]]);
      const [rows] = await connection.execute(query, [0]);
      assert.equal(rows.length, 300);
      assert.ok(rows[0].binary_value instanceof Buffer);
      assert.equal(rows[0].time_value, "2026-01-02 03:04:05.123456");
      assert.equal(rows[0].decimal_value, "1234567890123456.012345");
      assert.deepEqual(rows[0].json_value, { label: "月", active: true, n: 7 });
      assert.deepEqual(rows[0].binary_value.subarray(0, 3), Buffer.from([0, 255, 1]));
      assert.equal(rows[0].null_value, null);
      assert.ok(rows.reduce((bytes, row) => bytes + row.binary_value.length, 0) > 1024 * 1024);
      snapshot = rows.map(({ binary_value, ...row }) => ({
        ...row, binary: createHash("sha256").update(binary_value).digest("hex"),
      }));
    } finally {
      connection.release();
    }
    const [[reused]] = await pool.query("SELECT CONNECTION_ID() AS id, @private_value AS n");
    assert.deepEqual(reused, { id, n: 42 }, `${tag} pool reuses the active session`);
    const [[row]] = await pool.execute("SELECT n FROM private_values WHERE n = ?", [7]);
    assert.deepEqual(row, { n: 7 });
    return snapshot;
  } finally {
    await pool.end();
  }
}

const direct = await exercise({
  port: Number(directPort), user: "veilway_fixture", password: process.env.VEILWAY_TEST_MYSQL_PASSWORD,
  ssl: { ca: await readFile(caPath, "utf8"), verifyIdentity: true },
}, "direct");
const tunneled = await exercise({ port: Number(tunnelPort), user: "veilway", password: process.env.VEILWAY_TEST_TUNNEL_PASSWORD }, "tunnel");
assert.deepEqual(tunneled, direct);
console.log("PASS: mysql2 prepared SQL, multi-results, transactions, session state, pool reuse and typed rows");
