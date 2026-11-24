import mysql from "mysql2/promise";

const connection = await mysql.createConnection({
  host: "127.0.0.1", port: Number(process.argv[2]), user: "veilway",
  password: process.env.VEILWAY_TEST_TUNNEL_PASSWORD, compress: false, connectTimeout: 5000,
});
try {
  await connection.ping();
} finally {
  await connection.end();
}
