import mysql from "mysql2/promise";

const connection = await mysql.createConnection({
  host: "127.0.0.1", port: Number(process.argv[2]), user: "veilway",
  password: "", compress: false, connectTimeout: 5000,
});
await connection.ping();
const closed = new Promise(resolve => {
  connection.connection.stream.once("close", resolve);
  connection.on("error", () => {});
});
console.log("connected");
await closed;
