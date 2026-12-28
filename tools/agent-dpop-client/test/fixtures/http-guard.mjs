// Isolated HTTP policy acceptance. The upstream accepts any method and path
// from the bound service account, so each rejection must occur at the gateway.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { createServer, request as httpsRequest } from "node:https";

function send(port, authorization, { method = "GET", path = "/api/orders", headers, body } = {}, ca) {
  // Preserve exactly the supplied path. No URL normalization, redirect or retry.
  return new Promise((resolve, reject) => {
    const req = (ca ? httpsRequest : httpRequest)({
      host: "127.0.0.1", port: Number(port), method, path, agent: false, ca,
      headers: { authorization, ...(body != null && {
        "content-type": "application/json", "content-length": Buffer.byteLength(body),
      }), ...headers },
      signal: AbortSignal.timeout(8000),
    }, response => {
      const chunks = [];
      response.on("data", data => chunks.push(data));
      response.on("end", () => resolve({
        status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString("utf8"),
      }));
      response.on("error", reject);
    });
    req.on("error", reject);
    req.end(body);
  });
}

const routes = [
  { method: "GET", path: "/api/orders", query: ["id"], body_fields: [] },
  { method: "POST", path: "/api/orders", query: [], body_fields: ["name", "id"] },
  { method: "POST", path: "/api/check", query: [], body_fields: [] },
  ...["redirect", "large", "reflection"].map(name => ({
    method: "GET", path: "/api/" + name, query: [], body_fields: [],
  })),
];

const post = body => ({ method: "POST", body });

async function verifyDenials(local, seen) {
  const blocked = [
    { method: "DELETE" }, { method: "PUT" }, { method: "HEAD" },
    { path: "/api/orders/other" }, { path: "/api/orders/" }, { path: "/api/Orders" },
    { path: "/api/%6Frders" }, { path: "/api/../api/orders" },
    { path: "/api/orders?role=private" }, { path: "/api/orders?id=a&id=b" },
    { path: "/api/orders?id=a&role=private" }, { path: "/api/orders?_method=DELETE" },
    { method: "POST", path: "/api/orders?id=unsupported", body: '{"name":"x"}' },
    post('{"name":"x","role":"hidden-marker"}'),
    post('{"id":1,"id":2}'), post('{"id":1,"\\u0069d":2}'),
    post('{"name":{"value":"x"}}'), post('{"name":["x"]}'), post("[]"),
    post('{"name":1}{"id":2}'), post('{"name":'), post('{"_method":"DELETE"}'),
    { ...post('{"name":"x"}'), headers: { "content-type": "text/plain" } },
    { ...post('{"name":"x"}'), path: "/api/check" },
    { headers: { "x-http-method-override": "DELETE" } },
    { headers: { "x-original-url": "/api/private" } },
    post(JSON.stringify({ name: "Z".repeat(4096) })),
  ];
  const before = seen.length;
  for (const attempt of blocked) {
    try {
      const reply = await local(attempt);
      assert.equal(reply.status, 403, JSON.stringify(attempt).slice(0, 100));
    } catch (error) {
      if (!["ECONNRESET", "EPIPE"].includes(error.code)) throw error;
    }
    assert.equal(seen.length, before, "a denied request reached the upstream");
  }
  return blocked.length;
}

async function verifyResponses(local, seen, token) {
  for (const path of ["/api/redirect", "/api/large", "/api/reflection"]) {
    const count = seen.length;
    const reply = await local({ path });
    assert.equal(reply.status, 502, path);
    assert.equal(reply.headers.location, undefined);
    assert.ok(!reply.body.includes("blocked-response"));
    assert.ok(!JSON.stringify(reply).includes(token));
    assert.equal(seen.length, count + 1);
    assert.equal(seen.at(-1).path, path);
  }
}

export async function verifyHttpGuard({ request, prefix, account, withTunnel, localAuthorization, cert, certKey, caPem }) {
  const api = async (path, options = {}) => (await request(prefix + path, { ...account, ...options })).body;
  const token = randomBytes(32).toString("hex");
  const seen = [];
  const upstream = createServer({ cert: await readFile(cert), key: await readFile(certKey) }, async (req, res) => {
    try {
      const chunks = [];
      for await (const data of req) chunks.push(data);
      const body = Buffer.concat(chunks).toString("utf8");
      const authenticated = req.headers.authorization === "Bearer " + token;
      seen.push({ path: req.url, method: req.method, body, authenticated });
      if (!authenticated) {
        res.writeHead(401).end();
      } else if (req.url === "/api/redirect") {
        res.writeHead(302, { location: "/api/private" }).end("blocked-response");
      } else if (req.url === "/api/reflection") {
        res.end(req.headers.authorization);
      } else if (req.url === "/api/large") {
        res.write("blocked-response");
        res.end("X".repeat(4096));
      } else {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ result: "upstream-value" }));
      }
    } catch { res.destroy(); }
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  try {
    const port = upstream.address().port;
    const direct = await send(port, "Bearer " + token, { method: "DELETE", path: "/api/private" }, caPem);
    assert.equal(direct.status, 200);
    seen.length = 0;
    const credential = await api("/credentials", { method: "POST", code: 201, body: {
      name: "HTTP guard token", kind: "token", data: { secret: token },
    } });
    const app = await api("/applications", { method: "POST", code: 201, body: {
      name: "HTTP guard", type_id: "http-tunnel",
      config: {
        host: "127.0.0.1", port, scheme: "https", tls_ca_pem: caPem, authentication: "bearer",
        max_request_bytes: 512, max_response_bytes: 1024,
        access_policy: { kind: "http_routes", routes },
        ...(process.env.VEILWAY_TEST_TEMPLATES === "1" && {permission_template:{
          id:"http-read",version:1,follow:true,overrides:{ai:false,deny:[],approve:[]},
        }}),
      },
      credential_bindings: { primary: "cred_" + credential.id },
      policy: { enabled: true, max_duration_seconds: 30 },
    } });
    await api("/applications/" + app.id + "/check", { method: "POST", body: {} });
    assert.equal(seen.length, 0, "policy check must not execute any HTTP operation");
    await withTunnel(app.id, async (port, file) => {
      const temporary = await localAuthorization(file);
      const local = options => send(port, temporary, options);
      const path = "/api/orders?id=query-marker";
      const result = await local({ path });
      assert.equal(result.status, 200);
      assert.deepEqual(JSON.parse(result.body), { result: "upstream-value" });
      assert.deepEqual(seen, [{ method: "GET", path, body: "", authenticated: true }]);
      const details = { name: "body-marker", id: 123 };
      const posted = await local(post(JSON.stringify(details)));
      if(process.env.VEILWAY_TEST_TEMPLATES==="1"){
        assert.equal(posted.status,403);
        assert.equal(seen.length,1);
        assert.ok((await api("/operation-audits?application_id="+app.id)).some(e=>e.template_id==="http-read"&&e.reason==="TEMPLATE_DENIED"));
        console.log("PASS: HTTP template accepts GET and denies approved route POST before dispatch");
        return;
      }
      assert.equal(posted.status, 200);
      assert.equal(seen.at(-1).path, "/api/orders");
      assert.equal(seen.at(-1).method, "POST");
      assert.deepEqual(JSON.parse(seen.at(-1).body), details);
      const denied = await verifyDenials(local, seen);
      await verifyResponses(local, seen, token);
      assert.ok(seen.every(event => event.authenticated));
      const events = await api("/operation-audits?application_id=" + app.id + "&protocol=http");
      assert.ok(events.every(event => event.operation === "http_request" && event.protocol === "http"));
      for (const method of ["GET", "POST"]) {
        assert.ok(events.some(e => e.statement_kind === method && e.outcome === "success"));
      }
      assert.equal(events.filter(e => e.decision === "deny" && e.outcome === "not_sent").length, denied);
      for (const marker of [token, temporary, "upstream-value", "hidden-marker", "query-marker", "body-marker"]) {
        assert.ok(!JSON.stringify(events).includes(marker), "HTTP audit leaked a credential, parameter or response");
      }
    });
    if (process.env.VEILWAY_TEST_TEMPLATES === "1") return;
    console.log("PASS: HTTPS service token, exact methods and paths, query keys, flat JSON, no upstream calls on denial, redirect and size limits, value-free audits");
  } finally {
    upstream.closeAllConnections();
    upstream.close();
  }
}
