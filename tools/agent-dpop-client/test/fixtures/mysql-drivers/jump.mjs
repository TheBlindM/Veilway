import { createHash } from "node:crypto";
import { once } from "node:events";
import { connect } from "node:net";
import ssh2 from "ssh2";

export async function withJump({ key, alternateHostKeys = [], targetPort, login, password, publicKey, exec, shell, debug, interceptAuthentication }, run) {
  const fingerprint = "SHA256:" + createHash("sha256").update(ssh2.utils.parseKey(key).getPublicSSH()).digest("base64").replace(/=+$/, "");
  const allowedKey = publicKey && ssh2.utils.parseKey(publicKey);
  const clients = new Set();
  const streams = new Set();
  const disconnect = () => {
    for (const stream of streams) stream.destroy();
    for (const client of clients) client.end();
  };
  const server = new ssh2.Server({ hostKeys: [key, ...alternateHostKeys], debug }, client => {
    clients.add(client);
    client.on("error", () => {});
    client.once("close", () => clients.delete(client));
    client.on("authentication", context => {
      if (interceptAuthentication?.(context)) return;
      if (context.method === "password" && context.username === login && context.password === password) context.accept();
      else if (allowedKey && context.method === "publickey" && context.username === login &&
        context.key.algo === allowedKey.type && context.key.data.equals(allowedKey.getPublicSSH()) &&
        (!context.signature || allowedKey.verify(context.blob, context.signature, context.hashAlgo) === true)) context.accept();
      else context.reject(allowedKey ? ["password", "publickey"] : ["password"]);
    });
    if (exec || shell) {
      client.on("session", accept => {
        const session = accept();
        if (exec) session.on("exec", (accept, reject, request) => {
          exec(request.command, accept, reject, client);
        });
        if (shell) {
          session.on("pty", accept => accept());
          session.on("shell", accept => shell(accept()));
        }
      });
    }
    client.on("tcpip", (accept, reject, destination) => {
      if (destination.destIP !== "127.0.0.1" || Number(destination.destPort) !== targetPort) {
        reject();
        return;
      }
      const upstream = connect({ host: "127.0.0.1", port: targetPort });
      streams.add(upstream);
      upstream.once("close", () => streams.delete(upstream));
      upstream.once("error", () => reject());
      upstream.once("connect", () => {
        const channel = accept();
        channel.on("error", () => upstream.destroy());
        channel.once("close", () => upstream.destroy());
        upstream.on("error", () => channel.destroy());
        channel.pipe(upstream).pipe(channel);
      });
    });
  });
  try {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    await run({ endpoint: { host: "127.0.0.1", port: server.address().port },
      user: login, authentication: "password", host_key_sha256: fingerprint }, disconnect,
    () => ({ sessions: clients.size, streams: streams.size }));
  } finally {
    disconnect();
    await new Promise(resolve => server.close(resolve));
  }
}
