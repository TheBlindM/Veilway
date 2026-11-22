import assert from "node:assert/strict";
import { once } from "node:events";
import { connect, createServer } from "node:net";
import { createServer as tlsServer } from "node:tls";

export async function withProxy({
  kind, tls, credentials, targetPort, refuse, stall, socketTimeout = 10000, expectedConnections = 2,
}, run) {
  const sockets = new Set();
  const authenticate = Buffer.from(credentials);
  let accepted = 0;
  let refusing = refuse;
  const listener = tls ? tlsServer(tls, handle) : createServer(handle);
  const failures = [];
  function handle(socket) {
    sockets.add(socket);
    socket.on("error", () => {});
    socket.setTimeout(socketTimeout, () => socket.destroy());
    exercise(socket).catch(error => {
      failures.push(error);
      socket.destroy();
    });
  }

  async function exercise(socket) {
    async function read(count) {
      for (;;) {
        const bytes = socket.read(count);
        if (bytes) return bytes;
        if (socket.destroyed || socket.readableEnded) throw new Error("Proxy client closed early");
        await new Promise((resolve, reject) => {
          const readable = () => { socket.off("close", closed); resolve(); };
          const closed = () => { socket.off("readable", readable); reject(new Error("Proxy client closed early")); };
          socket.once("readable", readable);
          socket.once("close", closed);
        });
      }
    }

    if (kind === "http") {
      const header = [];
      while (header.length < 4096) {
        header.push((await read(1))[0]);
        if (header.length > 4 && Buffer.from(header.slice(-4)).equals(Buffer.from("\r\n\r\n"))) break;
      }
      const lines = Buffer.from(header).toString().split("\r\n");
      assert.equal(lines[0], `CONNECT 127.0.0.1:${targetPort} HTTP/1.1`);
      assert.ok(lines.some(line => line.toLowerCase().startsWith("proxy-authorization: basic ") &&
        Buffer.from(line.split(" ").at(-1), "base64").equals(authenticate)), "Expected the bound proxy credentials");
      if (refusing) {
        socket.end("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        return;
      }
      if (stall) {
        socket.resume();
        await once(socket, "close");
        return;
      }
      socket.write("HTTP/1.1 200 Connection established\r\n\r\n");
    } else {
      const greeting = await read(2);
      assert.equal(greeting[0], 5);
      assert.ok((await read(greeting[1])).includes(2));
      socket.write(Buffer.from([5, 2]));
      const login = await read(2);
      assert.equal(login[0], 1);
      const username = await read(login[1]);
      const passwordLen = (await read(1))[0];
      const password = await read(passwordLen);
      assert.ok(Buffer.concat([username, Buffer.from(":"), password]).equals(authenticate));
      socket.write(Buffer.from([1, 0]));
      assert.deepEqual(await read(8), Buffer.from([5, 1, 0, 1, 127, 0, 0, 1]));
      assert.equal((await read(2)).readUInt16BE(0), targetPort);
      socket.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0]));
    }

    accepted++;
    const upstream = connect({ host: "127.0.0.1", port: targetPort });
    sockets.add(upstream);
    upstream.on("error", () => socket.destroy());
    socket.once("close", () => upstream.destroy());
    socket.pipe(upstream).pipe(socket);
  }

  try {
    listener.listen(0, "127.0.0.1");
    await once(listener, "listening");
    await run(listener.address().port, () => { refusing = true; });
    if (failures.length) throw failures[0];
    assert.equal(accepted, refuse || stall ? 0 : expectedConnections);
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise(resolve => listener.close(resolve));
  }
}
