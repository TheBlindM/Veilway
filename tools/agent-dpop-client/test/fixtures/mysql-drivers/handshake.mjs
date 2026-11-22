// Controlled upstream for the gateway's connection check. It listens only on
// loopback and exchanges no production credentials.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:net";
import { createSecureContext, TLSSocket } from "node:tls";
import { setTimeout as delay } from "node:timers/promises";

const compress = 0x20;
const ssl = 0x800;
const connectAttributes = 0x100000;
const zstd = 0x4000000;
const upstreamFlags = 0x88205 | ssl | compress | connectAttributes | zstd;
const salt = Buffer.from("0123456789abcdefghij");
const success = Buffer.from([0, 0, 0, 2, 0, 0, 0]);

function greeting(plugin) {
  const fixed = Buffer.alloc(31);
  fixed.writeUInt32LE(42);
  salt.copy(fixed, 4, 0, 8);
  fixed.writeUInt16LE(upstreamFlags & 0xffff, 13);
  fixed[15] = 45;
  fixed.writeUInt16LE(2, 16);
  fixed.writeUInt16LE(upstreamFlags >>> 16, 18);
  fixed[20] = 21;
  return Buffer.concat([
    Buffer.from("\x0a8.4.11-fixture\0"), fixed, salt.subarray(8),
    Buffer.from("\0" + plugin + "\0"),
  ]);
}

function packet(sequence, content) {
  const header = Buffer.alloc(4);
  header.writeUIntLE(content.length, 0, 3);
  header[3] = sequence;
  return Buffer.concat([header, content]);
}

async function readExactly(stream, size) {
  while (true) {
    const bytes = stream.read(size);
    if (bytes) return bytes;
    if (stream.readableEnded || stream.destroyed) throw new Error("Upstream fixture stream closed");
    await once(stream, "readable");
  }
}

async function readPacket(stream, sequence) {
  const header = await readExactly(stream, 4);
  assert.equal(header[3], sequence);
  const length = header.readUIntLE(0, 3);
  assert.ok(length > 0 && length < 4096);
  return readExactly(stream, length);
}

async function split(stream, bytes) {
  for (const part of [bytes.subarray(0, 2), bytes.subarray(2, 5), bytes.subarray(5)]) {
    await new Promise((resolve, reject) => stream.write(part, error => error ? reject(error) : resolve()));
    await delay(15);
  }
}

export async function withHandshakeFixture({ scenario, key, cert, password, pauseAt, onPaused }, check) {
  const secureContext = createSecureContext({ key, cert });
  const sockets = new Set();
  const server = createServer({ allowHalfOpen: true });
  const expectedConnections = scenario === "switch" || pauseAt ? 2 : 1;
  let accepted = 0;
  let completed = 0;
  const finished = new Promise((resolve, reject) => {
    server.on("connection", socket => {
      sockets.add(socket);
      socket.setNoDelay(true);
      socket.setTimeout(5000, () => socket.destroy(new Error("Upstream fixture timed out")));
      const isClientSession = ++accepted === 2;
      socket.on("error", pauseAt && isClientSession ? () => {} : reject);
      exercise(socket, isClientSession).then(() => {
        if (++completed === expectedConnections) resolve();
      }, reject);
    });
  });
  async function waitForPeerShutdown(stream) {
    await new Promise(resolve => {
      stream.once("close", resolve);
      stream.once("end", () => stream.destroy());
      stream.resume();
      onPaused();
    });
  }
  async function exercise(socket, isClientSession) {
    if (isClientSession && pauseAt === "greeting") return waitForPeerShutdown(socket);
    const plugin = scenario === "unknown" ? "fixture_unknown" : "caching_sha2_password";
    await split(socket, packet(0, greeting(plugin)));
    if (scenario === "unknown") {
      let received = 0;
      for await (const chunk of socket) received += chunk.length;
      assert.equal(received, 0, "unknown plugins must be rejected before sending a login");
      return;
    }
    const request = await readPacket(socket, 1);
    assert.equal(request.length, 32);
    const flags = request.readUInt32LE();
    assert.ok(flags & ssl);
    assert.equal(flags & (compress | zstd | connectAttributes), 0);
    if (isClientSession && pauseAt === "tls") return waitForPeerShutdown(socket);
    const tls = new TLSSocket(socket, { isServer: true, secureContext });
    sockets.add(tls);
    tls.on("error", error => socket.destroy(error));
    await once(tls, "secure");
    const login = await readPacket(tls, 2);
    assert.equal(login.readUInt32LE(), flags);
    const usernameEnd = login.indexOf(0, 32);
    assert.equal(login.toString("utf8", 32, usernameEnd), "veilway_fixture");
    assert.equal(login[usernameEnd + 1], 32);
    if (isClientSession && pauseAt === "authentication") return waitForPeerShutdown(tls);
    if (scenario === "fast") {
      tls.end(Buffer.concat([packet(3, Buffer.from([1, 3])), packet(4, success)]));
    } else if (scenario === "full") {
      await split(tls, packet(3, Buffer.from([1, 4])));
      assert.ok((await readPacket(tls, 4)).equals(Buffer.from(password + "\0")), "full auth sends the fixture password inside TLS");
      tls.end(packet(5, success));
    } else {
      await split(tls, packet(3, Buffer.concat([Buffer.from("\xfemysql_native_password\0", "latin1"), salt, Buffer.from([0])])));
      const hash = bytes => createHash("sha1").update(bytes).digest();
      const stage1 = hash(password);
      const challenge = hash(Buffer.concat([salt, hash(stage1)]));
      const expected = Buffer.from(stage1.map((byte, index) => byte ^ challenge[index]));
      assert.ok((await readPacket(tls, 4)).equals(expected), "native auth switch responds to the fixture challenge");
      if (isClientSession) {
        tls.write(packet(5, success));
        assert.deepEqual(await readPacket(tls, 0), Buffer.from([0x0e]), "COM_PING starts a new sequence");
        tls.write(packet(1, success));
        assert.deepEqual(await readPacket(tls, 0), Buffer.from([0x01]), "COM_QUIT starts a new sequence");
        tls.end();
      } else {
        tls.end(packet(5, success));
      }
    }
  }
  try {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const timeout = AbortSignal.timeout(20000);
    const expired = once(timeout, "abort").then(() => { throw new Error(`${scenario} handshake fixture timed out`); });
    await Promise.race([Promise.all([check(server.address().port), finished]), expired]);
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise(resolve => server.close(resolve));
  }
}
