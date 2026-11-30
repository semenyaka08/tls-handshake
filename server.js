const net = require('net');
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const crypto = require('crypto');
const P = require('./protocol');

const PORT = Number(process.env.PORT || 4433);
const RECEIVED_DIR = path.join(__dirname, 'received_server');

P.log('server', null, 'generating RSA-2048 key pair...');
const { publicKey, privateKey } = P.generateRsaKeyPair();
const fingerprint = crypto.createHash('sha256').update(publicKey).digest('hex');
P.log('server', null, `public key SHA-256 fingerprint: ${P.short(fingerprint)}`);

const clients = new Set();
let nextId = 1;

function handleConnection(socket) {
    const id = `client#${nextId++}`;
    const side = `server/${id}`;
    const transcript = new P.Transcript();
    const state = { stage: 'wait_client_hello', clientRandom: null, serverRandom: null, channel: null };
    P.log(side, null, `connected from ${socket.remoteAddress}:${socket.remotePort}`);

    new P.FrameReader(socket, (msg) => {
        try {
            onMessage(msg);
        } catch (e) {
            P.log(side, 'error', e.message);
            socket.destroy();
        }
    });

    function onMessage(msg) {
        switch (state.stage) {
            case 'wait_client_hello': {
                if (msg.type !== 'client_hello') throw new Error(`expected client_hello, got ${msg.type}`);
                transcript.add(msg);
                state.clientRandom = msg.random;
                P.log(side, '1', `received "client hello", client random = ${P.short(msg.random)}`);

                state.serverRandom = P.randomHex(32);
                const serverHello = { type: 'server_hello', random: state.serverRandom, publicKey };
                transcript.add(serverHello);
                P.send(socket, serverHello);
                P.log(side, '2', `sent "server hello", server random = ${P.short(state.serverRandom)} + RSA public key`);
                P.log(side, '3', 'certificate authentication skipped (base variant)');
                state.stage = 'wait_premaster';
                break;
            }
            case 'wait_premaster': {
                if (msg.type !== 'premaster') throw new Error(`expected premaster, got ${msg.type}`);
                transcript.add(msg);
                const premaster = P.rsaDecrypt(privateKey, msg.encrypted);
                P.log(side, '4', `received encrypted premaster (${Buffer.from(msg.encrypted, 'base64').length} bytes), decrypted with private key: ${P.short(premaster.toString('hex'))}`);

                const keys = P.deriveSessionKeys(state.clientRandom, state.serverRandom, premaster);
                state.channel = new P.SecureChannel(keys.serverWriteKey, keys.clientWriteKey);
                P.log(side, '5', `session keys derived: client_write_key = ${P.short(keys.clientWriteKey.toString('hex'), 8)}, server_write_key = ${P.short(keys.serverWriteKey.toString('hex'), 8)}`);
                state.stage = 'wait_client_finished';
                break;
            }
            case 'wait_client_finished': {
                if (msg.type !== 'finished') throw new Error(`expected finished, got ${msg.type}`);
                const expected = transcript.digest();
                const finished = state.channel.decrypt(msg.record);
                if (finished.text !== 'ready' || finished.transcript !== expected) throw new Error('client "ready" verification failed');
                P.log(side, '6', `received encrypted "ready" from client, handshake transcript hash verified: ${P.short(expected)}`);

                P.send(socket, { type: 'finished', record: state.channel.encrypt({ text: 'ready', transcript: expected }) });
                P.log(side, '6', 'sent encrypted "ready" to client');
                P.log(side, '7', 'handshake complete, secure channel established (AES-256-GCM)');
                state.stage = 'established';
                clients.add(client);
                break;
            }
            case 'established': {
                if (msg.type !== 'data') throw new Error(`unexpected ${msg.type}`);
                const payload = state.channel.decrypt(msg.record);
                if (payload.kind === 'chat') {
                    console.log(`<${id}> ${payload.text}`);
                    broadcast({ kind: 'chat', from: id, text: payload.text }, client);
                } else if (payload.kind === 'file') {
                    fs.mkdirSync(RECEIVED_DIR, { recursive: true });
                    const target = path.join(RECEIVED_DIR, path.basename(payload.name));
                    const content = Buffer.from(payload.content, 'base64');
                    fs.writeFileSync(target, content);
                    const ok = crypto.createHash('sha256').update(content).digest('hex') === payload.sha256;
                    P.log(side, 'file', `received "${payload.name}" (${content.length} bytes), saved to ${target}, SHA-256 ${ok ? 'OK' : 'MISMATCH'}`);
                    sendTo(client, { kind: 'chat', from: 'server', text: `file "${payload.name}" received (${content.length} bytes)` });
                }
                break;
            }
        }
    }

    const client = { id, socket, state };
    socket.on('close', () => {
        clients.delete(client);
        P.log(side, null, 'disconnected');
    });
    socket.on('error', (e) => P.log(side, 'error', e.message));
}

function sendTo(client, payload) {
    P.send(client.socket, { type: 'data', record: client.state.channel.encrypt(payload) });
}

function broadcast(payload, except) {
    for (const c of clients) if (c !== except) sendTo(c, payload);
}

net.createServer(handleConnection).listen(PORT, () => {
    P.log('server', null, `listening on port ${PORT}`);
    P.log('server', null, 'type a message to send it to all clients, or /file <path> to send a file');
});

const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => {
    line = line.trim();
    if (!line) return;
    if (clients.size === 0) return P.log('server', null, 'no connected clients');
    if (line.startsWith('/file ')) {
        const file = line.slice(6).trim();
        try {
            const content = fs.readFileSync(file);
            const payload = { kind: 'file', name: path.basename(file), content: content.toString('base64'),
                sha256: crypto.createHash('sha256').update(content).digest('hex') };
            broadcast(payload);
            P.log('server', 'file', `sent "${payload.name}" (${content.length} bytes) to ${clients.size} client(s)`);
        } catch (e) {
            P.log('server', 'error', e.message);
        }
    } else {
        broadcast({ kind: 'chat', from: 'server', text: line });
    }
});
