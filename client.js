const net = require('net');
const fs = require('fs');
const path = require('path');
const readline = require('readline');
const crypto = require('crypto');
const P = require('./protocol');

const HOST = process.env.HOST || '127.0.0.1';
const PORT = Number(process.env.PORT || 4433);
const RECEIVED_DIR = path.join(__dirname, 'received_client');
const side = 'client';

const transcript = new P.Transcript();
const state = { stage: 'wait_server_hello', clientRandom: P.randomHex(32), channel: null };

const socket = net.connect(PORT, HOST, () => {
    P.log(side, null, `connected to ${HOST}:${PORT}`);
    const clientHello = { type: 'client_hello', random: state.clientRandom };
    transcript.add(clientHello);
    P.send(socket, clientHello);
    P.log(side, '1', `sent "client hello", client random = ${P.short(state.clientRandom)}`);
});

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
        case 'wait_server_hello': {
            if (msg.type !== 'server_hello') throw new Error(`expected server_hello, got ${msg.type}`);
            transcript.add(msg);
            const fingerprint = crypto.createHash('sha256').update(msg.publicKey).digest('hex');
            P.log(side, '2', `received "server hello", server random = ${P.short(msg.random)}, public key fingerprint = ${P.short(fingerprint)}`);
            P.log(side, '3', 'certificate authentication skipped (base variant)');

            const premaster = crypto.randomBytes(48);
            const premasterMsg = { type: 'premaster', encrypted: P.rsaEncrypt(msg.publicKey, premaster) };
            transcript.add(premasterMsg);
            P.send(socket, premasterMsg);
            P.log(side, '4', `generated premaster ${P.short(premaster.toString('hex'))}, sent it encrypted with server public key (RSA-OAEP)`);

            const keys = P.deriveSessionKeys(state.clientRandom, msg.random, premaster);
            state.channel = new P.SecureChannel(keys.clientWriteKey, keys.serverWriteKey);
            P.log(side, '5', `session keys derived: client_write_key = ${P.short(keys.clientWriteKey.toString('hex'), 8)}, server_write_key = ${P.short(keys.serverWriteKey.toString('hex'), 8)}`);

            state.transcriptHash = transcript.digest();
            P.send(socket, { type: 'finished', record: state.channel.encrypt({ text: 'ready', transcript: state.transcriptHash }) });
            P.log(side, '6', 'sent encrypted "ready" to server');
            state.stage = 'wait_server_finished';
            break;
        }
        case 'wait_server_finished': {
            if (msg.type !== 'finished') throw new Error(`expected finished, got ${msg.type}`);
            const finished = state.channel.decrypt(msg.record);
            if (finished.text !== 'ready' || finished.transcript !== state.transcriptHash) throw new Error('server "ready" verification failed');
            P.log(side, '6', `received encrypted "ready" from server, handshake transcript hash verified: ${P.short(state.transcriptHash)}`);
            P.log(side, '7', 'handshake complete, secure channel established (AES-256-GCM)');
            P.log(side, null, 'type a message, or /file <path> to send a file');
            state.stage = 'established';
            break;
        }
        case 'established': {
            if (msg.type !== 'data') throw new Error(`unexpected ${msg.type}`);
            const payload = state.channel.decrypt(msg.record);
            if (payload.kind === 'chat') {
                console.log(`<${payload.from}> ${payload.text}`);
            } else if (payload.kind === 'file') {
                fs.mkdirSync(RECEIVED_DIR, { recursive: true });
                const target = path.join(RECEIVED_DIR, path.basename(payload.name));
                const content = Buffer.from(payload.content, 'base64');
                fs.writeFileSync(target, content);
                const ok = crypto.createHash('sha256').update(content).digest('hex') === payload.sha256;
                P.log(side, 'file', `received "${payload.name}" (${content.length} bytes), saved to ${target}, SHA-256 ${ok ? 'OK' : 'MISMATCH'}`);
            }
            break;
        }
    }
}

socket.on('close', () => {
    P.log(side, null, 'connection closed');
    process.exit(0);
});
socket.on('error', (e) => P.log(side, 'error', e.message));

const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => {
    line = line.trim();
    if (!line) return;
    if (state.stage !== 'established') return P.log(side, null, 'handshake is not finished yet');
    if (line === '/quit') return socket.end();
    if (line.startsWith('/file ')) {
        const file = line.slice(6).trim();
        try {
            const content = fs.readFileSync(file);
            P.send(socket, { type: 'data', record: state.channel.encrypt({
                kind: 'file', name: path.basename(file), content: content.toString('base64'),
                sha256: crypto.createHash('sha256').update(content).digest('hex'),
            }) });
            P.log(side, 'file', `sent "${path.basename(file)}" (${content.length} bytes)`);
        } catch (e) {
            P.log(side, 'error', e.message);
        }
    } else {
        P.send(socket, { type: 'data', record: state.channel.encrypt({ kind: 'chat', text: line }) });
    }
});
