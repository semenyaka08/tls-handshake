const crypto = require('crypto');

const DEBUG = process.env.DEBUG === '1';

function short(hex, n = 16) {
    return hex.length > n * 2 ? `${hex.slice(0, n * 2)}...` : hex;
}

function log(side, step, text) {
    console.log(`[${side}] ${step ? `[${step}] ` : ''}${text}`);
}

class FrameReader {
    #buffer = Buffer.alloc(0);
    constructor(socket, onMessage) {
        socket.on('data', (chunk) => {
            this.#buffer = Buffer.concat([this.#buffer, chunk]);
            while (this.#buffer.length >= 4) {
                const len = this.#buffer.readUInt32BE(0);
                if (this.#buffer.length < 4 + len) break;
                const body = this.#buffer.subarray(4, 4 + len).toString('utf8');
                this.#buffer = this.#buffer.subarray(4 + len);
                if (DEBUG) console.log(`  <<< wire: ${body.length > 200 ? body.slice(0, 200) + '...' : body}`);
                onMessage(JSON.parse(body));
            }
        });
    }
}

function send(socket, message) {
    const body = Buffer.from(JSON.stringify(message), 'utf8');
    const header = Buffer.alloc(4);
    header.writeUInt32BE(body.length);
    if (DEBUG) {
        const s = body.toString('utf8');
        console.log(`  >>> wire: ${s.length > 200 ? s.slice(0, 200) + '...' : s}`);
    }
    socket.write(Buffer.concat([header, body]));
}

function randomHex(bytes = 32) {
    return crypto.randomBytes(bytes).toString('hex');
}

function generateRsaKeyPair() {
    return crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });
}

function rsaEncrypt(publicKeyPem, data) {
    return crypto.publicEncrypt(
        { key: publicKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
        data,
    ).toString('base64');
}

function rsaDecrypt(privateKeyPem, b64) {
    return crypto.privateDecrypt(
        { key: privateKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
        Buffer.from(b64, 'base64'),
    );
}

function deriveSessionKeys(clientRandomHex, serverRandomHex, premaster) {
    const salt = Buffer.concat([Buffer.from(clientRandomHex, 'hex'), Buffer.from(serverRandomHex, 'hex')]);
    const keyBlock = Buffer.from(crypto.hkdfSync('sha256', premaster, salt, Buffer.from('tls-sim key expansion'), 64));
    return {
        clientWriteKey: keyBlock.subarray(0, 32),
        serverWriteKey: keyBlock.subarray(32, 64),
    };
}

class SecureChannel {
    #sendKey; #recvKey; #sendSeq = 0; #recvSeq = 0;
    constructor(sendKey, recvKey) {
        this.#sendKey = sendKey;
        this.#recvKey = recvKey;
    }

    encrypt(payload) {
        const seq = this.#sendSeq++;
        const iv = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv('aes-256-gcm', this.#sendKey, iv);
        cipher.setAAD(Buffer.from(String(seq)));
        const data = Buffer.concat([cipher.update(JSON.stringify(payload), 'utf8'), cipher.final()]);
        return {
            seq,
            iv: iv.toString('base64'),
            data: data.toString('base64'),
            tag: cipher.getAuthTag().toString('base64'),
        };
    }

    decrypt(record) {
        if (record.seq !== this.#recvSeq) throw new Error(`Unexpected sequence number ${record.seq}, expected ${this.#recvSeq}`);
        const decipher = crypto.createDecipheriv('aes-256-gcm', this.#recvKey, Buffer.from(record.iv, 'base64'));
        decipher.setAAD(Buffer.from(String(record.seq)));
        decipher.setAuthTag(Buffer.from(record.tag, 'base64'));
        const plain = Buffer.concat([decipher.update(Buffer.from(record.data, 'base64')), decipher.final()]);
        this.#recvSeq++;
        return JSON.parse(plain.toString('utf8'));
    }
}

class Transcript {
    #hash = crypto.createHash('sha256');
    add(message) { this.#hash.update(JSON.stringify(message)); }
    digest() { return this.#hash.copy().digest('hex'); }
}

module.exports = {
    FrameReader, send, randomHex, generateRsaKeyPair, rsaEncrypt, rsaDecrypt,
    deriveSessionKeys, SecureChannel, Transcript, log, short,
};
