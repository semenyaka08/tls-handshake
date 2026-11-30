# TLS/SSL handshake simulation

Course project (РГР) for "Software Security", base variant.

Node.js implementation of a simplified TLS handshake over TCP, followed by a secure chat and file transfer.
Only the built-in `crypto` module is used.

## Handshake

1. **Client hello**: the client sends a random 32-byte `client_random`.
2. **Server hello**: the server replies with a random `server_random` and its RSA-2048 public key
   (the key pair is generated at server startup).
3. **Authentication**: skipped in the base variant (no X.509 certificate).
4. **Premaster secret**: the client generates a 48-byte premaster secret, encrypts it with the server
   public key (RSA-OAEP, SHA-256) and sends it. The server decrypts it with its private key.
5. **Session keys**: both sides derive two 256-bit keys (`client_write_key`, `server_write_key`) with
   HKDF-SHA256 from the premaster secret, using `client_random || server_random` as salt.
6. **Ready**: each side sends a "ready" message encrypted with its session key. It contains the SHA-256
   hash of all handshake messages, so any tampering with the handshake is detected.
7. **Done**: all further data is encrypted with AES-256-GCM. Every record has a random IV and a
   sequence number bound as additional authenticated data (protection against replay and reordering).

## Run

Requires Node.js 18+.

```bash
node server.js          # terminal 1
node client.js          # terminal 2 (several clients can connect)
```

Set `DEBUG=1` to print the raw messages sent over the wire:

```bash
DEBUG=1 node client.js            # bash
$env:DEBUG = "1"; node client.js  # PowerShell
```

Commands in the client and server consoles:

- any text: chat message (the server relays client messages to the other clients);
- `/file <path>`: send a file (received files are saved to `received_server/` or `received_client/`
  and checked with SHA-256);
- `/quit` (client): disconnect.

## Files

- `protocol.js`: message framing, RSA, HKDF key derivation, AES-GCM secure channel, handshake transcript
- `server.js`: server side of the handshake, chat relay and file transfer
- `client.js`: client side of the handshake, chat and file transfer
