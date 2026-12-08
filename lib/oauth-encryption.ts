import "server-only";

import {
  randomBytes,
  createCipheriv,
  createDecipheriv
} from "node:crypto";

function getKey(): Buffer {
  const value = process.env.OAUTH_ENCRYPTION_KEY?.trim();

  if (!value) {
    throw new Error("Encryption key missing");
  }

  const key = Buffer.from(value, "base64");

  if (key.length !== 32) {
    throw new Error("Invalid encryption key");
  }

  return key;
}

function getContext(sessionKey: string): Buffer {
  if (!/^[0-9a-f]{64}$/.test(sessionKey)) {
    throw new Error("Invalid session key");
  }

  return Buffer.from(
    `management-oauth:v1:${sessionKey}`,
    "utf8"
  );
}

export function encryptOAuthTokens(
  tokens: unknown,
  sessionKey: string
): Buffer {

  const iv = randomBytes(12);

  const cipher = createCipheriv(
    "aes-256-gcm",
    getKey(),
    iv
  );

  cipher.setAAD(getContext(sessionKey));

  const encrypted = Buffer.concat([
    cipher.update(JSON.stringify(tokens), "utf8"),
    cipher.final()
  ]);

  return Buffer.concat([
    Buffer.from([1]),
    iv,
    cipher.getAuthTag(),
    encrypted
  ]);
}

export function decryptOAuthTokens(
  payload: Buffer,
  sessionKey: string
): unknown {

  if (payload.length < 30 || payload[0] !== 1) {
    throw new Error("Invalid encrypted payload");
  }

  const iv = payload.subarray(1, 13);
  const tag = payload.subarray(13, 29);
  const encrypted = payload.subarray(29);

  const decipher = createDecipheriv(
    "aes-256-gcm",
    getKey(),
    iv
  );

  decipher.setAAD(getContext(sessionKey));
  decipher.setAuthTag(tag);

  const decrypted = Buffer.concat([
    decipher.update(encrypted),
    decipher.final()
  ]);

  return JSON.parse(decrypted.toString("utf8"));
}
