import "server-only";

import {
  randomBytes,
  randomUUID,
  createHash
} from "node:crypto";

import { getOAuthDatabase } from "./oauth-db";

import {
  encryptOAuthTokens,
  decryptOAuthTokens
} from "./oauth-encryption";

export type StoredOAuthTokens = {
  access_token: string;
  refresh_token: string;
  expires_in: number;
};

function validateTokens(value: unknown): StoredOAuthTokens {

  if (!value || typeof value !== "object") {
    throw new Error("Invalid OAuth tokens");
  }

  const tokens = value as StoredOAuthTokens;

  if (
    typeof tokens.access_token !== "string" ||
    !tokens.access_token ||
    typeof tokens.refresh_token !== "string" ||
    !tokens.refresh_token ||
    !Number.isFinite(tokens.expires_in) ||
    tokens.expires_in <= 0
  ) {
    throw new Error("Invalid OAuth tokens");
  }

  return tokens;
}

export function generateSessionId(): string {
  return randomBytes(32).toString("hex");
}

export function getSessionKey(sessionId: string): string {

  if (!/^[0-9a-f]{64}$/.test(sessionId)) {
    throw new Error("Invalid session identifier");
  }

  return createHash("sha256")
    .update(sessionId)
    .digest("hex");
}


// 3. Create session

export async function createStoredSession(
  userId: string,
  value: StoredOAuthTokens
): Promise<string> {

  const tokens = validateTokens(value);

  const sessionId = generateSessionId();
  const sessionKey = getSessionKey(sessionId);

  const encrypted = encryptOAuthTokens(
    tokens,
    sessionKey
  );

  const now = Date.now();

  const result = await getOAuthDatabase().query(
    `SELECT public.management_create_oauth_session(
      $1, $2, $3, $4, $5
    ) AS success`,
    [
      sessionKey,
      userId,
      encrypted,
      new Date(now + tokens.expires_in * 1000),
      new Date(now + 24 * 60 * 60 * 1000)
    ]
  );

  if (result.rows[0]?.success !== true) {
    throw new Error("Session registration failed");
  }

  return sessionId;
}


// 4. Read session

export async function readStoredSession(
  sessionId: string
) {

  const sessionKey = getSessionKey(sessionId);

  const result = await getOAuthDatabase().query(
    `SELECT public.management_read_oauth_session(
      $1
    ) AS session`,
    [sessionKey]
  );

  const session = result.rows[0]?.session;

  if (!session) return null;

  const tokens = validateTokens(
    decryptOAuthTokens(
      Buffer.from(session.encrypted_tokens, "base64"),
      sessionKey
    )
  );

  return {
    userId: session.user_id as string,
    tokens,
    accessExpiresAt: new Date(session.access_expires_at),
    sessionExpiresAt: new Date(session.session_expires_at)
  };
}


// 5. Begin protected refresh

export async function beginStoredRefresh(
  sessionId: string
) {

  const sessionKey = getSessionKey(sessionId);
  const owner = randomUUID();

  const result = await getOAuthDatabase().query(
    `SELECT public.management_begin_oauth_refresh(
      $1, $2
    ) AS result`,
    [sessionKey, owner]
  );

  const data = result.rows[0]?.result;

  if (data?.acquired !== true) {
    return {
      acquired: false as const,
      reason: data?.reason || "REFRESH_DENIED"
    };
  }

  try {

    const tokens = validateTokens(
      decryptOAuthTokens(
        Buffer.from(data.encrypted_tokens, "base64"),
        sessionKey
      )
    );

    return {
      acquired: true as const,
      owner,
      fenceToken: String(data.fence_token),
      tokens
    };

  } catch {

    await revokeStoredSession(sessionId);
    throw new Error("Refresh data invalid");

  }
}


// 6. Complete protected refresh

export async function completeStoredRefresh(
  sessionId: string,
  owner: string,
  fenceToken: string,
  value: StoredOAuthTokens
): Promise<boolean> {

  const tokens = validateTokens(value);
  const sessionKey = getSessionKey(sessionId);

  const encrypted = encryptOAuthTokens(
    tokens,
    sessionKey
  );

  const result = await getOAuthDatabase().query(
    `SELECT public.management_complete_oauth_refresh(
      $1, $2, $3, $4, $5
    ) AS success`,
    [
      sessionKey,
      owner,
      fenceToken,
      encrypted,
      new Date(Date.now() + tokens.expires_in * 1000)
    ]
  );

  return result.rows[0]?.success === true;
}


// 7. Revoke session

export async function revokeStoredSession(
  sessionId: string
): Promise<boolean> {

  const sessionKey = getSessionKey(sessionId);

  const result = await getOAuthDatabase().query(
    `SELECT public.management_revoke_oauth_session(
      $1
    ) AS success`,
    [sessionKey]
  );

  return result.rows[0]?.success === true;
}

export async function revokeAllStoredSessions(
  sessionId: string
): Promise<number> {

  const result = await getOAuthDatabase().query(
    "SELECT public.management_revoke_all_oauth_sessions($1) AS revoked",
    [getSessionKey(sessionId)]
  );

  return Number(result.rows[0].revoked);
}

export async function createLogoutIntent(
  sessionId: string
): Promise<string> {

  const token = randomBytes(32).toString("hex");

  const tokenHash = createHash("sha256")
    .update(token)
    .digest("hex");

  const result = await getOAuthDatabase().query(
    `SELECT public.management_create_logout_intent(
      $1, $2
    ) AS created`,
    [getSessionKey(sessionId), tokenHash]
  );

  if (result.rows[0]?.created !== true) {
    throw new Error("Logout intent creation rejected");
  }

  return token;
}

export async function completeLogoutIntent(
  sessionId: string,
  token: string
): Promise<boolean> {

  if (!/^[0-9a-f]{64}$/.test(token)) {
    return false;
  }

  const tokenHash = createHash("sha256")
    .update(token)
    .digest("hex");

  const result = await getOAuthDatabase().query(
    `SELECT public.management_complete_logout_intent(
      $1, $2
    ) AS completed`,
    [getSessionKey(sessionId), tokenHash]
  );

  return result.rows[0]?.completed === true;
}

