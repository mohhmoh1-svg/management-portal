import { revokeAllStoredSessions } from "./oauth-storage";
import "server-only";
import { NextResponse } from "next/server";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";

import {
  createStoredSession,
  readStoredSession,
  beginStoredRefresh,
  completeStoredRefresh,
  revokeStoredSession
} from "./oauth-storage";

const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax" as const,
  path: "/"
};

export const ACCESS_COOKIE =
  "management_oauth_access";

export const REFRESH_COOKIE =
  "management_oauth_refresh";

export type OAuthTokens = {
  access_token: string;
  refresh_token: string;
  expires_in: number;
};

export const SESSION_COOKIE =
  "management_oauth_session";

export async function saveOAuthSession(
  response: NextResponse,
  tokens: OAuthTokens,
  userId: string
) {
  if (process.env.OAUTH_SESSION_ENABLED?.trim() !== "true") {
    throw new Error("OAuth sessions disabled");
  }

  const cookieStore = await cookies();
  const previous = cookieStore.get(SESSION_COOKIE)?.value;

  if (previous && /^[0-9a-f]{64}$/.test(previous)) {
    await revokeStoredSession(previous);
  }

  const sessionId = await createStoredSession(
    userId,
    tokens
  );

  response.cookies.set(SESSION_COOKIE, sessionId, {
    ...COOKIE_OPTIONS,
    maxAge: 86400
  });

  for (const name of [ACCESS_COOKIE, REFRESH_COOKIE]) {
    response.cookies.set(name, "", {
      ...COOKIE_OPTIONS,
      maxAge: 0
    });
  }

  response.headers.set("Cache-Control", "no-store");

  return response;
}

export async function refreshOAuthSession(
  refreshToken: string
): Promise<OAuthTokens> {

  const url =
    process.env.NEXT_PUBLIC_SUPABASE_URL?.trim();

  const clientId =
    process.env.OAUTH_CLIENT_ID?.trim();

  const clientSecret =
    process.env.OAUTH_CLIENT_SECRET;

  if (
    !url ||
    !clientId ||
    !clientSecret ||
    !refreshToken
  ) {
    throw new Error("OAuth configuration missing");
  }

  const credentials = Buffer.from(
    `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`
  ).toString("base64");

  const response = await fetch(
    new URL("/auth/v1/oauth/token", url),
    {
      method: "POST",
      headers: {
        Authorization: `Basic ${credentials}`,
        "Content-Type":
          "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: refreshToken
      }),
      cache: "no-store",
      redirect: "error", signal: AbortSignal.timeout(10000)
    }
  );

  if (!response.ok) {
    throw new Error("OAuth refresh rejected");
  }

  const tokens = await response.json();

  if (
    typeof tokens.access_token !== "string" ||
    !tokens.access_token ||
    typeof tokens.refresh_token !== "string" ||
    !tokens.refresh_token ||
    !Number.isFinite(tokens.expires_in) ||
    tokens.expires_in <= 0
  ) {
    throw new Error("Invalid OAuth refresh response");
  }

  return tokens;
}

export async function verifyOAuthAccess(
  accessToken: string
) {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL?.trim();
  const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY?.trim();

  if (!url || !key || !accessToken) {
    return null;
  }

  try {
    const headers = {
      apikey: key,
      Authorization: `Bearer ${accessToken}`
    };

    const userResponse = await fetch(
      new URL("/auth/v1/user", url),
      {
        headers,
        cache: "no-store",
        redirect: "error", signal: AbortSignal.timeout(10000)
      }
    );

    if (!userResponse.ok) return null;

    const user = await userResponse.json();

    const accessResponse = await fetch(
      new URL(
        "/rest/v1/rpc/get_my_system_access",
        url
      ),
      {
        method: "POST",
        headers: {
          ...headers,
          "Content-Type": "application/json"
        },
        body: "{}",
        cache: "no-store",
        redirect: "error", signal: AbortSignal.timeout(10000)
      }
    );

    if (!accessResponse.ok) return null;

    const access = await accessResponse.json();

    if (
      !user?.id ||
      access?.success !== true ||
      access?.user_id !== user.id ||
      access?.general_manager !== true
    ) {
      return null;
    }

    return { user, access };

  } catch {
    return null;
  }
}

export async function readOAuthSession() {

  const cookieStore = await cookies();

  const sessionId =
    cookieStore.get(SESSION_COOKIE)?.value;

  const legacySession =
    cookieStore.has(ACCESS_COOKIE) ||
    cookieStore.has(REFRESH_COOKIE);

  if (!sessionId && !legacySession) {
    return null;
  }

  if (
    process.env.OAUTH_SESSION_ENABLED?.trim() !== "true" ||
    !sessionId ||
    !/^[0-9a-f]{64}$/.test(sessionId)
  ) {
    redirect("/auth/session-expired");
  }

  const id = sessionId;

  async function resolveSession() {

    const stored = await readStoredSession(id);

    if (!stored) {
      await revokeStoredSession(id);
      return null;
    }

    let tokens = stored.tokens;

    if (
      stored.accessExpiresAt.getTime() <=
      Date.now() + 60000
    ) {

      const refresh = await beginStoredRefresh(id);

      if (refresh.acquired) {

        try {

          tokens = await refreshOAuthSession(
            refresh.tokens.refresh_token
          );

          const verified = await verifyOAuthAccess(
            tokens.access_token
          );

          if (
            !verified ||
            verified.user.id !== stored.userId
          ) {
            throw new Error("Refreshed identity rejected");
          }

          const completed =
            await completeStoredRefresh(
              id,
              refresh.owner,
              refresh.fenceToken,
              tokens
            );

          if (!completed) {
            throw new Error("Refresh completion rejected");
          }

        } catch {

          await revokeStoredSession(id);
          return null;

        }

      } else if (
        refresh.reason === "REFRESH_IN_PROGRESS" ||
        refresh.reason === "TOKEN_STILL_VALID"
      ) {

        for (let attempt = 0; attempt < 20; attempt++) {

          const current = await readStoredSession(id);

          if (!current) return null;

          if (
            current.accessExpiresAt.getTime() >
            Date.now() + 60000
          ) {
            tokens = current.tokens;
            break;
          }

          if (attempt === 19) {
            return "busy" as const;
          }

          await new Promise(resolve =>
            setTimeout(resolve, 250)
          );
        }

      } else {

        await revokeStoredSession(id);
        return null;

      }
    }

    const verified = await verifyOAuthAccess(
      tokens.access_token
    );

    if (
      !verified ||
      verified.user.id !== stored.userId
    ) {
      await revokeStoredSession(id);
      return null;
    }

    const current = await readStoredSession(id);

    if (!current || current.userId !== stored.userId) {
      return null;
    }

    return verified;
  }

  let result;

  try {
    result = await resolveSession();
  } catch {
    redirect("/auth/session-unavailable");
  }

  if (result === "busy") {
    redirect("/auth/session-unavailable");
  }

  if (!result) {
    redirect("/auth/session-expired");
  }

  return result;
}


export async function deleteOAuthCookies() {

  const cookieStore = await cookies();
  const sessionId = cookieStore.get(SESSION_COOKIE)?.value;

  let globalLogoutCompleted = true;

  try {

    if (sessionId && /^[0-9a-f]{64}$/.test(sessionId)) {

      const stored = await readStoredSession(sessionId);

      globalLogoutCompleted = false;

      if (stored) {

        const url = process.env.NEXT_PUBLIC_SUPABASE_URL?.trim();
        const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY?.trim();

        if (!url || !key) {
          throw new Error("Logout configuration missing");
        }

        const response = await fetch(
          new URL("/auth/v1/logout?scope=global", url),
          {
            method: "POST",
            headers: {
              apikey: key,
              Authorization: `Bearer ${stored.tokens.access_token}`
            },
            cache: "no-store",
            redirect: "error",
            signal: AbortSignal.timeout(10000)
          }
        );

        globalLogoutCompleted = response.ok;

        if (!response.ok) {

          const body = await response.json().catch(() => null);

          console.error("OAuth global logout rejected", {
            status: response.status,
            code: body?.error_code || body?.code || "UNKNOWN"
          });

        }
      }
    }

  } catch {

    globalLogoutCompleted = false;

    console.error("OAuth global logout incomplete");

  } finally {

    try {

      if (sessionId && /^[0-9a-f]{64}$/.test(sessionId)) {
        try {
          await revokeAllStoredSessions(sessionId);
        } catch {
          globalLogoutCompleted = false;
          await revokeStoredSession(sessionId);
        }
      }

    } finally {

      for (const name of [
        SESSION_COOKIE,
        ACCESS_COOKIE,
        REFRESH_COOKIE
      ]) {
        cookieStore.set(name, "", {
          ...COOKIE_OPTIONS,
          maxAge: 0
        });
      }

    }
  }

  return globalLogoutCompleted;
}


export async function prepareGlobalLogout(): Promise<string | null> {

  const cookieStore = await cookies();

  const sessionId =
    cookieStore.get(SESSION_COOKIE)?.value;

  if (!sessionId || !/^[0-9a-f]{64}$/.test(sessionId)) {
    return null;
  }

  const token = await createLogoutIntent(sessionId);

  cookieStore.set("management_logout_session", sessionId, {
    ...COOKIE_OPTIONS,
    maxAge: 300
  });

  cookieStore.set("management_logout_intent", token, {
    ...COOKIE_OPTIONS,
    maxAge: 300
  });

  return token;
}

import { createLogoutIntent } from "./oauth-storage";
