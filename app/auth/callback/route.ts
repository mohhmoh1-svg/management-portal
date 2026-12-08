import { verifyOAuthAccess, saveOAuthSession } from "../../../lib/oauth-session";
import { timingSafeEqual } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const CALLBACK =
  (process.env.NODE_ENV === "production"
      ? "https://management-portal-zeta.vercel.app/auth/callback"
      : "http://localhost:3001/auth/callback");

function finish(
  result: string,
  status: number,
  passed = false
) {

  const response = NextResponse.json(
    {
      result,
      passed,
      session_activated: false
    },
    { status }
  );

  for (const name of [
    "management_oauth_state",
    "management_oauth_verifier"
  ]) {

    response.cookies.set(name, "", {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/auth/callback",
      maxAge: 0
    });

  }

  response.headers.set(
    "Cache-Control",
    "no-store"
  );

  response.headers.set(
    "Referrer-Policy",
    "no-referrer"
  );

  return response;

}

function equalState(
  received: string,
  expected: string
) {

  const a = Buffer.from(received);
  const b = Buffer.from(expected);

  return (
    a.length === b.length &&
    timingSafeEqual(a, b)
  );

}

export async function GET(request: NextRequest) {

  if (
    process.env.OAUTH_SESSION_ENABLED?.trim() !== "true" &&
    !(
      process.env.NODE_ENV === "development" &&
      process.env.OAUTH_LOCAL_TEST?.trim() === "true"
    )
  ) {
    return finish("OAuth sessions disabled", 503);
  }

  try {

    const code =
      request.nextUrl.searchParams.get("code");

    const state =
      request.nextUrl.searchParams.get("state");

    const expectedState =
      request.cookies.get(
        "management_oauth_state"
      )?.value;

    const verifier =
      request.cookies.get(
        "management_oauth_verifier"
      )?.value;

    if (
      !state ||
      !expectedState ||
      !verifier ||
      !equalState(state, expectedState)
    ) {

      return finish(
        "FAIL: Invalid OAuth state",
        400
      );

    }

    if (
      request.nextUrl.searchParams.has("error") ||
      !code
    ) {

      return finish(
        "FAIL: Authorization denied or missing code",
        400
      );

    }

    const supabaseUrl =
      process.env.NEXT_PUBLIC_SUPABASE_URL?.trim();

    const anonKey =
      process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY?.trim();

    const clientId =
      process.env.OAUTH_CLIENT_ID?.trim();

    const clientSecret =
      process.env.OAUTH_CLIENT_SECRET;

    if (
      !supabaseUrl ||
      !anonKey ||
      !clientId ||
      !clientSecret
    ) {

      return finish(
        "FAIL: OAuth configuration missing",
        500
      );

    }

    const credentials = Buffer.from(
      `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`
    ).toString("base64");

    const tokenResponse = await fetch(
      new URL(
        "/auth/v1/oauth/token",
        supabaseUrl
      ),
      {
        method: "POST",
        headers: {
          "Authorization": `Basic ${credentials}`,
          "Content-Type":
            "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: CALLBACK,
          code_verifier: verifier
        }),
        cache: "no-store",
        redirect: "error", signal: AbortSignal.timeout(10000)
      }
    );

    if (!tokenResponse.ok) {

      return finish(
        "FAIL: OAuth token exchange rejected",
        401
      );

    }

    const tokens = await tokenResponse.json();

    if (
      typeof tokens.access_token !== "string" ||
      !tokens.access_token
    ) {

      return finish(
        "FAIL: Invalid token response",
        401
      );

    }

    const verified = await verifyOAuthAccess(
      tokens.access_token
    );

    if (!verified) {
      return finish(
        "FAIL: Central access denied",
        403
      );
    }

    if (process.env.OAUTH_SESSION_ENABLED?.trim() !== "true") {
      return finish(
        "PASS: OAuth verified; session disabled",
        200,
        true
      );
    }

    const response = NextResponse.redirect(
      new URL("/dashboard", CALLBACK)
    );

    await saveOAuthSession(response, tokens, verified.user.id);

    for (const name of [
      "management_oauth_state",
      "management_oauth_verifier"
    ]) {
      response.cookies.set(name, "", {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        path: "/auth/callback",
        maxAge: 0
      });
    }

    return response;

  } catch {

    return finish(
      "FAIL: OAuth callback processing failed",
      500
    );

  }

}





