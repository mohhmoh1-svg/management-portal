import { randomBytes, createHash } from "node:crypto";
import { NextResponse } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {

  if (process.env.OAUTH_SESSION_ENABLED !== "true" && !(process.env.NODE_ENV === "development" && process.env.OAUTH_LOCAL_TEST === "true")) {
    return NextResponse.json(
      {
        error: "OAuth sessions disabled",
        diagnostics: {
          version: "319.34.602",
          flag_present:
            process.env.OAUTH_SESSION_ENABLED !== undefined,
          flag_exact_match:
            process.env.OAUTH_SESSION_ENABLED === "true",
          flag_trimmed_match:
            process.env.OAUTH_SESSION_ENABLED?.trim() === "true",
          flag_is_false:
            process.env.OAUTH_SESSION_ENABLED === "false",
          production:
            process.env.NODE_ENV === "production"
        }
      },
      {
        status: 503,
        headers: { "Cache-Control": "no-store" }
      }
    );
  }

  const supabaseUrl =
    process.env.NEXT_PUBLIC_SUPABASE_URL;

  const clientId =
    process.env.OAUTH_CLIENT_ID;

  if (!supabaseUrl || !clientId) {
    return NextResponse.json(
      { error: "OAuth configuration missing" },
      { status: 500 }
    );
  }

  const redirectUri =
    (process.env.NODE_ENV === "production"
      ? "https://management-portal-zeta.vercel.app/auth/callback"
      : "http://localhost:3001/auth/callback");

  const state =
    randomBytes(32).toString("base64url");

  const verifier =
    randomBytes(64).toString("base64url");

  const challenge = createHash("sha256")
    .update(verifier)
    .digest("base64url");

  const url = new URL(
    "/auth/v1/oauth/authorize",
    supabaseUrl
  );

  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("scope", "openid");
  url.searchParams.set("state", state);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");

  const response = NextResponse.redirect(url);

  const cookieOptions = {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax" as const,
    path: "/auth/callback",
    maxAge: 600,
  };

  response.cookies.set(
    "management_oauth_state",
    state,
    cookieOptions
  );

  response.cookies.set(
    "management_oauth_verifier",
    verifier,
    cookieOptions
  );

  response.headers.set(
    "Cache-Control",
    "no-store"
  );

  return response;

}


