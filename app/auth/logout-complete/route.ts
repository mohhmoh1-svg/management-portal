import { NextRequest, NextResponse } from "next/server";
import { completeLogoutIntent } from "../../../lib/oauth-storage";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {

  const sessionId =
    request.cookies.get("management_logout_session")?.value;

  const token =
    request.cookies.get("management_logout_intent")?.value;

  let completed = false;

  try {

    if (
      sessionId &&
      token &&
      /^[0-9a-f]{64}$/.test(sessionId) &&
      /^[0-9a-f]{64}$/.test(token)
    ) {
      completed = await completeLogoutIntent(
        sessionId,
        token
      );
    }

  } catch {
    completed = false;
  }

  const origin =
    process.env.NODE_ENV === "production"
      ? "https://management-portal-zeta.vercel.app"
      : "http://localhost:3001";

  const destination = completed
    ? "/login?logout=global-completed"
    : "/login?logout=global-incomplete";

  const response = NextResponse.redirect(
    new URL(destination, origin)
  );

  for (const name of [
    "management_logout_session",
    "management_logout_intent"
  ]) {
    response.cookies.set(name, "", {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/",
      maxAge: 0
    });
  }

  response.headers.set("Cache-Control", "no-store");
  response.headers.set("Referrer-Policy", "no-referrer");

  return response;
}