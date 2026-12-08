"use server";

import { createClient } from "../lib/supabase-server";
import { redirect } from "next/navigation";
import { cookies } from "next/headers";

import {
  SESSION_COOKIE,
  prepareGlobalLogout,
  deleteOAuthCookies
} from "../lib/oauth-session";

export async function logout() {

  const cookieStore = await cookies();

  const hasOAuthSession =
    cookieStore.has(SESSION_COOKIE);

  let destination = "/login";

  if (hasOAuthSession) {

    let token: string | null = null;

    try {
      token = await prepareGlobalLogout();
    } catch {
      token = null;
    }

    let completed = false;

    try {
      completed = await deleteOAuthCookies();
    } catch {
      completed = false;
    }

    if (token) {

      const origin =
        process.env.NODE_ENV === "production"
          ? "https://family-association-gamma.vercel.app"
          : "http://localhost:3000";

      destination =
        origin + "/oauth/logout#intent=" + token;

    } else {

      destination = completed
        ? "/login"
        : "/login?logout=global-incomplete";

    }

  } else {

    try {

      const supabase = await createClient();

      const { error } = await supabase.auth.signOut({
        scope: "global"
      });

      if (error && error.name !== "AuthSessionMissingError") {
        destination = "/login?logout=global-incomplete";
      }

    } catch {

      destination = "/login?logout=global-incomplete";

    }
  }

  redirect(destination);
}