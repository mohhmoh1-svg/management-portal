"use server";

import { createClient } from "../lib/supabase-server";
import { redirect } from "next/navigation";
import { deleteOAuthCookies } from "../lib/oauth-session";

export async function logout() {

  let globalCompleted = await deleteOAuthCookies();

  try {

    const supabase = await createClient();

    const { error } = await supabase.auth.signOut({
      scope: "global",
    });

    if (
      error &&
      error.name !== "AuthSessionMissingError"
    ) {
      globalCompleted = false;
    }

  } catch {

    globalCompleted = false;

  }

  redirect(
    globalCompleted
      ? "/login"
      : "http://localhost:3000/oauth/logout"
  );
}

