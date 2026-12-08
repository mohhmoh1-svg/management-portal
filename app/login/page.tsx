"use client";

import { useState, useEffect } from "react";
import { supabase } from "../../lib/supabase";

export default function LoginPage() {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [message, setMessage] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {

    const url = new URL(window.location.href);
    const status = url.searchParams.get("logout");

    if (status === "global-completed") {
      setMessage("تم التحقق من تسجيل الخروج العام.");
    }

    if (status === "global-incomplete") {
      setMessage(
        "تعذر تأكيد تسجيل الخروج العام. قد تبقى جلسات أخرى نشطة."
      );
    }

    if (status) {
      url.searchParams.delete("logout");

      window.history.replaceState(
        window.history.state,
        "",
        url.pathname + url.search + url.hash
      );
    }

  }, []);

  async function login(e: React.FormEvent) {
    e.preventDefault();

    setLoading(true);
    setMessage("");

    try {
      const { error } = await supabase.auth.signInWithPassword({
        email: email.trim(),
        password,
      });

      if (error) {
        setMessage("تعذر تسجيل الدخول. تحقق من بياناتك.");
        return;
      }

      window.location.replace("/dashboard");

    } catch {
      setMessage("تعذر الاتصال بخادم المصادقة.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main
      dir="rtl"
      className="min-h-screen flex items-center justify-center bg-slate-100 p-4"
    >
      <form
        onSubmit={login}
        className="w-full max-w-md rounded-2xl bg-white p-8 shadow-lg text-slate-900"
      >
        <h1 className="text-2xl font-bold text-center mb-2">
          الإدارة المركزية
        </h1>

        <p className="text-center text-slate-500 mb-8">
          تسجيل الدخول الموحد
        </p>

        <label className="block mb-2">
          البريد الإلكتروني
        </label>

        <input
          type="email"
          dir="ltr"
          autoComplete="username"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          className="w-full border rounded-lg p-3 mb-4"
        />

        <label className="block mb-2">
          كلمة المرور
        </label>

        <input
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="w-full border rounded-lg p-3 mb-6"
        />

        <button
          type="submit"
          disabled={loading}
          className="w-full bg-blue-700 text-white rounded-lg p-3 font-bold disabled:opacity-50"
        >
          {loading ? "جارٍ تسجيل الدخول..." : "تسجيل الدخول"}
        </button>

        {message && (
          <p role="status" className="mt-4 text-center">
            {message}
          </p>
        )}
      </form>
    </main>
  );
}
