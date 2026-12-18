import { readOAuthSession } from "../../lib/oauth-session";
import { createClient } from "../../lib/supabase-server";
import { redirect } from "next/navigation";
import { logout } from "../actions";

export const dynamic = "force-dynamic";

export default async function DashboardPage() {
  const oauthSession = await readOAuthSession();

  let user;
  let access;
  let error = null;

  if (oauthSession) {
    user = oauthSession.user;
    access = oauthSession.access;
  } else {
    const supabase = await createClient();

    const auth = await supabase.auth.getUser();

    if (auth.error || !auth.data.user) {
      redirect("/login");
    }

    user = auth.data.user;

    const result = await supabase.rpc(
      "get_my_system_access"
    );

    access = result.data;
    error = result.error;
  }

  if (
    error ||
    !access?.success ||
    access.user_id !== user.id ||
    access.general_manager !== true
  ) {
    return (
      <main dir="rtl" className="p-10 text-center">
        <h1 className="text-2xl font-bold text-red-600">
          غير مصرح لك بالدخول إلى الإدارة المركزية
        </h1>

        <form action={logout} className="mt-6">
          <button className="bg-red-700 text-white rounded-lg px-5 py-3">
            تسجيل الخروج
          </button>
        </form>
      </main>
    );
  }

  const systems = [
    {
      name: "نظام الجمعية العائلية",
      allowed: access.systems.association,
      url: "https://family-association-gamma.vercel.app/dashboard",
    },
    {
      name: "إدارة الأنشطة التجارية",
      allowed: access.systems.business,
      url: "https://business-management-livid.vercel.app/auth/start",
    },
    {
      name: "نظام إدارة المنزل",
      allowed: access.systems.household,
      url: "https://home-management-mu.vercel.app/auth/start",
    },
  ];

  return (
    <main
      dir="rtl"
      className="min-h-screen bg-slate-100 p-8 text-slate-900"
    >
      <header className="flex flex-wrap justify-between items-center gap-4 mb-8">
        <div>
          <h1 className="text-3xl font-bold mb-3">
            لوحة الإدارة المركزية
          </h1>

          <p className="text-green-700 font-bold">
            الصلاحية: المدير العام
          </p>
        </div>

        <form action={logout}>
          <button className="bg-red-700 hover:bg-red-800 text-white rounded-lg px-5 py-3">
            تسجيل الخروج
          </button>
        </form>
      </header>

      <div className="grid gap-6 md:grid-cols-3">
        {systems.map((system) => (
          <div
            key={system.name}
            className="bg-white rounded-xl shadow p-6"
          >
            <h2 className="text-xl font-bold mb-4">
              {system.name}
            </h2>

            <p className={
              system.allowed
                ? "text-green-700"
                : "text-red-600"
            }>
              {system.allowed
                ? "مصرح بالوصول"
                : "غير مصرح بالوصول"}
            </p>

            {system.allowed === true && system.url && (
              <a
                href={system.url}
                className="mt-5 block rounded-lg bg-blue-700 px-5 py-3 text-center font-bold text-white hover:bg-blue-800"
              >
                الدخول إلى النظام
              </a>
            )}

            {system.allowed === true && !system.url && (
              <div className="mt-5 rounded-lg bg-slate-100 px-5 py-3 text-center text-slate-600">
                قيد التطوير
              </div>
            )}
          </div>
        ))}
      </div>
    </main>
  );
}


