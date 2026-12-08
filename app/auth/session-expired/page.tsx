import { logout } from "../../actions";

export const dynamic = "force-dynamic";

export default function SessionExpiredPage() {
  return (
    <main dir="rtl" className="p-10 text-center">
      <h1 className="text-2xl font-bold text-red-700">
        انتهت صلاحية الجلسة أو لم يعد الدخول مصرحاً
      </h1>

      <form action={logout} className="mt-6">
        <button className="rounded-lg bg-slate-800 px-5 py-3 text-white">
          العودة إلى تسجيل الدخول
        </button>
      </form>
    </main>
  );
}
