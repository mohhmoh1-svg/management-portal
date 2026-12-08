export default function SessionUnavailablePage() {
  return (
    <main dir="rtl" className="p-10 text-center">
      <h1 className="text-2xl font-bold">
        الجلسة غير متاحة مؤقتاً
      </h1>

      <p className="mt-4">
        يرجى إعادة المحاولة بعد قليل.
      </p>

      <a
        href="/dashboard"
        className="mt-6 inline-block rounded-lg bg-slate-800 px-5 py-3 text-white"
      >
        إعادة المحاولة
      </a>
    </main>
  );
}
