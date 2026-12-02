export default function VerdictBadge({ verdict }: { verdict: string }) {
  const styles: Record<string, string> = {
    LIMPIO: "border-emerald-500 bg-emerald-500/10 text-emerald-400",
    WARNING: "border-amber-500 bg-amber-500/10 text-amber-400",
    CRITICAL: "border-red-500 bg-red-500/10 text-red-400",
  };
  return (
    <span className={`inline-flex rounded-full border px-4 py-2 text-sm font-bold ${styles[verdict] || styles.WARNING}`}>
      {verdict}
    </span>
  );
}
