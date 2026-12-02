"use client";

export default function RepoUrlInput({
  value,
  onChange,
}: {
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <input
      type="url"
      value={value}
      onChange={(event) => onChange(event.target.value)}
      placeholder="https://github.com/usuario/repositorio"
      className="w-full rounded-lg border border-zinc-700 bg-zinc-950 px-4 py-3 text-zinc-100 outline-none focus:border-emerald-500"
    />
  );
}
