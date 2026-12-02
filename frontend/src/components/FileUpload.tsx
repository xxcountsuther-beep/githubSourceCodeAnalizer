"use client";

import { ChangeEvent, DragEvent, useState } from "react";

export default function FileUpload({
  onFile,
}: {
  onFile: (file: File) => void;
}) {
  const [name, setName] = useState("");

  function select(file?: File) {
    if (!file) return;
    setName(file.name);
    onFile(file);
  }

  return (
    <label
      onDragOver={(event: DragEvent<HTMLLabelElement>) => event.preventDefault()}
      onDrop={(event: DragEvent<HTMLLabelElement>) => {
        event.preventDefault();
        select(event.dataTransfer.files[0]);
      }}
      className="flex cursor-pointer flex-col items-center rounded-lg border border-dashed border-zinc-700 bg-zinc-950 px-6 py-8 text-center hover:border-emerald-500"
    >
      <span className="text-sm text-zinc-300">{name || "Arrastra un ZIP o haz clic para seleccionarlo"}</span>
      <input
        className="hidden"
        type="file"
        accept=".zip"
        onChange={(event: ChangeEvent<HTMLInputElement>) => select(event.target.files?.[0])}
      />
    </label>
  );
}
