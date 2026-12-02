type Finding = {
  archivo?: string;
  linea?: number;
  tipo?: string;
  severidad?: string;
  descripcion?: string;
  api_windows?: string;
  cve_asociado?: string;
  mitre_attack?: string;
  recomendacion?: string;
};

export default function ReportTable({ findings }: { findings: Finding[] }) {
  if (!findings.length) {
    return <p className="rounded-lg border border-zinc-800 p-4 text-zinc-400">No se encontraron hallazgos.</p>;
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[1100px] border-collapse text-left text-sm">
        <thead className="bg-zinc-900 text-zinc-300">
          <tr>
            {["Archivo", "Línea", "Tipo", "Severidad", "Descripción", "API Windows", "CVE", "MITRE", "Recomendación"].map((title) => (
              <th key={title} className="border-b border-zinc-800 px-3 py-3">{title}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {findings.map((finding, index) => (
            <tr key={`${finding.archivo}-${index}`} className="border-b border-zinc-800/70 align-top">
              <td className="px-3 py-3">{finding.archivo || "-"}</td>
              <td className="px-3 py-3">{finding.linea || "-"}</td>
              <td className="px-3 py-3">{finding.tipo || "-"}</td>
              <td className="px-3 py-3">{finding.severidad || "-"}</td>
              <td className="px-3 py-3">{finding.descripcion || "-"}</td>
              <td className="px-3 py-3">{finding.api_windows || "-"}</td>
              <td className="px-3 py-3">{finding.cve_asociado || "-"}</td>
              <td className="px-3 py-3">{finding.mitre_attack || "-"}</td>
              <td className="px-3 py-3">{finding.recomendacion || "-"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
