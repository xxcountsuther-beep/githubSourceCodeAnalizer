from typing import Any

from models import Finding, PhaseError, Report, Severity


def normalize_finding(raw: dict[str, Any]) -> Finding:
    severity = str(raw.get("severidad") or raw.get("severity") or "info").lower()
    if severity not in {item.value for item in Severity}:
        severity = "info"
    return Finding(
        archivo=str(raw.get("archivo") or raw.get("file") or ""),
        linea=int(raw.get("linea") or raw.get("line") or 0),
        tipo=str(raw.get("tipo") or raw.get("type") or "other"),
        severidad=Severity(severity),
        descripcion=str(raw.get("descripcion") or raw.get("description") or raw.get("virus_name") or ""),
        api_windows=raw.get("api_windows") or raw.get("check_id"),
        cve_asociado=raw.get("cve_asociado") or raw.get("cve"),
        mitre_attack=raw.get("mitre_attack") or raw.get("mitre"),
        recomendacion=str(raw.get("recomendacion") or "Revisa este hallazgo y aplica una mitigación adecuada."),
    )


def build_report(
    job_id: str,
    clamav: list[dict[str, Any]],
    virustotal: list[dict[str, Any]],
    semgrep: list[dict[str, Any]],
    llm: dict[str, Any],
    sandbox: dict[str, Any],
    warnings: list[str],
    phase_errors: list[dict[str, str]],
) -> Report:
    findings: list[Finding] = []

    for result in clamav:
        if result.get("infected"):
            findings.append(normalize_finding({
                "archivo": result["file"],
                "tipo": "malware",
                "severidad": "critical",
                "descripcion": f"ClamAV detectó {result.get('virus_name')}",
                "recomendacion": "Elimina el archivo y valida su procedencia.",
            }))
    for result in virustotal:
        if result.get("severity") in {"critical", "warning"}:
            stats = result.get("stats", {})
            findings.append(normalize_finding({
                "archivo": result["file"],
                "tipo": "malware",
                "severidad": result["severity"],
                "descripcion": f"VirusTotal: resultados maliciosos/sospechosos {stats}",
                "recomendacion": "Aísla el archivo y solicita un análisis de malware manual.",
            }))
    findings.extend(normalize_finding(item) for item in semgrep)
    for raw in llm.get("hallazgos", []):
        findings.append(normalize_finding(raw))

    sandbox_verdicts = [
        str(verdict.get("category") or verdict.get("verdict") or "").lower()
        for report in sandbox.get("reports", [])
        for verdict in report.get("verdicts", {}).values()
        if isinstance(verdict, dict)
    ]
    if any(verdict in {"malicious", "suspicious"} for verdict in sandbox_verdicts):
        findings.append(normalize_finding({
            "tipo": "malware",
            "severidad": "critical",
            "descripcion": "VirusTotal reporta un veredicto de comportamiento malicioso o sospechoso.",
            "recomendacion": "No ejecutes ni distribuyas el archivo; valida los resultados de sandbox de VirusTotal.",
        }))

    highest = "LIMPIO"
    if any(f.severidad == Severity.CRITICAL for f in findings):
        highest = "CRITICAL"
    elif any(f.severidad == Severity.WARNING for f in findings) or llm.get("veredicto") == "WARNING":
        highest = "WARNING"
    elif llm.get("veredicto") == "CRITICAL":
        highest = "CRITICAL"

    mermaid = llm.get("flujo_mermaid") or llm.get("flow_mermaid") or "graph TD\n  A[Inicio]"
    if not mermaid.strip().startswith("graph"):
        mermaid = "graph TD\n  A[Inicio]"

    resumen = llm.get("resumen")
    if not resumen:
        resumen = "El análisis terminó sin un resumen generado por el modelo de IA. Revisa los hallazgos locales detallados."

    unique_errors = [PhaseError(**error) for error in phase_errors]
    return Report(
        job_id=job_id,
        veredicto=highest,
        resumen=resumen,
        flujo_ejecucion=llm.get("flujo_ejecucion", ""),
        flujo_mermaid=mermaid,
        hallazgos=findings,
        warnings=warnings,
        phase_errors=unique_errors,
        sandbox=sandbox,
    )
