from datetime import datetime
from enum import Enum
from typing import Any, List, Optional

from pydantic import BaseModel, Field, SecretStr


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class Finding(BaseModel):
    archivo: str = ""
    linea: int = 0
    tipo: str = "other"
    severidad: Severity = Severity.INFO
    descripcion: str = ""
    api_windows: Optional[str] = None
    cve_asociado: Optional[str] = None
    mitre_attack: Optional[str] = None
    recomendacion: str = ""


class PhaseError(BaseModel):
    phase: str
    message: str


class Report(BaseModel):
    job_id: str
    veredicto: str = "LIMPIO"
    resumen: str = ""
    flujo_ejecucion: str = ""
    flujo_mermaid: str = "graph TD\n  A[Inicio]"
    hallazgos: List[Finding] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    phase_errors: List[PhaseError] = Field(default_factory=list)
    sandbox: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=datetime.utcnow)


class ScanRequest(BaseModel):
    repo_url: Optional[str] = None


class RuntimeApiKeys(BaseModel):
    openai_api_key: SecretStr
    vt_api_key: SecretStr
    hybrid_api_key: SecretStr = SecretStr("")
    nvd_api_key: SecretStr = SecretStr("")


class ScanStatus(BaseModel):
    job_id: str
    phase: str
    progress: int
    done: bool
    error: Optional[str] = None
