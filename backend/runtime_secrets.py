from threading import RLock


_lock = RLock()
_secrets: dict[str, bytearray] = {}


def set_secrets(values: dict[str, str]) -> None:
    with _lock:
        clear_secrets()
        for name, value in values.items():
            if value.strip():
                _secrets[name] = bytearray(value.strip().encode("utf-8"))


def get_secret(name: str) -> str:
    with _lock:
        value = _secrets.get(name)
        return value.decode("utf-8") if value else ""


def configured_status() -> dict[str, bool]:
    with _lock:
        return {name: bool(value) for name, value in _secrets.items()}


def clear_secrets() -> None:
    with _lock:
        for value in _secrets.values():
            value[:] = b"\x00" * len(value)
        _secrets.clear()
