"""Bounded stdin/stdout adapter for the fixed-endpoint Windows JEV transport."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace
from .jev import JevTransportError


class BridgeDiagnosticError(JevTransportError):
    def __init__(self, stage: str, category: str, status: int = 0):
        super().__init__("JEV bridge evaluation failed")
        self.stage = stage
        self.category = category
        self.status = status


def evaluate_bridge(path: str, *, state_json: str, model: str, timeout: float):
    # Imported lazily to avoid a cycle and preserve the existing SDK-only path.
    from .jev import JevConfigurationError, JevTransportError, parse_verdict

    executable = Path(path)
    if os.name != 'nt' or not executable.is_absolute() or not executable.is_file():
        raise JevConfigurationError('An existing absolute Windows JEV bridge path is required')
    request = json.dumps({'state': json.loads(state_json), 'model': model,
                          'timeout_seconds': min(timeout, 60)}, ensure_ascii=False, allow_nan=False)
    try:
        result = subprocess.run([str(executable), '--evaluate'], input=request.encode('utf8'),
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=min(timeout, 60) + 5, close_fds=True,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        if len(result.stdout) > 65536:
            raise BridgeDiagnosticError("bridge_output", "oversize")
        if result.returncode:
            stage = {2: "bridge_internal", 3: "bridge_transport"}.get(result.returncode, "bridge_exit")
            category, status = "unknown", 0
            try:
                detail = json.loads(result.stdout.decode("utf-8-sig"))
            except (ValueError, UnicodeError):
                detail = None
            if isinstance(detail, dict):
                allowed = ("ConnectFailure", "NameResolutionFailure", "Timeout", "ProtocolError",
                           "TrustFailure", "SecureChannelFailure", "UnauthorizedAccessException",
                           "CryptographicException", "FileNotFoundException", "InvalidDataException")
                if detail.get("category") in allowed:
                    category = detail["category"]
                http_status = detail.get("status")
                if type(http_status) is int and 100 <= http_status <= 599:
                    status = http_status
            raise BridgeDiagnosticError(stage, category, status)
        value = json.loads(result.stdout.decode('utf-8-sig'))
        response = SimpleNamespace(
            answers={'is_ransomware': SimpleNamespace(type='noul', noul=value['score'])},
            model=value['model'], request_id=value['request_id'])
    except JevTransportError:
        raise
    except subprocess.TimeoutExpired:
        raise BridgeDiagnosticError("bridge_process", "timeout") from None
    except OSError as exc:
        raise BridgeDiagnosticError("bridge_process", type(exc).__name__) from None
    except (ValueError, TypeError, KeyError) as exc:
        raise BridgeDiagnosticError("bridge_output", type(exc).__name__) from None
    except Exception:
        raise JevTransportError('JEV bridge request failed; no verdict is available') from None
    return parse_verdict(response)
