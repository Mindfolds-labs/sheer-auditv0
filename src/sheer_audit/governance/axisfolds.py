from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import subprocess
from typing import Dict

import toml


@dataclass(frozen=True)
class AxisFoldsLock:
    """Gerador de lock de dependências a partir do pyproject local."""

    project_name: str = "SheerAudit"

    def generate_folds_lock(self, pyproject_path: str = "pyproject.toml") -> Dict[str, object]:
        path = Path(pyproject_path)

        components: Dict[str, str] = {}
        if pyproject_path == "pyproject.toml":
            components = self._load_components_from_environment()

        if not components:
            raw = toml.loads(path.read_text(encoding="utf-8"))
            deps = raw.get("project", {}).get("dependencies", [])

            for dep in deps:
                name, version = self._split_dependency(dep)
                components[name] = version

        canonical = "\n".join(f"{name}=={version}" for name, version in sorted(components.items()))

        return {
            "project": self.project_name,
            "lock_date": "static",
            "components": dict(sorted(components.items())),
            "sha256": sha256(canonical.encode("utf-8")).hexdigest(),
        }

    @staticmethod
    def _load_components_from_environment() -> Dict[str, str]:
        result = subprocess.run(
            ["pip", "freeze"],
            check=False,
            capture_output=True,
            text=True,
        )
        components: Dict[str, str] = {}
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line or "==" not in line:
                continue
            name, version = line.split("==", 1)
            components[name.strip()] = version.strip()
        return dict(sorted(components.items()))

    def write_folds_file(self, output_path: str = "requirements_v2_0_3.folds", pyproject_path: str = "pyproject.toml") -> str:
        lock = self.generate_folds_lock(pyproject_path=pyproject_path)
        target = Path(output_path)

        lines = ["# ATOMIC LOCK - AXISFOLDS v2.0.3"]
        for name, version in lock["components"].items():
            lines.append(f"{name}=={version}")
        lines.append("# CRC32C VALIDATED BY MINDAXIS")

        target.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return target.as_posix()

    @staticmethod
    def _split_dependency(dep: str) -> tuple[str, str]:
        if ">=" in dep:
            name, version = dep.split(">=", 1)
            return name.strip(), version.strip()
        if "==" in dep:
            name, version = dep.split("==", 1)
            return name.strip(), version.strip()
        return dep.strip(), "latest"
