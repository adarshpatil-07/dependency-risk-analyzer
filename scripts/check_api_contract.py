from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from export_openapi import export_openapi  # noqa: E402

COMMITTED_TYPES_PATH = (
    REPO_ROOT / "frontend" / "src" / "api" / "generated" / "schema.ts"
)


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n")


def main() -> int:
    if not COMMITTED_TYPES_PATH.exists():
        print(
            f"ERROR: Generated TypeScript types not found at {COMMITTED_TYPES_PATH}. "
            "Run type generation first.",
            file=sys.stderr,
        )
        return 1

    npx_executable = shutil.which("npx")
    if npx_executable is None:
        print(
            "ERROR: 'npx' was not found on PATH. Ensure Node.js is installed.",
            file=sys.stderr,
        )
        return 1

    with tempfile.TemporaryDirectory() as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        openapi_path = tmp_dir / "openapi.json"
        generated_ts_path = tmp_dir / "schema.ts"

        export_openapi(openapi_path)

        result = subprocess.run(  # noqa: S603
            [
                npx_executable,
                "--no-install",
                "openapi-typescript",
                str(openapi_path),
                "-o",
                str(generated_ts_path),
            ],
            cwd=REPO_ROOT / "frontend",
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            print("ERROR: Failed to generate TypeScript types from OpenAPI schema.")
            if result.stdout:
                print(result.stdout)
            if result.stderr:
                print(result.stderr, file=sys.stderr)
            return result.returncode

        expected = _normalize_newlines(generated_ts_path.read_text(encoding="utf-8"))
        actual = _normalize_newlines(COMMITTED_TYPES_PATH.read_text(encoding="utf-8"))

        if actual != expected:
            print(
                "ERROR: Frontend generated TypeScript types are out of date with the "
                "backend OpenAPI schema.\n"
                "Regenerate them with:\n"
                "  backend\\.venv\\Scripts\\python.exe scripts\\export_openapi.py\n"
                "  cd frontend && npm run gen:types",
                file=sys.stderr,
            )
            return 1

    print("OK: Generated TypeScript types match the backend OpenAPI schema.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
