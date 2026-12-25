#!/usr/bin/env python3
"""Minimal 100% offline web server for the Healthcare Privacy Firewall."""

from __future__ import annotations

import base64
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "static"
SAMPLES_DIR = ROOT / "samples"
FIREWALL_PY = ROOT / "firewall.py"
MAX_REQUEST_BYTES = 20 * 1024 * 1024


def _extract_pdf_text(raw_bytes: bytes) -> str | None:
    try:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(raw_bytes))
        pages = [page.extract_text() or "" for page in reader.pages]
        text = "\n".join(pages).strip()
        return text if text else None
    except Exception:
        return None


def run_firewall(filename: str, content: str, secret: str) -> dict:
    """Run firewall.py in a temporary directory and return the sanitized result."""
    safe_name = Path((filename or "record.txt").replace("\\", "/")).name or "record.txt"
    t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="fw-web-") as tmp:
        tmp_path = Path(tmp)
        inp_dir = tmp_path / "input"
        out_dir = tmp_path / "output"
        inp_dir.mkdir()
        (inp_dir / safe_name).write_text(content, encoding="utf-8")

        env = dict(os.environ, RAKSHA_SECRET=secret or "demo-secret-2026")
        proc = subprocess.run(
            [sys.executable, str(FIREWALL_PY), "--input", str(inp_dir), "--output", str(out_dir)],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)
        if proc.returncode != 0:
            return {
                "status": "error",
                "error": (proc.stderr or proc.stdout or "Firewall execution failed").strip(),
                "elapsed_ms": elapsed_ms,
            }

        report_path = out_dir / "report.json"
        report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else {}
        file_entry = (report.get("files") or [{}])[0]
        status = file_entry.get("status", "quarantined")
        out_rel = file_entry.get("output")

        sanitized_content = ""
        if status == "sanitized" and out_rel:
            out_file = out_dir / out_rel
            if out_file.is_file():
                sanitized_content = out_file.read_text(encoding="utf-8", errors="replace")

        records_path = out_dir / "records.jsonl"
        records = []
        if records_path.is_file():
            for line in records_path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    records.append(json.loads(line))

        return {
            "status": status,
            "reason": file_entry.get("reason"),
            "input_filename": safe_name,
            "output_path": out_rel,
            "sanitized_content": sanitized_content,
            "records": records,
            "counts": report.get("counts", {}),
            "entities": report.get("entities", {}),
            "privacy_metrics": report.get("privacy_metrics", {}),
            "peak_rss_mb": (report.get("resources") or {}).get("peak_rss_mb", 0.0),
            "elapsed_ms": elapsed_ms,
        }


def load_samples() -> list[dict]:
    """Load sample inputs and their live sanitized outputs."""
    sample_defs = [
        ("discharge_summary.txt", "Discharge Summary (.txt)"),
        ("hinglish_note.txt", "Hinglish Nursing Note (.txt)"),
        ("7148988804_report_0047.json", "Lab Report with Phone in Filename (.json)"),
    ]
    results = []
    for fname, label in sample_defs:
        p = SAMPLES_DIR / fname
        if not p.is_file():
            continue
        raw = p.read_text(encoding="utf-8", errors="replace")
        res = run_firewall(fname, raw, "demo-secret-2026")
        results.append(
            {
                "id": fname,
                "label": label,
                "filename": fname,
                "input_content": raw,
                "result": res,
            }
        )
    return results


def _build_pdf_bytes(title: str, content: str) -> bytes:
    """Render sanitized text into a clean A4 PDF using reportlab."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    width, height = A4
    margin_x = 18 * mm
    y = height - 20 * mm

    c.setFont("Helvetica-Bold", 12)
    c.drawString(margin_x, y, f"ArogyaKavach Sanitized Output - {title}")
    y -= 5 * mm
    c.setFont("Helvetica", 8)
    c.drawString(margin_x, y, "Generated offline by ArogyaKavach Privacy Firewall")
    y -= 8 * mm

    c.setFont("Courier", 9)
    max_chars = 92
    for raw_line in content.splitlines() or [""]:
        wrapped = [raw_line[i : i + max_chars] for i in range(0, len(raw_line), max_chars)] or [""]
        for line in wrapped:
            if y < 18 * mm:
                c.showPage()
                c.setFont("Courier", 9)
                y = height - 20 * mm
            c.drawString(margin_x, y, line)
            y -= 4.8 * mm

    c.save()
    return buf.getvalue()


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict | list) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        route = urlsplit(self.path).path
        if route == "/" or route == "/index.html":
            html_path = STATIC_DIR / "index.html"
            data = html_path.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if route == "/api/samples":
            self._send_json(HTTPStatus.OK, {"samples": load_samples()})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def _read_body_bytes(self) -> bytes | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
            return None
        if length < 0 or length > MAX_REQUEST_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "Request body too large"})
            return None
        return self.rfile.read(length)

    def do_POST(self) -> None:
        route = urlsplit(self.path).path
        if route == "/api/export-pdf":
            raw_body = self._read_body_bytes()
            if raw_body is None:
                return
            try:
                payload = json.loads(raw_body.decode("utf-8"))
                title = str(payload.get("filename") or "sanitized.txt")
                content = str(payload.get("content") or "")
                pdf_bytes = _build_pdf_bytes(title, content)
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"PDF export failed: {exc}"})
                return

            safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(title.replace("\\", "/")).stem).strip("_") or "sanitized"
            out_name = f"{safe_stem}_sanitized.pdf"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Disposition", f'attachment; filename="{out_name}"')
            self.send_header("Content-Length", str(len(pdf_bytes)))
            self.end_headers()
            self.wfile.write(pdf_bytes)
            return

        if route != "/api/sanitize":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        raw_body = self._read_body_bytes()
        if raw_body is None:
            return
        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON request"})
            return

        filename = str(payload.get("filename") or "record.txt")
        secret = str(payload.get("secret") or "demo-secret-2026")
        content = payload.get("content")
        file_b64 = payload.get("file_base64")

        if file_b64:
            try:
                raw_bytes = base64.b64decode(file_b64)
            except Exception:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid base64 file"})
                return

            if filename.lower().endswith(".pdf"):
                extracted = _extract_pdf_text(raw_bytes)
                if extracted is None:
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "status": "quarantined",
                            "reason": "unreadable_or_scanned_pdf",
                            "input_filename": filename,
                            "output_path": None,
                            "sanitized_content": "",
                            "records": [],
                            "elapsed_ms": 0.0,
                        },
                    )
                    return
                filename = Path(filename).stem + ".txt"
                content = extracted
            else:
                try:
                    content = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    content = raw_bytes.decode("cp1252", errors="replace")

        if not isinstance(content, str) or not content.strip():
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Input content is empty"})
            return

        result = run_firewall(filename, content, secret)
        self._send_json(HTTPStatus.OK, result)

    def log_message(self, format: str, *args) -> None:
        pass


def main() -> None:
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "0.0.0.0" if os.environ.get("RENDER") else "127.0.0.1")
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"Privacy Firewall UI running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")


if __name__ == "__main__":
    main()
