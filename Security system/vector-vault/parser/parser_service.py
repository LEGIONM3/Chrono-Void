# vector-vault/parser/parser_service.py
# ============================================================
# Chrono-Vault V3.0 — Isolated Document Parser
#
# Runs with NO network access (network_mode: none).
# Communicates with the vault ONLY via named volume at /app/exchange.
#
# IPC Protocol (filesystem-based):
#   INPUT:  /app/exchange/input/{job_id}.{pdf|txt|md}
#   OUTPUT: /app/exchange/output/{job_id}.txt
#   ERROR:  /app/exchange/output/{job_id}.error
#
# Polling interval: 0.5 seconds
# Supported formats: PDF, TXT, MD
# Max file size: 50 MB (enforced)
# ============================================================

import hashlib
import logging
import os
import sys
import time
from pathlib import Path

logger = logging.getLogger("chrono.parser")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [parser] %(message)s",
    stream=sys.stderr,  # stderr only — no network logging
)

# ── Paths ─────────────────────────────────────────────────────
EXCHANGE_DIR = Path(os.environ.get("EXCHANGE_DIR", "/app/exchange"))
INPUT_DIR = EXCHANGE_DIR / "input"
OUTPUT_DIR = EXCHANGE_DIR / "output"
POLL_INTERVAL = float(os.environ.get("POLL_INTERVAL_SECONDS", "0.5"))
MAX_FILE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB

SUPPORTED_SUFFIXES = {".pdf", ".txt", ".md", ".text"}


def parse_pdf(path: Path) -> str:
    """Extract text from a PDF file using pypdf."""
    from pypdf import PdfReader
    reader = PdfReader(str(path))
    pages = []
    for page in reader.pages:
        text = page.extract_text()
        if text:
            pages.append(text.strip())
    return "\n\n".join(pages)


def parse_text(path: Path) -> str:
    """Read a plain text or markdown file with charset detection."""
    import chardet
    raw = path.read_bytes()
    detected = chardet.detect(raw)
    encoding = detected.get("encoding") or "utf-8"
    return raw.decode(encoding, errors="replace")


def process_file(input_path: Path) -> None:
    """
    Parse a single input document and write output to the exchange volume.

    Validates file size, dispatches to format-specific parser,
    writes extracted text or error to the output directory.
    """
    job_id = input_path.stem  # Filename without extension
    output_path = OUTPUT_DIR / f"{job_id}.txt"
    error_path = OUTPUT_DIR / f"{job_id}.error"

    # ── File size check ───────────────────────────────────────
    file_size = input_path.stat().st_size
    if file_size > MAX_FILE_SIZE_BYTES:
        error_path.write_text(
            f"File too large: {file_size} bytes > {MAX_FILE_SIZE_BYTES} byte limit"
        )
        input_path.unlink(missing_ok=True)
        logger.warning(f"Rejected oversized file: job_id={job_id} size={file_size}")
        return

    # ── Parse ─────────────────────────────────────────────────
    try:
        suffix = input_path.suffix.lower()
        if suffix == ".pdf":
            extracted_text = parse_pdf(input_path)
        elif suffix in {".txt", ".md", ".text"}:
            extracted_text = parse_text(input_path)
        else:
            raise ValueError(f"Unsupported file format: {suffix}")

        # Compute SHA-256 of extracted text for integrity audit
        text_hash = hashlib.sha256(extracted_text.encode("utf-8")).hexdigest()

        # Write output
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            f"# CHRONO-VAULT PARSER OUTPUT\n"
            f"# job_id: {job_id}\n"
            f"# source: {input_path.name}\n"
            f"# chars: {len(extracted_text)}\n"
            f"# sha256: {text_hash}\n"
            f"---\n"
            f"{extracted_text}",
            encoding="utf-8",
        )

        # Remove processed input
        input_path.unlink(missing_ok=True)

        logger.info(
            f"Parsed: job_id={job_id} format={suffix} "
            f"chars={len(extracted_text)} sha256={text_hash[:16]}..."
        )

    except Exception as e:
        error_path.write_text(f"Parse error: {type(e).__name__}: {e}")
        input_path.unlink(missing_ok=True)
        logger.error(f"Parse failed: job_id={job_id} error={e}")


def main():
    """
    Main polling loop. Watches /app/exchange/input/ for new documents.
    Processes each file and writes results to /app/exchange/output/.
    """
    INPUT_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    logger.info(
        f"Parser service started. Watching: {INPUT_DIR} "
        f"(poll_interval={POLL_INTERVAL}s, max_size={MAX_FILE_SIZE_BYTES//1024//1024}MB)"
    )

    while True:
        try:
            for candidate in INPUT_DIR.iterdir():
                if candidate.is_file() and candidate.suffix.lower() in SUPPORTED_SUFFIXES:
                    logger.info(f"Processing: {candidate.name}")
                    process_file(candidate)
        except Exception as e:
            logger.error(f"Polling error: {e}")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
