import hashlib
import os
import re
from typing import Any

from shadowpot import safefetch

MAX_PAYLOAD_BYTES = 10 * 1024 * 1024
URL_REGEX = re.compile(r'https?://[^\s\'"|;<>()]+', re.IGNORECASE)
BASE64_EXEC_REGEX = re.compile(r'(?:base64\s+-d|openssl\s+enc\s+-d\s+-a)\s*\|\s*(?:ba|z)?sh', re.IGNORECASE)

class PayloadTrap:
    def __init__(self, quarantine_dir: str = "quarantine", enable_download: bool = True):
        self.quarantine_dir = quarantine_dir
        self.enable_download = enable_download
        os.makedirs(self.quarantine_dir, exist_ok=True)

    def analyze_command(self, cmd: str) -> dict[str, Any] | None:
        """
        Inspects command for payload downloads or suspicious execution.
        """
        urls = URL_REGEX.findall(cmd)
        if not urls and not BASE64_EXEC_REGEX.search(cmd):
            return None

        result = {
            "suspicious": True,
            "detected_urls": urls,
            "has_base64_eval": bool(BASE64_EXEC_REGEX.search(cmd)),
            "captured_files": []
        }

        if self.enable_download and urls:
            for url in urls:
                captured = self._quarantine_url(url)
                if captured:
                    result["captured_files"].append(captured)

        return result

    def _quarantine_url(self, url: str) -> dict[str, Any] | None:
        """
        Captures the payload with size and time limits. Destinations that are not
        public internet addresses are refused (see safefetch) and reported as blocked.
        """
        try:
            status, chunks, final_url = safefetch.fetch(url, max_bytes=MAX_PAYLOAD_BYTES)
            if status != 200:
                return {"url": url, "status": f"HTTP {status}", "downloaded": False}

            sha256 = hashlib.sha256()
            md5 = hashlib.md5(usedforsecurity=False)
            body = bytearray()
            for chunk in chunks:
                sha256.update(chunk)
                md5.update(chunk)
                body.extend(chunk)

            sha256_hex = sha256.hexdigest()
            dest_path = os.path.join(self.quarantine_dir, f"payload_{sha256_hex[:16]}.quarantine")
            # 0600 and never executable: the analysis pipeline reads it, nothing runs it here.
            fd = os.open(dest_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(body)

            return {
                "url": url,
                "final_url": final_url,
                "sha256": sha256_hex,
                "md5": md5.hexdigest(),
                "size_bytes": len(body),
                "truncated": len(body) >= MAX_PAYLOAD_BYTES,
                "quarantine_path": dest_path,
                "downloaded": True,
            }
        except safefetch.BlockedDestination as e:
            return {"url": url, "blocked": str(e), "downloaded": False}
        except Exception as e:  # noqa: BLE001 - hostile input must never crash the honeypot
            return {"url": url, "error": str(e), "downloaded": False}
