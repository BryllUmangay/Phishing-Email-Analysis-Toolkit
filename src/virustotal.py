
import base64
import json
import re
import time

from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class VirusTotalClient:
    """
    VirusTotal API v3 client.

    Supports:
    - Existing URL reputation reports
    - Existing file SHA-256 reputation reports

    Does not upload files or submit URLs for scanning.
    """

    BASE_URL = "https://www.virustotal.com/api/v3"
    MIN_REQUEST_INTERVAL = 16.0

    def __init__(self, api_key):
        if not api_key:
            raise ValueError("VirusTotal API key is required.")

        self.api_key = api_key
        self.last_request = 0.0
        self.cache = {}

    def _get(self, endpoint):

        if endpoint in self.cache:
            return self.cache[endpoint]

        elapsed = time.monotonic() - self.last_request
        wait_time = self.MIN_REQUEST_INTERVAL - elapsed

        if wait_time > 0:
            print(
                f"VirusTotal rate-limit protection: "
                f"waiting {wait_time:.1f} seconds..."
            )
            time.sleep(wait_time)

        request = Request(
            f"{self.BASE_URL}/{endpoint}",
            headers={
                "x-apikey": self.api_key,
                "Accept": "application/json"
            },
            method="GET"
        )

        self.last_request = time.monotonic()

        try:
            with urlopen(request, timeout=25) as response:
                payload = json.loads(
                    response.read().decode("utf-8")
                )

            attributes = payload.get(
                "data", {}
            ).get("attributes", {})

            result = {
                "status": "found",
                "last_analysis_stats": attributes.get(
                    "last_analysis_stats", {}
                ),
                "last_analysis_date": attributes.get(
                    "last_analysis_date"
                ),
                "reputation": attributes.get("reputation"),
                "permalink": None
            }

            self.cache[endpoint] = result
            return result

        except HTTPError as error:

            if error.code == 404:
                result = {"status": "not_found"}

            elif error.code == 429:
                result = {"status": "rate_limited"}

            elif error.code in (401, 403):
                result = {
                    "status": "authentication_or_permission_error",
                    "http_status": error.code
                }

            else:
                result = {
                    "status": "http_error",
                    "http_status": error.code
                }

            return result

        except (URLError, TimeoutError):
            return {"status": "connection_error"}

        except (json.JSONDecodeError, UnicodeDecodeError):
            return {"status": "invalid_response"}

    @staticmethod
    def encode_url(url):
        """
        Generate an unpadded URL-safe Base64 URL identifier.
        """
        return (
            base64.urlsafe_b64encode(
                url.encode("utf-8")
            )
            .decode("ascii")
            .rstrip("=")
        )

    def lookup_url(self, url):

        if not url.startswith(("http://", "https://")):
            return {"status": "invalid_url"}

        url_id = self.encode_url(url)

        result = self._get(f"urls/{url_id}")

        if result["status"] == "found":
            result["permalink"] = (
                f"https://www.virustotal.com/gui/url/{url_id}"
            )

        return result

    def lookup_file(self, sha256):

        if not re.fullmatch(r"[a-fA-F0-9]{64}", sha256):
            return {"status": "invalid_hash"}

        sha256 = sha256.lower()

        result = self._get(f"files/{sha256}")

        if result["status"] == "found":
            result["permalink"] = (
                f"https://www.virustotal.com/gui/file/{sha256}"
            )

        return result
