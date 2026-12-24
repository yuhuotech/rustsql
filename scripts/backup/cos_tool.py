#!/usr/bin/env python3
"""
Zero-dependency Tencent Cloud COS XML API V5 client for RustSQL backup & restore.
Reads COS_HOST, COS_SECRET_ID, COS_SECRET_KEY from environment variables.
Never prints credentials, bucket names, or endpoint hosts to stdout/stderr.
"""

import argparse
import base64
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import os
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET


def _sanitize(msg: str, secrets: list[str]) -> str:
    out = str(msg)
    for s in secrets:
        if s:
            out = out.replace(s, "<redacted>")
    return out


class CosClient:
    def __init__(self, host: str, secret_id: str, secret_key: str, timeout: int = 120):
        self.host = host.strip().removeprefix("https://").removeprefix("http://").strip("/")
        self.secret_id = secret_id.strip()
        self.secret_key = secret_key.strip()
        self.timeout = timeout
        self._secrets = [self.secret_id, self.secret_key, self.host]
        if not self.host or not self.secret_id or not self.secret_key:
            raise ValueError("Missing COS configuration environment variables")

    def _sign(self, method: str, path: str, params: dict[str, str], headers: dict[str, str], expires: int = 3600) -> str:
        now = int(time.time())
        key_time = f"{now - 60};{now + expires}"
        sign_key = hmac.new(self.secret_key.encode("utf-8"), key_time.encode("utf-8"), hashlib.sha1).hexdigest()

        norm_params = sorted(
            (urllib.parse.quote(k.lower(), safe=""), urllib.parse.quote(str(v), safe=""))
            for k, v in params.items()
        )
        url_param_list = ";".join(k for k, _ in norm_params)
        http_params = "&".join(f"{k}={v}" for k, v in norm_params)

        norm_headers = sorted(
            (urllib.parse.quote(k.lower(), safe=""), urllib.parse.quote(str(v).strip(), safe=""))
            for k, v in headers.items()
        )
        header_list = ";".join(k for k, _ in norm_headers)
        http_headers = "&".join(f"{k}={v}" for k, v in norm_headers)

        http_string = f"{method.lower()}\n{path}\n{http_params}\n{http_headers}\n"
        sha1_http = hashlib.sha1(http_string.encode("utf-8")).hexdigest()
        string_to_sign = f"sha1\n{key_time}\n{sha1_http}\n"
        signature = hmac.new(sign_key.encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha1).hexdigest()
        return (
            f"q-sign-algorithm=sha1&q-ak={self.secret_id}"
            f"&q-sign-time={key_time}&q-key-time={key_time}"
            f"&q-header-list={header_list}&q-url-param-list={url_param_list}"
            f"&q-signature={signature}"
        )

    @staticmethod
    def _build_query(params: dict[str, str]) -> str:
        if not params:
            return ""
        parts = []
        for k, v in params.items():
            ek = urllib.parse.quote(k, safe="")
            if v == "":
                parts.append(ek)
            else:
                parts.append(f"{ek}={urllib.parse.quote(str(v), safe='')}")
        return "?" + "&".join(parts)

    def _request(
        self,
        method: str,
        key: str,
        params: dict[str, str] | None = None,
        extra_headers: dict[str, str] | None = None,
        body: bytes | None = None,
        retries: int = 5,
    ) -> tuple[int, dict[str, str], bytes]:
        params = params or {}
        path = "/" + key.lstrip("/") if key else "/"
        req_uri = urllib.parse.quote(path, safe="/") + self._build_query(params)

        last_err: Exception | None = None
        for attempt in range(1, retries + 1):
            conn = None
            try:
                sign_headers = {"host": self.host}
                send_headers = {"Host": self.host}
                if extra_headers:
                    for k, v in extra_headers.items():
                        sign_headers[k.lower()] = v
                        send_headers[k] = v
                if body is not None:
                    send_headers["Content-Length"] = str(len(body))
                    sign_headers["content-length"] = str(len(body))

                send_headers["Authorization"] = self._sign(method, path, params, sign_headers)
                conn = http.client.HTTPSConnection(self.host, timeout=self.timeout)
                conn.request(method, req_uri, body=body, headers=send_headers)
                resp = conn.getresponse()
                data = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                if resp.status >= 500 and attempt < retries:
                    time.sleep(min(2**attempt, 16))
                    continue
                return resp.status, resp_headers, data
            except Exception as exc:
                last_err = exc
                if attempt < retries:
                    time.sleep(min(2**attempt, 16))
                    continue
                raise RuntimeError(f"COS {method} request failed: {_sanitize(str(exc), self._secrets)}") from None
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        raise RuntimeError(f"COS {method} failed after retries: {_sanitize(str(last_err), self._secrets)}")

    def head(self, key: str) -> dict:
        status, headers, _ = self._request("HEAD", key)
        if status == 200:
            return {
                "exists": True,
                "size": int(headers.get("content-length", "0")),
                "etag": headers.get("etag", "").strip('"'),
            }
        if status == 404:
            return {"exists": False}
        raise RuntimeError(f"COS HEAD failed with HTTP {status}")

    def list_objects(self, prefix: str) -> list[dict]:
        prefix = prefix.lstrip("/")
        marker = ""
        items: list[dict] = []
        while True:
            params = {"prefix": prefix, "max-keys": "1000"}
            if marker:
                params["marker"] = marker
            status, _, data = self._request("GET", "", params=params)
            if status != 200:
                raise RuntimeError(f"COS LIST failed with HTTP {status}")
            root = ET.fromstring(data)
            ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
            for el in root.findall(f".//{ns}Contents"):
                k = el.findtext(f"{ns}Key", "")
                sz = int(el.findtext(f"{ns}Size", "0"))
                lm = el.findtext(f"{ns}LastModified", "")
                if k:
                    items.append({"key": k, "size": sz, "last_modified": lm})
            truncated = (root.findtext(f".//{ns}IsTruncated", "false") or "false").lower() == "true"
            if not truncated:
                break
            next_marker = root.findtext(f".//{ns}NextMarker", "")
            if not next_marker and items:
                next_marker = items[-1]["key"]
            if not next_marker or next_marker == marker:
                break
            marker = next_marker
        return items

    def delete(self, key: str) -> None:
        status, _, _ = self._request("DELETE", key)
        if status not in (200, 204, 404):
            raise RuntimeError(f"COS DELETE failed with HTTP {status}")

    def upload_file(self, local_path: str, key: str, part_size_mb: int = 32, workers: int = 4) -> dict:
        file_size = os.path.getsize(local_path)
        part_size = max(5, part_size_mb) * 1024 * 1024
        key = key.lstrip("/")

        if file_size <= part_size:
            with open(local_path, "rb") as f:
                data = f.read()
            md5_b64 = base64.b64encode(hashlib.md5(data).digest()).decode("ascii")
            status, _, _ = self._request(
                "PUT",
                key,
                extra_headers={"Content-MD5": md5_b64, "Content-Type": "application/octet-stream"},
                body=data,
            )
            if status not in (200, 201):
                raise RuntimeError(f"COS PUT failed with HTTP {status}")
        else:
            self._multipart_upload(local_path, key, file_size, part_size, max(1, workers))

        meta = self.head(key)
        if not meta.get("exists") or meta.get("size") != file_size:
            raise RuntimeError(
                f"COS upload verification mismatch: local={file_size}, remote={meta.get('size')}"
            )
        return {"key": key, "size": file_size, "verified": True}

    def _multipart_upload(self, local_path: str, key: str, file_size: int, part_size: int, workers: int) -> None:
        # 1. Initiate multipart upload
        status, _, data = self._request(
            "POST",
            key,
            params={"uploads": ""},
            extra_headers={"Content-Type": "application/octet-stream"},
        )
        if status != 200:
            raise RuntimeError(f"COS InitiateMultipartUpload failed with HTTP {status}")
        root = ET.fromstring(data)
        ns = root.tag.split("}")[0] + "}" if root.tag.startswith("{") else ""
        upload_id = root.findtext(f".//{ns}UploadId", "")
        if not upload_id:
            raise RuntimeError("COS InitiateMultipartUpload returned empty UploadId")

        # 2. Upload parts concurrently (bounded memory: each worker reads only 1 part)
        part_specs = []
        offset = 0
        part_num = 1
        while offset < file_size:
            length = min(part_size, file_size - offset)
            part_specs.append((part_num, offset, length))
            offset += length
            part_num += 1

        def _upload_one(spec: tuple[int, int, int]) -> tuple[int, str]:
            pnum, off, length = spec
            with open(local_path, "rb") as f:
                f.seek(off)
                chunk = f.read(length)
            if len(chunk) != length:
                raise RuntimeError(f"Short read for part {pnum}")
            md5_b64 = base64.b64encode(hashlib.md5(chunk).digest()).decode("ascii")
            st, hdrs, _ = self._request(
                "PUT",
                key,
                params={"partNumber": str(pnum), "uploadId": upload_id},
                extra_headers={"Content-MD5": md5_b64},
                body=chunk,
                retries=5,
            )
            if st != 200:
                raise RuntimeError(f"COS UploadPart {pnum} failed with HTTP {st}")
            etag = hdrs.get("etag", "")
            if not etag:
                raise RuntimeError(f"COS UploadPart {pnum} returned empty ETag")
            return pnum, etag

        etags: list[tuple[int, str]] = []
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(_upload_one, s) for s in part_specs]
                for fut in concurrent.futures.as_completed(futures):
                    etags.append(fut.result())
            etags.sort(key=lambda x: x[0])

            # 3. Complete multipart upload
            xml_parts = ["<CompleteMultipartUpload>"]
            for pnum, etag in etags:
                clean_etag = etag if etag.startswith('"') else f'"{etag}"'
                xml_parts.append(f"<Part><PartNumber>{pnum}</PartNumber><ETag>{clean_etag}</ETag></Part>")
            xml_parts.append("</CompleteMultipartUpload>")
            complete_body = "".join(xml_parts).encode("utf-8")

            st, _, _ = self._request(
                "POST",
                key,
                params={"uploadId": upload_id},
                extra_headers={"Content-Type": "application/xml"},
                body=complete_body,
                retries=5,
            )
            if st != 200:
                raise RuntimeError(f"COS CompleteMultipartUpload failed with HTTP {st}")
        except Exception:
            try:
                self._request("DELETE", key, params={"uploadId": upload_id}, retries=2)
            except Exception:
                pass
            raise

    def download_file(self, key: str, local_path: str, retries: int = 5) -> dict:
        key = key.lstrip("/")
        path = "/" + key
        req_uri = urllib.parse.quote(path, safe="/")
        tmp_path = local_path + ".part"

        last_err: Exception | None = None
        for attempt in range(1, retries + 1):
            conn = None
            try:
                sign_headers = {"host": self.host}
                send_headers = {
                    "Host": self.host,
                    "Authorization": self._sign("GET", path, {}, sign_headers, expires=7200),
                }
                conn = http.client.HTTPSConnection(self.host, timeout=self.timeout)
                conn.request("GET", req_uri, headers=send_headers)
                resp = conn.getresponse()
                if resp.status >= 500 and attempt < retries:
                    resp.read()
                    time.sleep(min(2**attempt, 16))
                    continue
                if resp.status != 200:
                    resp.read()
                    raise RuntimeError(f"COS GET failed with HTTP {resp.status}")

                expected = int(resp.getheader("Content-Length") or "-1")
                received = 0
                os.makedirs(os.path.dirname(os.path.abspath(local_path)), exist_ok=True)
                with open(tmp_path, "wb") as f:
                    while True:
                        chunk = resp.read(4 * 1024 * 1024)
                        if not chunk:
                            break
                        f.write(chunk)
                        received += len(chunk)
                if expected >= 0 and received != expected:
                    raise RuntimeError(f"Incomplete download: received={received}, expected={expected}")
                os.replace(tmp_path, local_path)
                return {"key": key, "size": received}
            except Exception as exc:
                last_err = exc
                try:
                    if os.path.exists(tmp_path):
                        os.remove(tmp_path)
                except OSError:
                    pass
                if attempt < retries:
                    time.sleep(min(2**attempt, 16))
                    continue
                raise RuntimeError(f"COS download failed: {_sanitize(str(exc), self._secrets)}") from None
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        raise RuntimeError(f"COS download failed after retries: {_sanitize(str(last_err), self._secrets)}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Tencent Cloud COS V5 CLI helper (zero-dependency)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_up = sub.add_parser("upload")
    p_up.add_argument("local_path")
    p_up.add_argument("remote_key")
    p_up.add_argument("--part-size-mb", type=int, default=32)
    p_up.add_argument("--workers", type=int, default=4)

    p_dl = sub.add_parser("download")
    p_dl.add_argument("remote_key")
    p_dl.add_argument("local_path")

    p_ls = sub.add_parser("list")
    p_ls.add_argument("prefix", nargs="?", default="")

    p_rm = sub.add_parser("delete")
    p_rm.add_argument("remote_key")

    p_hd = sub.add_parser("head")
    p_hd.add_argument("remote_key")

    args = parser.parse_args()
    client = CosClient(
        host=os.environ.get("COS_HOST", ""),
        secret_id=os.environ.get("COS_SECRET_ID", ""),
        secret_key=os.environ.get("COS_SECRET_KEY", ""),
    )

    if args.cmd == "upload":
        res = client.upload_file(args.local_path, args.remote_key, args.part_size_mb, args.workers)
    elif args.cmd == "download":
        res = client.download_file(args.remote_key, args.local_path)
    elif args.cmd == "list":
        res = client.list_objects(args.prefix)
    elif args.cmd == "delete":
        client.delete(args.remote_key)
        res = {"deleted": args.remote_key}
    elif args.cmd == "head":
        res = client.head(args.remote_key)
    else:
        return 2

    print(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        sys.stderr.write(f"ERROR: {e}\n")
        sys.exit(1)
