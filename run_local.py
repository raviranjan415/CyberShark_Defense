"""Serve compiled console and API. Loopback by default, explicit TLS/LAN configuration for remote collectors."""

import os
import argparse
import ipaddress
from urllib.parse import urlsplit
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    os.chdir(ROOT)
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env", override=False)
    parser = argparse.ArgumentParser(description="Serve CyberShark console and API")
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--public-url", help="Exact address used by remote collectors")
    parser.add_argument("--tls-cert")
    parser.add_argument("--tls-key")
    parser.add_argument("--allow-lab-http", action="store_true", help="Permit private lab LAN HTTP only")
    args = parser.parse_args()
    port = int(os.getenv("CYBERSHARK_BACKEND_PORT", "8080"))
    local = args.listen in ("127.0.0.1", "localhost", "::1")
    tls = bool(args.tls_cert and args.tls_key)
    public = args.public_url or f"http://127.0.0.1:{port}"
    if not local:
        if not args.public_url:
            parser.error("Remote listening requires --public-url")
        url = urlsplit(public)
        expected = "https" if tls else "http"
        if url.scheme != expected or not url.hostname or url.username or url.path not in ("", "/") or url.query or url.fragment:
            parser.error("Provide the exact receiver URL with the matching scheme")
        if not tls:
            try:
                address = ipaddress.ip_address(url.hostname)
                private = any(address in ipaddress.ip_network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
            except ValueError:
                private = False
            if not args.allow_lab_http or not private:
                parser.error("Use TLS for remote reception, or explicitly permit private lab HTTP")
        os.environ["CYBERSHARK_PUBLIC_SERVER_URL"] = public.rstrip("/")
        os.environ["CYBERSHARK_INSTALLER_BASE_URL"] = public.rstrip("/")
        os.environ["CYBERSHARK_DEPLOYMENT_PROFILE"] = "lan"
        os.environ["CYBERSHARK_TRUSTED_HOSTS"] = ",".join(dict.fromkeys(
            ["localhost", "127.0.0.1", url.hostname] + os.getenv("CYBERSHARK_TRUSTED_HOSTS","").split(",")))
    elif tls:
        public = args.public_url or f"https://127.0.0.1:{port}"
    os.environ["CYBERSHARK_BACKEND_HOST"] = args.listen
    from fastapi import HTTPException, Request
    from fastapi.responses import FileResponse
    from fastapi.staticfiles import StaticFiles
    import uvicorn
    from backend.main import app

    dist = ROOT / "dist"
    if not (dist / "index.html").is_file():
        raise SystemExit("Missing dist/index.html. Build the console with npm ci and npm run build.")

    @app.get("/assets", include_in_schema=False)
    @app.get("/assets/{asset_id}", include_in_schema=False)
    async def asset_page(request: Request, asset_id: str = ""):
        if asset_id and "." in asset_id:
            return await StaticFiles(directory=dist / "assets").get_response(asset_id, request.scope)
        return FileResponse(dist / "index.html", headers={"Cache-Control": "no-store"})

    app.mount("/assets", StaticFiles(directory=dist / "assets"), name="console-assets")

    @app.get("/{path:path}", include_in_schema=False)
    def console(path: str, request: Request):
        if path.split("/", 1)[0] in {
            "api",
            "ws",
            "data",
            "archives",
            "backups",
        } or "text/html" not in request.headers.get("accept", ""):
            raise HTTPException(404)
        return FileResponse(dist / "index.html", headers={"Cache-Control": "no-store"})

    print(f"Open {public.rstrip('/')}/login once startup completes.", flush=True)
    print(
        "First local login: CSDSADMIN_1011. See data/initial_credentials.txt or your configured seed.",
        flush=True,
    )
    uvicorn.run(app, host=args.listen, port=port, access_log=False, ssl_certfile=args.tls_cert, ssl_keyfile=args.tls_key)


if __name__ == "__main__":
    main()
