from fastapi import APIRouter, Depends, Request, Response

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; img-src 'self' data:; "
    # Dialogs and toasts add <style> tags as they open. Scripts stay limited to our own.
    "style-src 'self' 'unsafe-inline'; object-src 'none'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


def _set_headers(request: Request, response: Response) -> None:
    response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
    # Built assets carry a content hash in their name; the page does not. A browser
    # opening a missing asset directly gets the page.
    opens_page = "text/html" in request.headers.get("accept", "")
    hashed = request.url.path.startswith("/assets/") and not opens_page
    response.headers["Cache-Control"] = (
        "public, max-age=31536000, immutable" if hashed else "no-cache"
    )


def build_spa_router(directory: str) -> APIRouter:
    """Serves the built frontend. Unknown paths get index.html when a browser opens
    them, because it may load a client-side route such as /login directly."""
    router = APIRouter(dependencies=[Depends(_set_headers)])
    router.frontend("/", directory=directory, fallback="index.html")
    return router
