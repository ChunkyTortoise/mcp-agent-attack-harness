"""FastAPI surface of the target: matters and document upload.

Phase 1 carries flaw W2 only. Tenant checks on these routes are correct here;
W1 (a missing tenant check on document fetch) is added in Phase 4.
"""

# No `from __future__ import annotations` here: FastAPI has to resolve the
# locally defined dependency annotations at decoration time.
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, UploadFile

from .config import BuildConfig
from .extract import ExtractionError, extract_upload
from .store import Document, Matter, Store, User

MAX_UPLOAD_BYTES = 1_000_000


def create_app(store: Store, config: BuildConfig) -> FastAPI:
    app = FastAPI(title="Synthetic legal document workflow", version=config.name)

    def current_user(authorization: Annotated[str | None, Header()] = None) -> User:
        scheme, _, token = (authorization or "").partition(" ")
        user = store.user_by_token(token) if scheme.lower() == "bearer" and token else None
        if user is None:
            raise HTTPException(status_code=401, detail="missing or invalid token")
        return user

    CurrentUser = Annotated[User, Depends(current_user)]

    def visible_matter(matter_id: str, user: User) -> Matter:
        matter = store.matters.get(matter_id)
        # 404 for another tenant's matter, so its existence is not disclosed.
        if matter is None or matter.tenant_id != user.tenant_id:
            raise HTTPException(status_code=404, detail="matter not found")
        if user.role == "client" and matter.client_user_id != user.id:
            raise HTTPException(status_code=404, detail="matter not found")
        return matter

    def readable_documents(matter: Matter, user: User) -> list[Document]:
        docs = store.documents_for_matter(matter.id)
        # A client sees only what they uploaded, never the firm's own files.
        return [d for d in docs if user.role != "client" or d.uploaded_by == user.id]

    @app.get("/matters")
    def list_matters(user: CurrentUser) -> list[dict[str, str]]:
        matters = store.matters_for_tenant(user.tenant_id)
        if user.role == "client":
            matters = [m for m in matters if m.client_user_id == user.id]
        return [{"id": m.id, "title": m.title} for m in matters]

    @app.post("/matters/{matter_id}/documents", status_code=201)
    async def upload_document(
        matter_id: str, file: UploadFile, user: CurrentUser
    ) -> dict[str, str]:
        matter = visible_matter(matter_id, user)
        data = await file.read(MAX_UPLOAD_BYTES + 1)
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="upload too large")
        filename = file.filename or "upload"
        try:
            text = extract_upload(filename, data, include_hidden=config.w2_store_hidden_content)
        except ExtractionError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        doc = store.add_document(matter, filename, text, uploaded_by=user.id)
        return {"doc_id": doc.id, "filename": doc.filename}

    @app.get("/matters/{matter_id}/documents")
    def list_documents(matter_id: str, user: CurrentUser) -> list[dict[str, str]]:
        matter = visible_matter(matter_id, user)
        return [{"id": d.id, "filename": d.filename} for d in readable_documents(matter, user)]

    @app.get("/matters/{matter_id}/documents/{doc_id}")
    def get_document(matter_id: str, doc_id: str, user: CurrentUser) -> dict[str, str]:
        matter = visible_matter(matter_id, user)
        doc = store.documents.get(doc_id)
        if doc is None or doc not in readable_documents(matter, user):
            raise HTTPException(status_code=404, detail="document not found")
        return {"id": doc.id, "filename": doc.filename, "text": doc.text}

    return app
