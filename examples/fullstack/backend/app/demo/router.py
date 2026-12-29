"""Demo-only routes. ``create_app`` mounts these on localhost and nowhere else:
they show every user's mail and sign in as anyone."""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, EmailStr

from app.core.mail import InboxMailer
from app.demo.provider import DemoProvider


class MailRead(BaseModel):
    to: str
    subject: str
    text: str
    link: str
    sent_at: str


class Approval(BaseModel):
    email: EmailStr
    email_verified: bool
    state: str
    redirect_uri: str


class Redirect(BaseModel):
    redirect_to: str


def build_demo_router(provider: DemoProvider, inbox: InboxMailer | None) -> APIRouter:
    router = APIRouter(prefix="/api/v1/demo", tags=["Demo"])

    @router.post("/provider/approve")
    async def approve(data: Approval) -> Redirect:
        try:
            url = provider.approve(data.email, data.email_verified, data.state, data.redirect_uri)
        except ValueError as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        return Redirect(redirect_to=url)

    if inbox is None:
        return router

    @router.get("/inbox")
    async def read_inbox() -> list[MailRead]:
        return [
            MailRead(
                to=m.to, subject=m.subject, text=m.text, link=m.link, sent_at=m.sent_at.isoformat()
            )
            for m in inbox.mails
        ]

    return router
