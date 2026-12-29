import asyncio
import smtplib
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Protocol

from app.core.config import Settings


@dataclass(frozen=True)
class Mail:
    to: str
    subject: str
    text: str
    link: str
    sent_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class Mailer(Protocol):
    async def send(self, mail: Mail) -> None: ...


class InboxMailer:
    """Keeps mail in memory for the demo inbox page. Nothing leaves the process."""

    def __init__(self) -> None:
        self.mails: deque[Mail] = deque(maxlen=50)

    async def send(self, mail: Mail) -> None:
        self.mails.appendleft(mail)


class SmtpMailer:
    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def send(self, mail: Mail) -> None:
        # smtplib blocks, so it must not run on the event loop.
        await asyncio.to_thread(self._send, mail)

    def _send(self, mail: Mail) -> None:
        s = self._settings
        assert s.smtp_host is not None
        message = EmailMessage()
        message["From"], message["To"], message["Subject"] = s.mail_from, mail.to, mail.subject
        message.set_content(f"{mail.text}\n\n{mail.link}\n")
        with smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=10) as smtp:
            if s.smtp_starttls:
                smtp.starttls()
            if s.smtp_username and s.smtp_password:
                smtp.login(s.smtp_username, s.smtp_password.get_secret_value())
            smtp.send_message(message)


def build_mailer(settings: Settings) -> Mailer:
    return SmtpMailer(settings) if settings.smtp_host else InboxMailer()
