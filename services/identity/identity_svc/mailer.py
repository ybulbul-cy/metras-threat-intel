"""Queued transactional mail (verification, invitation, reset) sent over SMTP to an approved relay.

In test the relay is a local sandbox; delivery state (queued/sent/failed, attempts, error class) is kept
per message so it can be audited without storing the link in clear text.
"""
from __future__ import annotations

import json
import logging
import smtplib
import ssl
import threading
import uuid
from email.message import EmailMessage

from mtr_common import db
from mtr_common.config import env, env_bool, env_int

log = logging.getLogger("identity.mail")

TEMPLATES = {
    "verify": {
        "ar": ("تأكيد بريدك في METRAS", "لتفعيل حسابك افتح الرابط التالي خلال 24 ساعة:\n{link}\n\nإذا لم تطلب هذا الحساب فتجاهل الرسالة."),
        "en": ("Confirm your METRAS email", "Open this link within 24 hours to activate your account:\n{link}\n\nIf you did not ask for this account, ignore this message."),
    },
    "account_exists": {
        "ar": ("محاولة تسجيل ببريدك", "طُلب إنشاء حساب ببريدك، وهو مسجل مسبقاً. إن كنت أنت فسجل الدخول أو أعد تعيين كلمة المرور."),
        "en": ("Sign-up attempt with your email", "Someone tried to register with your email, which already has an account. If it was you, sign in or reset your password."),
    },
    "invite": {
        "ar": ("دعوة للانضمام إلى {org}", "دُعيت للانضمام إلى منظمة {org} بدور {role}. الرابط صالح 7 أيام:\n{link}"),
        "en": ("Invitation to join {org}", "You were invited to join {org} as {role}. The link is valid for 7 days:\n{link}"),
    },
    "reset": {
        "ar": ("إعادة تعيين كلمة المرور", "لإعادة تعيين كلمة المرور افتح الرابط خلال ساعة:\n{link}\nإذا لم تطلب ذلك فتجاهل الرسالة."),
        "en": ("Reset your password", "Open this link within one hour to reset your password:\n{link}\nIf you did not ask for this, ignore this message."),
    },
}


def enqueue(conn, sealer, to_addr: str, template: str, locale: str, payload: dict) -> str:
    mail_id = str(uuid.uuid4())
    blob = sealer.seal(json.dumps(payload, ensure_ascii=False).encode(), aad=mail_id.encode())
    db.execute(conn, """INSERT INTO mail_outbox (id, to_addr, template, locale, payload_enc)
                        VALUES (%s,%s,%s,%s,%s)""", (mail_id, to_addr, template, locale, blob))
    return mail_id


class MailWorker:
    def __init__(self, sealer):
        self.sealer = sealer
        self.host = env("MTR_SMTP_HOST", required=True)
        self.port = env_int("MTR_SMTP_PORT", 587)
        self.sender = env("MTR_SMTP_FROM", required=True)
        self.starttls = env_bool("MTR_SMTP_STARTTLS", True)
        if env("MTR_ENV", "dev") == "prod" and not self.starttls:
            raise RuntimeError("MTR_SMTP_STARTTLS must be on in prod")
        # Optional private CA for a relay with an internal certificate; the hostname is still verified.
        self.ca_file = env("MTR_SMTP_CA_FILE")
        self.user = env("MTR_SMTP_USER")
        self.password = env("MTR_SMTP_PASSWORD")
        self._stop = threading.Event()

    def send_one(self, row) -> None:
        payload = json.loads(self.sealer.open(bytes(row["payload_enc"]), aad=str(row["id"]).encode()))
        subject, body = TEMPLATES[row["template"]][row["locale"]]
        msg = EmailMessage()
        msg["From"] = self.sender
        msg["To"] = row["to_addr"]
        msg["Subject"] = subject.format(**payload)
        msg["Message-ID"] = f"<{row['id']}@metras.invalid>"
        msg.set_content(body.format(**payload))
        with smtplib.SMTP(self.host, self.port, timeout=10) as smtp:
            if self.starttls:
                smtp.starttls(context=ssl.create_default_context(cafile=self.ca_file))
            if self.user:
                smtp.login(self.user, self.password)
            smtp.send_message(msg)

    def run_once(self) -> int:
        sent = 0
        with db.tx() as conn:
            rows = db.all_rows(conn, """SELECT * FROM mail_outbox WHERE status='queued' AND next_attempt_at<=now()
                                        ORDER BY created_at LIMIT 20 FOR UPDATE SKIP LOCKED""")
            for row in rows:
                try:
                    self.send_one(row)
                    db.execute(conn, "UPDATE mail_outbox SET status='sent', sent_at=now(), attempts=attempts+1 WHERE id=%s",
                               (row["id"],))
                    sent += 1
                except Exception as exc:  # noqa: BLE001
                    attempts = row["attempts"] + 1
                    status = "failed" if attempts >= 6 else "queued"
                    db.execute(conn, """UPDATE mail_outbox SET attempts=%s, status=%s, last_error=%s,
                        next_attempt_at=now() + make_interval(secs => %s) WHERE id=%s""",
                               (attempts, status, type(exc).__name__, 2 ** attempts, row["id"]))
        return sent

    def loop(self):
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception:  # noqa: BLE001
                log.exception("mail loop failed")
            self._stop.wait(0.5)

    def start(self):
        threading.Thread(target=self.loop, name="mailer", daemon=True).start()
        return self
