from __future__ import annotations

import argparse
import logging
import time
from collections.abc import Sequence
from urllib.parse import urlparse

from . import __version__
from .auth import OIDCTokenVerifier, StaticBearerTokenMiddleware
from .config import Settings, load_settings
from .imap_client import BridgeMailClient
from .redaction import redact_text
from .security import (
    MAIL_POLICIES,
    SIMPLELOGIN_POLICIES,
    GuardedClient,
    OperationBlocked,
    OperationGuard,
    all_tool_names,
)
from .simplelogin_client import SimpleLoginClient
from .watch import CursorStore, default_state_path

tool_logger = logging.getLogger("proton_workflow_connector.tools")

# Upper bound on how much of an exception message reaches the log.
_MAX_LOGGED_ERROR_CHARS = 500

SERVER_INSTRUCTIONS = (
    "Use this connector only with the user's locally running Proton Mail Bridge and their own SimpleLogin API key. "
    "Prefer read/search tools before write tools. Permanent deletion, emptying folders, deleting folders, and "
    "deleting aliases are destructive and require confirm=true after explicit user intent. Bulk tools require "
    "explicit IMAP UIDs and are capped by PROTON_MCP_BULK_LIMIT."
)


def build_server(
    *,
    settings: Settings | None = None,
    mail_client: BridgeMailClient | None = None,
    simplelogin_client: SimpleLoginClient | None = None,
    host: str | None = None,
    port: int | None = None,
    enable_http_auth: bool = False,
):
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError("The 'mcp' package is required. Install this project with `pip install -e .`.") from exc

    settings = settings or load_settings()
    guard = OperationGuard(settings, enforce_auth=enable_http_auth and bool(settings.oauth_issuer_url))
    mail = GuardedClient(mail_client or BridgeMailClient(settings), guard, MAIL_POLICIES)
    simplelogin = GuardedClient(simplelogin_client or SimpleLoginClient(settings), guard, SIMPLELOGIN_POLICIES)
    mcp = _new_fastmcp(
        FastMCP,
        "Proton Workflow Connector",
        settings=settings,
        host=host,
        port=port,
        enable_http_auth=enable_http_auth,
    )

    @mcp.tool()
    def list_folders() -> list[dict]:
        """List folders visible through Proton Mail Bridge IMAP."""
        return mail.list_folders()

    @mcp.tool()
    def folder_status(name: str) -> dict:
        """Get total and unread message counts for one folder."""
        return mail.folder_status(name=name)

    @mcp.tool()
    def create_folder(name: str) -> dict:
        """Create a folder or label using its full Bridge mailbox name."""
        return mail.create_folder(name=name)

    @mcp.tool()
    def rename_folder(name: str, new_name: str) -> dict:
        """Rename one folder or label."""
        return mail.rename_folder(name=name, new_name=new_name)

    @mcp.tool()
    def delete_folder(name: str, confirm: bool = False) -> dict:
        """Permanently delete a folder after explicit confirmation."""
        _require_confirmation(confirm, "delete this folder")
        return mail.delete_folder(name=name)

    @mcp.tool()
    def subscribe_folder(name: str) -> dict:
        """Subscribe to one IMAP folder."""
        return mail.subscribe_folder(name=name)

    @mcp.tool()
    def unsubscribe_folder(name: str) -> dict:
        """Unsubscribe from one IMAP folder."""
        return mail.unsubscribe_folder(name=name)

    @mcp.tool()
    def search_mail(
        folder: str = "INBOX",
        query: str | None = None,
        sender: str | None = None,
        to: str | None = None,
        subject: str | None = None,
        since: str | None = None,
        before: str | None = None,
        unread: bool | None = None,
        starred: bool | None = None,
        larger: int | None = None,
        smaller: int | None = None,
        has_attachment: bool | None = None,
        limit: int = 10,
        include_headers: bool = False,
    ) -> list[dict]:
        """Search mail by IMAP criteria and return message summaries with numeric UIDs.

        `since`/`before` accept ISO-8601 (`YYYY-MM-DD`) or IMAP (`DD-Mon-YYYY`).
        `larger`/`smaller` filter by message size in bytes. `has_attachment` is a best-effort filter
        (matches multipart/mixed), so it catches most attachments but is not exhaustive.
        `include_headers=true` adds `cc` and a `headers` map of bulk/list header fields
        (List-Unsubscribe, List-Id, Precedence, Auto-Submitted, Delivered-To, X-Original-To,
        SimpleLogin and ESP feedback headers) to each summary.
        """
        return mail.search_mail(
            folder=folder,
            query=query,
            from_=sender,
            to=to,
            subject=subject,
            since=since,
            before=before,
            unread=unread,
            starred=starred,
            larger=larger,
            smaller=smaller,
            has_attachment=has_attachment,
            limit=limit,
            include_headers=include_headers,
        )

    @mcp.tool()
    def search_all_mail(
        query: str | None = None,
        sender: str | None = None,
        to: str | None = None,
        subject: str | None = None,
        since: str | None = None,
        before: str | None = None,
        unread: bool | None = None,
        starred: bool | None = None,
        larger: int | None = None,
        smaller: int | None = None,
        has_attachment: bool | None = None,
        folders: list[str] | None = None,
        limit: int = 50,
        include_headers: bool = False,
        include_trash_spam: bool = False,
        include_labels: bool = False,
        include_all_mail: bool = False,
    ) -> dict:
        """Search writable exclusive folders in deterministic priority order and deduplicate by Message-ID.

        By default searches `INBOX`, `Folders/*`, `Archive`, `Sent`, and `Drafts` while excluding
        `Trash`/`Spam` (`include_trash_spam=true`), `Labels/*`/`Starred` (`include_labels=true`), and
        read-only `All Mail` (`include_all_mail=true`), so writable messages keep their owning folder.
        `since`/`before` accept `YYYY-MM-DD` or `DD-Mon-YYYY`. `larger`/`smaller` filter by size in bytes;
        `has_attachment` is a best-effort multipart/mixed filter; `include_headers=true` adds `cc` and
        classification header fields as in `search_mail`.
        """
        return mail.search_all_mail(
            query=query,
            from_=sender,
            to=to,
            subject=subject,
            since=since,
            before=before,
            unread=unread,
            starred=starred,
            larger=larger,
            smaller=smaller,
            has_attachment=has_attachment,
            folders=folders,
            limit=limit,
            include_headers=include_headers,
            include_trash_spam=include_trash_spam,
            include_labels=include_labels,
            include_all_mail=include_all_mail,
        )

    @mcp.tool()
    def search_uids(
        folder: str = "INBOX",
        query: str | None = None,
        sender: str | None = None,
        subject: str | None = None,
        since: str | None = None,
        before: str | None = None,
        unread: bool | None = None,
        starred: bool | None = None,
        within: list[str] | None = None,
        limit: int = 0,
    ) -> dict:
        """Return only the numeric UIDs matching IMAP criteria (oldest first), fetching no message data.

        `since`/`before` accept `YYYY-MM-DD` or `DD-Mon-YYYY`. Cheap enough for retention sweeps and
        existence checks: `within` restricts the answer to the given UIDs, so it reports which of them
        are still in the folder. `limit=0` returns all.
        """
        return mail.search_uids(
            folder=folder,
            query=query,
            from_=sender,
            subject=subject,
            since=since,
            before=before,
            unread=unread,
            starred=starred,
            within=within,
            limit=limit,
        )

    @mcp.tool()
    def list_sent_recipients(
        folder: str | None = None,
        since_uid: int = 0,
        uid_validity: int | None = None,
        limit: int = 500,
    ) -> dict:
        """List sender, recipients (To/Cc/Bcc) and subject of Sent messages newer than `since_uid`.

        Fetches only those header fields. Pass the returned `cursor_uid` and `uid_validity` back to
        continue incrementally; `more` is true while older-than-head messages remain. A changed
        UIDVALIDITY restarts the scan and sets `reset`. `folder` defaults to PROTON_SENT_FOLDER.
        """
        return mail.list_sent_recipients(folder=folder, since_uid=since_uid, uid_validity=uid_validity, limit=limit)

    @mcp.tool()
    def wait_for_mail(folder: str = "INBOX", timeout: int = 60) -> dict:
        """Block on IMAP IDLE until the folder changes or `timeout` seconds pass, then return.

        For low-latency automations: call this, then poll. `idle_supported=false` means IDLE is not
        available and the caller should sleep instead. The wait is capped below the operation deadline.
        """
        ceiling = max(1, int(settings.operation_deadline) - 15)
        wait = min(max(int(timeout), 1), ceiling)
        started = time.monotonic()
        supported = mail.idle_wait(folder=folder, timeout=wait)
        return {
            "folder": folder,
            "idle_supported": bool(supported),
            "waited_seconds": round(time.monotonic() - started, 1),
        }

    def _cursor_store() -> CursorStore:
        # Reload for every checkpoint operation so a watcher process or another
        # MCP request cannot leave this server working from stale cursor state.
        return CursorStore.load(default_state_path(settings))

    @mcp.tool()
    def poll_mailbox(
        folder: str = "INBOX",
        cursor_name: str | None = None,
        query: str | None = None,
        sender: str | None = None,
        subject: str | None = None,
        unread: bool | None = None,
        limit: int = 50,
        advance: bool = True,
        include_headers: bool = False,
    ) -> dict:
        """Return messages that arrived since the last poll for building triggers and automations.

        Uses a persistent per-cursor UID position. The first call for a cursor baselines to the
        current mailbox head and returns no messages, so you only ever receive genuinely new mail.
        Pass ``advance=false`` to peek without committing; after durably recording the returned
        messages, acknowledge its checkpoint with ``ack_mailbox``. Pass a stable cursor_name to
        track several independent triggers over the same folder. ``include_headers=true`` adds
        ``cc`` and bulk/list header fields to each message, as in ``search_mail``.
        """
        name = cursor_name or folder
        store = _cursor_store()
        last_uid, uid_validity = store.get(name)
        result = mail.poll_folder(
            folder=folder,
            last_uid=last_uid,
            uid_validity=uid_validity,
            query=query,
            from_=sender,
            subject=subject,
            unread=unread,
            limit=limit,
            include_headers=include_headers,
        )
        result["previous_cursor_uid"] = last_uid
        result["previous_uid_validity"] = uid_validity
        if advance:
            store.set(name, cursor_uid=result["cursor_uid"], uid_validity=result.get("uid_validity"))
            store.save()
        result["cursor_name"] = name
        result["advanced"] = advance
        return result

    @mcp.tool()
    def ack_mailbox(
        cursor_name: str,
        cursor_uid: int,
        uid_validity: int | None,
        expected_cursor_uid: int,
        expected_uid_validity: int | None,
    ) -> dict:
        """Idempotently commit a checkpoint returned by ``poll_mailbox(advance=false)``.

        The expected position prevents an acknowledgement from skipping a batch fetched by a
        concurrent consumer. Repeating an accepted acknowledgement is safe.
        """

        def commit_checkpoint() -> dict:
            if not cursor_name.strip():
                raise ValueError("cursor_name must be non-empty")
            if cursor_uid < 0 or expected_cursor_uid < 0:
                raise ValueError("cursor UIDs must be zero or greater")
            store = _cursor_store()
            current_uid, current_validity = store.get(cursor_name)
            target = (int(cursor_uid), uid_validity)
            current = (current_uid, current_validity)
            expected = (int(expected_cursor_uid), expected_uid_validity)
            if current == target or (current_validity == uid_validity and current_uid >= cursor_uid):
                return {
                    "cursor_name": cursor_name,
                    "cursor_uid": current_uid,
                    "uid_validity": current_validity,
                    "acknowledged": True,
                    "advanced": False,
                }
            if current != expected:
                raise RuntimeError(
                    f"Cursor {cursor_name!r} changed before acknowledgement; poll again from its current checkpoint"
                )
            if uid_validity == expected_uid_validity and cursor_uid < expected_cursor_uid:
                raise ValueError("cursor acknowledgement cannot move backwards")
            store.set(cursor_name, cursor_uid=cursor_uid, uid_validity=uid_validity)
            store.save()
            return {
                "cursor_name": cursor_name,
                "cursor_uid": int(cursor_uid),
                "uid_validity": uid_validity,
                "acknowledged": True,
                "advanced": True,
            }

        # Cursor acknowledgement belongs to the same mail.read permission boundary as polling.
        return guard.invoke(MAIL_POLICIES["poll_folder"], "ack_mailbox", commit_checkpoint, (), {})

    @mcp.tool()
    def poll_aliases(
        cursor_name: str | None = None,
        query: str | None = None,
        limit: int = 50,
    ) -> dict:
        """Return SimpleLogin aliases created since the last poll, for building triggers and automations.

        The pull-side counterpart of the push watcher's ``simplelogin_alias`` source. Uses a persistent
        cursor (the maximum alias id seen). The first call for a cursor baselines to the current highest
        alias id and returns no aliases, so you only ever receive genuinely new aliases. ``query`` matches
        a substring of the alias email. Pass a stable cursor_name to track several independent triggers.
        """
        name = cursor_name or "aliases"
        store = _cursor_store()
        last_id, _ = store.get(name)
        result = simplelogin.poll_aliases(last_id=last_id, query=query, limit=limit)
        store.set(name, cursor_uid=result["cursor_id"], uid_validity=None)
        store.save()
        result["cursor_name"] = name
        return result

    @mcp.tool()
    def read_mail(
        message_id: str, folder: str = "INBOX", mark_seen: bool = False, max_body_chars: int | None = None
    ) -> dict:
        """Read one message by numeric IMAP UID."""
        return mail.read_mail(message_id=message_id, folder=folder, mark_seen=mark_seen, max_body_chars=max_body_chars)

    @mcp.tool()
    def read_thread(message_id: str, folder: str = "INBOX", limit: int = 20, max_body_chars: int | None = None) -> dict:
        """Read messages related to one message by Message-ID references."""
        return mail.read_thread(message_id=message_id, folder=folder, limit=limit, max_body_chars=max_body_chars)

    @mcp.tool()
    def get_headers(message_id: str, folder: str = "INBOX") -> dict:
        """Return a message's full headers plus parsed DMARC/DKIM/SPF, Proton encryption/origin/spam
        markers, and any List-Unsubscribe options. Use it for triage and sender verification."""
        return mail.get_headers(message_id=message_id, folder=folder)

    @mcp.tool()
    def inspect_attachments(message_id: str, folder: str = "INBOX") -> list[dict]:
        """List attachment metadata for a message without returning attachment bodies."""
        return mail.inspect_attachments(message_id=message_id, folder=folder)

    @mcp.tool()
    def download_attachment(message_id: str, attachment_index: int, folder: str = "INBOX") -> dict:
        """Return one attachment as Base64 with its filename and MIME metadata."""
        return mail.download_attachment(
            message_id=message_id,
            attachment_index=attachment_index,
            folder=folder,
        )

    @mcp.tool()
    def send_mail(
        to: str | list[str],
        subject: str,
        text: str,
        cc: str | list[str] | None = None,
        bcc: str | list[str] | None = None,
        html: str | None = None,
        reply_to: str | None = None,
        sender_name: str | None = None,
        from_address: str | None = None,
        attachments: list[dict] | None = None,
        dry_run: bool = False,
        trusted_html: bool = False,
    ) -> dict:
        """Send mail through Proton Mail Bridge SMTP."""
        return mail.send_mail(
            to=to,
            subject=subject,
            text=text,
            cc=cc,
            bcc=bcc,
            html=html,
            reply_to=reply_to,
            sender_name=sender_name,
            from_address=from_address,
            attachments=attachments,
            dry_run=dry_run,
            trusted_html=trusted_html,
        )

    @mcp.tool()
    def reply_mail(
        message_id: str,
        text: str,
        folder: str = "INBOX",
        html: str | None = None,
        sender_name: str | None = None,
        from_address: str | None = None,
        attachments: list[dict] | None = None,
        dry_run: bool = False,
        trusted_html: bool = False,
    ) -> dict:
        """Reply to the sender while preserving standard email thread headers."""
        return mail.reply_mail(
            message_id=message_id,
            text=text,
            folder=folder,
            html=html,
            reply_all=False,
            sender_name=sender_name,
            from_address=from_address,
            attachments=attachments,
            dry_run=dry_run,
            trusted_html=trusted_html,
        )

    @mcp.tool()
    def reply_all(
        message_id: str,
        text: str,
        folder: str = "INBOX",
        html: str | None = None,
        sender_name: str | None = None,
        from_address: str | None = None,
        attachments: list[dict] | None = None,
        dry_run: bool = False,
        trusted_html: bool = False,
    ) -> dict:
        """Reply to all original recipients except configured sender addresses."""
        return mail.reply_mail(
            message_id=message_id,
            text=text,
            folder=folder,
            html=html,
            reply_all=True,
            sender_name=sender_name,
            from_address=from_address,
            attachments=attachments,
            dry_run=dry_run,
            trusted_html=trusted_html,
        )

    @mcp.tool()
    def forward_mail(
        message_id: str,
        to: str | list[str],
        folder: str = "INBOX",
        text: str = "",
        html: str | None = None,
        cc: str | list[str] | None = None,
        bcc: str | list[str] | None = None,
        sender_name: str | None = None,
        from_address: str | None = None,
        include_original_attachments: bool = True,
        attachments: list[dict] | None = None,
        dry_run: bool = False,
        trusted_html: bool = False,
    ) -> dict:
        """Forward one message with optional original and new attachments."""
        return mail.forward_mail(
            message_id=message_id,
            to=to,
            folder=folder,
            text=text,
            html=html,
            cc=cc,
            bcc=bcc,
            sender_name=sender_name,
            from_address=from_address,
            include_original_attachments=include_original_attachments,
            attachments=attachments,
            dry_run=dry_run,
            trusted_html=trusted_html,
        )

    @mcp.tool()
    def draft_reply(
        message_id: str,
        text: str,
        folder: str = "INBOX",
        html: str | None = None,
        reply_all: bool = False,
        sender_name: str | None = None,
        from_address: str | None = None,
        attachments: list[dict] | None = None,
        trusted_html: bool = False,
    ) -> dict:
        """Compose a reply and save it to Drafts for review instead of sending it."""
        return mail.draft_reply(
            message_id=message_id,
            text=text,
            folder=folder,
            html=html,
            reply_all=reply_all,
            sender_name=sender_name,
            from_address=from_address,
            attachments=attachments,
            trusted_html=trusted_html,
        )

    @mcp.tool()
    def draft_forward(
        message_id: str,
        to: str | list[str],
        folder: str = "INBOX",
        text: str = "",
        html: str | None = None,
        cc: str | list[str] | None = None,
        bcc: str | list[str] | None = None,
        sender_name: str | None = None,
        from_address: str | None = None,
        include_original_attachments: bool = True,
        attachments: list[dict] | None = None,
        trusted_html: bool = False,
    ) -> dict:
        """Compose a forward and save it to Drafts for review instead of sending it."""
        return mail.draft_forward(
            message_id=message_id,
            to=to,
            folder=folder,
            text=text,
            html=html,
            cc=cc,
            bcc=bcc,
            sender_name=sender_name,
            from_address=from_address,
            include_original_attachments=include_original_attachments,
            attachments=attachments,
            trusted_html=trusted_html,
        )

    @mcp.tool()
    def create_draft(
        to: str | list[str],
        subject: str,
        text: str,
        cc: str | list[str] | None = None,
        bcc: str | list[str] | None = None,
        html: str | None = None,
        folder: str | None = None,
        sender_name: str | None = None,
        from_address: str | None = None,
        attachments: list[dict] | None = None,
        trusted_html: bool = False,
    ) -> dict:
        """Create a draft message in the configured drafts folder."""
        return mail.create_draft(
            to=to,
            subject=subject,
            text=text,
            cc=cc,
            bcc=bcc,
            html=html,
            folder=folder,
            sender_name=sender_name,
            from_address=from_address,
            attachments=attachments,
            trusted_html=trusted_html,
        )

    @mcp.tool()
    def update_draft(
        message_id: str,
        to: str | list[str],
        subject: str,
        text: str,
        cc: str | list[str] | None = None,
        bcc: str | list[str] | None = None,
        html: str | None = None,
        folder: str | None = None,
        sender_name: str | None = None,
        from_address: str | None = None,
        attachments: list[dict] | None = None,
        trusted_html: bool = False,
    ) -> dict:
        """Replace a draft by creating the new draft before deleting the old UID."""
        return mail.update_draft(
            message_id=message_id,
            to=to,
            subject=subject,
            text=text,
            cc=cc,
            bcc=bcc,
            html=html,
            folder=folder,
            sender_name=sender_name,
            from_address=from_address,
            attachments=attachments,
            trusted_html=trusted_html,
        )

    @mcp.tool()
    def delete_draft(message_id: str, folder: str | None = None, confirm: bool = False) -> dict:
        """Delete a draft by numeric IMAP UID."""
        _require_confirmation(confirm, "permanently delete this draft")
        return mail.delete_draft(message_id=message_id, folder=folder)

    @mcp.tool()
    def send_draft(message_id: str, folder: str | None = None) -> dict:
        """Send an existing draft and remove it after SMTP accepts the message."""
        return mail.send_draft(message_id=message_id, folder=folder)

    @mcp.tool()
    def mark_read(message_id: str, folder: str = "INBOX") -> dict:
        """Mark one message read."""
        return mail.mark_read(message_id=message_id, folder=folder)

    @mcp.tool()
    def mark_unread(message_id: str, folder: str = "INBOX") -> dict:
        """Mark one message unread."""
        return mail.mark_unread(message_id=message_id, folder=folder)

    @mcp.tool()
    def star_message(message_id: str, folder: str = "INBOX") -> dict:
        """Star one message."""
        return mail.star_message(message_id=message_id, folder=folder)

    @mcp.tool()
    def unstar_message(message_id: str, folder: str = "INBOX") -> dict:
        """Remove the star from one message."""
        return mail.unstar_message(message_id=message_id, folder=folder)

    @mcp.tool()
    def move_message(message_id: str, destination_folder: str, folder: str = "INBOX") -> dict:
        """Move one message to another folder."""
        return mail.move_message(message_id=message_id, destination_folder=destination_folder, folder=folder)

    @mcp.tool()
    def copy_message(message_id: str, destination_folder: str, folder: str = "INBOX") -> dict:
        """Copy one message to another folder."""
        return mail.copy_message(message_id=message_id, destination_folder=destination_folder, folder=folder)

    @mcp.tool()
    def list_labels() -> list[dict]:
        """List Proton labels (additive tags under the Labels/ prefix). Starred is managed separately."""
        return mail.list_labels()

    @mcp.tool()
    def apply_label(message_id: str, label: str, folder: str = "INBOX") -> dict:
        """Add a Proton label to a message. The message keeps its folder; labels are additive."""
        return mail.apply_label(message_id=message_id, label=label, folder=folder)

    @mcp.tool()
    def remove_label(message_id: str, label: str, folder: str = "INBOX") -> dict:
        """Remove a Proton label from a message without moving or deleting the message."""
        return mail.remove_label(message_id=message_id, label=label, folder=folder)

    @mcp.tool()
    def unsubscribe(
        message_id: str,
        folder: str = "INBOX",
        allow_simplelogin_alias_disable: bool = False,
    ) -> dict:
        """Unsubscribe from a mailing list via its List-Unsubscribe header (one-click HTTPS or mailto).

        Prefers X-SimpleLogin-Original-List-Unsubscribe on SimpleLogin-forwarded mail and blocks
        disabling a SimpleLogin alias unless allow_simplelogin_alias_disable=true.
        """
        return mail.unsubscribe(
            message_id=message_id,
            folder=folder,
            allow_simplelogin_alias_disable=allow_simplelogin_alias_disable,
        )

    @mcp.tool()
    def archive_message(message_id: str, folder: str = "INBOX") -> dict:
        """Move one message to the configured archive folder."""
        return mail.archive_message(message_id=message_id, folder=folder)

    @mcp.tool()
    def trash_message(message_id: str, folder: str = "INBOX") -> dict:
        """Move one message to the configured trash folder."""
        return mail.trash_message(message_id=message_id, folder=folder)

    @mcp.tool()
    def mark_spam(message_id: str, folder: str = "INBOX") -> dict:
        """Move one message to the configured Spam folder."""
        return mail.mark_spam(message_id=message_id, folder=folder)

    @mcp.tool()
    def mark_not_spam(message_id: str, destination_folder: str = "INBOX") -> dict:
        """Move one message from Spam to another folder."""
        return mail.mark_not_spam(message_id=message_id, destination_folder=destination_folder)

    @mcp.tool()
    def restore_message(message_id: str, folder: str | None = None, destination_folder: str = "INBOX") -> dict:
        """Restore one message from trash or another folder."""
        return mail.restore_message(message_id=message_id, folder=folder, destination_folder=destination_folder)

    @mcp.tool()
    def permanently_delete_message(
        message_id: str, folder: str = "INBOX", confirm: bool = False, dry_run: bool = False
    ) -> dict:
        """Move one message from a writable folder through Trash, then selectively expunge it."""
        if not dry_run:
            _require_confirmation(confirm, "permanently delete this message")
        return mail.permanently_delete_message(message_id=message_id, folder=folder, dry_run=dry_run)

    @mcp.tool()
    def bulk_mark_read(message_ids: list[str], folder: str = "INBOX", dry_run: bool = False) -> dict:
        """Mark explicit message UIDs read, capped by PROTON_MCP_BULK_LIMIT."""
        return mail.bulk_mark_read(message_ids=message_ids, folder=folder, dry_run=dry_run)

    @mcp.tool()
    def bulk_mark_unread(message_ids: list[str], folder: str = "INBOX", dry_run: bool = False) -> dict:
        """Mark explicit message UIDs unread, capped by PROTON_MCP_BULK_LIMIT."""
        return mail.bulk_mark_unread(message_ids=message_ids, folder=folder, dry_run=dry_run)

    @mcp.tool()
    def bulk_star(message_ids: list[str], folder: str = "INBOX", dry_run: bool = False) -> dict:
        """Star explicit message UIDs, capped by PROTON_MCP_BULK_LIMIT."""
        return mail.bulk_star(message_ids=message_ids, folder=folder, dry_run=dry_run)

    @mcp.tool()
    def bulk_unstar(message_ids: list[str], folder: str = "INBOX", dry_run: bool = False) -> dict:
        """Unstar explicit message UIDs, capped by PROTON_MCP_BULK_LIMIT."""
        return mail.bulk_unstar(message_ids=message_ids, folder=folder, dry_run=dry_run)

    @mcp.tool()
    def bulk_move(
        message_ids: list[str], destination_folder: str, folder: str = "INBOX", dry_run: bool = False
    ) -> dict:
        """Move explicit message UIDs to another folder, capped by PROTON_MCP_BULK_LIMIT."""
        return mail.bulk_move(
            message_ids=message_ids,
            destination_folder=destination_folder,
            folder=folder,
            dry_run=dry_run,
        )

    @mcp.tool()
    def bulk_copy(
        message_ids: list[str], destination_folder: str, folder: str = "INBOX", dry_run: bool = False
    ) -> dict:
        """Copy explicit message UIDs, capped by PROTON_MCP_BULK_LIMIT."""
        return mail.bulk_copy(
            message_ids=message_ids,
            destination_folder=destination_folder,
            folder=folder,
            dry_run=dry_run,
        )

    @mcp.tool()
    def bulk_archive(message_ids: list[str], folder: str = "INBOX", dry_run: bool = False) -> dict:
        """Archive explicit message UIDs, capped by PROTON_MCP_BULK_LIMIT."""
        return mail.bulk_archive(message_ids=message_ids, folder=folder, dry_run=dry_run)

    @mcp.tool()
    def bulk_trash(message_ids: list[str], folder: str = "INBOX", dry_run: bool = False) -> dict:
        """Trash explicit message UIDs, capped by PROTON_MCP_BULK_LIMIT."""
        return mail.bulk_trash(message_ids=message_ids, folder=folder, dry_run=dry_run)

    @mcp.tool()
    def bulk_restore(
        message_ids: list[str],
        folder: str | None = None,
        destination_folder: str = "INBOX",
        dry_run: bool = False,
    ) -> dict:
        """Restore explicit message UIDs, capped by PROTON_MCP_BULK_LIMIT."""
        return mail.bulk_restore(
            message_ids=message_ids,
            folder=folder,
            destination_folder=destination_folder,
            dry_run=dry_run,
        )

    @mcp.tool()
    def bulk_permanently_delete(
        message_ids: list[str], folder: str = "INBOX", confirm: bool = False, dry_run: bool = False
    ) -> dict:
        """Move explicit UIDs through Trash and expunge them after confirmation."""
        if not dry_run:
            _require_confirmation(confirm, "permanently delete these messages")
        return mail.bulk_permanently_delete(message_ids=message_ids, folder=folder, dry_run=dry_run)

    @mcp.tool()
    def empty_trash(confirm: bool = False, dry_run: bool = False) -> dict:
        """Permanently empty the configured Trash folder after confirmation."""
        if not dry_run:
            _require_confirmation(confirm, "permanently empty Trash")
        return mail.empty_folder(folder=settings.trash_folder, dry_run=dry_run)

    @mcp.tool()
    def empty_spam(confirm: bool = False, dry_run: bool = False) -> dict:
        """Move Spam messages through Trash and expunge them after confirmation."""
        if not dry_run:
            _require_confirmation(confirm, "permanently empty Spam")
        return mail.empty_folder(folder=settings.spam_folder, dry_run=dry_run)

    @mcp.tool()
    def simplelogin_user_info() -> dict:
        """Get SimpleLogin account information."""
        return simplelogin.user_info()

    @mcp.tool()
    def simplelogin_stats() -> dict:
        """Get SimpleLogin alias and mail activity stats."""
        return simplelogin.stats()

    @mcp.tool()
    def simplelogin_list_aliases(
        page_id: int = 0,
        pinned: bool | None = None,
        disabled: bool | None = None,
        enabled: bool | None = None,
        query: str | None = None,
    ) -> dict:
        """List SimpleLogin aliases."""
        return simplelogin.list_aliases(page_id=page_id, pinned=pinned, disabled=disabled, enabled=enabled, query=query)

    @mcp.tool()
    def simplelogin_get_alias(alias_id: int) -> dict:
        """Get one SimpleLogin alias."""
        return simplelogin.get_alias(alias_id)

    @mcp.tool()
    def simplelogin_create_random_alias(
        hostname: str | None = None, mode: str | None = None, note: str | None = None
    ) -> dict:
        """Create a random SimpleLogin alias."""
        return simplelogin.create_random_alias(hostname=hostname, mode=mode, note=note)

    @mcp.tool()
    def simplelogin_get_alias_options(hostname: str | None = None) -> dict:
        """List available custom-alias suffixes, including the signed_suffix that
        simplelogin_create_custom_alias requires. Suffix signatures expire after a few
        minutes, so call this immediately before creating the alias."""
        return simplelogin.get_alias_options(hostname=hostname)

    @mcp.tool()
    def simplelogin_create_custom_alias(
        alias_prefix: str,
        signed_suffix: str,
        mailbox_ids: list[int],
        hostname: str | None = None,
        note: str | None = None,
        name: str | None = None,
    ) -> dict:
        """Create a custom SimpleLogin alias."""
        return simplelogin.create_custom_alias(
            alias_prefix=alias_prefix,
            signed_suffix=signed_suffix,
            mailbox_ids=mailbox_ids,
            hostname=hostname,
            note=note,
            name=name,
        )

    @mcp.tool()
    def simplelogin_update_alias(
        alias_id: int,
        note: str | None = None,
        mailbox_id: int | None = None,
        mailbox_ids: list[int] | None = None,
        name: str | None = None,
        disable_pgp: bool | None = None,
        pinned: bool | None = None,
    ) -> dict:
        """Update SimpleLogin alias metadata."""
        return simplelogin.update_alias(
            alias_id,
            note=note,
            mailbox_id=mailbox_id,
            mailbox_ids=mailbox_ids,
            name=name,
            disable_pgp=disable_pgp,
            pinned=pinned,
        )

    @mcp.tool()
    def simplelogin_toggle_alias(alias_id: int) -> dict:
        """Toggle a SimpleLogin alias enabled or disabled."""
        return simplelogin.toggle_alias(alias_id)

    @mcp.tool()
    def simplelogin_delete_alias(alias_id: int, confirm: bool = False) -> dict:
        """Delete a SimpleLogin alias."""
        _require_confirmation(confirm, "delete this SimpleLogin alias")
        return simplelogin.delete_alias(alias_id)

    @mcp.tool()
    def simplelogin_list_alias_contacts(alias_id: int, page_id: int = 0) -> dict:
        """List contacts for a SimpleLogin alias."""
        return simplelogin.list_alias_contacts(alias_id, page_id=page_id)

    @mcp.tool()
    def simplelogin_create_alias_contact(alias_id: int, contact: str) -> dict:
        """Create a contact for a SimpleLogin alias."""
        return simplelogin.create_alias_contact(alias_id, contact=contact)

    @mcp.tool()
    def simplelogin_list_mailboxes() -> dict:
        """List SimpleLogin mailboxes."""
        return simplelogin.list_mailboxes()

    @mcp.tool()
    def server_status() -> dict:
        """Check configured service availability without returning credentials."""
        bridge = mail.status()
        simplelogin_status: dict[str, object] = {"configured": bool(settings.simplelogin_api_key)}
        if settings.simplelogin_api_key:
            try:
                simplelogin.user_info()
                simplelogin_status["reachable"] = True
            except Exception as exc:
                simplelogin_status["reachable"] = False
                simplelogin_status["error"] = type(exc).__name__
        return {
            "version": __version__,
            "bridge": bridge,
            "simplelogin": simplelogin_status,
            "oauth_configured": bool(settings.oauth_issuer_url),
        }

    _hide_blocked_tools(mcp, guard)
    _apply_tool_annotations(mcp)
    _run_tools_in_worker_threads(mcp, deadline=settings.operation_deadline)
    return mcp


def _hide_blocked_tools(mcp, guard: OperationGuard) -> None:
    """Unregister tools the configured policy always refuses, and remember why.

    Hidden tools do not appear in list_tools; a client that calls one anyway gets a clear refusal
    naming the setting responsible (see ConnectorMCP.call_tool). The operation guard still refuses
    the underlying operation on every call path, so hiding is a convenience, not the enforcement.
    """
    tools = mcp._tool_manager._tools
    unknown = sorted(set(tools) - all_tool_names())
    if unknown:  # pragma: no cover - guarded by test_every_tool_has_a_policy_mapping
        raise RuntimeError(f"Tools missing from the security tool map: {', '.join(unknown)}")
    blocked = {}
    for name in list(tools):
        reason = guard.tool_block_reason(name)
        if reason:
            del tools[name]
            blocked[name] = reason
    mcp._connector_blocked_tools = blocked
    if blocked:
        tool_logger.info("Hiding %d tool(s) blocked by policy: %s", len(blocked), ", ".join(sorted(blocked)))


# Tools that only read state, that permanently destroy data, and that reach an external service.
# Everything not listed is treated as a non-destructive write.
_READ_TOOLS = frozenset(
    {
        "list_folders",
        "folder_status",
        "search_mail",
        "search_all_mail",
        "search_uids",
        "list_sent_recipients",
        "wait_for_mail",
        "read_mail",
        "read_thread",
        "get_headers",
        "inspect_attachments",
        "download_attachment",
        "list_labels",
        "poll_mailbox",
        "poll_aliases",
        "simplelogin_user_info",
        "simplelogin_stats",
        "simplelogin_list_aliases",
        "simplelogin_get_alias",
        "simplelogin_get_alias_options",
        "simplelogin_list_alias_contacts",
        "simplelogin_list_mailboxes",
        "server_status",
    }
)
_DESTRUCTIVE_TOOLS = frozenset(
    {
        "delete_folder",
        "delete_draft",
        "permanently_delete_message",
        "bulk_permanently_delete",
        "empty_trash",
        "empty_spam",
        "simplelogin_delete_alias",
    }
)
_OPEN_WORLD_TOOLS = frozenset(
    {
        "send_mail",
        "reply_mail",
        "reply_all",
        "forward_mail",
        "send_draft",
        "unsubscribe",
        "poll_aliases",
        "simplelogin_user_info",
        "simplelogin_stats",
        "simplelogin_list_aliases",
        "simplelogin_get_alias",
        "simplelogin_get_alias_options",
        "simplelogin_create_random_alias",
        "simplelogin_create_custom_alias",
        "simplelogin_update_alias",
        "simplelogin_toggle_alias",
        "simplelogin_delete_alias",
        "simplelogin_list_alias_contacts",
        "simplelogin_create_alias_contact",
        "simplelogin_list_mailboxes",
        "server_status",
    }
)


def _run_tools_in_worker_threads(mcp, *, deadline: float = 90.0) -> None:
    """Re-register every synchronous tool to run in a worker thread with a wall-clock deadline.

    FastMCP calls synchronous tool functions directly on the event loop, so a single Bridge
    IMAP call that stops responding would freeze the whole server — every session, every
    request — until the process is killed. Running tool bodies in anyio worker threads keeps
    the loop free; a hung call then costs one thread instead of the server.

    Socket timeouts only bound each recv, so a wedged-but-dribbling Bridge session can block
    far past PROTON_MCP_REQUEST_TIMEOUT. The deadline caps total time per operation: past it
    the caller gets a clear error instead of a silent hang. The worker thread itself cannot be
    interrupted mid-syscall; it is abandoned and exits when its socket times out.
    """
    import functools
    import inspect

    import anyio

    try:
        tools = mcp._tool_manager._tools
    except Exception:  # pragma: no cover - defensive: never fail server build over this
        return
    for tool in tools.values():
        fn = tool.fn
        if inspect.iscoroutinefunction(fn):
            continue

        def make_async(sync_fn):
            @functools.wraps(sync_fn)
            async def run_in_thread(*args, **kwargs):
                try:
                    with anyio.fail_after(deadline):
                        return await anyio.to_thread.run_sync(
                            functools.partial(sync_fn, *args, **kwargs), abandon_on_cancel=True
                        )
                except TimeoutError:
                    raise RuntimeError(
                        f"Operation exceeded the {deadline:.0f}s deadline — Proton Mail Bridge is "
                        "not responding. Retry shortly; if this persists, restart Bridge "
                        "(PROTON_MCP_OPERATION_DEADLINE adjusts the limit)."
                    ) from None

            return run_in_thread

        tool.fn = make_async(fn)
        tool.is_async = True


def _apply_tool_annotations(mcp) -> None:
    """Tag every registered tool with MCP hints (read-only / destructive / idempotent / open-world).

    Derived from the same read/write/destructive classification the operation guard uses, so clients
    can warn before destructive calls and safely batch read-only ones.
    """
    try:
        from mcp.types import ToolAnnotations

        tools = mcp._tool_manager._tools
    except Exception:  # pragma: no cover - defensive: never fail server build over annotations
        return
    for name, tool in tools.items():
        read_only = name in _READ_TOOLS
        destructive = name in _DESTRUCTIVE_TOOLS
        tool.annotations = ToolAnnotations(
            readOnlyHint=read_only,
            destructiveHint=destructive,
            idempotentHint=read_only,
            openWorldHint=name in _OPEN_WORLD_TOOLS,
        )


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run the Proton Workflow Connector.")
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    parser.add_argument("--host", default="127.0.0.1", help="Host for streamable-http transport.")
    parser.add_argument("--port", type=int, default=8765, help="Port for streamable-http transport.")
    parser.add_argument("--env-file", help="Optional .env file to load before reading settings.")
    args = parser.parse_args(argv)

    if args.env_file:
        try:
            from dotenv import load_dotenv
        except ImportError as exc:
            raise RuntimeError("python-dotenv is required for --env-file support.") from exc
        load_dotenv(args.env_file)

    settings = load_settings()
    enable_http_auth = _validate_http_security(args.transport, args.host, settings)
    server = build_server(
        settings=settings,
        host=args.host,
        port=args.port,
        enable_http_auth=enable_http_auth,
    )
    try:
        server.run(transport=args.transport)
    except KeyboardInterrupt:
        pass


def _new_fastmcp(
    FastMCP,
    name: str,
    *,
    settings: Settings,
    host: str | None,
    port: int | None,
    enable_http_auth: bool,
):
    kwargs = {"instructions": SERVER_INSTRUCTIONS}
    if host is not None:
        kwargs["host"] = host
    if port is not None:
        kwargs["port"] = port
    if settings.http_allowed_hosts:
        from mcp.server.transport_security import TransportSecuritySettings

        kwargs["transport_security"] = TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=list(settings.http_allowed_hosts),
            allowed_origins=list(settings.http_allowed_origins),
        )
    if enable_http_auth:
        from mcp.server.auth.settings import AuthSettings
        from pydantic import AnyHttpUrl

        kwargs["token_verifier"] = OIDCTokenVerifier(
            issuer_url=settings.oauth_issuer_url,
            audience=settings.oauth_audience,
            jwks_url=settings.oauth_jwks_url,
        )
        kwargs["auth"] = AuthSettings(
            issuer_url=AnyHttpUrl(settings.oauth_issuer_url),
            resource_server_url=AnyHttpUrl(settings.oauth_resource_server_url),
            required_scopes=[settings.oauth_base_scope],
            validate_token_resource=False,
        )
    server = _connector_server_class(FastMCP)(name, **kwargs)
    server._connector_bearer_token = settings.bearer_token
    return server


def _connector_server_class(FastMCP):
    """FastMCP subclass that logs every failed tool call."""

    class ConnectorMCP(FastMCP):
        # Tool name -> reason, for tools _hide_blocked_tools unregistered.
        _connector_blocked_tools: dict[str, str] = {}
        # PROTON_MCP_BEARER_TOKEN; empty means no static bearer check.
        _connector_bearer_token: str = ""

        def streamable_http_app(self):
            app = super().streamable_http_app()
            if self._connector_bearer_token:
                app.add_middleware(StaticBearerTokenMiddleware, token=self._connector_bearer_token)
            return app

        async def call_tool(self, name, arguments):
            try:
                reason = self._connector_blocked_tools.get(name)
                if reason:
                    raise OperationBlocked(f"{reason}; this tool is not available on this server")
                return await super().call_tool(name, arguments)
            except Exception as exc:
                _log_tool_failure(name, exc)
                raise

    return ConnectorMCP


def _log_tool_failure(name: str, exc: BaseException) -> None:
    """Log a failed tool call: tool name, exception type and a redacted, truncated message.

    FastMCP wraps failures in ToolError; the underlying cause is what explains the failure.
    Argument validation errors are reduced to field locations and error types, because their
    text echoes the submitted arguments (message bodies, recipients) back.
    """
    cause = exc.__cause__ if exc.__cause__ is not None else exc
    tool_logger.warning("Tool call failed: tool=%s error=%s: %s", name, type(cause).__name__, _safe_error(cause))


def _safe_error(exc: BaseException) -> str:
    errors = getattr(exc, "errors", None)
    if type(exc).__name__ == "ValidationError" and callable(errors):
        try:
            return "; ".join(
                f"{'.'.join(str(part) for part in item.get('loc', ())) or '<input>'}: {item.get('type', 'invalid')}"
                for item in errors()
            )
        except Exception:
            return "invalid arguments"
    text = " ".join(redact_text(str(exc)).split())
    if len(text) > _MAX_LOGGED_ERROR_CHARS:
        text = text[:_MAX_LOGGED_ERROR_CHARS] + "..."
    return text


def _validate_http_security(transport: str, host: str, settings: Settings) -> bool:
    if transport != "streamable-http":
        return False
    oauth_values = [settings.oauth_issuer_url, settings.oauth_audience, settings.oauth_resource_server_url]
    if any(oauth_values) and not all(oauth_values):
        raise RuntimeError(
            "OAuth requires PROTON_MCP_OAUTH_ISSUER_URL, PROTON_MCP_OAUTH_AUDIENCE, "
            "and PROTON_MCP_OAUTH_RESOURCE_SERVER_URL"
        )
    oauth_enabled = all(oauth_values)
    if oauth_enabled and settings.bearer_token:
        raise RuntimeError(
            "PROTON_MCP_BEARER_TOKEN and OAuth both use the Authorization header; configure only one of them"
        )
    if oauth_enabled:
        _require_https_or_loopback("PROTON_MCP_OAUTH_ISSUER_URL", settings.oauth_issuer_url)
        _require_https_or_loopback(
            "PROTON_MCP_OAUTH_RESOURCE_SERVER_URL",
            settings.oauth_resource_server_url,
        )
        if settings.oauth_jwks_url:
            _require_https_or_loopback("PROTON_MCP_OAUTH_JWKS_URL", settings.oauth_jwks_url)
    non_loopback = host not in {"127.0.0.1", "localhost", "::1"}
    if non_loopback and not settings.http_allowed_hosts:
        raise RuntimeError("Non-local HTTP requires PROTON_MCP_HTTP_ALLOWED_HOSTS")
    if non_loopback and not oauth_enabled and not settings.allow_unauthenticated_http:
        raise RuntimeError("Non-local HTTP requires OAuth or explicit PROTON_MCP_ALLOW_UNAUTHENTICATED_HTTP=true")
    return oauth_enabled


def _require_https_or_loopback(name: str, value: str) -> None:
    parsed = urlparse(value)
    if not parsed.hostname or parsed.scheme not in {"http", "https"}:
        raise RuntimeError(f"{name} must be an absolute HTTP or HTTPS URL")
    if parsed.hostname not in {"127.0.0.1", "localhost", "::1"} and parsed.scheme != "https":
        raise RuntimeError(f"Hosted OAuth requires an HTTPS {name}")


def _require_confirmation(confirm: bool, action: str) -> None:
    if confirm is not True:
        raise ValueError(f"Set confirm=true to {action}")
