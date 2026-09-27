from __future__ import annotations

import base64
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser

import pytest

from proton_mail_mcp.config import Settings
from proton_mail_mcp.html_sanitize import sanitize_html
from proton_mail_mcp.imap_client import BridgeMailClient, build_search_criteria


def settings(**overrides) -> Settings:
    values = {
        "bridge_username": "user@example.com",
        "bridge_password": "bridge-password",
        "bridge_email": "user@example.com",
        "imap_tls": "none",
        "smtp_tls": "none",
        "bulk_limit": 2,
    }
    values.update(overrides)
    return Settings(**values)


@pytest.mark.parametrize(
    "overrides, protocol",
    [
        ({"imap_host": "bridge.example.com", "imap_tls": "none", "allow_insecure_tls": False}, "IMAP"),
        ({"smtp_host": "bridge.example.com", "smtp_tls": "none", "allow_insecure_tls": False}, "SMTP"),
        ({"imap_host": "bridge.example.com", "imap_tls": "starttls", "allow_insecure_tls": True}, "IMAP"),
        ({"smtp_host": "bridge.example.com", "smtp_tls": "ssl", "allow_insecure_tls": True}, "SMTP"),
    ],
)
def test_client_rejects_insecure_transport_to_non_loopback_bridge(overrides, protocol):
    with pytest.raises(ValueError, match=protocol):
        BridgeMailClient(settings(**overrides))


def test_client_allows_verified_tls_to_non_loopback_bridge():
    client = BridgeMailClient(
        settings(
            imap_host="bridge.example.com",
            imap_tls="starttls",
            smtp_host="bridge.example.com",
            smtp_tls="ssl",
            allow_insecure_tls=False,
        )
    )

    assert client.settings.imap_host == "bridge.example.com"


@pytest.mark.parametrize("host", ["localhost", "bridge.localhost", "127.0.0.2", "::1"])
def test_client_allows_insecure_transport_only_for_explicit_loopback_hosts(host):
    client = BridgeMailClient(settings(imap_host=host, smtp_host=host, allow_insecure_tls=True))

    assert client.settings.imap_host == host


def message_bytes(subject: str = "Hello") -> bytes:
    return (
        f"From: Alice <alice@example.com>\r\n"
        "To: Bob <bob@example.com>\r\n"
        f"Subject: {subject}\r\n"
        "Date: Tue, 01 Jan 2030 00:00:00 +0000\r\n"
        "Message-ID: <message-1@example.com>\r\n"
        "\r\n"
        "Synthetic body.\r\n"
    ).encode()


def attachment_message_bytes() -> bytes:
    message = EmailMessage()
    message["From"] = "Alice <alice@example.com>"
    message["To"] = "user@example.com"
    message["Subject"] = "Attachment test"
    message["Message-ID"] = "<attachment@example.com>"
    message.set_content("Plain body")
    message.add_attachment(b"file contents", maintype="text", subtype="plain", filename="notes.txt")
    return message.as_bytes(policy=policy.default)


def reply_message_bytes() -> bytes:
    message = EmailMessage()
    message["From"] = "Alice <alice@example.com>"
    message["Reply-To"] = "reply@example.com"
    message["To"] = "user@example.com, team@example.com"
    message["Cc"] = "copy@example.com"
    message["Date"] = "Tue, 01 Jan 2030 00:00:00 +0000"
    message["Subject"] = "Project update"
    message["Message-ID"] = "<reply-source@example.com>"
    message["References"] = "<earlier@example.com>"
    message.set_content("Original body")
    return message.as_bytes(policy=policy.default)


class FakeIMAP:
    instances: list[FakeIMAP] = []
    fail_move = False
    messages: dict[str, bytes] = {}
    search_result = b"101 102"
    subscribe_response = ("OK", [b"subscribed"])
    unsubscribe_response = ("OK", [b"unsubscribed"])

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.commands: list[tuple] = []
        FakeIMAP.instances.append(self)

    def login(self, username: str, password: str):
        self.commands.append(("login", username, password))
        return "OK", []

    def logout(self):
        self.commands.append(("logout",))
        return "OK", []

    list_response: list = [b'(\\HasNoChildren) "/" "INBOX"', b'(\\HasNoChildren) "/" "Archive"']

    def list(self):
        self.commands.append(("list",))
        return "OK", list(FakeIMAP.list_response)

    def create(self, name):
        self.commands.append(("create", name))
        return "OK", [b"created"]

    def rename(self, name, new_name):
        self.commands.append(("rename", name, new_name))
        return "OK", [b"renamed"]

    def delete(self, name):
        self.commands.append(("delete", name))
        return "OK", [b"deleted"]

    def subscribe(self, name):
        self.commands.append(("subscribe", name))
        return FakeIMAP.subscribe_response

    def unsubscribe(self, name):
        self.commands.append(("unsubscribe", name))
        return FakeIMAP.unsubscribe_response

    def status(self, name, fields):
        self.commands.append(("status", name, fields))
        return "OK", [f"{name} (MESSAGES 12 UNSEEN 3 UIDNEXT 20 UIDVALIDITY 7)".encode()]

    def noop(self):
        self.commands.append(("noop",))
        return "OK", []

    def select(self, folder: str, readonly: bool = False):
        self.commands.append(("select", folder, readonly))
        return "OK", [b"1"]

    def uid(self, command: str, *args):
        self.commands.append(("uid", command, args))
        command = command.upper()
        if command == "SEARCH":
            return "OK", [FakeIMAP.search_result]
        if command == "FETCH":
            uid = args[0]
            raw = FakeIMAP.messages.get(uid, message_bytes(f"Message {uid}"))
            return "OK", [(f"1 (UID {uid} FLAGS (\\Seen \\Flagged))".encode(), raw)]
        if command == "STORE":
            return "OK", [b"stored"]
        if command == "EXPUNGE":
            return "OK", [b"expunged"]
        if command == "MOVE":
            if FakeIMAP.fail_move:
                return "NO", [b"move unsupported"]
            return "OK", [b"moved"]
        if command == "COPY":
            return "OK", [b"copied"]
        raise AssertionError(f"unexpected UID command: {command}")

    def append(self, mailbox, flags, date_time, message):
        self.commands.append(("append", mailbox, flags, bool(date_time), message))
        return "OK", [b"APPENDUID 1 999"]

    def expunge(self):
        self.commands.append(("expunge",))
        return "OK", [b"1"]


class FakeSMTP:
    instances: list[FakeSMTP] = []

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = port
        self.commands: list[tuple] = []
        FakeSMTP.instances.append(self)

    def login(self, username: str, password: str):
        self.commands.append(("login", username, password))

    def send_message(self, message, from_addr: str, to_addrs: list[str]):
        self.commands.append(("send_message", message.as_bytes(policy=policy.default), from_addr, to_addrs))

    def quit(self):
        self.commands.append(("quit",))


@pytest.fixture(autouse=True)
def reset_fakes():
    FakeIMAP.instances.clear()
    FakeSMTP.instances.clear()
    FakeIMAP.fail_move = False
    FakeIMAP.messages = {}
    FakeIMAP.search_result = b"101 102"
    FakeIMAP.subscribe_response = ("OK", [b"subscribed"])
    FakeIMAP.unsubscribe_response = ("OK", [b"unsubscribed"])
    FakeIMAP.list_response = [b'(\\HasNoChildren) "/" "INBOX"', b'(\\HasNoChildren) "/" "Archive"']


def test_build_search_criteria_combines_filters():
    assert build_search_criteria(query="invoice", from_="alice@example.com", unread=True, starred=False) == [
        "TEXT",
        '"invoice"',
        "FROM",
        '"alice@example.com"',
        "UNSEEN",
        "UNFLAGGED",
    ]


def test_build_search_criteria_quotes_spaces_and_special_characters():
    assert build_search_criteria(query='quarter "one" \\ draft', subject="Proton Workflow Connector test") == [
        "TEXT",
        '"quarter \\"one\\" \\\\ draft"',
        "SUBJECT",
        '"Proton Workflow Connector test"',
    ]


def test_search_mail_fetches_latest_summaries():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    results = client.search_mail(query="invoice", unread=True, limit=1)

    assert results[0]["uid"] == "102"
    assert results[0]["subject"] == "Message 102"
    commands = FakeIMAP.instances[0].commands
    assert ("uid", "SEARCH", (None, "TEXT", '"invoice"', "UNSEEN")) in commands


def test_search_quotes_folder_names_with_spaces():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    client.search_mail(folder="All Mail", limit=1)

    assert ("select", '"All Mail"', True) in FakeIMAP.instances[0].commands


def test_mark_read_sets_seen_flag():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.mark_read(message_id="123")

    assert result["updated"] is True
    assert result["verified"] is True
    assert "\\Seen" in result["flags"]
    assert ("uid", "STORE", ("123", "+FLAGS.SILENT", "(\\Seen)")) in FakeIMAP.instances[0].commands


def test_move_falls_back_to_copy_delete_when_move_unsupported():
    FakeIMAP.fail_move = True
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.move_message(message_id="123", destination_folder="Archive")

    assert result["method"] == "copy-delete"
    commands = FakeIMAP.instances[0].commands
    assert ("uid", "MOVE", ("123", '"Archive"')) in commands
    assert ("uid", "COPY", ("123", '"Archive"')) in commands
    assert ("uid", "STORE", ("123", "+FLAGS.SILENT", "(\\Deleted)")) in commands
    assert ("uid", "EXPUNGE", ("123",)) in commands
    assert ("expunge",) not in commands


def test_permanent_delete_expunge_targets_only_requested_uid():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.permanently_delete_message(message_id="123", folder="Trash")

    assert result == {"permanently_deleted": True, "message_ids": ["123"], "via_folder": "Trash"}
    commands = FakeIMAP.instances[0].commands
    assert ("uid", "STORE", ("123", "+FLAGS.SILENT", "(\\Deleted)")) in commands
    assert ("uid", "EXPUNGE", ("123",)) in commands
    assert ("expunge",) not in commands


def test_permanent_delete_moves_to_trash_before_expunge():
    FakeIMAP.messages["123"] = message_bytes()
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.permanently_delete_message(message_id="123", folder="INBOX")

    assert result == {
        "permanently_deleted": True,
        "message_ids": ["123"],
        "trash_message_ids": ["102"],
        "via_folder": "Trash",
    }
    commands = [command for instance in FakeIMAP.instances for command in instance.commands]
    assert ("uid", "MOVE", ("123", '"Trash"')) in commands
    assert ("uid", "EXPUNGE", ("102",)) in commands
    assert ("uid", "EXPUNGE", ("123",)) not in commands


def test_update_draft_creates_replacement_before_deleting_original():
    client = BridgeMailClient(settings())
    calls = []

    def create_draft(**kwargs):
        calls.append(("create", kwargs))
        return {"created": True}

    def delete_draft(**kwargs):
        calls.append(("delete", kwargs))
        return {"permanently_deleted": True}

    client.create_draft = create_draft
    client.delete_draft = delete_draft
    client._uid_exists = lambda **kwargs: False

    result = client.update_draft(message_id="123", to="alice@example.com", subject="Updated", text="Body")

    assert [name for name, _ in calls] == ["create", "delete"]
    assert result["updated"] is True


def test_bulk_limit_is_enforced():
    client = BridgeMailClient(settings(bulk_limit=2), imap_factory=FakeIMAP)

    with pytest.raises(ValueError, match="Bulk operation exceeds limit"):
        client.bulk_mark_read(message_ids=["1", "2", "3"])


def test_send_mail_formats_recipients_and_removes_bcc_header():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    result = client.send_mail(
        to=["alice@example.com"],
        cc="team@example.com",
        bcc="hidden@example.com",
        subject="Test",
        text="Synthetic body",
    )

    assert result["recipients"] == ["alice@example.com", "team@example.com", "hidden@example.com"]
    sent = FakeSMTP.instances[0].commands[1]
    parsed = BytesParser(policy=policy.default).parsebytes(sent[1])
    assert parsed["To"] == "alice@example.com"
    assert parsed["Cc"] == "team@example.com"
    assert parsed["Bcc"] is None


def test_sanitize_html_strips_active_content_and_reports_changes():
    dirty = (
        '<p onclick="steal()">Hi</p>'
        "<script>alert(1)</script>"
        "<style>body{display:none}</style>"
        '<a href="javascript:alert(1)">link</a>'
        '<img src="data:text/html,payload">'
    )

    clean, active = sanitize_html(dirty)
    unchanged, clean_active = sanitize_html("<p>Safe</p>")

    assert active is True
    assert clean_active is False
    assert unchanged == "<p>Safe</p>"
    assert "onclick" not in clean
    assert "<script" not in clean
    assert "<style" not in clean
    assert "javascript:" not in clean
    assert "data:text" not in clean


def test_send_mail_dry_run_previews_without_smtp_or_active_html():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    result = client.send_mail(
        to="alice@example.com",
        subject="Preview",
        text="Body",
        html='<p onclick="x()">Body</p>',
        dry_run=True,
    )

    assert result["dry_run"] is True
    assert result["would_send"] is True
    assert result["kind"] == "send"
    assert result["html_sanitized"] is True
    assert result["recipients"] == ["alice@example.com"]
    assert FakeSMTP.instances == []


def test_trusted_html_skips_sanitization():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    result = client.send_mail(
        to="alice@example.com",
        subject="Trusted",
        text="Body",
        html='<p onclick="x()">Body</p>',
        trusted_html=True,
    )

    assert result["html_sanitized"] is False
    sent = BytesParser(policy=policy.default).parsebytes(FakeSMTP.instances[0].commands[1][1])
    assert 'onclick="x()"' in sent.get_body(preferencelist=("html",)).get_content()


def test_folder_management_and_status():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    client.create_folder(name="Folders/Projects")
    client.rename_folder(name="Folders/Projects", new_name="Folders/Current")
    client.subscribe_folder(name="Folders/Current")
    client.unsubscribe_folder(name="Folders/Current")
    result = client.folder_status(name="Folders/Current")
    client.delete_folder(name="Folders/Current")

    assert result == {
        "folder": "Folders/Current",
        "messages": 12,
        "unseen": 3,
        "uidnext": 20,
        "uidvalidity": 7,
    }


def test_folder_subscriptions_are_idempotent():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)
    FakeIMAP.subscribe_response = ("NO", [b"already subscribed to this mailbox"])
    FakeIMAP.unsubscribe_response = ("NO", [b"not subscribed to this mailbox"])

    subscribed = client.subscribe_folder(name="Folders/Current")
    unsubscribed = client.unsubscribe_folder(name="Folders/Current")

    assert subscribed == {"subscribed": True, "folder": "Folders/Current", "changed": False}
    assert unsubscribed == {"unsubscribed": True, "folder": "Folders/Current", "changed": False}


def test_attachment_inspection_download_and_send():
    FakeIMAP.messages["77"] = attachment_message_bytes()
    client = BridgeMailClient(
        settings(bridge_sender_addresses=("mail@example.com",)),
        imap_factory=FakeIMAP,
        smtp_factory=FakeSMTP,
    )

    metadata = client.inspect_attachments(message_id="77")
    downloaded = client.download_attachment(message_id="77", attachment_index=0)
    result = client.send_mail(
        to="alice@example.com",
        subject="With attachment",
        text="Body",
        from_address="mail@example.com",
        attachments=[
            {
                "filename": "hello.txt",
                "content_type": "text/plain",
                "content_base64": base64.b64encode(b"hello").decode(),
            }
        ],
    )

    assert metadata[0]["filename"] == "notes.txt"
    assert metadata[0]["index"] == 0
    assert base64.b64decode(downloaded["content_base64"]) == b"file contents"
    assert result["sender"] == "mail@example.com"
    sent = BytesParser(policy=policy.default).parsebytes(FakeSMTP.instances[0].commands[1][1])
    attachment = next(sent.iter_attachments())
    assert attachment.get_filename() == "hello.txt"
    assert attachment.get_payload(decode=True) == b"hello"


def test_send_rejects_unconfigured_sender_and_header_injection():
    client = BridgeMailClient(settings(), smtp_factory=FakeSMTP)

    with pytest.raises(ValueError, match="not configured"):
        client.send_mail(to="alice@example.com", subject="Test", text="Body", from_address="other@example.com")
    with pytest.raises(ValueError, match="newline"):
        client.send_mail(to="alice@example.com", subject="Bad\nBcc: hidden@example.com", text="Body")
    with pytest.raises(ValueError, match="Invalid recipient"):
        client.send_mail(to="not-an-address", subject="Test", text="Body")


def test_reply_all_preserves_thread_headers_and_excludes_sender():
    FakeIMAP.messages["55"] = reply_message_bytes()
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    result = client.reply_mail(message_id="55", text="My reply", reply_all=True)

    assert result["recipients"] == ["reply@example.com", "team@example.com", "copy@example.com"]
    sent = BytesParser(policy=policy.default).parsebytes(FakeSMTP.instances[0].commands[1][1])
    assert sent["Subject"] == "Re: Project update"
    assert sent["In-Reply-To"] == "<reply-source@example.com>"
    assert sent["References"] == "<earlier@example.com> <reply-source@example.com>"
    assert "Original body" in sent.get_body(preferencelist=("plain",)).get_content()


def test_reply_mail_dry_run_previews_without_smtp():
    FakeIMAP.messages["55"] = reply_message_bytes()
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    result = client.reply_mail(
        message_id="55",
        text="My reply",
        html='<p onclick="x()">My reply</p>',
        dry_run=True,
    )

    assert result["dry_run"] is True
    assert result["kind"] == "reply"
    assert result["html_sanitized"] is True
    assert FakeSMTP.instances == []


def test_forward_includes_original_attachment():
    FakeIMAP.messages["77"] = attachment_message_bytes()
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    client.forward_mail(message_id="77", to="bob@example.com", text="See attached")

    sent = BytesParser(policy=policy.default).parsebytes(FakeSMTP.instances[0].commands[1][1])
    assert sent["Subject"] == "Fwd: Attachment test"
    assert next(sent.iter_attachments()).get_filename() == "notes.txt"


def test_search_all_mail_deduplicates_message_ids():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.search_all_mail(query="Message", limit=10)

    assert len(result["messages"]) == 1
    assert result["folders_searched"] == ["INBOX", "Archive"]


def test_content_trust_marks_read_and_summary_results_untrusted():
    FakeIMAP.messages["101"] = message_bytes()
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    read = client.read_mail(message_id="101")
    search = client.search_mail(limit=1)

    assert read["content_trust"] == "untrusted"
    assert search[0]["content_trust"] == "untrusted"


def test_search_all_mail_validates_folders_and_global_limit():
    client = BridgeMailClient(settings(search_all_limit=5), imap_factory=FakeIMAP)

    with pytest.raises(ValueError, match="Unknown"):
        client.search_all_mail(folders=["Missing"], limit=5)
    with pytest.raises(ValueError, match="between 0 and 5"):
        client.search_all_mail(limit=6)


def test_bulk_actions_and_empty_folder_use_explicit_uids():
    client = BridgeMailClient(settings(bulk_limit=3), imap_factory=FakeIMAP)

    client.bulk_star(message_ids=["1", "2"])
    copied = client.bulk_copy(message_ids=["1", "2"], destination_folder="Archive")
    deleted = client.bulk_permanently_delete(message_ids=["1", "2"], folder="Trash")
    emptied = client.empty_folder(folder="Trash")

    assert copied["count"] == 2
    assert deleted["count"] == 2
    assert emptied["count"] == 2
    commands = [command for instance in FakeIMAP.instances for command in instance.commands]
    assert ("uid", "EXPUNGE", ("1,2",)) in commands


def test_bulk_dry_run_validates_uids_without_mutating():
    client = BridgeMailClient(settings(bulk_limit=3), imap_factory=FakeIMAP)

    marked = client.bulk_mark_read(message_ids=["1", "2"], dry_run=True)
    moved = client.bulk_move(message_ids=["1", "2"], destination_folder="Archive", dry_run=True)

    assert marked == {
        "dry_run": True,
        "would_affect": ["1", "2"],
        "count": 2,
        "operation": "bulk_mark_read",
    }
    assert moved["dry_run"] is True
    assert moved["operation"] == "bulk_move"
    assert moved["destination_folder"] == "Archive"
    assert FakeIMAP.instances == []


def test_destructive_dry_run_reports_targets_without_mutating():
    FakeIMAP.search_result = b"1 2"
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    single = client.permanently_delete_message(message_id="9", dry_run=True)
    bulk = client.bulk_permanently_delete(message_ids=["1", "2"], dry_run=True)
    emptied = client.empty_folder(folder="Trash", dry_run=True)

    assert single == {
        "dry_run": True,
        "would_affect": ["9"],
        "count": 1,
        "operation": "permanently_delete_message",
    }
    assert bulk["operation"] == "bulk_permanently_delete"
    assert bulk["would_affect"] == ["1", "2"]
    assert emptied["operation"] == "empty_folder"
    assert emptied["would_affect"] == ["1", "2"]
    commands = [command for instance in FakeIMAP.instances for command in instance.commands]
    assert not any(command[0] == "uid" and command[1] in {"STORE", "EXPUNGE"} for command in commands)


def test_empty_trash_batches_expunges_at_bulk_limit():
    FakeIMAP.search_result = b"1 2 3 4 5"
    client = BridgeMailClient(settings(bulk_limit=2), imap_factory=FakeIMAP)

    result = client.empty_folder(folder="Trash")

    assert result["count"] == 5
    commands = [command for instance in FakeIMAP.instances for command in instance.commands]
    assert ("uid", "EXPUNGE", ("1,2",)) in commands
    assert ("uid", "EXPUNGE", ("3,4",)) in commands
    assert ("uid", "EXPUNGE", ("5",)) in commands


def test_empty_spam_moves_each_message_through_trash():
    FakeIMAP.search_result = b"1 2"
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)
    calls = []
    client.permanently_delete_message = lambda **kwargs: calls.append(kwargs)

    result = client.empty_folder(folder="Spam")

    assert result["count"] == 2
    assert calls == [
        {"message_id": "1", "folder": "Spam"},
        {"message_id": "2", "folder": "Spam"},
    ]


def test_bulk_permanent_delete_moves_non_trash_messages_individually():
    client = BridgeMailClient(settings())
    calls = []
    client.permanently_delete_message = lambda **kwargs: calls.append(kwargs)

    result = client.bulk_permanently_delete(message_ids=["1", "2"], folder="INBOX")

    assert result["count"] == 2
    assert calls == [
        {"message_id": "1", "folder": "INBOX"},
        {"message_id": "2", "folder": "INBOX"},
    ]


def test_send_draft_sends_then_deletes_exact_uid():
    draft = EmailMessage()
    draft["From"] = "user@example.com"
    draft["To"] = "alice@example.com"
    draft["Subject"] = "Draft"
    draft["Message-ID"] = "<draft@example.com>"
    draft.set_content("Draft body")
    FakeIMAP.messages["88"] = draft.as_bytes(policy=policy.default)
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    result = client.send_draft(message_id="88")

    assert result["sent"] is True
    assert result["draft_deleted"] is True
    commands = [command for instance in FakeIMAP.instances for command in instance.commands]
    assert ("uid", "MOVE", ("88", '"Trash"')) in commands
    assert ("uid", "EXPUNGE", ("102",)) in commands


def test_send_draft_accepts_draft_already_removed_after_smtp():
    draft = EmailMessage()
    draft["From"] = "user@example.com"
    draft["To"] = "alice@example.com"
    draft["Subject"] = "Draft"
    draft.set_content("Draft body")
    FakeIMAP.messages["88"] = draft.as_bytes(policy=policy.default)
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)
    client.delete_draft = lambda **kwargs: (_ for _ in ()).throw(RuntimeError("already removed"))
    client._uid_exists = lambda **kwargs: False

    result = client.send_draft(message_id="88")

    assert result["sent"] is True
    assert result["draft_deleted"] is True
    assert result["draft_delete_method"] == "already-removed"


def test_draft_deletion_retries_until_uid_is_absent(monkeypatch):
    client = BridgeMailClient(settings())
    delete_calls = []
    existence_checks = iter([True, False])
    client.delete_draft = lambda **kwargs: delete_calls.append(kwargs)
    client._uid_exists = lambda **kwargs: next(existence_checks)
    monkeypatch.setattr("proton_mail_mcp.imap_client.time.sleep", lambda seconds: None)

    result = client._delete_draft_and_confirm(message_id="88", folder="Drafts")

    assert result == "deleted"
    assert len(delete_calls) == 2


def test_draft_deletion_accepts_bridge_message_does_not_exist():
    client = BridgeMailClient(settings())
    client.delete_draft = lambda **kwargs: (_ for _ in ()).throw(
        RuntimeError("failed to unlabel messages: Message does not exist (Code=2501, Status=0)")
    )
    client._uid_exists = lambda **kwargs: (_ for _ in ()).throw(AssertionError("existence check should not run"))

    result = client._delete_draft_and_confirm(message_id="88", folder="Drafts")

    assert result == "already-removed"


def test_bridge_status_checks_imap_and_smtp():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    assert client.status() == {"imap": True, "smtp": True}


def test_bridge_connections_use_request_timeout(monkeypatch):
    captured = {}

    def imap_factory(host, port, **kwargs):
        captured["imap"] = (host, port, kwargs)
        return object()

    def smtp_factory(host, port, **kwargs):
        captured["smtp"] = (host, port, kwargs)
        return object()

    monkeypatch.setattr("proton_mail_mcp.imap_client.imaplib.IMAP4", imap_factory)
    monkeypatch.setattr("smtplib.SMTP", smtp_factory)
    client = BridgeMailClient(settings(request_timeout=12.5))

    client._open_imap()
    client._open_smtp()

    assert captured["imap"] == ("127.0.0.1", 1143, {"timeout": 12.5})
    assert captured["smtp"] == ("127.0.0.1", 1025, {"timeout": 12.5})


# --- v1.2: richer search, labels, headers, drafts, unsubscribe -----------------------------

from proton_mail_mcp.imap_client import _parse_authentication, _parse_list_unsubscribe  # noqa: E402


def _headers_bytes(extra: str) -> bytes:
    return (
        "From: News <news@list.example>\r\n"
        "To: user@example.com\r\n"
        "Subject: Weekly\r\n"
        "Date: Tue, 01 Jan 2030 00:00:00 +0000\r\n"
        "Message-ID: <n1@list.example>\r\n" + extra + "\r\nbody\r\n"
    ).encode()


AUTH_EXTRA = (
    "Authentication-Results: mail.protonmail.ch; dmarc=pass (p=reject) header.from=list.example; "
    "dkim=pass; spf=pass\r\n"
    "X-Pm-Origin: external\r\n"
    "X-Pm-Content-Encryption: on-delivery\r\n"
    "X-Pm-Spamscore: 0\r\n"
    "List-Unsubscribe: <https://list.example/unsub?u=1>, <mailto:unsub@list.example?subject=stop>\r\n"
    "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
)


def test_build_search_criteria_size_and_attachment():
    assert build_search_criteria(larger=1000, smaller=5000, has_attachment=True) == [
        "LARGER",
        "1000",
        "SMALLER",
        "5000",
        "HEADER",
        "Content-Type",
        '"multipart/mixed"',
    ]
    assert build_search_criteria(has_attachment=False) == ["NOT", "HEADER", "Content-Type", '"multipart/mixed"']


def test_apply_label_copies_into_label_mailbox():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.apply_label(message_id="101", label="Receipts", folder="INBOX")

    assert result == {
        "labeled": True,
        "message_ids": ["101"],
        "label": "Labels/Receipts",
        "folder": "INBOX",
        "verified": True,
    }
    commands = [command for instance in FakeIMAP.instances for command in instance.commands]
    assert ("uid", "COPY", ("101", '"Labels/Receipts"')) in commands
    assert ("select", '"INBOX"', False) in commands  # writable select


def test_remove_label_expunges_copy_from_label_mailbox():
    FakeIMAP.messages = {"101": message_bytes()}
    FakeIMAP.search_result = b"55"  # UID of the copy inside the label mailbox
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.remove_label(message_id="101", label="Receipts", folder="INBOX")

    assert result["unlabeled"] is True and result["changed"] is True
    remove_conn = FakeIMAP.instances[-1]
    assert any(c[0] == "uid" and c[1] == "STORE" and c[2][0] == "55" for c in remove_conn.commands)
    assert any(c[0] == "uid" and c[1] == "EXPUNGE" for c in remove_conn.commands)


def test_remove_label_no_change_when_message_not_labeled():
    FakeIMAP.messages = {"101": message_bytes()}
    FakeIMAP.search_result = b""  # not present in the label mailbox
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.remove_label(message_id="101", label="Receipts", folder="INBOX")

    assert result["changed"] is False
    assert not any(c[0] == "uid" and c[1] == "EXPUNGE" for c in FakeIMAP.instances[-1].commands)


def test_list_labels_returns_only_label_mailboxes():
    FakeIMAP.list_response = [
        b'(\\HasNoChildren) "/" "INBOX"',
        b'(\\Noselect) "/" "Labels"',
        b'(\\HasNoChildren) "/" "Labels/Receipts"',
        b'(\\HasNoChildren) "/" "Folders/Work"',
    ]
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    labels = client.list_labels()

    assert labels == [{"name": "Receipts", "mailbox": "Labels/Receipts", "flags": ["\\HasNoChildren"]}]


def test_get_headers_parses_auth_encryption_and_unsubscribe():
    FakeIMAP.messages = {"101": _headers_bytes(AUTH_EXTRA)}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.get_headers(message_id="101")

    auth = result["authentication"]
    assert auth["dmarc"] == "pass" and auth["dkim"] == "pass" and auth["spf"] == "pass"
    assert auth["encryption"] == "on-delivery" and auth["origin"] == "external"
    unsub = result["list_unsubscribe"]
    assert unsub["one_click"] is True
    assert {m["type"] for m in unsub["methods"]} == {"http", "mailto"}
    assert result["headers"]["Subject"] == "Weekly"


def test_parse_helpers_handle_missing_headers():
    empty = BytesParser(policy=policy.default).parsebytes(_headers_bytes(""))
    assert _parse_list_unsubscribe(empty) == {"present": False, "one_click": False, "methods": []}
    assert _parse_authentication(empty)["dmarc"] is None


def test_connect_failure_names_bridge_and_endpoint():
    def refusing_factory(host, port):
        raise ConnectionRefusedError(111, "Connection refused")

    client = BridgeMailClient(settings(), imap_factory=refusing_factory)

    with pytest.raises(RuntimeError, match=r"is Bridge running\?") as excinfo:
        client.list_folders()
    assert "127.0.0.1" in str(excinfo.value)


def test_fetch_retries_when_bridge_omits_the_message_literal(monkeypatch):
    # Bridge occasionally answers an OK FETCH with no literal right after another
    # session touches the mailbox; the fetch must retry instead of failing outright.
    from types import SimpleNamespace

    from proton_mail_mcp import imap_client
    from proton_mail_mcp.imap_client import _fetch_message_data

    monkeypatch.setattr(imap_client.time, "sleep", lambda _seconds: None)
    responses = [("OK", [None]), ("OK", [(b"1 (UID 7 FLAGS (\\Seen))", b"Subject: hi\r\n\r\nbody")])]
    conn = SimpleNamespace(uid=lambda *_args: responses.pop(0))

    raw, data = _fetch_message_data(conn, "7", "(BODY.PEEK[])")

    assert raw.startswith(b"Subject: hi")
    assert data[0][1] == raw


def test_fetch_raises_after_repeated_empty_responses(monkeypatch):
    from types import SimpleNamespace

    from proton_mail_mcp import imap_client
    from proton_mail_mcp.imap_client import _fetch_message_data

    monkeypatch.setattr(imap_client.time, "sleep", lambda _seconds: None)
    calls = []
    conn = SimpleNamespace(uid=lambda *args: (calls.append(args), ("OK", [None]))[1])

    with pytest.raises(RuntimeError, match="moved or deleted"):
        _fetch_message_data(conn, "7", "(BODY.PEEK[])")
    assert len(calls) == 3


def test_draft_reply_saves_to_drafts_without_sending():
    FakeIMAP.messages = {"101": reply_message_bytes()}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    result = client.draft_reply(message_id="101", text="thanks")

    assert result["drafted"] is True and result["folder"] == "Drafts"
    assert FakeSMTP.instances == []  # nothing was sent
    assert any(c[0] == "append" and c[1] == '"Drafts"' for c in FakeIMAP.instances[-1].commands)


def test_draft_forward_saves_to_drafts_without_sending():
    FakeIMAP.messages = {"101": reply_message_bytes()}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    result = client.draft_forward(message_id="101", to="dest@example.com")

    assert result["drafted"] is True and result["forwarded"] is True
    assert FakeSMTP.instances == []
    assert any(c[0] == "append" for c in FakeIMAP.instances[-1].commands)


def test_unsubscribe_via_mailto_sends_from_account():
    FakeIMAP.messages = {"101": _headers_bytes("List-Unsubscribe: <mailto:unsub@list.example?subject=stop>\r\n")}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    result = client.unsubscribe(message_id="101")

    assert result["method"] == "mailto"
    assert result["target"] == "unsub@list.example"
    assert result["subject"] == "stop"
    assert len(FakeSMTP.instances) == 1  # an unsubscribe email was sent


def test_unsubscribe_prefers_https_one_click(monkeypatch):
    import sys
    import types

    calls = {}

    class FakeResponse:
        status_code = 202

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, data=None, headers=None):
            calls["url"] = url
            calls["data"] = data
            return FakeResponse()

    fake_httpx = types.SimpleNamespace(Client=FakeClient, HTTPError=Exception)
    monkeypatch.setitem(sys.modules, "httpx", fake_httpx)

    extra = (
        "List-Unsubscribe: <https://list.example/unsub?u=1>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
    )
    FakeIMAP.messages = {"101": _headers_bytes(extra)}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    result = client.unsubscribe(message_id="101")

    assert result["method"] == "http-one-click"
    assert result["status_code"] == 202
    assert calls["url"] == "https://list.example/unsub?u=1"
    assert calls["data"] == {"List-Unsubscribe": "One-Click"}
    assert FakeSMTP.instances == []  # HTTP path, no email sent


# --- Bucket 3: IMAP IDLE ---------------------------------------------------------------------


class FakeIdleConn:
    def __init__(self, host, port, activity):
        self._activity = activity
        self.commands = []

    def login(self, username, password):
        return "OK", []

    def logout(self):
        return "OK", []

    def select(self, folder, readonly=False):
        self.commands.append(("select", folder, readonly))
        return "OK", [b"1"]

    def idle(self, duration):
        responses = [("EXISTS", b"1")] if self._activity else []

        class Idler:
            def __enter__(self_inner):
                return iter(responses)

            def __exit__(self_inner, *args):
                return False

        return Idler()


class NoIdleConn:
    def login(self, username, password):
        return "OK", []

    def logout(self):
        return "OK", []


def test_idle_wait_returns_true_on_activity():
    client = BridgeMailClient(settings(), imap_factory=lambda h, p: FakeIdleConn(h, p, activity=True))
    assert client.idle_wait(folder="INBOX", timeout=5) is True


def test_idle_wait_returns_true_on_timeout_without_activity():
    client = BridgeMailClient(settings(), imap_factory=lambda h, p: FakeIdleConn(h, p, activity=False))
    assert client.idle_wait(folder="INBOX", timeout=5) is True


def test_idle_wait_falls_back_when_idle_unsupported():
    client = BridgeMailClient(settings(), imap_factory=lambda h, p: NoIdleConn())
    assert client.idle_wait(folder="INBOX", timeout=5) is False


# --- Sorter support: classification headers, UID-only search, Sent recipients ----------------


def bulk_message_bytes() -> bytes:
    return (
        "From: Shop <deals@shop.example>\r\n"
        "To: user@example.com\r\n"
        "Cc: Friend <friend@example.com>\r\n"
        "Subject: Sale\r\n"
        "Date: Tue, 01 Jan 2030 00:00:00 +0000\r\n"
        "Message-ID: <sale@shop.example>\r\n"
        "List-Unsubscribe: <https://shop.example/unsub>,\r\n <mailto:unsub@shop.example>\r\n"
        "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
        "Precedence: bulk\r\n"
        f"Feedback-ID: {'x' * 300}\r\n"
        "\r\n"
    ).encode()


def _fetch_items(instance) -> list[str]:
    return [command[2][1] for command in instance.commands if command[:2] == ("uid", "FETCH")]


def test_search_mail_default_summary_fetch_is_unchanged():
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.search_mail(limit=1)

    assert _fetch_items(FakeIMAP.instances[0]) == ["(BODY.PEEK[HEADER.FIELDS (SUBJECT FROM TO DATE MESSAGE-ID)] FLAGS)"]
    assert "headers" not in result[0] and "cc" not in result[0]


def test_search_mail_include_headers_returns_present_bulk_fields_only():
    FakeIMAP.messages = {"102": bulk_message_bytes()}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.search_mail(limit=1, include_headers=True)[0]

    fetched = _fetch_items(FakeIMAP.instances[0])[0]
    assert fetched.startswith("(BODY.PEEK[HEADER.FIELDS (SUBJECT FROM TO DATE MESSAGE-ID CC LIST-UNSUBSCRIBE")
    assert "BODY.PEEK[]" not in fetched and "RFC822" not in fetched
    assert result["subject"] == "Sale"
    assert result["cc"] == "Friend <friend@example.com>"
    assert result["headers"]["list-unsubscribe"] == "<https://shop.example/unsub>, <mailto:unsub@shop.example>"
    assert result["headers"]["list-unsubscribe-post"] == "List-Unsubscribe=One-Click"
    assert result["headers"]["precedence"] == "bulk"
    assert len(result["headers"]["feedback-id"]) == 200
    assert "list-id" not in result["headers"] and "cc" not in result["headers"]


def test_poll_and_search_all_pass_include_headers_through():
    FakeIMAP.messages = {"101": bulk_message_bytes(), "102": bulk_message_bytes()}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    polled = client.poll_folder(last_uid=10, uid_validity=7, include_headers=True)
    searched = client.search_all_mail(folders=["INBOX"], limit=5, include_headers=True)

    assert [message["headers"]["precedence"] for message in polled["messages"]] == ["bulk", "bulk"]
    assert searched["messages"][0]["headers"]["precedence"] == "bulk"


def test_search_uids_returns_sorted_uids_without_fetching():
    FakeIMAP.search_result = b"9 3 12"
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.search_uids(folder="Folders/News", before="01-Sep-2026")

    assert result == {"folder": "Folders/News", "uids": ["3", "9", "12"], "count": 3, "total": 3}
    commands = FakeIMAP.instances[0].commands
    assert ("select", '"Folders/News"', True) in commands
    assert ("uid", "SEARCH", (None, "BEFORE", "01-Sep-2026")) in commands
    assert not _fetch_items(FakeIMAP.instances[0])


def test_search_uids_defaults_to_all_and_filters_within_and_limit():
    FakeIMAP.search_result = b"1 2 3 4"
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    within = client.search_uids(within=["4", "2", "77"])
    limited = client.search_uids(limit=2)

    assert ("uid", "SEARCH", (None, "ALL")) in FakeIMAP.instances[0].commands
    assert within["uids"] == ["2", "4"]
    assert limited == {"folder": "INBOX", "uids": ["1", "2"], "count": 2, "total": 4}
    with pytest.raises(ValueError):
        client.search_uids(within=["not-a-uid"])


def test_search_uids_treats_bridge_missing_message_refusal_as_empty(monkeypatch):
    def refuse(self, command, *args):
        return "NO", [b"no such message"]

    monkeypatch.setattr(FakeIMAP, "uid", refuse)
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    assert client.search_uids(folder="Folders/Codes") == {"folder": "Folders/Codes", "uids": [], "count": 0, "total": 0}


class SentIMAP(FakeIMAP):
    uidnext = 13
    uidvalidity = 7
    sent: dict[str, bytes] = {}

    def status(self, name, fields):
        self.commands.append(("status", name, fields))
        count = len(SentIMAP.sent)
        return "OK", [
            f"{name} (MESSAGES {count} UIDNEXT {SentIMAP.uidnext} UIDVALIDITY {SentIMAP.uidvalidity})".encode()
        ]

    def uid(self, command, *args):
        self.commands.append(("uid", command, args))
        if command == "SEARCH":
            start = int(args[2].split(":")[0])
            return "OK", [" ".join(uid for uid in SentIMAP.sent if int(uid) >= start).encode()]
        if command == "FETCH":
            data: list = []
            for index, uid in enumerate(args[0].split(","), 1):
                data.append(
                    (
                        f"{index} (UID {uid} BODY[HEADER.FIELDS (FROM TO CC BCC SUBJECT)] {{1}}".encode(),
                        SentIMAP.sent[uid],
                    )
                )
                data.append(b")")
            return "OK", data
        raise AssertionError(command)


def sent_bytes(to: str, cc: str = "", subject: str = "Hi") -> bytes:
    cc_line = f"Cc: {cc}\r\n" if cc else ""
    return f"From: Me <ME@example.com>\r\nTo: {to}\r\n{cc_line}Subject: {subject}\r\n\r\n".encode()


@pytest.fixture
def sent_folder():
    SentIMAP.uidnext = 13
    SentIMAP.uidvalidity = 7
    SentIMAP.sent = {
        "10": sent_bytes("Alice <Alice@Example.com>", cc="bob@example.com, alice@example.com"),
        "11": sent_bytes("unsubscribe@list.example", subject="unsubscribe"),
        "12": sent_bytes("carol@example.com"),
    }
    return SentIMAP


def test_list_sent_recipients_fetches_header_fields_in_one_command(sent_folder):
    client = BridgeMailClient(settings(), imap_factory=sent_folder)

    result = client.list_sent_recipients(limit=2)

    assert result["folder"] == "Sent"
    assert result["messages"] == [
        {"sender": "me@example.com", "recipients": ["alice@example.com", "bob@example.com"], "subject": "Hi"},
        {"sender": "me@example.com", "recipients": ["unsubscribe@list.example"], "subject": "unsubscribe"},
    ]
    assert (result["cursor_uid"], result["uid_validity"], result["more"], result["reset"]) == (11, 7, True, False)
    fetches = [command for command in sent_folder.instances[0].commands if command[:2] == ("uid", "FETCH")]
    assert fetches == [("uid", "FETCH", ("10,11", "(BODY.PEEK[HEADER.FIELDS (FROM TO CC BCC SUBJECT)])"))]

    following = client.list_sent_recipients(since_uid=11, uid_validity=7)
    assert [message["recipients"] for message in following["messages"]] == [["carol@example.com"]]
    assert (following["cursor_uid"], following["more"]) == (12, False)


def test_list_sent_recipients_is_empty_at_head_and_rescans_after_reset(sent_folder):
    client = BridgeMailClient(settings(), imap_factory=sent_folder)

    at_head = client.list_sent_recipients(since_uid=12, uid_validity=7)
    assert at_head["messages"] == [] and at_head["cursor_uid"] == 12
    assert not any(command[:2] == ("uid", "SEARCH") for command in sent_folder.instances[-1].commands)

    sent_folder.uidvalidity = 8
    reset = client.list_sent_recipients(since_uid=12, uid_validity=7)
    assert reset["reset"] is True
    assert len(reset["messages"]) == 3 and reset["uid_validity"] == 8


def test_list_sent_recipients_validates_arguments(sent_folder):
    client = BridgeMailClient(settings(), imap_factory=sent_folder)

    with pytest.raises(ValueError):
        client.list_sent_recipients(limit=0)
    with pytest.raises(ValueError):
        client.list_sent_recipients(since_uid=-1)
