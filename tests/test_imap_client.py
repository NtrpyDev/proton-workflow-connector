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
            data: list = []
            for index, uid in enumerate(str(args[0]).split(","), 1):
                raw = FakeIMAP.messages.get(uid, message_bytes(f"Message {uid}"))
                data.append(
                    (
                        f"{index} (UID {uid} FLAGS (\\Seen \\Flagged) RFC822.SIZE {len(raw)})".encode(),
                        raw,
                    )
                )
            return "OK", data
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


@pytest.mark.parametrize(
    "payload",
    [
        '<a href="jav&#x61;script:alert(1)">click</a>',
        '<a href="javascript&#58;alert(1)">click</a>',
        '<a href="&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;alert(1)">click</a>',
        '<a href="java&#x09;script:alert(1)">click</a>',
        '<img src="d&#97;ta:text/html,payload">',
        "<a href='vb&#115;cript:msgbox(1)'>click</a>",
        '<p style="background:url(jav&#x61;script:alert(1))">hi</p>',
    ],
)
def test_sanitize_html_blocks_html_entity_encoded_dangerous_uris(payload):
    clean, active = sanitize_html(payload)

    assert active is True
    assert "alert(1)" not in clean
    assert "msgbox(1)" not in clean
    assert "payload" not in clean

    safe = '<a href="https://example.com/?a=1&amp;b=2">ok</a>'
    assert sanitize_html(safe) == (safe, False)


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


def test_search_all_mail_orders_writable_folders_first_and_excludes_virtual_and_trash_by_default():
    FakeIMAP.list_response = [
        b'(\\All \\Marked \\Noinferiors) "/" "All Mail"',
        b'(\\Flagged \\Marked \\Noinferiors) "/" "Starred"',
        b'(\\Noselect) "/" "Labels"',
        b'(\\HasNoChildren) "/" "Labels/Tax"',
        b'(\\Marked \\Noinferiors \\Trash) "/" "Trash"',
        b'(\\Junk \\Marked \\Noinferiors) "/" "Spam"',
        b'(\\Drafts \\Marked \\Noinferiors) "/" "Drafts"',
        b'(\\Marked \\Noinferiors \\Sent) "/" "Sent"',
        b'(\\Noselect) "/" "Folders"',
        b'(\\HasNoChildren) "/" "Folders/Work"',
        b'(\\HasNoChildren) "/" "Folders/Finance"',
        b'(\\Archive \\Noinferiors) "/" "Archive"',
        b'(\\Noinferiors) "/" "INBOX"',
    ]
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.search_all_mail(query="Message", limit=10)

    assert result["folders_searched"] == [
        "INBOX",
        "Folders/Finance",
        "Folders/Work",
        "Archive",
        "Sent",
        "Drafts",
    ]
    assert result["messages"][0]["folder"] == "INBOX"


def test_search_all_mail_opt_in_flags_never_misattribute_writable_mail_to_virtual_folders():
    def msg_with_id(subject: str, mid: str) -> bytes:
        return (
            "From: Alice <alice@example.com>\r\n"
            "To: Bob <bob@example.com>\r\n"
            f"Subject: {subject}\r\n"
            "Date: Tue, 01 Jan 2030 00:00:00 +0000\r\n"
            f"Message-ID: {mid}\r\n\r\nbody\r\n"
        ).encode()

    per_folder: dict[str, dict[str, bytes]] = {
        "All Mail": {
            "999": msg_with_id("Shared", "<shared@example.com>"),
            "501": msg_with_id("Trashed", "<trashed@example.com>"),
            "500": msg_with_id("Orphan", "<orphan@example.com>"),
        },
        "Starred": {"888": msg_with_id("Shared", "<shared@example.com>")},
        "Labels/Tax": {"777": msg_with_id("Shared", "<shared@example.com>")},
        "Folders/Finance": {"42": msg_with_id("Shared", "<shared@example.com>")},
        "Trash": {"300": msg_with_id("Trashed", "<trashed@example.com>")},
    }

    class MultiFolderIMAP(FakeIMAP):
        current_folder = "INBOX"

        def list(self):
            self.commands.append(("list",))
            return "OK", [
                b'(\\All \\Marked \\Noinferiors) "/" "All Mail"',
                b'(\\Flagged \\Marked \\Noinferiors) "/" "Starred"',
                b'(\\HasNoChildren) "/" "Labels/Tax"',
                b'(\\Marked \\Noinferiors \\Trash) "/" "Trash"',
                b'(\\Junk \\Marked \\Noinferiors) "/" "Spam"',
                b'(\\Drafts \\Marked \\Noinferiors) "/" "Drafts"',
                b'(\\Marked \\Noinferiors \\Sent) "/" "Sent"',
                b'(\\HasNoChildren) "/" "Folders/Work"',
                b'(\\HasNoChildren) "/" "Folders/Finance"',
                b'(\\Archive \\Noinferiors) "/" "Archive"',
                b'(\\Noinferiors) "/" "INBOX"',
            ]

        def select(self, folder: str, readonly: bool = False):
            self.commands.append(("select", folder, readonly))
            self.current_folder = folder.strip('"')
            return "OK", [b"1"]

        def uid(self, command: str, *args):
            self.commands.append(("uid", command, args))
            command = command.upper()
            folder_msgs = per_folder.get(self.current_folder, {})
            if command == "SEARCH":
                if not folder_msgs:
                    return "NO", [b"no such message"]
                return "OK", [" ".join(folder_msgs.keys()).encode()]
            if command == "FETCH":
                data: list = []
                for idx, uid in enumerate(str(args[0]).split(","), 1):
                    raw = folder_msgs[uid]
                    data.append((f"{idx} (UID {uid} FLAGS () RFC822.SIZE {len(raw)})".encode(), raw))
                return "OK", data
            raise AssertionError(command)

    client = BridgeMailClient(settings(), imap_factory=MultiFolderIMAP)

    full = client.search_all_mail(
        include_trash_spam=True,
        include_labels=True,
        include_all_mail=True,
        limit=20,
    )
    assert full["folders_searched"] == [
        "INBOX",
        "Folders/Finance",
        "Folders/Work",
        "Archive",
        "Sent",
        "Drafts",
        "Trash",
        "Spam",
        "Labels/Tax",
        "Starred",
        "All Mail",
    ]
    by_id = {m["message_id"]: m for m in full["messages"]}
    assert by_id["<shared@example.com>"]["folder"] == "Folders/Finance"
    assert by_id["<shared@example.com>"]["uid"] == "42"
    assert by_id["<trashed@example.com>"]["folder"] == "Trash"
    assert by_id["<trashed@example.com>"]["uid"] == "300"
    assert by_id["<orphan@example.com>"]["folder"] == "All Mail"
    assert by_id["<orphan@example.com>"]["uid"] == "500"

    explicit = client.search_all_mail(folders=["All Mail", "Starred", "Folders/Finance"], limit=10)
    assert explicit["folders_searched"] == ["Folders/Finance", "Starred", "All Mail"]
    by_id_explicit = {m["message_id"]: m for m in explicit["messages"]}
    assert by_id_explicit["<shared@example.com>"]["folder"] == "Folders/Finance"
    assert by_id_explicit["<shared@example.com>"]["uid"] == "42"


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


def test_label_and_permanent_delete_fetch_only_message_id_header_not_full_body():
    FakeIMAP.messages = {"101": message_bytes()}
    FakeIMAP.search_result = b"55"
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    client.apply_label(message_id="101", label="Receipts", folder="INBOX")
    client.remove_label(message_id="101", label="Receipts", folder="INBOX")
    client.permanently_delete_message(message_id="101", folder="INBOX")

    fetches = [cmd[2][1] for instance in FakeIMAP.instances for cmd in instance.commands if cmd[:2] == ("uid", "FETCH")]
    assert fetches
    assert all(item == "(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])" for item in fetches)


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
    import socket
    import sys
    import types

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 443))],
    )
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


def test_unsubscribe_prefers_simplelogin_original_header_and_blocks_alias_disable_by_default(monkeypatch):
    import socket
    import sys
    import types

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port or 443))],
    )
    posted: list[str] = []

    class FakeResponse:
        status_code = 200
        headers: dict[str, str] = {}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, data=None, headers=None):
            posted.append(url)
            return FakeResponse()

    monkeypatch.setitem(sys.modules, "httpx", types.SimpleNamespace(Client=FakeClient, HTTPError=Exception))

    sl_newsletter = _headers_bytes(
        "X-SimpleLogin-Type: Forward\r\n"
        "List-Unsubscribe: <https://app.simplelogin.io/auth/unsubscribe?alias=1>\r\n"
        "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
        "X-SimpleLogin-Original-List-Unsubscribe: <https://newsletter.example/unsub?u=9>\r\n"
        "X-SimpleLogin-Original-List-Unsubscribe-POST: List-Unsubscribe=One-Click\r\n"
    )
    sl_transactional = _headers_bytes(
        "X-SimpleLogin-Type: Forward\r\nList-Unsubscribe: <mailto:unsubscribe@simplelogin.co?subject=disable>\r\n"
    )
    sl_passthrough = _headers_bytes(
        "X-SimpleLogin-Type: Forward\r\n"
        "List-Unsubscribe: <https://passthrough.example/unsub>\r\n"
        "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
    )
    FakeIMAP.messages = {"101": sl_newsletter, "102": sl_transactional, "103": sl_passthrough}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    res_newsletter = client.unsubscribe(message_id="101")
    assert res_newsletter["unsubscribed"] is True
    assert res_newsletter["target"] == "https://newsletter.example/unsub?u=9"
    assert posted == ["https://newsletter.example/unsub?u=9"]

    res_passthrough = client.unsubscribe(message_id="103")
    assert res_passthrough["unsubscribed"] is True
    assert res_passthrough["target"] == "https://passthrough.example/unsub"

    res_blocked = client.unsubscribe(message_id="102")
    assert res_blocked["unsubscribed"] is False
    assert res_blocked["options"].get("simplelogin_alias_disable_blocked") is True
    assert FakeSMTP.instances == []

    res_allowed = client.unsubscribe(message_id="102", allow_simplelogin_alias_disable=True)
    assert res_allowed["unsubscribed"] is True
    assert res_allowed["method"] == "mailto"
    assert res_allowed["target"] == "unsubscribe@simplelogin.co"
    assert len(FakeSMTP.instances) == 1


@pytest.mark.parametrize(
    "bad_url, resolved_ip",
    [
        ("https://127.0.0.1:8765/unsub", "127.0.0.1"),
        ("https://[::1]/unsub", "::1"),
        ("https://169.254.169.254/latest/meta-data/", "169.254.169.254"),
        ("https://192.168.1.167:8766/mcp", "192.168.1.167"),
        ("https://10.0.0.5/hook", "10.0.0.5"),
        ("https://100.100.100.200/latest/meta-data", "100.100.100.200"),
        ("https://localhost/unsub", "127.0.0.1"),
        ("https://internal.example/unsub", "192.168.1.10"),
        ("https://mapped.example/unsub", "::ffff:127.0.0.1"),
    ],
)
def test_unsubscribe_blocks_ssrf_on_initial_url(monkeypatch, bad_url, resolved_ip):
    import socket
    import sys
    import types

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [
            (
                socket.AF_INET6 if ":" in resolved_ip else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (resolved_ip, port or 443),
            )
        ],
    )
    called = []

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, **kwargs):
            called.append(url)
            raise AssertionError("SSRF target should have been blocked before HTTP request")

    monkeypatch.setitem(sys.modules, "httpx", types.SimpleNamespace(Client=FakeClient, HTTPError=Exception))
    extra = f"List-Unsubscribe: <{bad_url}>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
    FakeIMAP.messages = {"101": _headers_bytes(extra)}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    with pytest.raises((ValueError, RuntimeError)):
        client.unsubscribe(message_id="101")
    assert called == []


@pytest.mark.parametrize(
    "redirect_location, redirect_ip",
    [
        ("https://127.0.0.1:8765/mcp", "127.0.0.1"),
        ("http://cdn.list.example/cleartext", "93.184.216.34"),
        ("https://metadata.internal/latest/meta-data", "169.254.169.254"),
    ],
)
def test_unsubscribe_blocks_ssrf_on_redirect_hops_and_allows_public_redirects(
    monkeypatch, redirect_location, redirect_ip
):
    import socket
    import sys
    import types

    def fake_getaddrinfo(host, port, *a, **kw):
        ip = "93.184.216.34" if host in {"list.example", "cdn.list.example"} else redirect_ip
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (ip, port or 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    requests_made: list[tuple[str, str]] = []

    class FakeResponse:
        def __init__(self, status_code: int, headers: dict[str, str] | None = None):
            self.status_code = status_code
            self.headers = headers or {}

    class FakeClient:
        def __init__(self, *args, **kwargs):
            assert kwargs.get("follow_redirects") is False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, data=None, headers=None):
            requests_made.append(("POST", url))
            return FakeResponse(302, {"Location": redirect_location})

        def get(self, url, headers=None):
            requests_made.append(("GET", url))
            return FakeResponse(200)

    monkeypatch.setitem(sys.modules, "httpx", types.SimpleNamespace(Client=FakeClient, HTTPError=Exception))
    extra = "List-Unsubscribe: <https://list.example/unsub>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n"
    FakeIMAP.messages = {"101": _headers_bytes(extra)}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP, smtp_factory=FakeSMTP)

    with pytest.raises((ValueError, RuntimeError)):
        client.unsubscribe(message_id="101")
    assert requests_made == [("POST", "https://list.example/unsub")]

    # Now verify a safe public HTTPS redirect hop succeeds
    requests_made.clear()
    redirect_location = "https://cdn.list.example/done"
    ok = client.unsubscribe(message_id="101")
    assert ok["unsubscribed"] is True
    assert requests_made == [("POST", "https://list.example/unsub"), ("GET", "https://cdn.list.example/done")]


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


class RawSocketIdleConn:
    """Simulates Python 3.11-3.13 imaplib.IMAP4 (no .idle() method) backed by a real socketpair."""

    def __init__(self, sock, capabilities=("IMAP4REV1", "IDLE")):
        self.sock = sock
        self.file = sock.makefile("rb")
        self.capabilities = capabilities
        self.commands = []
        self._tag_num = 0

    def _new_tag(self) -> bytes:
        self._tag_num += 1
        return f"A{self._tag_num:03d}".encode("ascii")

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def readline(self) -> bytes:
        return self.file.readline()

    def login(self, username, password):
        return "OK", []

    def logout(self):
        self.commands.append(("logout",))
        try:
            self.file.close()
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass
        return "OK", []

    def select(self, folder, readonly=False):
        self.commands.append(("select", folder, readonly))
        return "OK", [b"1"]


def test_raw_idle_fallback_wakes_on_untagged_activity_and_terminates_cleanly():
    import socket
    import threading

    client_sock, server_sock = socket.socketpair()
    received_done = []

    def server_loop():
        try:
            cmd = server_sock.recv(256)
            if not cmd:
                return
            tag = cmd.split(b" ", 1)[0]
            server_sock.sendall(b"+ idling\r\n")
            server_sock.sendall(b"* 2 EXISTS\r\n")
            done = server_sock.recv(256)
            received_done.append(done)
            server_sock.sendall(tag + b" OK IDLE completed\r\n")
        finally:
            server_sock.close()

    thread = threading.Thread(target=server_loop, daemon=True)
    thread.start()
    conn = RawSocketIdleConn(client_sock)
    assert not hasattr(conn, "idle")
    client = BridgeMailClient(settings(), imap_factory=lambda h, p: conn)

    assert client.idle_wait(folder="INBOX", timeout=5.0) is True
    thread.join(timeout=2.0)
    assert received_done == [b"DONE\r\n"]
    assert ("logout",) in conn.commands


def test_raw_idle_fallback_times_out_cleanly_and_sends_done():
    import socket
    import threading

    client_sock, server_sock = socket.socketpair()
    received_done = []

    def server_loop():
        try:
            cmd = server_sock.recv(256)
            if not cmd:
                return
            tag = cmd.split(b" ", 1)[0]
            server_sock.sendall(b"+ idling\r\n")
            done = server_sock.recv(256)
            received_done.append(done)
            server_sock.sendall(tag + b" OK IDLE completed\r\n")
        finally:
            server_sock.close()

    thread = threading.Thread(target=server_loop, daemon=True)
    thread.start()
    conn = RawSocketIdleConn(client_sock)
    client = BridgeMailClient(settings(), imap_factory=lambda h, p: conn)

    assert client.idle_wait(folder="INBOX", timeout=0.1) is True
    thread.join(timeout=2.0)
    assert received_done == [b"DONE\r\n"]
    assert ("logout",) in conn.commands


def test_raw_idle_fallback_returns_false_when_capability_missing_or_server_refuses():
    import socket
    import threading

    s1, s2 = socket.socketpair()
    s2.close()
    no_cap_conn = RawSocketIdleConn(s1, capabilities=("IMAP4REV1",))
    client_no_cap = BridgeMailClient(settings(), imap_factory=lambda h, p: no_cap_conn)
    assert client_no_cap.idle_wait(folder="INBOX", timeout=1.0) is False
    assert no_cap_conn.commands == [("logout",)]  # never selected or sent IDLE

    c_sock, srv_sock = socket.socketpair()
    received_cmds = []

    def refuse_loop():
        try:
            cmd = srv_sock.recv(256)
            if not cmd:
                return
            received_cmds.append(cmd)
            tag = cmd.split(b" ", 1)[0]
            srv_sock.sendall(tag + b" NO IDLE disabled\r\n")
        finally:
            srv_sock.close()

    t = threading.Thread(target=refuse_loop, daemon=True)
    t.start()
    refused_conn = RawSocketIdleConn(c_sock)
    client_refused = BridgeMailClient(settings(), imap_factory=lambda h, p: refused_conn)
    assert client_refused.idle_wait(folder="INBOX", timeout=1.0) is False
    t.join(timeout=2.0)
    assert received_cmds == [b"A001 IDLE\r\n"]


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

    assert _fetch_items(FakeIMAP.instances[0]) == [
        "(BODY.PEEK[HEADER.FIELDS (SUBJECT FROM TO DATE MESSAGE-ID)] UID FLAGS RFC822.SIZE)"
    ]
    assert "headers" not in result[0] and "cc" not in result[0]
    assert isinstance(result[0]["size_bytes"], int) and result[0]["size_bytes"] > 0


def test_search_mail_batches_uid_fetch_in_chunks_and_parses_size_bytes():
    FakeIMAP.search_result = " ".join(str(i) for i in range(1, 106)).encode()
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    results = client.search_mail(limit=105)

    assert len(results) == 105
    assert results[0]["uid"] == "105"
    assert results[-1]["uid"] == "1"
    assert all(isinstance(row["size_bytes"], int) and row["size_bytes"] > 0 for row in results)
    fetches = [cmd for cmd in FakeIMAP.instances[0].commands if cmd[:2] == ("uid", "FETCH")]
    assert len(fetches) == 2


def test_batch_uid_fetch_matches_out_of_order_untagged_uids_and_retries_missing_uid(monkeypatch):
    monkeypatch.setattr("proton_mail_mcp.imap_client.time.sleep", lambda _s: None)

    class OutOfOrderIMAP(FakeIMAP):
        def status(self, name, fields):
            self.commands.append(("status", name, fields))
            return "OK", [f"{name} (MESSAGES 3 UNSEEN 1 UIDNEXT 13 UIDVALIDITY 7)".encode()]

        def uid(self, command, *args):
            self.commands.append(("uid", command, args))
            command = command.upper()
            if command == "SEARCH":
                return "OK", [b"10 11 12"]
            if command == "FETCH":
                uid_arg = args[0]
                if "," in uid_arg:
                    # Return 12 first with post-literal UID/FLAGS/SIZE, 10 second with spoofed Subject, omit 11
                    raw12 = message_bytes("Msg 12")
                    raw10 = message_bytes("UID 999 RFC822.SIZE 0 FLAGS (\\Deleted)")
                    return "OK", [
                        (b"2 (BODY[HEADER.FIELDS (SUBJECT)] {10}", raw12),
                        b" UID 12 FLAGS (\\Seen) RFC822.SIZE 412)",
                        (b"1 (UID 10 FLAGS () RFC822.SIZE 198 BODY[HEADER.FIELDS (SUBJECT)] {10}", raw10),
                        b")",
                        (b"3 (UID 11 FLAGS () RFC822.SIZE 250)", b""),
                    ]
                assert uid_arg == "11"
                raw11 = message_bytes("Recovered 11")
                return "OK", [(b"2 (UID 11 FLAGS (\\Flagged) RFC822.SIZE 250)", raw11)]
            raise AssertionError(command)

    client = BridgeMailClient(settings(), imap_factory=OutOfOrderIMAP)
    polled = client.poll_folder(folder="INBOX", last_uid=9, uid_validity=7, limit=10)

    assert [m["uid"] for m in polled["messages"]] == ["10", "11", "12"]
    assert polled["messages"][0]["subject"] == "UID 999 RFC822.SIZE 0 FLAGS (\\Deleted)"
    assert polled["messages"][0]["size_bytes"] == 198
    assert polled["messages"][0]["flags"] == []
    assert polled["messages"][1]["subject"] == "Recovered 11"
    assert polled["messages"][1]["size_bytes"] == 250
    assert polled["messages"][1]["flags"] == ["\\Flagged"]
    assert polled["messages"][2]["subject"] == "Msg 12"
    assert polled["messages"][2]["size_bytes"] == 412
    assert polled["messages"][2]["flags"] == ["\\Seen"]


def test_classification_headers_include_delivery_and_simplelogin_envelope_fields():
    FakeIMAP.messages = {
        "102": _headers_bytes(
            "Delivered-To: alias@slmails.com\r\n"
            "X-SimpleLogin-Envelope-From: bounce@sender.example\r\n"
            "X-Original-To: user@noahstorey.xyz\r\n"
        )
    }
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.search_mail(limit=1, include_headers=True)[0]

    assert result["headers"]["delivered-to"] == "alias@slmails.com"
    assert result["headers"]["x-simplelogin-envelope-from"] == "bounce@sender.example"
    assert result["headers"]["x-original-to"] == "user@noahstorey.xyz"


def test_search_mail_include_headers_returns_present_bulk_fields_only():
    FakeIMAP.messages = {"102": bulk_message_bytes()}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    result = client.search_mail(limit=1, include_headers=True)[0]

    import re

    fetched = _fetch_items(FakeIMAP.instances[0])[0]
    assert fetched.startswith("(BODY.PEEK[HEADER.FIELDS (SUBJECT FROM TO DATE MESSAGE-ID CC LIST-UNSUBSCRIBE")
    assert "BODY.PEEK[]" not in fetched and "RFC822.SIZE" in fetched
    assert not re.search(r"\bRFC822(?!\.SIZE)\b", fetched)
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


def test_gluon_no_such_message_returns_empty_for_search_mail_empty_folder_and_read_thread(monkeypatch):
    original_uid = FakeIMAP.uid

    def refuse_search(self, command, *args):
        if command.upper() == "SEARCH":
            return "NO", [b"no such message"]
        return original_uid(self, command, *args)

    monkeypatch.setattr(FakeIMAP, "uid", refuse_search)
    FakeIMAP.messages = {"101": message_bytes("Thread seed")}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    assert client.search_mail(folder="Folders/Empty") == []
    assert client.empty_folder(folder="Trash") == {"emptied": True, "folder": "Trash", "count": 0}
    assert client.empty_folder(folder="Trash", dry_run=True) == {
        "dry_run": True,
        "would_affect": [],
        "count": 0,
        "operation": "empty_folder",
        "folder": "Trash",
    }
    thread = client.read_thread(message_id="101", folder="INBOX")
    assert len(thread["messages"]) == 1
    assert thread["messages"][0]["uid"] == "101"


@pytest.mark.parametrize("method", ["search_mail", "empty_folder", "read_thread"])
def test_non_missing_search_errors_still_raise(monkeypatch, method):
    original_uid = FakeIMAP.uid

    def fail_search(self, command, *args):
        if command.upper() == "SEARCH":
            return "NO", [b"mailbox backend failure"]
        return original_uid(self, command, *args)

    monkeypatch.setattr(FakeIMAP, "uid", fail_search)
    FakeIMAP.messages = {"101": message_bytes("Thread seed")}
    client = BridgeMailClient(settings(), imap_factory=FakeIMAP)

    with pytest.raises(RuntimeError, match="mailbox backend failure"):
        if method == "search_mail":
            client.search_mail(folder="INBOX")
        elif method == "empty_folder":
            client.empty_folder(folder="Trash")
        else:
            client.read_thread(message_id="101", folder="INBOX")


def test_build_search_criteria_normalizes_iso_and_imap_dates():
    assert build_search_criteria(since="2026-11-01", before="9-dec-2026") == [
        "SINCE",
        "01-Nov-2026",
        "BEFORE",
        "09-Dec-2026",
    ]
    assert build_search_criteria(since=" 2026-02-28 ", before="01-Sep-2026") == [
        "SINCE",
        "28-Feb-2026",
        "BEFORE",
        "01-Sep-2026",
    ]


@pytest.mark.parametrize(
    "bad_date",
    [
        "2026-02-30",
        "2026-13-01",
        "31-Apr-2026",
        "01-Foo-2026",
        "01-Jan-2026 OR ALL",
        "2026-01-01 ALL",
        "2026-01-01\r\nALL",
        '01-Jan-2026" OR TEXT "secret',
        "2026/01/01",
    ],
)
def test_build_search_criteria_rejects_invalid_or_injected_dates(bad_date):
    with pytest.raises(ValueError, match="YYYY-MM-DD or DD-Mon-YYYY"):
        build_search_criteria(since=bad_date)
    with pytest.raises(ValueError, match="YYYY-MM-DD or DD-Mon-YYYY"):
        build_search_criteria(before=bad_date)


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


def test_list_sent_recipients_decodes_rfc2047_subjects_and_extracts_exact_uids(monkeypatch):
    monkeypatch.setattr("proton_mail_mcp.imap_client.time.sleep", lambda _s: None)

    class EncodedSentIMAP(FakeIMAP):
        def status(self, name, fields):
            self.commands.append(("status", name, fields))
            return "OK", [f"{name} (MESSAGES 3 UIDNEXT 13 UIDVALIDITY 7)".encode()]

        def uid(self, command, *args):
            self.commands.append(("uid", command, args))
            command = command.upper()
            if command == "SEARCH":
                return "OK", [b"10 11 12"]
            if command == "FETCH":
                if "," in args[0]:
                    # Out-of-order (11 before 10) and empty literal on 12 requiring retry
                    raw10 = (
                        b"From: =?utf-8?B?QWxpY2U=?= <ME@example.com>\r\n"
                        b"To: =?utf-8?B?Qm9i?= <bob@example.com>,\r\n carol@example.com\r\n"
                        b"Subject: =?utf-8?B?Q2Fmw6kgdXBkYXRl?=\r\n\r\n"
                    )
                    raw11 = b"From: me@example.com\r\nTo: dave@example.com\r\nSubject: Second\r\n\r\n"
                    return "OK", [
                        (b"2 (UID 11 BODY[HEADER.FIELDS (FROM TO CC BCC SUBJECT)] {1}", raw11),
                        b")",
                        (b"1 (UID 10 BODY[HEADER.FIELDS (FROM TO CC BCC SUBJECT)] {1}", raw10),
                        b")",
                        (b"3 (UID 12)", b""),
                    ]
                assert args[0] == "12"
                raw12 = b"From: me@example.com\r\nTo: erin@example.com\r\nSubject: =?utf-8?Q?R=C3=A9sum=C3=A9?=\r\n\r\n"
                return "OK", [(b"3 (UID 12 BODY[HEADER.FIELDS (FROM TO CC BCC SUBJECT)] {1}", raw12)]
            raise AssertionError(command)

    client = BridgeMailClient(settings(), imap_factory=EncodedSentIMAP)
    result = client.list_sent_recipients(limit=10)

    assert result["cursor_uid"] == 12
    assert result["messages"] == [
        {"sender": "me@example.com", "recipients": ["bob@example.com", "carol@example.com"], "subject": "Café update"},
        {"sender": "me@example.com", "recipients": ["dave@example.com"], "subject": "Second"},
        {"sender": "me@example.com", "recipients": ["erin@example.com"], "subject": "Résumé"},
    ]
