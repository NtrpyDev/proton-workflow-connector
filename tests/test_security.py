import json

import pytest
from mcp.server.auth.provider import AccessToken

from proton_mail_mcp.config import Settings
from proton_mail_mcp.security import GuardedClient, OperationGuard, OperationPolicy


class FakeClient:
    def write(self, **kwargs):
        return {"ok": True, **kwargs}


def token(scopes):
    return AccessToken(token="hidden", client_id="client-1", subject="user-1", scopes=scopes)


def test_guard_requires_scope(monkeypatch):
    guard = OperationGuard(Settings(), enforce_auth=True)
    client = GuardedClient(FakeClient(), guard, {"write": OperationPolicy("mail.write", "write")})
    monkeypatch.setattr("proton_mail_mcp.security.get_access_token", lambda: token(["mail.read"]))

    with pytest.raises(PermissionError, match="mail.write"):
        client.write(message_id="1")


def test_guard_rate_limits_authenticated_clients(monkeypatch):
    settings = Settings(rate_limit_write=1)
    guard = OperationGuard(settings, enforce_auth=True)
    client = GuardedClient(FakeClient(), guard, {"write": OperationPolicy("mail.write", "write")})
    monkeypatch.setattr("proton_mail_mcp.security.get_access_token", lambda: token(["mail.write"]))

    assert client.write(message_id="1")["ok"] is True
    with pytest.raises(RuntimeError, match="Rate limit"):
        client.write(message_id="2")


def test_audit_log_excludes_message_content_and_tokens(monkeypatch, tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    settings = Settings(audit_log=str(audit_path))
    guard = OperationGuard(settings, enforce_auth=True)
    client = GuardedClient(FakeClient(), guard, {"write": OperationPolicy("mail.write", "write")})
    monkeypatch.setattr("proton_mail_mcp.security.get_access_token", lambda: token(["mail.write"]))

    client.write(message_id="1", text="private body", content_base64="c2VjcmV0")

    record = json.loads(audit_path.read_text())
    assert record["actor"] == "user-1"
    assert record["target"] == {"message_id": "1"}
    assert "private body" not in audit_path.read_text()
    assert "hidden" not in audit_path.read_text()


def test_blocked_operations_are_audited_with_the_reason(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    settings = Settings(audit_log=str(audit_path), read_only=True)
    guard = OperationGuard(settings, enforce_auth=False)
    client = GuardedClient(FakeClient(), guard, {"write": OperationPolicy("mail.write", "write")})

    with pytest.raises(PermissionError):
        client.write(message_id="1")

    record = json.loads(audit_path.read_text())
    assert record["outcome"] == "blocked"
    assert "read-only" in record["error"]


class ModeClient:
    def write(self, **kwargs):
        return {"ok": True}

    def read(self, **kwargs):
        return {"ok": True}

    def send_mail(self, **kwargs):
        return {"ok": True}


def _mode_client(settings, policies):
    return GuardedClient(ModeClient(), OperationGuard(settings, enforce_auth=False), policies)


def test_read_only_blocks_writes_but_allows_reads():
    policies = {"write": OperationPolicy("mail.write", "write"), "read": OperationPolicy("mail.read", "read")}
    client = _mode_client(Settings(read_only=True), policies)
    with pytest.raises(PermissionError, match="read-only"):
        client.write(message_id="1")
    assert client.read()["ok"] is True


def test_read_only_allows_dry_run_preview():
    client = _mode_client(Settings(read_only=True), {"write": OperationPolicy("mail.write", "write")})
    assert client.write(dry_run=True)["ok"] is True


def test_allow_send_false_blocks_send_only():
    policies = {"send_mail": OperationPolicy("mail.write", "write"), "write": OperationPolicy("mail.write", "write")}
    client = _mode_client(Settings(allow_send=False), policies)
    with pytest.raises(PermissionError, match="sending is disabled"):
        client.send_mail(to="x@example.com")
    assert client.write(message_id="1")["ok"] is True  # other writes still allowed


def test_allowed_actions_restricts_by_category():
    policies = {"write": OperationPolicy("mail.write", "write"), "read": OperationPolicy("mail.read", "read")}
    client = _mode_client(Settings(allowed_actions=("read",)), policies)
    assert client.read()["ok"] is True
    with pytest.raises(PermissionError, match="ALLOWED_ACTIONS"):
        client.write(message_id="1")


def test_allow_send_false_blocks_mailto_unsubscribe():
    # unsubscribe falls back to sending the list's mailto: unsubscribe message over SMTP.
    class UnsubscribeClient:
        def unsubscribe(self, **kwargs):
            return {"unsubscribed": True, "method": "mailto"}

    client = GuardedClient(
        UnsubscribeClient(),
        OperationGuard(Settings(allow_send=False), enforce_auth=False),
        {"unsubscribe": OperationPolicy("mail.write", "write")},
    )
    with pytest.raises(PermissionError, match="sending is disabled"):
        client.unsubscribe(message_id="1")


def test_denied_tools_refuse_even_dry_run():
    from proton_mail_mcp.security import MAIL_POLICIES

    class Client:
        def permanently_delete_message(self, **kwargs):
            return {"ok": True}

    client = GuardedClient(
        Client(),
        OperationGuard(Settings(denied_tools=("permanently_delete_message",)), enforce_auth=False),
        MAIL_POLICIES,
    )
    with pytest.raises(PermissionError, match="PROTON_MCP_DENIED_TOOLS"):
        client.permanently_delete_message(message_id="1", dry_run=True)


def test_denied_tools_rejects_unknown_names():
    with pytest.raises(ValueError, match="unknown tool names: not_a_tool"):
        OperationGuard(Settings(denied_tools=("send_mail", "not_a_tool")), enforce_auth=False)


def test_operation_is_refused_only_when_every_tool_running_it_is_denied():
    from proton_mail_mcp.security import denied_operations

    assert "reply_mail" not in denied_operations(("reply_all",))
    assert "reply_mail" in denied_operations(("reply_all", "reply_mail"))
    assert "empty_folder" not in denied_operations(("empty_trash",))
    assert "empty_folder" in denied_operations(("empty_trash", "empty_spam"))
    assert denied_operations(("simplelogin_toggle_alias",)) == frozenset({"toggle_alias"})


def test_mail_and_simplelogin_operation_names_do_not_collide():
    # One guard serves both clients, so a denied operation name must identify a single operation.
    from proton_mail_mcp.security import MAIL_POLICIES, SIMPLELOGIN_POLICIES

    assert not set(MAIL_POLICIES) & set(SIMPLELOGIN_POLICIES)


def test_tool_block_reason_names_the_tool_and_setting():
    guard = OperationGuard(Settings(allow_send=False, allowed_actions=("read", "write")), enforce_auth=False)

    assert "reply_all" in guard.tool_block_reason("reply_all")
    assert "PROTON_MCP_ALLOW_SEND" in guard.tool_block_reason("reply_all")
    assert "PROTON_MCP_ALLOWED_ACTIONS" in guard.tool_block_reason("empty_trash")
    assert guard.tool_block_reason("move_message") is None
