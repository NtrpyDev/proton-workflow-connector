from __future__ import annotations

import functools
import json
import os
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token

from .config import Settings


@dataclass(frozen=True)
class OperationPolicy:
    scope: str
    category: str


class OperationBlocked(PermissionError):
    """An operation refused by a configured local safety mode."""


MAIL_POLICIES = {
    "list_folders": OperationPolicy("mail.read", "read"),
    "folder_status": OperationPolicy("mail.read", "read"),
    "search_mail": OperationPolicy("mail.read", "read"),
    "search_all_mail": OperationPolicy("mail.read", "read"),
    "poll_folder": OperationPolicy("mail.read", "read"),
    "search_uids": OperationPolicy("mail.read", "read"),
    "list_sent_recipients": OperationPolicy("mail.read", "read"),
    "idle_wait": OperationPolicy("mail.read", "read"),
    "read_mail": OperationPolicy("mail.read", "read"),
    "read_thread": OperationPolicy("mail.read", "read"),
    "inspect_attachments": OperationPolicy("mail.read", "read"),
    "download_attachment": OperationPolicy("mail.read", "read"),
    "get_headers": OperationPolicy("mail.read", "read"),
    "list_labels": OperationPolicy("mail.read", "read"),
    "status": OperationPolicy("mail.read", "read"),
    "send_mail": OperationPolicy("mail.write", "write"),
    "reply_mail": OperationPolicy("mail.write", "write"),
    "draft_reply": OperationPolicy("mail.write", "write"),
    "forward_mail": OperationPolicy("mail.write", "write"),
    "draft_forward": OperationPolicy("mail.write", "write"),
    "apply_label": OperationPolicy("mail.write", "write"),
    "remove_label": OperationPolicy("mail.write", "write"),
    "unsubscribe": OperationPolicy("mail.write", "write"),
    "create_draft": OperationPolicy("mail.write", "write"),
    "update_draft": OperationPolicy("mail.write", "write"),
    "send_draft": OperationPolicy("mail.write", "write"),
    "delete_draft": OperationPolicy("mail.delete", "destructive"),
    "mark_read": OperationPolicy("mail.write", "write"),
    "mark_unread": OperationPolicy("mail.write", "write"),
    "star_message": OperationPolicy("mail.write", "write"),
    "unstar_message": OperationPolicy("mail.write", "write"),
    "move_message": OperationPolicy("mail.write", "write"),
    "copy_message": OperationPolicy("mail.write", "write"),
    "archive_message": OperationPolicy("mail.write", "write"),
    "trash_message": OperationPolicy("mail.write", "write"),
    "restore_message": OperationPolicy("mail.write", "write"),
    "mark_spam": OperationPolicy("mail.write", "write"),
    "mark_not_spam": OperationPolicy("mail.write", "write"),
    "create_folder": OperationPolicy("mail.write", "write"),
    "rename_folder": OperationPolicy("mail.write", "write"),
    "delete_folder": OperationPolicy("mail.delete", "destructive"),
    "subscribe_folder": OperationPolicy("mail.write", "write"),
    "unsubscribe_folder": OperationPolicy("mail.write", "write"),
    "permanently_delete_message": OperationPolicy("mail.delete", "destructive"),
    "bulk_mark_read": OperationPolicy("mail.write", "write"),
    "bulk_mark_unread": OperationPolicy("mail.write", "write"),
    "bulk_star": OperationPolicy("mail.write", "write"),
    "bulk_unstar": OperationPolicy("mail.write", "write"),
    "bulk_move": OperationPolicy("mail.write", "write"),
    "bulk_copy": OperationPolicy("mail.write", "write"),
    "bulk_archive": OperationPolicy("mail.write", "write"),
    "bulk_trash": OperationPolicy("mail.write", "write"),
    "bulk_restore": OperationPolicy("mail.write", "write"),
    "bulk_permanently_delete": OperationPolicy("mail.delete", "destructive"),
    "empty_folder": OperationPolicy("mail.delete", "destructive"),
}

SIMPLELOGIN_POLICIES = {
    "user_info": OperationPolicy("simplelogin.read", "read"),
    "stats": OperationPolicy("simplelogin.read", "read"),
    "list_aliases": OperationPolicy("simplelogin.read", "read"),
    "poll_aliases": OperationPolicy("simplelogin.read", "read"),
    "get_alias": OperationPolicy("simplelogin.read", "read"),
    "get_alias_options": OperationPolicy("simplelogin.read", "read"),
    "list_alias_contacts": OperationPolicy("simplelogin.read", "read"),
    "list_mailboxes": OperationPolicy("simplelogin.read", "read"),
    "create_random_alias": OperationPolicy("simplelogin.write", "write"),
    "create_custom_alias": OperationPolicy("simplelogin.write", "write"),
    "update_alias": OperationPolicy("simplelogin.write", "write"),
    "toggle_alias": OperationPolicy("simplelogin.write", "write"),
    "create_alias_contact": OperationPolicy("simplelogin.write", "write"),
    "delete_alias": OperationPolicy("simplelogin.delete", "destructive"),
}


# Operations that submit mail over SMTP. ``unsubscribe`` falls back to mailing the list's
# ``mailto:`` unsubscribe address, so it sends mail too.
SEND_METHODS = frozenset({"send_mail", "reply_mail", "forward_mail", "send_draft", "unsubscribe"})


# Every MCP tool the server registers, mapped to the guarded operation it runs: the client method
# the OperationGuard sees, or a server-side pseudo-operation (``ack_mailbox``). Tool-level policy
# (hiding blocked tools, PROTON_MCP_DENIED_TOOLS) and call-time enforcement share this mapping, so a
# tool is hidden exactly when every call to it would be refused.
MAIL_TOOL_OPERATIONS = {
    "list_folders": "list_folders",
    "folder_status": "folder_status",
    "create_folder": "create_folder",
    "rename_folder": "rename_folder",
    "delete_folder": "delete_folder",
    "subscribe_folder": "subscribe_folder",
    "unsubscribe_folder": "unsubscribe_folder",
    "search_mail": "search_mail",
    "search_all_mail": "search_all_mail",
    "search_uids": "search_uids",
    "list_sent_recipients": "list_sent_recipients",
    "wait_for_mail": "idle_wait",
    "poll_mailbox": "poll_folder",
    "ack_mailbox": "ack_mailbox",
    "read_mail": "read_mail",
    "read_thread": "read_thread",
    "get_headers": "get_headers",
    "inspect_attachments": "inspect_attachments",
    "download_attachment": "download_attachment",
    "send_mail": "send_mail",
    "reply_mail": "reply_mail",
    "reply_all": "reply_mail",
    "forward_mail": "forward_mail",
    "draft_reply": "draft_reply",
    "draft_forward": "draft_forward",
    "create_draft": "create_draft",
    "update_draft": "update_draft",
    "delete_draft": "delete_draft",
    "send_draft": "send_draft",
    "mark_read": "mark_read",
    "mark_unread": "mark_unread",
    "star_message": "star_message",
    "unstar_message": "unstar_message",
    "move_message": "move_message",
    "copy_message": "copy_message",
    "list_labels": "list_labels",
    "apply_label": "apply_label",
    "remove_label": "remove_label",
    "unsubscribe": "unsubscribe",
    "archive_message": "archive_message",
    "trash_message": "trash_message",
    "mark_spam": "mark_spam",
    "mark_not_spam": "mark_not_spam",
    "restore_message": "restore_message",
    "permanently_delete_message": "permanently_delete_message",
    "bulk_mark_read": "bulk_mark_read",
    "bulk_mark_unread": "bulk_mark_unread",
    "bulk_star": "bulk_star",
    "bulk_unstar": "bulk_unstar",
    "bulk_move": "bulk_move",
    "bulk_copy": "bulk_copy",
    "bulk_archive": "bulk_archive",
    "bulk_trash": "bulk_trash",
    "bulk_restore": "bulk_restore",
    "bulk_permanently_delete": "bulk_permanently_delete",
    "empty_trash": "empty_folder",
    "empty_spam": "empty_folder",
    "server_status": "status",
}
SIMPLELOGIN_TOOL_OPERATIONS = {
    "poll_aliases": "poll_aliases",
    "simplelogin_user_info": "user_info",
    "simplelogin_stats": "stats",
    "simplelogin_list_aliases": "list_aliases",
    "simplelogin_get_alias": "get_alias",
    "simplelogin_get_alias_options": "get_alias_options",
    "simplelogin_create_random_alias": "create_random_alias",
    "simplelogin_create_custom_alias": "create_custom_alias",
    "simplelogin_update_alias": "update_alias",
    "simplelogin_toggle_alias": "toggle_alias",
    "simplelogin_delete_alias": "delete_alias",
    "simplelogin_list_alias_contacts": "list_alias_contacts",
    "simplelogin_create_alias_contact": "create_alias_contact",
    "simplelogin_list_mailboxes": "list_mailboxes",
}
# ack_mailbox commits a poll checkpoint, so it shares poll_folder's permission boundary.
_PSEUDO_OPERATION_POLICIES = {"ack_mailbox": MAIL_POLICIES["poll_folder"]}


def tool_operation(tool_name: str) -> tuple[str, OperationPolicy]:
    """Return the guarded operation name and policy behind an MCP tool."""
    if tool_name in MAIL_TOOL_OPERATIONS:
        operation = MAIL_TOOL_OPERATIONS[tool_name]
        policy = _PSEUDO_OPERATION_POLICIES.get(operation) or MAIL_POLICIES[operation]
        return operation, policy
    operation = SIMPLELOGIN_TOOL_OPERATIONS[tool_name]
    return operation, SIMPLELOGIN_POLICIES[operation]


def all_tool_names() -> frozenset[str]:
    return frozenset(MAIL_TOOL_OPERATIONS) | frozenset(SIMPLELOGIN_TOOL_OPERATIONS)


def denied_operations(denied_tools: tuple[str, ...] | frozenset[str]) -> frozenset[str]:
    """Operations to refuse at call time: those whose every tool is in PROTON_MCP_DENIED_TOOLS.

    Denying ``reply_all`` alone hides that tool but leaves ``reply_mail`` usable, because both run
    the same ``reply_mail`` operation; denying both refuses the operation itself.
    """
    unknown = sorted(set(denied_tools) - all_tool_names())
    if unknown:
        raise ValueError(f"PROTON_MCP_DENIED_TOOLS contains unknown tool names: {', '.join(unknown)}")
    tools_by_operation: dict[str, set[str]] = defaultdict(set)
    for tool_name in all_tool_names():
        tools_by_operation[tool_operation(tool_name)[0]].add(tool_name)
    denied = set(denied_tools)
    return frozenset(operation for operation, tools in tools_by_operation.items() if tools <= denied)


class OperationGuard:
    def __init__(self, settings: Settings, *, enforce_auth: bool) -> None:
        self.settings = settings
        self.enforce_auth = enforce_auth
        self.denied_operations = denied_operations(settings.denied_tools)
        self._events: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _enforce_mode(self, policy: OperationPolicy, name: str, kwargs: dict[str, Any]) -> None:
        """Block operations up front based on denied-tools, read-only, allow-send, and allowed-actions."""
        if name in self.denied_operations:
            # An explicit deny is absolute: not even a dry-run preview gets through.
            raise OperationBlocked(f"{name!r} is blocked: denied by PROTON_MCP_DENIED_TOOLS")
        if kwargs.get("dry_run"):
            return  # a dry-run mutates nothing, so previews are allowed even in read-only mode
        reason = self._mode_block_reason(policy, name)
        if reason:
            raise OperationBlocked(reason)

    def _mode_block_reason(self, policy: OperationPolicy, name: str, *, label: str | None = None) -> str | None:
        label = label or name
        if self.settings.read_only and policy.category in ("write", "destructive"):
            return f"{label!r} is blocked: server is read-only (PROTON_MCP_READ_ONLY)"
        if not self.settings.allow_send and name in SEND_METHODS:
            return f"{label!r} is blocked: sending is disabled (PROTON_MCP_ALLOW_SEND=false)"
        if self.settings.allowed_actions and policy.category not in self.settings.allowed_actions:
            allowed = ", ".join(self.settings.allowed_actions)
            return f"{label!r} ({policy.category}) is not in PROTON_MCP_ALLOWED_ACTIONS ({allowed})"
        return None

    def tool_block_reason(self, tool_name: str) -> str | None:
        """Why the configured policy refuses every non-preview call to an MCP tool, or None if it is usable."""
        if tool_name in self.settings.denied_tools:
            return f"{tool_name!r} is blocked: denied by PROTON_MCP_DENIED_TOOLS"
        operation, policy = tool_operation(tool_name)
        return self._mode_block_reason(policy, operation, label=tool_name)

    def invoke(self, policy: OperationPolicy, name: str, function, args: tuple[Any, ...], kwargs: dict[str, Any]):
        try:
            self._enforce_mode(policy, name, kwargs)
        except PermissionError as exc:
            # Blocked operations are audit-worthy events: record what was refused and why.
            self._audit("local", policy, name, kwargs, outcome="blocked", error=str(exc))
            raise
        actor = self._authorize_and_limit(policy)
        try:
            result = function(*args, **kwargs)
        except Exception as exc:
            self._audit(actor, policy, name, kwargs, outcome="error", error=type(exc).__name__)
            raise
        self._audit(actor, policy, name, kwargs, outcome="success")
        return result

    def _authorize_and_limit(self, policy: OperationPolicy) -> str:
        token = get_access_token()
        if self.enforce_auth:
            if token is None:
                raise PermissionError("OAuth access token is required")
            if policy.scope not in token.scopes and "proton-workflow-connector.admin" not in token.scopes:
                raise PermissionError(f"OAuth token is missing required scope: {policy.scope}")
        actor = "local"
        if token is not None:
            actor = token.subject or token.client_id
            self._rate_limit(actor, policy.category)
        return actor

    def _rate_limit(self, actor: str, category: str) -> None:
        limit = {
            "read": self.settings.rate_limit_read,
            "write": self.settings.rate_limit_write,
            "destructive": self.settings.rate_limit_destructive,
        }[category]
        if limit <= 0:
            return
        now = time.monotonic()
        key = (actor, category)
        with self._lock:
            events = self._events[key]
            while events and events[0] <= now - 60:
                events.popleft()
            if len(events) >= limit:
                raise RuntimeError(f"Rate limit exceeded for {category} operations")
            events.append(now)

    def _audit(
        self,
        actor: str,
        policy: OperationPolicy,
        name: str,
        kwargs: dict[str, Any],
        *,
        outcome: str,
        error: str | None = None,
    ) -> None:
        if not self.settings.audit_log or policy.category == "read":
            return
        safe_keys = {
            "folder",
            "destination_folder",
            "message_id",
            "message_ids",
            "alias_id",
            "name",
            "new_name",
        }
        record = {
            "timestamp": int(time.time()),
            "actor": actor,
            "operation": name,
            "category": policy.category,
            "outcome": outcome,
            "target": {key: kwargs[key] for key in safe_keys if key in kwargs},
        }
        if error:
            record["error"] = error
        path = Path(self.settings.audit_log).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            os.write(descriptor, (json.dumps(record, sort_keys=True) + "\n").encode())
        finally:
            os.close(descriptor)


class GuardedClient:
    def __init__(self, client: Any, guard: OperationGuard, policies: dict[str, OperationPolicy]) -> None:
        self._client = client
        self._guard = guard
        self._policies = policies

    def __getattr__(self, name: str):
        value = getattr(self._client, name)
        policy = self._policies.get(name)
        if policy is None or not callable(value):
            return value

        @functools.wraps(value)
        def guarded(*args, **kwargs):
            return self._guard.invoke(policy, name, value, args, kwargs)

        return guarded
