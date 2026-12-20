import asyncio
import json

import pytest

from proton_mail_mcp.config import Settings
from proton_mail_mcp.server import _require_confirmation, _validate_http_security, build_server
from proton_mail_mcp.watch import CursorStore


class PollingMailClient:
    def __init__(self, cursor_uid: int = 5, uid_validity: int = 7) -> None:
        self.cursor_uid = cursor_uid
        self.uid_validity = uid_validity

    def poll_folder(self, **kwargs):
        last_uid = kwargs["last_uid"]
        baseline = kwargs["uid_validity"] is None and last_uid == 0
        messages = [] if baseline else [{"uid": str(self.cursor_uid), "message_id": "<five@example.com>"}]
        return {
            "folder": kwargs["folder"],
            "messages": messages,
            "cursor_uid": self.cursor_uid,
            "uid_validity": self.uid_validity,
            "baseline": baseline,
            "reset": False,
            "more": False,
        }


async def _call_json(server, name: str, arguments: dict) -> dict:
    content = await server.call_tool(name, arguments)
    return json.loads(content[0].text)


def test_server_registers_complete_tool_surface():
    async def list_names():
        return {tool.name for tool in await build_server().list_tools()}

    names = asyncio.run(list_names())

    assert len(names) == 72
    assert {
        "download_attachment",
        "reply_mail",
        "reply_all",
        "forward_mail",
        "search_all_mail",
        "poll_mailbox",
        "ack_mailbox",
        "poll_aliases",
        "send_draft",
        "empty_trash",
        "server_status",
        "get_headers",
        "draft_reply",
        "draft_forward",
        "list_labels",
        "apply_label",
        "remove_label",
        "unsubscribe",
    } <= names


def test_poll_peek_does_not_advance_until_checkpoint_is_acknowledged(tmp_path):
    state_path = tmp_path / "watch-state.json"
    server = build_server(
        settings=Settings(watch_state_path=str(state_path)),
        mail_client=PollingMailClient(),
    )

    peek = asyncio.run(_call_json(server, "poll_mailbox", {"cursor_name": "sorter", "advance": False}))

    assert peek["baseline"] is True
    assert peek["previous_cursor_uid"] == 0
    assert CursorStore.load(state_path).get("sorter") == (0, None)

    arguments = {
        "cursor_name": "sorter",
        "cursor_uid": peek["cursor_uid"],
        "uid_validity": peek["uid_validity"],
        "expected_cursor_uid": peek["previous_cursor_uid"],
        "expected_uid_validity": peek["previous_uid_validity"],
    }
    first = asyncio.run(_call_json(server, "ack_mailbox", arguments))
    second = asyncio.run(_call_json(server, "ack_mailbox", arguments))

    assert first["advanced"] is True
    assert second["advanced"] is False
    assert CursorStore.load(state_path).get("sorter") == (5, 7)


def test_poll_peek_replays_batch_until_acknowledged(tmp_path):
    state_path = tmp_path / "watch-state.json"
    seed = CursorStore.load(state_path)
    seed.set("sorter", cursor_uid=4, uid_validity=7)
    seed.save()
    server = build_server(
        settings=Settings(watch_state_path=str(state_path)),
        mail_client=PollingMailClient(),
    )

    first = asyncio.run(_call_json(server, "poll_mailbox", {"cursor_name": "sorter", "advance": False}))
    second = asyncio.run(_call_json(server, "poll_mailbox", {"cursor_name": "sorter", "advance": False}))

    assert first["messages"] == second["messages"]
    assert first["previous_cursor_uid"] == second["previous_cursor_uid"] == 4
    assert CursorStore.load(state_path).get("sorter") == (4, 7)


def test_destructive_tools_expose_confirmation_field():
    async def schemas():
        return {tool.name: tool.inputSchema for tool in await build_server().list_tools()}

    tool_schemas = asyncio.run(schemas())

    for name in {
        "delete_folder",
        "delete_draft",
        "permanently_delete_message",
        "bulk_permanently_delete",
        "empty_trash",
        "empty_spam",
        "simplelogin_delete_alias",
    }:
        assert "confirm" in tool_schemas[name]["properties"]


def test_safety_parameters_are_exposed_in_tool_schemas():
    async def schemas():
        return {tool.name: tool.inputSchema for tool in await build_server().list_tools()}

    tool_schemas = asyncio.run(schemas())

    for name in {"send_mail", "reply_mail", "reply_all", "forward_mail"}:
        assert "dry_run" in tool_schemas[name]["properties"]
        assert "trusted_html" in tool_schemas[name]["properties"]
    for name in {"create_draft", "draft_reply", "draft_forward", "update_draft"}:
        assert "trusted_html" in tool_schemas[name]["properties"]
    for name in {
        "bulk_mark_read",
        "bulk_mark_unread",
        "bulk_star",
        "bulk_unstar",
        "bulk_move",
        "bulk_copy",
        "bulk_archive",
        "bulk_trash",
        "bulk_restore",
        "bulk_permanently_delete",
        "permanently_delete_message",
        "empty_trash",
        "empty_spam",
    }:
        assert "dry_run" in tool_schemas[name]["properties"]


def test_confirmation_is_required():
    with pytest.raises(ValueError, match="confirm=true"):
        _require_confirmation(False, "delete")
    _require_confirmation(True, "delete")


def test_nonlocal_http_requires_allowed_hosts_and_authentication():
    with pytest.raises(RuntimeError, match="ALLOWED_HOSTS"):
        _validate_http_security("streamable-http", "0.0.0.0", Settings())
    with pytest.raises(RuntimeError, match="OAuth"):
        _validate_http_security(
            "streamable-http",
            "0.0.0.0",
            Settings(http_allowed_hosts=("mail.example.com:*",)),
        )


def test_hosted_oauth_requires_https():
    settings = Settings(
        http_allowed_hosts=("mail.example.com:*",),
        oauth_issuer_url="https://issuer.example.com",
        oauth_audience="https://mail.example.com/mcp",
        oauth_resource_server_url="http://mail.example.com/mcp",
    )

    with pytest.raises(RuntimeError, match="HTTPS"):
        _validate_http_security("streamable-http", "0.0.0.0", settings)


@pytest.mark.parametrize(
    "overrides",
    [
        {"oauth_issuer_url": "http://issuer.example.com"},
        {"oauth_jwks_url": "http://issuer.example.com/jwks"},
    ],
)
def test_hosted_oauth_rejects_insecure_issuer_and_jwks(overrides):
    values = {
        "http_allowed_hosts": ("mail.example.com:*",),
        "oauth_issuer_url": "https://issuer.example.com",
        "oauth_audience": "https://mail.example.com/mcp",
        "oauth_resource_server_url": "https://mail.example.com/mcp",
        **overrides,
    }

    with pytest.raises(RuntimeError, match="HTTPS"):
        _validate_http_security("streamable-http", "0.0.0.0", Settings(**values))


def test_hosted_server_configures_oauth_and_transport_security():
    import warnings

    settings = Settings(
        http_allowed_hosts=("mail.example.com",),
        http_allowed_origins=("https://client.example.com",),
        oauth_issuer_url="https://issuer.example.com",
        oauth_audience="https://mail.example.com/mcp",
        oauth_resource_server_url="https://mail.example.com/mcp",
    )

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        server = build_server(settings=settings, host="127.0.0.1", port=8765, enable_http_auth=True)

    deprecations = [w for w in caught if issubclass(w.category, DeprecationWarning)]
    assert deprecations == []
    assert server.settings.auth.validate_token_resource is False
    assert server.settings.auth.issuer_url.unicode_string() == "https://issuer.example.com/"
    assert server.settings.transport_security.allowed_hosts == ["mail.example.com"]
    assert server.settings.transport_security.allowed_origins == ["https://client.example.com"]


def test_tools_expose_mcp_annotations():
    async def annotations():
        return {tool.name: tool.annotations for tool in await build_server().list_tools()}

    ann = asyncio.run(annotations())
    assert ann["read_mail"].readOnlyHint is True
    assert ann["read_mail"].idempotentHint is True
    assert ann["permanently_delete_message"].destructiveHint is True
    assert ann["send_mail"].readOnlyHint is False
    assert ann["send_mail"].openWorldHint is True


def test_tool_functions_run_off_the_event_loop():
    """A synchronous tool body would block the event loop for every session if Bridge hangs."""
    import inspect

    server = build_server()
    for name, tool in server._tool_manager._tools.items():
        assert tool.is_async, f"{name} would run on the event loop"
        assert inspect.iscoroutinefunction(tool.fn), f"{name} is not wrapped as a coroutine"


def test_operations_hit_a_wall_clock_deadline(monkeypatch):
    """A wedged-but-dribbling Bridge session must surface as a clear error, not a silent hang."""
    import asyncio
    import time

    from proton_mail_mcp.server import _run_tools_in_worker_threads

    class FakeTool:
        def fn(self):  # pragma: no cover - replaced below
            pass

        is_async = False

    def hang():
        time.sleep(5)

    tool = FakeTool()
    tool.fn = hang

    class FakeMCP:
        class _tool_manager:
            _tools = {"hang": tool}

    _run_tools_in_worker_threads(FakeMCP, deadline=0.2)

    with pytest.raises(RuntimeError, match="Bridge is not responding"):
        asyncio.run(tool.fn())


def test_fast_operations_pass_under_the_deadline():
    import asyncio

    from proton_mail_mcp.server import _run_tools_in_worker_threads

    class FakeTool:
        fn = staticmethod(lambda: "ok")
        is_async = False

    tool = FakeTool()

    class FakeMCP:
        class _tool_manager:
            _tools = {"fast": tool}

    _run_tools_in_worker_threads(FakeMCP, deadline=5.0)
    assert asyncio.run(tool.fn()) == "ok"


class FailingMailClient:
    def read_mail(self, **kwargs):
        raise RuntimeError("IMAP command failed: 'NO' [b'mailbox locked'] password=hunter2")

    def list_folders(self):
        return [{"name": "INBOX"}]


def _tool_failure_records(caplog):
    return [
        record
        for record in caplog.records
        if record.name == "proton_workflow_connector.tools" and record.levelname == "WARNING"
    ]


def test_failed_tool_call_is_logged_with_type_and_redacted_message(caplog):
    server = build_server(settings=Settings(), mail_client=FailingMailClient())

    with caplog.at_level("WARNING", logger="proton_workflow_connector.tools"):
        with pytest.raises(Exception, match="mailbox locked"):
            asyncio.run(server.call_tool("read_mail", {"message_id": "7"}))

    records = _tool_failure_records(caplog)
    assert len(records) == 1
    message = records[0].getMessage()
    assert "tool=read_mail" in message
    assert "RuntimeError" in message
    assert "mailbox locked" in message
    assert "hunter2" not in message


def test_invalid_tool_arguments_are_logged_without_echoing_them(caplog):
    server = build_server(settings=Settings(), mail_client=FailingMailClient())

    with caplog.at_level("WARNING", logger="proton_workflow_connector.tools"):
        with pytest.raises(Exception):  # noqa: B017 - FastMCP surfaces validation failures as ToolError
            asyncio.run(server.call_tool("read_mail", {"message_id": {"body": "private message body"}}))

    records = _tool_failure_records(caplog)
    assert len(records) == 1
    message = records[0].getMessage()
    assert "tool=read_mail" in message
    assert "ValidationError" in message
    assert "message_id" in message
    assert "private message body" not in message


def test_unknown_tool_call_is_logged(caplog):
    server = build_server(settings=Settings(), mail_client=FailingMailClient())

    with caplog.at_level("WARNING", logger="proton_workflow_connector.tools"):
        with pytest.raises(Exception, match="Unknown tool"):
            asyncio.run(server.call_tool("no_such_tool", {}))

    assert "tool=no_such_tool" in _tool_failure_records(caplog)[0].getMessage()


def test_successful_tool_call_is_not_logged_as_failure(caplog):
    server = build_server(settings=Settings(), mail_client=FailingMailClient())

    with caplog.at_level("WARNING", logger="proton_workflow_connector.tools"):
        asyncio.run(server.call_tool("list_folders", {}))

    assert _tool_failure_records(caplog) == []


def test_long_tool_error_messages_are_truncated(caplog):
    class NoisyClient:
        def read_mail(self, **kwargs):
            raise RuntimeError("x" * 5000)

    server = build_server(settings=Settings(), mail_client=NoisyClient())

    with caplog.at_level("WARNING", logger="proton_workflow_connector.tools"):
        with pytest.raises(Exception):  # noqa: B017
            asyncio.run(server.call_tool("read_mail", {"message_id": "7"}))

    assert len(_tool_failure_records(caplog)[0].getMessage()) < 700


ALL_TOOLS = frozenset(
    """
    list_folders folder_status create_folder rename_folder delete_folder subscribe_folder unsubscribe_folder
    search_mail search_all_mail search_uids list_sent_recipients wait_for_mail poll_mailbox ack_mailbox poll_aliases
    read_mail read_thread get_headers
    inspect_attachments download_attachment send_mail reply_mail reply_all forward_mail draft_reply draft_forward
    create_draft update_draft delete_draft send_draft mark_read mark_unread star_message unstar_message
    move_message copy_message list_labels apply_label remove_label unsubscribe archive_message trash_message
    mark_spam mark_not_spam restore_message permanently_delete_message bulk_mark_read bulk_mark_unread bulk_star
    bulk_unstar bulk_move bulk_copy bulk_archive bulk_trash bulk_restore bulk_permanently_delete empty_trash
    empty_spam simplelogin_user_info simplelogin_stats simplelogin_list_aliases simplelogin_get_alias
    simplelogin_create_random_alias simplelogin_get_alias_options simplelogin_create_custom_alias
    simplelogin_update_alias simplelogin_toggle_alias simplelogin_delete_alias simplelogin_list_alias_contacts
    simplelogin_create_alias_contact simplelogin_list_mailboxes server_status
    """.split()
)
SEND_TOOLS = frozenset({"send_mail", "reply_mail", "reply_all", "forward_mail", "send_draft", "unsubscribe"})
DESTRUCTIVE_TOOLS = frozenset(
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
SIMPLELOGIN_WRITE_TOOLS = frozenset(
    {
        "simplelogin_create_random_alias",
        "simplelogin_create_custom_alias",
        "simplelogin_update_alias",
        "simplelogin_toggle_alias",
        "simplelogin_create_alias_contact",
    }
)
# Instance (a): the mail-sorter. Instance (b): interactive Claude sessions.
SORTER_SETTINGS = {
    "allow_send": False,
    "allowed_actions": ("read", "write"),
    "denied_tools": tuple(sorted(SIMPLELOGIN_WRITE_TOOLS)),
}
ASSISTANT_SETTINGS = {
    "allow_send": False,
    "allowed_actions": ("read", "write"),
    "denied_tools": ("simplelogin_toggle_alias",),
}


def _listed_tools(server) -> set[str]:
    async def names():
        return {tool.name for tool in await server.list_tools()}

    return asyncio.run(names())


def test_every_tool_has_a_policy_mapping():
    from proton_mail_mcp.security import all_tool_names

    assert _listed_tools(build_server()) == ALL_TOOLS == all_tool_names()


def test_default_settings_hide_nothing():
    assert len(_listed_tools(build_server(settings=Settings()))) == 72


def test_read_only_hides_every_write_and_destructive_tool():
    listed = _listed_tools(build_server(settings=Settings(read_only=True)))

    assert "read_mail" in listed and "poll_mailbox" in listed and "ack_mailbox" in listed
    assert not listed & (SEND_TOOLS | DESTRUCTIVE_TOOLS | SIMPLELOGIN_WRITE_TOOLS)
    assert "move_message" not in listed and "create_draft" not in listed


def test_sorter_profile_exposes_only_safe_tools():
    listed = _listed_tools(build_server(settings=Settings(**SORTER_SETTINGS)))

    assert listed == ALL_TOOLS - SEND_TOOLS - DESTRUCTIVE_TOOLS - SIMPLELOGIN_WRITE_TOOLS
    # Everything the mail-sorter calls stays available.
    assert {"poll_mailbox", "ack_mailbox", "star_message", "bulk_mark_read", "bulk_move", "bulk_trash"} <= listed


def test_assistant_profile_exposes_drafting_but_not_sending():
    listed = _listed_tools(build_server(settings=Settings(**ASSISTANT_SETTINGS)))

    assert listed == ALL_TOOLS - SEND_TOOLS - DESTRUCTIVE_TOOLS - {"simplelogin_toggle_alias"}
    assert {"create_draft", "update_draft", "draft_reply", "draft_forward", "move_message", "apply_label"} <= listed


@pytest.mark.parametrize(
    "name, arguments, match",
    [
        ("send_mail", {"to": ["x@example.com"], "subject": "s", "text": "t"}, "PROTON_MCP_ALLOW_SEND"),
        ("reply_all", {"message_id": "1", "text": "t"}, "PROTON_MCP_ALLOW_SEND"),
        ("unsubscribe", {"message_id": "1"}, "PROTON_MCP_ALLOW_SEND"),
        ("empty_trash", {"confirm": True}, "PROTON_MCP_ALLOWED_ACTIONS"),
        ("permanently_delete_message", {"message_id": "1", "confirm": True}, "PROTON_MCP_ALLOWED_ACTIONS"),
        ("simplelogin_toggle_alias", {"alias_id": 1}, "PROTON_MCP_DENIED_TOOLS"),
    ],
)
def test_hidden_tools_refuse_clearly_when_called(name, arguments, match, caplog):
    calls = []

    class RecordingClient:
        def __getattr__(self, attribute):
            def record(*args, **kwargs):
                calls.append(attribute)
                return {}

            return record

    server = build_server(
        settings=Settings(**ASSISTANT_SETTINGS),
        mail_client=RecordingClient(),
        simplelogin_client=RecordingClient(),
    )

    with caplog.at_level("WARNING", logger="proton_workflow_connector.tools"):
        with pytest.raises(PermissionError, match=match) as excinfo:
            asyncio.run(server.call_tool(name, arguments))

    assert "not available on this server" in str(excinfo.value)
    assert calls == []
    assert f"tool={name}" in caplog.text


def test_unknown_denied_tool_fails_server_startup():
    with pytest.raises(ValueError, match="unknown tool names: send_mial"):
        build_server(settings=Settings(denied_tools=("send_mial",)))


BEARER_TOKEN = "s3cret-static-token-for-tests"
INITIALIZE_REQUEST = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
}
MCP_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


def _post_initialize(settings: Settings, headers: dict | None = None):
    import httpx

    app = build_server(settings=settings).streamable_http_app()

    async def post():
        # Run the app's lifespan (the MCP session manager) around the request, as uvicorn would.
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client:
                response = await client.post(
                    "/mcp", json=INITIALIZE_REQUEST, headers={**MCP_HEADERS, **(headers or {})}
                )
                await response.aread()
                return response

    return asyncio.run(post())


def test_bearer_token_rejects_requests_without_authorization():
    response = _post_initialize(Settings(bearer_token=BEARER_TOKEN))

    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer")


@pytest.mark.parametrize(
    "authorization",
    [
        "Bearer wrong-token",
        f"Bearer {BEARER_TOKEN}x",
        f"Basic {BEARER_TOKEN}",
        BEARER_TOKEN,
        "Bearer ",
    ],
)
def test_bearer_token_rejects_wrong_credentials(authorization):
    response = _post_initialize(Settings(bearer_token=BEARER_TOKEN), {"Authorization": authorization})

    assert response.status_code == 401


@pytest.mark.parametrize("scheme", ["Bearer", "bearer"])
def test_bearer_token_accepts_the_configured_token(scheme):
    response = _post_initialize(Settings(bearer_token=BEARER_TOKEN), {"Authorization": f"{scheme} {BEARER_TOKEN}"})

    assert response.status_code == 200
    assert "serverInfo" in response.text


def test_no_bearer_token_configured_keeps_http_open_as_before():
    response = _post_initialize(Settings())

    assert response.status_code == 200
    assert "serverInfo" in response.text


def test_bearer_token_and_oauth_are_mutually_exclusive():
    settings = Settings(
        bearer_token=BEARER_TOKEN,
        oauth_issuer_url="https://issuer.example.com",
        oauth_audience="https://mail.example.com/mcp",
        oauth_resource_server_url="https://mail.example.com/mcp",
    )

    with pytest.raises(RuntimeError, match="PROTON_MCP_BEARER_TOKEN"):
        _validate_http_security("streamable-http", "127.0.0.1", settings)


class SorterSupportClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def idle_wait(self, **kwargs):
        self.calls.append(("idle_wait", kwargs))
        return True

    def search_uids(self, **kwargs):
        self.calls.append(("search_uids", kwargs))
        return {"folder": kwargs["folder"], "uids": ["3"], "count": 1, "total": 1}

    def list_sent_recipients(self, **kwargs):
        self.calls.append(("list_sent_recipients", kwargs))
        return {"folder": "Sent", "messages": [], "cursor_uid": 0, "uid_validity": 1, "reset": False, "more": False}

    def search_mail(self, **kwargs):
        self.calls.append(("search_mail", kwargs))
        return []

    def search_all_mail(self, **kwargs):
        self.calls.append(("search_all_mail", kwargs))
        return {"messages": [], "folders_searched": [], "folders_failed": []}


def test_wait_for_mail_idles_and_caps_timeout_below_the_deadline():
    client = SorterSupportClient()
    server = build_server(settings=Settings(operation_deadline=90.0), mail_client=client)

    result = asyncio.run(_call_json(server, "wait_for_mail", {"folder": "INBOX", "timeout": 600}))

    assert result["folder"] == "INBOX" and result["idle_supported"] is True
    assert client.calls == [("idle_wait", {"folder": "INBOX", "timeout": 75})]


def test_sorter_support_tools_forward_arguments():
    client = SorterSupportClient()
    server = build_server(settings=Settings(), mail_client=client)

    asyncio.run(server.call_tool("search_uids", {"folder": "Folders/Codes", "before": "24-Sep-2026", "within": ["3"]}))
    asyncio.run(server.call_tool("list_sent_recipients", {"since_uid": 4, "uid_validity": 1}))
    asyncio.run(server.call_tool("search_mail", {"include_headers": True, "limit": 1}))

    assert client.calls[0] == (
        "search_uids",
        {
            "folder": "Folders/Codes",
            "query": None,
            "from_": None,
            "subject": None,
            "since": None,
            "before": "24-Sep-2026",
            "unread": None,
            "starred": None,
            "within": ["3"],
            "limit": 0,
        },
    )
    assert client.calls[1] == (
        "list_sent_recipients",
        {"folder": None, "since_uid": 4, "uid_validity": 1, "limit": 500},
    )
    assert client.calls[2][1]["include_headers"] is True

    asyncio.run(
        server.call_tool(
            "search_all_mail",
            {"include_trash_spam": True, "include_labels": True, "include_all_mail": True, "limit": 5},
        )
    )
    assert client.calls[3][0] == "search_all_mail"
    assert client.calls[3][1]["include_trash_spam"] is True
    assert client.calls[3][1]["include_labels"] is True
    assert client.calls[3][1]["include_all_mail"] is True


def test_sorter_support_tools_are_read_only_and_survive_read_only_mode():
    async def annotations():
        return {tool.name: tool.annotations for tool in await build_server().list_tools()}

    ann = asyncio.run(annotations())
    listed = _listed_tools(build_server(settings=Settings(read_only=True)))
    for name in ("search_uids", "list_sent_recipients", "wait_for_mail"):
        assert ann[name].readOnlyHint is True
        assert name in listed


def test_read_only_mode_refuses_hidden_tool_even_with_dry_run_true():
    server = build_server(settings=Settings(read_only=True))

    with pytest.raises(PermissionError, match="PROTON_MCP_READ_ONLY"):
        asyncio.run(
            server.call_tool(
                "send_mail",
                {"to": ["x@example.com"], "subject": "x", "text": "x", "dry_run": True},
            )
        )


def test_live_acceptance_and_docs_stay_in_sync_with_registered_tools():
    import ast
    from pathlib import Path

    from proton_mail_mcp.security import MAIL_TOOL_OPERATIONS, SIMPLELOGIN_TOOL_OPERATIONS, all_tool_names

    repo_root = Path(__file__).resolve().parents[1]
    harness_src = (repo_root / "scripts" / "live_acceptance.py").read_text()
    harness_tree = ast.parse(harness_src)
    suite_tools = None
    for node in harness_tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "SUITE_TOOLS":
                    suite_tools = ast.literal_eval(node.value)
    assert suite_tools is not None
    assert (suite_tools["bridge"] | suite_tools["simplelogin"]) == all_tool_names()
    assert '.get("unread")' not in harness_src

    lan_src = (repo_root / "scripts" / "lan_transport_check.py").read_text()
    assert f"EXPECTED_TOOLS = {len(all_tool_names())}" in lan_src

    total = len(all_tool_names())
    mail_count = len(MAIL_TOOL_OPERATIONS) - 1  # excluding server_status
    sl_count = len(SIMPLELOGIN_TOOL_OPERATIONS)
    tools_doc = (repo_root / "docs" / "TOOLS.md").read_text()
    readme_doc = (repo_root / "README.md").read_text()
    assert f"exposes {total} MCP tools: {mail_count} for Proton Mail" in tools_doc
    assert f"{sl_count} for SimpleLogin" in tools_doc
    assert f"{mail_count} Proton Mail tools" in readme_doc
    assert f"{sl_count} SimpleLogin tools" in readme_doc
    assert f"exposes {total} tools in total" in readme_doc
    assert f"All {total} MCP tools" in readme_doc
