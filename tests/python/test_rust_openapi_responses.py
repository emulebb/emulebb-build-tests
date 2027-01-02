from __future__ import annotations

from pathlib import Path

import jsonschema
import pytest

from emule_test_harness import rust_openapi_yaml
from emule_test_harness.rust_openapi_responses import (
    get_openapi_operation_response_schema,
    get_openapi_response_schema,
    load_openapi_document,
    validate_openapi_schema,
    validate_openapi_schema_component_payload,
    validate_openapi_operation_response_payload,
    validate_openapi_response_payload,
)
from emule_test_harness.rust_openapi_routes import openapi_tag_taxonomy_drift


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.parametrize("nickname", ("é" * 64, "🙂" * 32), ids=("two-byte", "four-byte"))
def test_settings_contract_counts_utf8_bytes_through_nested_schema(nickname):
    def validate(value):
        validate_openapi_schema_component_payload(
            "SettingsPartial", {"network": {"nickname": value}},
        )

    validate(nickname)
    with pytest.raises(jsonschema.ValidationError, match="exceeds 128 UTF-8 bytes"):
        validate(nickname + "a")
    with pytest.raises(jsonschema.ValidationError, match="invalid Unicode scalar"):
        validate("\ud800")


def test_utf8_minimum_is_checked_independently_of_character_count():
    schema = {"type": "string", "minLength": 1, "x-minUtf8Bytes": 2}
    validate_openapi_schema({}, schema, "é")
    with pytest.raises(jsonschema.ValidationError, match="UTF-8 byte length is below 2"):
        validate_openapi_schema({}, schema, "a")


def test_search_title_evidence_is_bounded_and_includes_no_addresses():
    document = load_openapi_document()
    result = document["components"]["schemas"]["SearchResult"]
    assert "nameWarning" in result["required"]
    schema = result["properties"]["nameWarning"]
    warning = {"reason": "conflicting-titles", "distinctTitles": 3, "reportingNetworks": 6,
               "observationsReviewed": 32, "truncated": True}
    for valid in (None, warning):
        validate_openapi_schema(document, schema, valid)
    for bad in ({"reportingNetworks": 5}, {"distinctTitles": 2}, {"reason": "spam"},
                {"observationsReviewed": 33}, {"reporters": ["192.0.2.4"]}):
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema(document, schema, {**warning, **bad})


def test_kad_recovery_is_bounded_and_does_not_list_peer_identities():
    document = load_openapi_document()
    components = document["components"]["schemas"]
    assert "kadRecovery" in components["NetworkDiagnostics"]["required"]
    schema = components["KadRecoveryDiagnostics"]
    data = {
        "probeGradingPaused": False,
        "heldContacts": 0,
        "agingPauses": 0,
        "probesWhilePaused": 0,
        "buddyCandidates": 0,
        "unansweredBuddyCandidates": 0,
        "buddyReasksAccepted": 0,
        "buddyReasksFull": 0,
        "buddyReasksClosed": 0,
    }
    validate_openapi_schema(document, schema, data)
    for bad in ({"heldContacts": 65}, {"buddyCandidates": 17}, {"unansweredBuddyCandidates": 17},
                {"peer": "unbounded"}, {"agingPauses": -1}, {"probeGradingPaused": "false"}):
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema(document, schema, {**data, **bad})


def test_operator_diagnostics_are_small_nonnegative_and_label_free():
    document = load_openapi_document()
    components = document["components"]["schemas"]
    signals = components["RuntimeDiagnostics"]
    assert {"p2pEgressBlocked", "downloadsWaitingForStorage", "diagnosticOutputBlocked",
            "persistence"} <= set(signals["required"])
    latency = dict(admitted=0, slowQueue=0, slowAdmission=0, slowService=0, slowPublication=0)
    data = dict(available=True, faulted=False, busy=0, slowThresholdMs=100,
                bulk=latency, operator=latency, background=latency)
    schema = components["PersistenceDiagnostics"]
    validate_openapi_schema(document, schema, data)
    for bad in ({"slowThresholdMs": 0}, {"busy": -1}, {"peer": "unbounded"},
                {"operator": {**latency, "path": "not a label"}}, {"bulk": {**latency, "slowService": -1}}):
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema(document, schema, {**data, **bad})
    with pytest.raises(jsonschema.ValidationError):
        validate_openapi_schema(document, signals["properties"]["downloadsWaitingForStorage"], 257)


def test_search_progress_requires_both_local_candidate_counts_when_available():
    document = load_openapi_document()
    schema = document["components"]["schemas"]["SearchSession"]["properties"]["progress"]
    validate_openapi_schema(document, schema, None)
    progress = {"phase": "completed", "completedUnits": 1, "unit": "servers",
                "observedCandidates": 2, "locallyFilteredCandidates": 1}
    validate_openapi_schema(document, schema, progress)
    for key in ("observedCandidates", "locallyFilteredCandidates"):
        for invalid in ({k: v for k, v in progress.items() if k != key}, {**progress, key: -1}):
            with pytest.raises(jsonschema.ValidationError):
                validate_openapi_schema(document, schema, invalid)


def test_decimal_bound_is_exact_through_component_refs():
    maximum = 2**63 - 1
    document = load_openapi_document()
    schema = {"$ref": "#/components/schemas/SettingsRevision"}
    validate_openapi_schema(document, schema, str(maximum))
    with pytest.raises(jsonschema.ValidationError, match="Decimal string exceeds"):
        validate_openapi_schema(document, schema, str(maximum + 1))


def test_serialized_limit_counts_compact_utf8_json():
    schema = {"type": "string", "x-maxSerializedBytes": 8}
    validate_openapi_schema({}, schema, "é" * 3)
    with pytest.raises(jsonschema.ValidationError, match="exceeds 8 serialized bytes"):
        validate_openapi_schema({}, schema, "é" * 4)


def test_settings_apply_failures_require_unique_setting_keys():
    failure = {"code": "applyFailed", "message": "first", "truncated": False}
    status = {"pendingRestart": [], "failed": [
        {**failure, "key": "network.nickname"},
        {**failure, "key": "network.p2p.bindIp", "message": "second"},
    ]}
    validate_openapi_schema_component_payload("SettingsApplicationStatus", status)
    status["failed"][1]["key"] = "network.nickname"
    with pytest.raises(jsonschema.ValidationError, match="Duplicate 'key' property") as raised:
        validate_openapi_schema_component_payload("SettingsApplicationStatus", status)
    assert list(raised.value.path) == ["failed", 1, "key"]


def test_openapi_yaml_reuses_parsing_without_hiding_edits_or_sharing_mutations(tmp_path, monkeypatch):
    path = write(tmp_path / "contract.yaml", "openapi: 3.1.0\ninfo: {description: cached-initial}\n")
    safe_load = rust_openapi_yaml.yaml.safe_load
    parsed = []

    def parse(contents):
        parsed.append(contents)
        return safe_load(contents)

    monkeypatch.setattr(rust_openapi_yaml.yaml, "safe_load", parse)
    left = load_openapi_document(path)
    left["info"]["description"] = "caller edit"
    assert load_openapi_document(path)["info"]["description"] == "cached-initial"
    openapi_tag_taxonomy_drift(path)
    assert len(parsed) == 1

    write(path, "openapi: 3.1.0\ninfo: {description: cached-updated}\n")
    assert load_openapi_document(path)["info"]["description"] == "cached-updated"
    assert len(parsed) == 2


@pytest.mark.parametrize("path", ["/servers/operations/connect", "/servers/{serverId}/operations/connect"])
@pytest.mark.parametrize("queued", [True, False, None])
def test_server_connect_acknowledges_acceptance_without_claiming_connectivity(path, queued):
    payload = {"data": {"connected": False, "connecting": True, "currentServer": None,
                        "ed2kIdState": "unknown", "serverCount": 1},
               "meta": {"apiVersion": "v1"}}
    if queued is not None:
        payload["data"]["operationQueued"] = queued
    if queued is True:
        validate_openapi_operation_response_payload("POST", path, 200, payload)
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema_component_payload("ServerStatus", payload["data"])
    else:
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_operation_response_payload("POST", path, 200, payload)


@pytest.mark.parametrize("component,field,nullable", [
    ("EnvelopeMeta", "generatedAt", False), ("DiagnosticBundle", "capturedAt", False),
    ("SupportReport", "capturedAt", False), ("SupportReportEvent", "timestamp", False),
    ("Server", "hostNameResolvedAt", True), ("KadNode", "hostNameResolvedAt", True),
    ("KadNode", "createdAt", False), ("KadNode", "lastSeen", False),
    ("LogEntry", "timestamp", False),
    ("ProcessResources", "sampledAt", True),
    ("LibraryFilePublishLane", "lastSuccessAt", True),
    ("LibraryFileKadKeywordPublish", "lastSuccessAt", True),
    ("Ed2kPublishDiagnostics", "lastAttemptAt", True),
    ("Ed2kPublishDiagnostics", "lastSuccessAt", True),
    ("Ed2kPublishDiagnostics", "updatedAt", True),
    ("KadPublishDiagnostics", "updatedAt", True),
])
@pytest.mark.parametrize("value", [None, 0, 1_800_000_000, -1, 1.5, True])
def test_native_calendar_fields_use_nullable_or_required_integer_seconds(component, field, nullable, value):
    document = load_openapi_document()
    schema = document["components"]["schemas"][component]["properties"][field]
    valid = value is None and nullable or type(value) is int and value >= 0
    if valid:
        validate_openapi_schema(document, schema, value)
    else:
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema(document, schema, value)


@pytest.mark.parametrize("value,valid", [(None, True), (0, True), (1_800_000_000, True), (-1, False), (1.5, False), (True, False)])
def test_friend_calendar_time_is_nullable_nonnegative_integer_seconds(value, valid):
    payload = {"userHash": "11" * 16, "lastSeen": value}
    if valid:
        validate_openapi_schema_component_payload("Friend", payload)
    else:
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema_component_payload("Friend", payload)


@pytest.mark.parametrize("mode,limit,valid", [
    ("automatic", None, True), ("fixed", 16, True),
    ("automatic", 16, False), ("fixed", None, False), ("fixed", 0, False),
])
def test_download_resource_summary_enforces_concurrency_mode_and_limit(mode, limit, valid):
    payload = {
        "active": 17, "preparing": 2, "waiting": 981,
        "concurrency": {"mode": mode, "configuredLimit": limit, "target": 16, "burstActive": 1},
        "residentMemory": {"usedBytes": 33554432, "softTargetBytes": 67108864, "limitBytes": 134217728},
    }
    if valid:
        validate_openapi_schema_component_payload("DownloadResources", payload)
    else:
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema_component_payload("DownloadResources", payload)


def test_download_resources_are_required_in_stats_and_counts_are_nonnegative():
    schemas = load_openapi_document()["components"]["schemas"]
    assert "downloadResources" in schemas["Stats"]["required"]
    for component, fields in {
        "DownloadResources": ("active", "preparing", "waiting"),
        "DownloadConcurrency": ("target", "burstActive"),
        "DownloadResidentMemory": ("usedBytes", "softTargetBytes", "limitBytes"),
    }.items():
        for field in fields:
            assert schemas[component]["properties"][field]["minimum"] == 0


@pytest.mark.parametrize("fields,valid", [
    ({"path": None, "displayPath": None}, True),
    ({"path": "/incoming/é.bin", "displayPath": "/incoming/é.bin"}, True),
    ({"path": r"\\?\C:\Incoming\file. ", "displayPath": r"C:\Incoming\file. "}, True),
    ({"path": None, "displayPath": r"/incoming/raw\xff.bin"}, True),
    ({"path": "/incoming/file.bin", "displayPath": None}, False),
    ({"path": "", "displayPath": ""}, False),
    ({"path": None, "displayPath": ""}, False),
    ({"path": None}, False),
    ({"displayPath": None}, False),
])
def test_download_delivery_requires_distinct_exact_and_display_path_fields(fields, valid):
    state = "delivered" if fields.get("displayPath") else "pending"
    payload = {"state": state, "ownership": "owned" if state == "delivered" else "none", **fields}
    if valid:
        validate_openapi_schema_component_payload("DownloadDelivery", payload)
    else:
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema_component_payload("DownloadDelivery", payload)


@pytest.mark.parametrize("rating", [0, 1, 5, -1, 6, 255])
def test_download_comment_distinguishes_no_vote_and_valid_votes(rating):
    payload = {"source": "peer", "comment": "note", "rating": rating}
    if 0 <= rating <= 5:
        validate_openapi_schema_component_payload("DownloadComment", payload)
    else:
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema_component_payload("DownloadComment", payload)


@pytest.mark.parametrize("component", ["DownloadSummary", "Download"])
def test_download_waiting_reason_is_closed_and_matches_lifecycle(component):
    document = load_openapi_document()
    schema = document["components"]["schemas"][component]
    payload = {"id": "1", "hash": "11" * 16, "name": "Sample.bin", "category": None,
               "sizeBytes": 16, "progress": 0, "intent": "started", "state": "queued",
               "waitingReason": "sources", "downloadRateBytesPerSecond": 0,
               "observedSourceCounts": None,
               "createdAt": 1, "updatedAt": 1, "completedAt": None}
    if component == "Download":
        payload.update(payloadVerified=False, delivery=None, failure=None, deliveryRetry=None,
                       nameEditable=True, sanitizedName=payload["name"],
                       waitingDetail={"code": "awaiting-sources", "nextEligibleAt": None})
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema(document, schema, payload)
        payload["delivery"] = {"path": None, "displayPath": None, "state": "pending", "ownership": "none"}
    for reason, code, retry_at in (
        ("network", "network-unavailable", None), ("sources", "awaiting-sources", None),
        ("resources", "scheduler-capacity", None), ("resources", "storage-unavailable", None),
        ("resources", "storage-unavailable", 1_800_000_000),
    ):
        payload["waitingReason"] = reason
        if component == "Download":
            payload["waitingDetail"] = {"code": code, "nextEligibleAt": retry_at}
        validate_openapi_schema(document, schema, payload)
    if component == "Download":
        for invalid in (
            None, {"code": "other", "nextEligibleAt": None}, {"code": "awaiting-sources", "nextEligibleAt": None},
            {"code": "scheduler-capacity", "nextEligibleAt": 1}, {"code": "storage-unavailable"},
            {"code": "storage-unavailable", "nextEligibleAt": -1},
            {"code": "storage-unavailable", "nextEligibleAt": 1, "path": "private"},
        ):
            with pytest.raises(jsonschema.ValidationError):
                validate_openapi_schema(document, schema, {**payload, "waitingDetail": invalid})
    for reason in (None, "unknown"):
        payload["waitingReason"] = reason
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema(document, schema, payload)
    if component == "Download":
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema(document, schema, {**payload, "state": "stopped", "waitingReason": None})
        payload["waitingDetail"] = None
    for state in document["components"]["schemas"]["DownloadState"]["enum"]:
        if state == "queued":
            continue
        payload.update(state=state, waitingReason=None)
        validate_openapi_schema(document, schema, payload)
        payload["waitingReason"] = "resources"
        with pytest.raises(jsonschema.ValidationError):
            validate_openapi_schema(document, schema, payload)
    del payload["waitingReason"]
    with pytest.raises(jsonschema.ValidationError):
        validate_openapi_schema(document, schema, payload)


@pytest.mark.parametrize("method,path,status,code,details", [
    ("GET", "/uploads", 409, "CONFLICT", {}),
    ("GET", "/upload-queue", 409, "CONFLICT", {}),
    ("POST", "/library/roots", 409, "ROOT_CONFLICT", {}),
    ("DELETE", "/library/roots/{id}", 409, "ROOT_MANAGED", {}),
    ("GET", "/library/files", 500, "PERSISTENCE_FAILED", {}),
    ("GET", "/library/ignores", 500, "INTERNAL_ERROR", {}),
    ("POST", "/diagnostics/bundles", 503, "SERVICE_BUSY", {}),
    ("GET", "/diagnostics/support-report", 503, "SERVICE_BUSY", {}),
    ("GET", "/diagnostics/support-report", 500, "INTERNAL_ERROR", {}),
    *[("POST", "/downloads", 409, "LOCAL_CONTENT_CHOICE_REQUIRED", {"availability": value})
      for value in ("present", "unavailable", "absent")],
])
def test_current_operation_errors_match_the_closed_schema(method, path, status, code, details):
    validate_openapi_operation_response_payload(method, path, status,
        {"error": {"code": code, "message": "Current operation outcome", "details": details}})


@pytest.mark.parametrize("details", [{}, {"availability": None}, {"availability": "unknown"}, {"availability": 1}])
def test_local_content_choice_requires_typed_availability(details):
    with pytest.raises(jsonschema.ValidationError):
        validate_openapi_operation_response_payload("POST", "/downloads", 409,
            {"error": {"code": "LOCAL_CONTENT_CHOICE_REQUIRED", "message": "Explicit choice required", "details": details}})


def test_support_report_requires_bounded_closed_projection_and_omission_counts():
    path = "/diagnostics/support-report"
    event = {
        "timestamp": 0, "level": "WARN", "component": "core", "eventCode": "free_form_details_omitted",
        "errorPresent": True, "osError": {"code": 13, "kind": "PermissionDenied"},
    }
    report = {
        "schema": "emulebb.support-diagnostics/2", "capturedAt": 0,
        "build": {"version": "0.1.2", "channel": "development", "sourceRevision": "unknown"},
        "included": (
            "Build and capture details, log limits and counts, event times, severity, components, "
            "categories and OS error summaries. Slow delivery timings and deferred cleanup counts may appear."
        ),
        "excluded": ["credentials", "configuration", "paths", "peer identifiers", "content identifiers",
                     "free-form messages"],
        "limits": {"maxReadBytes": 262144, "maxSegments": 2, "maxRecords": 200},
        "snapshot": {"bytesRead": 262144, "segmentsRead": 2, "truncated": True,
                     "malformedRecordsOmitted": 1, "readIssues": 1},
        "recentLogs": [event],
    }

    def validate(data):
        validate_openapi_operation_response_payload("GET", path, 200, {"data": data, "meta": {"apiVersion": "v1"}})

    validate(report)
    timing = {"dispatchMs": 4, "elapsedMs": 80}
    delivery = dict(event, eventCode="delivery_io_slow", timing=timing)
    cleanup = dict(event, eventCode="download_cleanup_capacity_deferred", deferredJobs=3)
    validate({**report, "recentLogs": [delivery, cleanup]})
    for invalid in (
        {"included": "Log summaries only"},
        {"recentLogs": [dict(delivery, timing={"elapsedMs": 80})]},
        {"recentLogs": [dict(delivery, timing=dict(timing, dispatchMs=-1))]},
        {"recentLogs": [dict(delivery, timing=dict(timing, path="/private"))]},
        {"recentLogs": [dict(cleanup, deferredJobs=-1)]},
        {"recentLogs": [dict(cleanup, deferredJobs=True)]},
        {"apiKey": "private"},
        {"snapshot": {"truncated": False}},
        {"recentLogs": [dict(event, message="private")]},
        {"recentLogs": [dict(event, eventCode="private")]},
        {"recentLogs": [dict(event, osError={"code": 2, "kind": "NotFound", "path": "/private"})]},
        {"recentLogs": [event] * 201},
        {"limits": dict(report["limits"], maxReadBytes=262145)},
    ):
        with pytest.raises(jsonschema.ValidationError):
            validate({**report, **invalid})


def test_response_component_schema_resolves_validation_refs(tmp_path: Path) -> None:
    openapi_yaml = write(
        tmp_path / "REST-API-OPENAPI.yaml",
        """
openapi: 3.1.0
components:
  responses:
    AppResponse:
      content:
        application/json:
          schema:
            $ref: "#/components/schemas/AppEnvelope"
  schemas:
    AppEnvelope:
      type: object
      additionalProperties: false
      required: [data]
      properties:
        data:
          type: object
          additionalProperties: false
          required: [name]
          properties:
            name: { type: string }
""",
    )

    assert get_openapi_response_schema("AppResponse", openapi_yaml) == {"$ref": "#/components/schemas/AppEnvelope"}
    validate_openapi_response_payload("AppResponse", {"data": {"name": "emulebb-rust"}}, openapi_yaml)
    with pytest.raises(jsonschema.ValidationError):
        validate_openapi_response_payload("AppResponse", {"data": {"name": "emulebb-rust", "extra": 1}}, openapi_yaml)


def test_operation_response_schema_resolves_response_refs(tmp_path: Path) -> None:
    openapi_yaml = write(
        tmp_path / "REST-API-OPENAPI.yaml",
        """
openapi: 3.1.0
paths:
  /app:
    get:
      responses:
        "200":
          $ref: "#/components/responses/AppResponse"
components:
  responses:
    AppResponse:
      content:
        application/json:
          schema:
            type: object
            additionalProperties: false
            required: [data]
            properties:
              data:
                type: object
                additionalProperties: false
                required: [name]
                properties:
                  name: { type: string }
""",
    )

    schema = get_openapi_operation_response_schema("GET", "/app", 200, openapi_yaml)

    assert schema["required"] == ["data"]
    validate_openapi_operation_response_payload("GET", "/app", 200, {"data": {"name": "emulebb-rust"}}, openapi_yaml)
    with pytest.raises(jsonschema.ValidationError):
        validate_openapi_operation_response_payload("GET", "/app", 200, {"data": {}}, openapi_yaml)


def test_schema_component_payload_validation_resolves_component_refs(tmp_path: Path) -> None:
    openapi_yaml = write(
        tmp_path / "REST-API-OPENAPI.yaml",
        """
openapi: 3.1.0
components:
  schemas:
    DownloadEvent:
      oneOf:
        - $ref: "#/components/schemas/DownloadSyncResetEvent"
    DownloadSyncResetEvent:
      type: object
      additionalProperties: false
      required: [id, epoch, type, reason]
      properties:
        id: { type: integer, minimum: 0 }
        epoch: { type: string, format: uuid }
        type:
          type: string
          enum: [sync.reset]
        reason:
          type: string
          enum: [reconnect]
""",
    )

    validate_openapi_schema_component_payload(
        "DownloadEvent",
        {"id": 1, "epoch": "00000000-0000-4000-8000-000000000001", "type": "sync.reset", "reason": "reconnect"},
        openapi_yaml,
    )
    with pytest.raises(jsonschema.ValidationError):
        validate_openapi_schema_component_payload(
            "DownloadEvent",
            {"id": 1, "epoch": "00000000-0000-4000-8000-000000000001", "type": "sync.reset"},
            openapi_yaml,
        )


def test_operation_response_schema_reports_missing_contract_entries(tmp_path: Path) -> None:
    openapi_yaml = write(
        tmp_path / "REST-API-OPENAPI.yaml",
        """
openapi: 3.1.0
paths:
  /app:
    get:
      responses: {}
""",
    )
    document = load_openapi_document(openapi_yaml)

    assert document["openapi"] == "3.1.0"
    with pytest.raises(RuntimeError, match="OpenAPI operation response is missing: GET /app 200"):
        get_openapi_operation_response_schema("GET", "/app", 200, openapi_yaml)


@pytest.mark.parametrize("payload", [None, {}, "", []])
def test_operation_no_content_response_requires_absent_payload(tmp_path: Path, payload) -> None:
    contract = write(tmp_path / "contract.yaml", """
openapi: 3.1.0
paths:
  /item:
    delete:
      responses:
        "204":
          $ref: "#/components/responses/NoContent"
components:
  responses:
    NoContent:
      description: Deleted
""")
    if payload is None:
        validate_openapi_operation_response_payload("DELETE", "/item", 204, payload, contract)
    else:
        with pytest.raises(RuntimeError, match="no body"):
            validate_openapi_operation_response_payload("DELETE", "/item", 204, payload, contract)
    contract.write_text(contract.read_text(encoding="utf-8").replace("description: Deleted", "content: {application/json: {schema: {type: object}}}"), encoding="utf-8")
    with pytest.raises(RuntimeError, match="no body"):
        validate_openapi_operation_response_payload("DELETE", "/item", 204, None, contract)


@pytest.mark.parametrize("drift", [None, "constraint", "missing", "extra"])
def test_settings_surface_requires_exact_declaration_generated_components(drift) -> None:
    from copy import deepcopy

    generated = {"SettingsValues": {"type": "integer", "minimum": 1}}
    document = {"components": {"schemas": {
        **deepcopy(generated),
        "SettingsSurface": {"properties": {"schemas": {"required": list(generated)}}},
        "SettingsSurfaceEnvelope": {"type": "object", "required": ["data"]},
    }}}
    payload = {"data": {"schemas": deepcopy(generated)}}
    if drift == "constraint":
        payload["data"]["schemas"]["SettingsValues"]["minimum"] = 2
    elif drift == "missing":
        payload["data"]["schemas"].clear()
    elif drift == "extra":
        payload["data"]["schemas"]["Other"] = {"type": "string"}
    schema = {"$ref": "#/components/schemas/SettingsSurfaceEnvelope"}
    if drift is None:
        validate_openapi_schema(document, schema, payload)
    else:
        with pytest.raises(jsonschema.ValidationError, match="Settings surface schema"):
            validate_openapi_schema(document, schema, payload)
