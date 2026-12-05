"""OpenAPI response-schema helpers for emulebb-rust REST contract checks."""

from __future__ import annotations

from copy import deepcopy
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from emule_test_harness.workspace_layout import resolve_rust_openapi_contract

OPENAPI_CONTRACT_PATH = resolve_rust_openapi_contract()
JSON_MEDIA_TYPE = "application/json"


@lru_cache(maxsize=4)
def _parse_openapi_yaml(contents: str) -> object:
    return yaml.safe_load(contents)


def load_openapi_document(openapi_path: Path = OPENAPI_CONTRACT_PATH) -> dict[str, Any]:
    """Loads the OpenAPI document with the harness-pinned YAML parser."""

    # Read the file for every request so a replaced contract is always detected.
    # Reuse parsing for identical contents and keep mutable documents independent.
    document = _parse_openapi_yaml(openapi_path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise RuntimeError(f"OpenAPI document is not an object: {openapi_path}")
    return deepcopy(document)


def get_openapi_response_schema(response_name: str, openapi_path: Path = OPENAPI_CONTRACT_PATH) -> dict[str, Any]:
    """Returns the JSON schema for one named OpenAPI response component."""

    document = load_openapi_document(openapi_path)
    response = openapi_component_response(document, response_name)
    return response_json_schema(response, f"response component {response_name}")


def get_openapi_operation_response_schema(
    method: str,
    path: str,
    status: int | str,
    openapi_path: Path = OPENAPI_CONTRACT_PATH,
) -> dict[str, Any]:
    """Returns the JSON schema for one operation/status response."""

    document = load_openapi_document(openapi_path)
    response = openapi_operation_response(document, method, path, status)
    return response_json_schema(response, f"{method.upper()} {path} {status}")


def validate_openapi_response_payload(
    response_name: str,
    payload: object,
    openapi_path: Path = OPENAPI_CONTRACT_PATH,
) -> None:
    """Validates one REST response payload against its OpenAPI response schema."""

    document = load_openapi_document(openapi_path)
    schema = response_json_schema(openapi_component_response(document, response_name), f"response component {response_name}")
    validate_openapi_schema(document, schema, payload)


def validate_openapi_operation_response_payload(
    method: str,
    path: str,
    status: int | str,
    payload: object,
    openapi_path: Path = OPENAPI_CONTRACT_PATH,
) -> None:
    """Validates one REST response payload against its operation/status OpenAPI schema."""

    document = load_openapi_document(openapi_path)
    response = openapi_operation_response(document, method, path, status)
    if str(status) == "204":
        if response.get("content") or payload is not None:
            raise RuntimeError("HTTP 204 must document and return no body")
        return
    schema = response_json_schema(response, f"{method.upper()} {path} {status}")
    validate_openapi_schema(document, schema, payload)


def validate_openapi_schema_component_payload(
    component_name: str,
    payload: object,
    openapi_path: Path = OPENAPI_CONTRACT_PATH,
) -> None:
    """Validates a payload against one named OpenAPI schema component."""

    document = load_openapi_document(openapi_path)
    schema = openapi_schema_component(document, component_name)
    validate_openapi_schema(document, schema, payload)


def openapi_component_response(document: dict[str, Any], response_name: str) -> dict[str, Any]:
    response = (((document.get("components") or {}).get("responses") or {}).get(response_name) or {})
    if not isinstance(response, dict):
        raise RuntimeError(f"OpenAPI response component is not an object: {response_name}")
    if not response:
        raise RuntimeError(f"OpenAPI response component is missing: {response_name}")
    return response


def openapi_schema_component(document: dict[str, Any], component_name: str) -> dict[str, Any]:
    schema = (((document.get("components") or {}).get("schemas") or {}).get(component_name) or {})
    if not isinstance(schema, dict):
        raise RuntimeError(f"OpenAPI schema component is not an object: {component_name}")
    if not schema:
        raise RuntimeError(f"OpenAPI schema component is missing: {component_name}")
    return schema


def openapi_operation_response(
    document: dict[str, Any],
    method: str,
    path: str,
    status: int | str,
) -> dict[str, Any]:
    operation = (((document.get("paths") or {}).get(path) or {}).get(method.lower()) or {})
    if not isinstance(operation, dict) or not operation:
        raise RuntimeError(f"OpenAPI operation is missing: {method.upper()} {path}")

    responses = operation.get("responses") or {}
    if not isinstance(responses, dict):
        raise RuntimeError(f"OpenAPI operation responses are not an object: {method.upper()} {path}")

    response = responses.get(str(status))
    if response is None:
        raise RuntimeError(f"OpenAPI operation response is missing: {method.upper()} {path} {status}")
    if not isinstance(response, dict):
        raise RuntimeError(f"OpenAPI operation response is not an object: {method.upper()} {path} {status}")
    return resolve_response_ref(document, response, f"{method.upper()} {path} {status}")


def resolve_response_ref(document: dict[str, Any], response: dict[str, Any], label: str) -> dict[str, Any]:
    reference = response.get("$ref")
    if not isinstance(reference, str):
        return response
    prefix = "#/components/responses/"
    if not reference.startswith(prefix):
        raise RuntimeError(f"OpenAPI response uses unsupported ref {reference!r}: {label}")
    return openapi_component_response(document, reference.removeprefix(prefix))


def response_json_schema(response: dict[str, Any], label: str) -> dict[str, Any]:
    content = response.get("content") if isinstance(response, dict) else None
    media_type = (content or {}).get(JSON_MEDIA_TYPE) if isinstance(content, dict) else None
    schema = (media_type or {}).get("schema") if isinstance(media_type, dict) else None
    if not isinstance(schema, dict):
        raise RuntimeError(f"OpenAPI response does not define an {JSON_MEDIA_TYPE} schema: {label}")
    return schema


def validate_openapi_schema(document: dict[str, Any], schema: dict[str, Any], payload: object) -> None:
    validator = jsonschema.Draft202012Validator(document).evolve(schema=schema)
    validator.validate(payload)
    if schema.get("$ref") == "#/components/schemas/SettingsSurfaceEnvelope":
        validate_settings_surface_schemas(document, payload)


def validate_settings_surface_schemas(document: dict[str, Any], payload: object) -> None:
    """Require live declaration-generated schemas to match the published components."""
    generated = payload["data"]["schemas"]
    documented = document["components"]["schemas"]
    expected = set(documented["SettingsSurface"]["properties"]["schemas"]["required"])
    if set(generated) != expected:
        raise jsonschema.ValidationError("Settings surface schema component inventory differs from OpenAPI")
    for name, schema in generated.items():
        if documented.get(name) != schema:
            raise jsonschema.ValidationError(f"Settings surface schema differs from OpenAPI: {name}")
