"""OpenAPI response-schema helpers for emulebb-rust REST contract checks."""

from __future__ import annotations

import json
import os
from functools import cache
from pathlib import Path
from typing import Any

import jsonschema
from jsonschema.validators import extend

from emule_test_harness.rust_openapi_yaml import read_openapi_yaml
from emule_test_harness.workspace_layout import resolve_rust_openapi_contract

JSON_MEDIA_TYPE = "application/json"


@cache
def _default_contract_path() -> Path:
    # A caller with an explicit contract need not resolve workspace companions.
    return resolve_rust_openapi_contract()


if os.environ.get("EMULEBB_REST_OPENAPI_CONTRACT_PATH"):
    OPENAPI_CONTRACT_PATH = _default_contract_path()


def __getattr__(name: str) -> object:
    if name == "OPENAPI_CONTRACT_PATH":
        return _default_contract_path()
    raise AttributeError(name)


def _max_utf8_bytes(_validator, maximum, value, _schema):
    if isinstance(value, str) and len(value.encode("utf-8")) > maximum:
        yield jsonschema.ValidationError(f"String exceeds {maximum} UTF-8 bytes")


def _min_utf8_bytes(_validator, minimum, value, _schema):
    if isinstance(value, str) and len(value.encode("utf-8")) < minimum:
        yield jsonschema.ValidationError(f"UTF-8 byte length is below {minimum}")


def _maximum_decimal_value(_validator, maximum, value, _schema):
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        if (len(value), value) > (len(maximum), maximum):
            yield jsonschema.ValidationError(f"Decimal string exceeds {maximum}")


def _max_serialized_bytes(_validator, maximum, value, _schema):
    # The settings limits describe compact UTF-8 JSON rather than HTTP framing.
    encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > maximum:
        yield jsonschema.ValidationError(f"JSON exceeds {maximum} serialized bytes")


def _unique_string_property(_validator, key, value, _schema):
    if not isinstance(value, list):
        return
    seen = set()
    for index, item in enumerate(value):
        field = item.get(key) if isinstance(item, dict) else None
        if isinstance(field, str):
            if field in seen:
                yield jsonschema.ValidationError(f"Duplicate {key!r} property", path=(index, key))
            seen.add(field)


_NativeContractValidator = extend(jsonschema.Draft202012Validator, {
    "x-maxUtf8Bytes": _max_utf8_bytes,
    "x-minUtf8Bytes": _min_utf8_bytes,
    "x-maximumDecimalValue": _maximum_decimal_value,
    "x-maxSerializedBytes": _max_serialized_bytes,
    "x-uniqueBy": _unique_string_property,
})


def load_openapi_document(openapi_path: Path | None = None) -> dict[str, Any]:
    """Loads the OpenAPI document with the harness-pinned YAML parser."""

    path = openapi_path if openapi_path is not None else _default_contract_path()
    document = read_openapi_yaml(path)
    if not isinstance(document, dict):
        raise RuntimeError(f"OpenAPI document is not an object: {path}")
    return document


def get_openapi_response_schema(response_name: str, openapi_path: Path | None = None) -> dict[str, Any]:
    """Returns the JSON schema for one named OpenAPI response component."""

    document = load_openapi_document(openapi_path)
    response = openapi_component_response(document, response_name)
    return response_json_schema(response, f"response component {response_name}")


def get_openapi_operation_response_schema(
    method: str,
    path: str,
    status: int | str,
    openapi_path: Path | None = None,
) -> dict[str, Any]:
    """Returns the JSON schema for one operation/status response."""

    document = load_openapi_document(openapi_path)
    response = openapi_operation_response(document, method, path, status)
    return response_json_schema(response, f"{method.upper()} {path} {status}")


def validate_openapi_response_payload(
    response_name: str,
    payload: object,
    openapi_path: Path | None = None,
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
    openapi_path: Path | None = None,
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
    openapi_path: Path | None = None,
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
    validator = _NativeContractValidator(document).evolve(schema=schema)
    try:
        validator.validate(payload)
    except UnicodeEncodeError as error:
        raise jsonschema.ValidationError("String contains an invalid Unicode scalar") from error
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
