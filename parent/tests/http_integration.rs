// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: MIT-0

//! HTTP integration tests for the parent vault API.
//!
//! These tests drive the full HTTP request/response cycle through the Axum
//! router (with all middleware applied) via `tower::ServiceExt::oneshot`,
//! without binding a socket.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use axum::response::Response;
use ciborium::Value as CborValue;
use parent_vault::application::create_router;
use parent_vault::configuration::ParentOptions;
use parent_vault::enclaves::Enclaves;
use tower::ServiceExt;

const CBOR_CT: &str = "application/cbor";

/// Creates a router for HTTP integration testing.
///
/// Returns the production router with default options and no enclaves,
/// including the same middleware as production (body limit, timeout).
fn create_test_router() -> Router {
    let options = ParentOptions::default();
    let enclaves = Arc::new(Enclaves::new());
    create_router(options, enclaves)
}

/// Sends a `GET` request for `uri` through the router.
async fn get(uri: &str) -> Response {
    let request = Request::get(uri).body(Body::empty()).unwrap();
    create_test_router().oneshot(request).await.unwrap()
}

/// Sends a CBOR `POST /decrypt` request with `body` through the router.
async fn post_decrypt(body: Vec<u8>) -> Response {
    let request = Request::post("/decrypt")
        .header(header::CONTENT_TYPE, CBOR_CT)
        .body(Body::from(body))
        .unwrap();
    create_test_router().oneshot(request).await.unwrap()
}

/// Collects a response body and parses it as JSON.
async fn json_body(response: Response) -> serde_json::Value {
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// Build a CBOR map from `(key, value)` pairs, with text-typed keys.
fn cbor_map<I: IntoIterator<Item = (&'static str, CborValue)>>(entries: I) -> CborValue {
    CborValue::Map(
        entries
            .into_iter()
            .map(|(k, v)| (CborValue::Text(k.into()), v))
            .collect(),
    )
}

fn cbor_encode(value: &CborValue) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf).unwrap();
    buf
}

/// Returns a valid CBOR-shaped decrypt request body. Suite bytes are
/// arbitrary — translation to the `Suite` enum doesn't run before the
/// "no enclaves" early return that the tests below trigger.
fn valid_cbor_decrypt_request() -> Vec<u8> {
    let field_value = cbor_map([
        ("encapped_key", CborValue::Bytes(vec![0xAAu8; 32])),
        ("ciphertext", CborValue::Bytes(vec![0xBBu8; 16])),
    ]);
    let fields = cbor_map([("ssn", field_value)]);

    let body = cbor_map([
        ("vault_id", CborValue::Text("v_test_123".into())),
        ("region", CborValue::Text("us-east-1".into())),
        ("fields", fields),
        ("suite_id", CborValue::Bytes(vec![0u8; 10])),
        ("encrypted_private_key", CborValue::Bytes(vec![0xCDu8; 32])),
    ]);
    cbor_encode(&body)
}

// =============================================================================
// Health Endpoint
// =============================================================================

#[tokio::test]
async fn test_health_endpoint_returns_200() {
    let response = get("/health").await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_health_endpoint_returns_status_ok_body() {
    let response = get("/health").await;
    assert_eq!(
        json_body(response).await,
        serde_json::json!({"status": "ok"})
    );
}

// =============================================================================
// Enclaves Endpoint
// =============================================================================

#[tokio::test]
async fn test_enclaves_endpoint_returns_empty_array() {
    let response = get("/enclaves").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json_body(response).await, serde_json::json!([]));
}

// =============================================================================
// Decrypt Endpoint
// =============================================================================

#[tokio::test]
async fn test_decrypt_with_no_enclaves_returns_404() {
    let response = post_decrypt(valid_cbor_decrypt_request()).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let body = json_body(response).await;
    assert_eq!(body["code"], 404);
    assert_eq!(body["message"], "No enclaves found");
}

#[tokio::test]
async fn test_decrypt_with_malformed_cbor_returns_400() {
    let response = post_decrypt(vec![0xFFu8; 8]).await; // not valid CBOR
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn test_decrypt_with_empty_vault_id_returns_400() {
    let body = cbor_encode(&cbor_map([
        ("vault_id", CborValue::Text("".into())),
        ("region", CborValue::Text("us-east-1".into())),
        ("fields", CborValue::Map(Vec::new())),
        ("suite_id", CborValue::Bytes(vec![0u8; 10])),
        ("encrypted_private_key", CborValue::Bytes(vec![0xCDu8; 32])),
    ]));
    let response = post_decrypt(body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["code"], 400);
}

#[tokio::test]
async fn test_decrypt_with_invalid_region_returns_400() {
    let body = cbor_encode(&cbor_map([
        ("vault_id", CborValue::Text("v_test_123".into())),
        ("region", CborValue::Text("invalid-region".into())),
        ("fields", CborValue::Map(Vec::new())),
        ("suite_id", CborValue::Bytes(vec![0u8; 10])),
        ("encrypted_private_key", CborValue::Bytes(vec![0xCDu8; 32])),
    ]));
    let response = post_decrypt(body).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json_body(response).await;
    assert_eq!(body["code"], 400);
}

// =============================================================================
// Request Body Size Limit
// =============================================================================

#[tokio::test]
async fn test_oversized_request_body_returns_413() {
    // 1 MB + 1 byte exceeds tower-http's RequestBodyLimitLayer cap.
    let oversized_body = vec![b'a'; 1024 * 1024 + 1];
    let response = post_decrypt(oversized_body).await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
