use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// An error shaped like OpenAI's, so stock clients and SDKs handle it.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub kind: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(
        status: StatusCode,
        kind: &'static str,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code,
            kind,
            message: message.into(),
        }
    }
    pub fn unauthorized(message: &str) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "invalid_request_error",
            "invalid_api_key",
            message,
        )
    }
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "invalid_request",
            message,
        )
    }
    pub fn model_not_found(model: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "invalid_request_error",
            "model_not_found",
            format!("The model `{model}` does not exist or you do not have access to it."),
        )
    }
    /// A provider-shaped path the inbound adapters do not understand (M12).
    /// Same shape as `model_not_found`: indistinguishable from an unauthorised
    /// model, so probing which providers exist leaks nothing.
    pub fn endpoint_not_mediated(path: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "invalid_request_error",
            "endpoint_not_mediated",
            format!("The gateway does not understand `{path}` in this adapter shape."),
        )
    }
    pub fn blocked(code: &str, message: &str) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "firewall_error",
            "firewall_blocked",
            format!("Blocked by firewall ({code}): {message}"),
        )
    }
    pub fn firewall_unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "firewall_error",
            "firewall_unavailable",
            "The firewall could not verify this request and is failing closed.",
        )
    }
    /// More requests at once than the gateway takes.
    pub fn overloaded() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "firewall_error",
            "overloaded",
            "The firewall is handling as many requests as it can. Try again in a moment.",
        )
    }
    /// Too many wrong API keys from the caller's address.
    pub fn too_many_wrong_keys(seconds: u64) -> Self {
        Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "invalid_request_error",
            "too_many_wrong_keys",
            format!(
                "Too many wrong API keys came from this address. Try again in {seconds} seconds."
            ),
        )
    }
    /// The classifier could not score this request's new text in time. Nothing
    /// is remembered against the session; sending it again scores it again.
    pub fn not_checked() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "firewall_error",
            "content_not_checked",
            "The firewall could not finish checking this request's content. Send it again.",
        )
    }
    /// Every tool result of a new turn is checked on its own.
    pub fn too_many_tool_results(max: usize) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "too_many_tool_results",
            format!("A request may bring at most {max} new tool results."),
        )
    }
    /// Outbound data rules refuse every backend of the model (M11).
    pub fn outbound_blocked(model: &str) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "invalid_request_error",
            "outbound_data_blocked",
            format!("This request carries data that may not be sent to any backend of `{model}`."),
        )
    }
    /// Every backend of the model failed or is unavailable (M10).
    pub fn no_backend(model: &str) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream_error",
            "no_backend_available",
            format!("No backend of `{model}` is available right now."),
        )
    }
    /// The request uses something no backend of the model can take whole.
    pub fn untranslatable(why: &str) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "untranslatable_request",
            format!(
                "This model's backends cannot take the request without dropping part of it: {why}"
            ),
        )
    }
    pub fn upstream_unavailable(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_GATEWAY,
            "upstream_error",
            "upstream_unavailable",
            message,
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = json!({"error": {
            "message": self.message, "type": self.kind, "code": self.code, "param": null }});
        (self.status, Json(body)).into_response()
    }
}
