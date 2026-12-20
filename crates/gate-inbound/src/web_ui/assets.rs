//! Offline embedded static asset serving via `rust-embed`.

use axum::Json;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use rust_embed::RustEmbed;
use serde::Serialize;

#[derive(RustEmbed)]
#[folder = "assets/"]
struct EmbeddedAssets;

#[derive(Debug, Serialize)]
struct NotFoundBody {
    code: &'static str,
    error: &'static str,
}

pub(crate) async fn index_handler() -> Response {
    serve_asset("index.html", "text/html; charset=utf-8")
}

pub(crate) async fn css_handler() -> Response {
    serve_asset("app.css", "text/css; charset=utf-8")
}

pub(crate) async fn js_handler() -> Response {
    serve_asset("app.js", "application/javascript; charset=utf-8")
}

pub(crate) async fn not_found_handler() -> Response {
    (
        StatusCode::NOT_FOUND,
        [
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Json(NotFoundBody {
            code: "not_found",
            error: "embedded asset not found",
        }),
    )
        .into_response()
}

fn serve_asset(asset_path: &str, content_type: &'static str) -> Response {
    let Some(file) = EmbeddedAssets::get(asset_path) else {
        return (
            StatusCode::NOT_FOUND,
            [(header::X_CONTENT_TYPE_OPTIONS, "nosniff")],
            Json(NotFoundBody {
                code: "not_found",
                error: "embedded asset not found",
            }),
        )
            .into_response();
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        file.data.into_owned(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::EmbeddedAssets;

    #[test]
    fn embedded_bundle_contains_strictly_three_offline_assets() {
        let mut names: Vec<String> = EmbeddedAssets::iter()
            .map(std::borrow::Cow::into_owned)
            .collect();
        names.sort();
        assert_eq!(names, vec!["app.css", "app.js", "index.html"]);
    }

    #[test]
    fn missing_asset_returns_404_json_response() {
        let resp = super::serve_asset("does_not_exist.txt", "text/plain");
        assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);
    }
}
