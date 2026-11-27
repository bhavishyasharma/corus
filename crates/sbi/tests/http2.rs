//! A real server and client over HTTP/2 with prior knowledge.

use axum::Router;
use axum::routing::{get, put};
use corus_sbi::client::{ClientError, SbiClient};
use corus_sbi::{Cause, Json, SbiError, server};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    nf_instance_id: String,
    heart_beat_timer: u32,
}

async fn put_profile(Json(profile): Json<Profile>) -> Result<(StatusCode, Json<Profile>), SbiError> {
    if profile.heart_beat_timer == 0 {
        return Err(
            SbiError::new(Cause::MandatoryIeIncorrect, "heartBeatTimer must be positive")
                .with_invalid_param("/heartBeatTimer", "must be positive"),
        );
    }
    Ok((StatusCode::CREATED, Json(profile)))
}

/// Start a server on a free port; returns its base URL and a shutdown handle.
async fn start() -> (String, oneshot::Sender<()>) {
    let router = Router::new().route("/nf-instances/{id}", put(put_profile)).route(
        "/version",
        get(|req: axum::extract::Request| async move { format!("{:?}", req.version()) }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = oneshot::channel();
    tokio::spawn(server::serve(listener, router, async {
        let _ = rx.await;
    }));
    (base, tx)
}

fn profile(timer: u32) -> Profile {
    Profile {
        nf_instance_id: "4947a69a-f61b-4bc1-b9da-47c9c5d14b64".into(),
        heart_beat_timer: timer,
    }
}

#[tokio::test]
async fn requests_use_http2() {
    let (base, _stop) = start().await;
    let client = reqwest::Client::builder().http2_prior_knowledge().build().unwrap();
    let response = client.get(format!("{base}/version")).send().await.unwrap();
    assert_eq!(response.version(), http::Version::HTTP_2);
    assert_eq!(response.text().await.unwrap(), "HTTP/2.0");
}

#[tokio::test]
async fn json_round_trip() {
    let (base, _stop) = start().await;
    let client = SbiClient::new().unwrap();
    let response = client
        .put::<_, Profile>(&format!("{base}/nf-instances/1"), &profile(10))
        .await
        .unwrap();
    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(response.body, Some(profile(10)));
}

#[tokio::test]
async fn handler_error_is_problem_details() {
    let (base, _stop) = start().await;
    let client = SbiClient::new().unwrap();
    let err = client
        .put::<_, Profile>(&format!("{base}/nf-instances/1"), &profile(0))
        .await
        .unwrap_err();
    let ClientError::Problem(problem) = err else {
        panic!("expected a problem, got {err}")
    };
    assert_eq!(problem.status, StatusCode::BAD_REQUEST);
    assert_eq!(problem.cause(), Some("MANDATORY_IE_INCORRECT"));
    assert_eq!(problem.problem.invalid_params[0].param, "/heartBeatTimer");
}

#[tokio::test]
async fn missing_ie_is_rejected_before_the_handler() {
    let (base, _stop) = start().await;
    let client = SbiClient::new().unwrap();
    let body = serde_json::json!({ "nfInstanceId": "1" });
    let err = client
        .put::<_, Profile>(&format!("{base}/nf-instances/1"), &body)
        .await
        .unwrap_err();
    let ClientError::Problem(problem) = err else {
        panic!("expected a problem, got {err}")
    };
    assert_eq!(problem.cause(), Some("MANDATORY_IE_MISSING"));
}

#[tokio::test]
async fn wrong_media_type_is_415() {
    let (base, _stop) = start().await;
    let client = reqwest::Client::builder().http2_prior_knowledge().build().unwrap();
    let response = client
        .put(format!("{base}/nf-instances/1"))
        .header("content-type", "text/plain")
        .body("hello")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(response.headers()["content-type"], "application/problem+json");
}

#[tokio::test]
async fn unknown_path_and_method_are_problem_details() {
    let (base, _stop) = start().await;
    let client = SbiClient::new().unwrap();

    let err = client.get::<Profile>(&format!("{base}/nope")).await.unwrap_err();
    let ClientError::Problem(problem) = err else {
        panic!("expected a problem, got {err}")
    };
    assert_eq!(problem.status, StatusCode::NOT_FOUND);
    assert_eq!(problem.cause(), Some("RESOURCE_URI_STRUCTURE_NOT_FOUND"));

    let err = client
        .delete::<Profile>(&format!("{base}/nf-instances/1"))
        .await
        .unwrap_err();
    let ClientError::Problem(problem) = err else {
        panic!("expected a problem, got {err}")
    };
    assert_eq!(problem.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn graceful_shutdown() {
    let (base, stop) = start().await;
    let client = SbiClient::new().unwrap();
    client
        .put::<_, Profile>(&format!("{base}/nf-instances/1"), &profile(10))
        .await
        .unwrap();
    stop.send(()).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let fresh = SbiClient::new().unwrap();
    assert!(matches!(
        fresh
            .put::<_, Profile>(&format!("{base}/nf-instances/1"), &profile(10))
            .await,
        Err(ClientError::Transport(_))
    ));
}
