//! Drives the API the way its two kinds of peers do: HTTP clients through the
//! router, and a stand-in probe over a real WebSocket.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use futures_util::{SinkExt, StreamExt};
use pingbb_api::{AppState, Config, router};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tower::ServiceExt;

struct TestApi {
    app: Router,
    address: SocketAddr,
}

impl TestApi {
    async fn start() -> Self {
        let app = router(AppState::new(Config::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let served = app.clone();
        tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
        Self { app, address }
    }

    async fn request(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let (status, _location, body) = self.request_with_location(method, path, body).await;
        (status, body)
    }

    async fn request_with_location(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Option<String>, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();

        let status = response.status();
        let location = response
            .headers()
            .get(header::LOCATION)
            .map(|value| value.to_str().unwrap().to_owned());
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, location, body)
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.request("GET", path, None).await
    }

    async fn create(&self, body: Value) -> (StatusCode, Value) {
        self.request("POST", "/v1/measurements", Some(body)).await
    }

    /// Connects a stand-in probe and waits until the API lists it.
    async fn connect_probe(&self) -> FakeProbe {
        let mut probe = self.open_socket().await;
        probe
            .send(json!({ "type": "hello", "protocol": 1, "version": "0.0.0-test" }))
            .await;
        self.wait_for_probes(1).await;
        probe
    }

    async fn open_socket(&self) -> FakeProbe {
        let url = format!("ws://{}/v1/probes/ws", self.address);
        let (socket, _response) = tokio_tungstenite::connect_async(url).await.unwrap();
        FakeProbe { socket }
    }

    async fn wait_for_probes(&self, count: usize) {
        self.eventually("/v1/probes", |probes| {
            probes.as_array().unwrap().len() == count
        })
        .await;
    }

    /// Polls `path` until its body satisfies `done`, and returns that body.
    async fn eventually(&self, path: &str, done: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..500 {
            let (_status, body) = self.get(path).await;
            if done(&body) {
                return body;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("{path} never reached the expected state");
    }
}

struct FakeProbe {
    socket: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl FakeProbe {
    async fn send(&mut self, message: Value) {
        self.socket
            .send(Message::text(message.to_string()))
            .await
            .unwrap();
    }

    /// The next JSON message from the API, skipping its heartbeat pings.
    async fn receive(&mut self) -> Value {
        loop {
            match self.socket.next().await.unwrap().unwrap() {
                Message::Text(text) => return serde_json::from_str(text.as_str()).unwrap(),
                Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("unexpected message from the API: {other:?}"),
            }
        }
    }

    /// The close reason the API gives, skipping anything sent before it.
    async fn close_reason(&mut self) -> String {
        loop {
            match self.socket.next().await {
                Some(Ok(Message::Close(Some(frame)))) => return frame.reason.to_string(),
                Some(Ok(Message::Close(None))) | None => return String::new(),
                Some(Ok(_)) => {}
                Some(Err(error)) => panic!("the socket failed before a close frame: {error}"),
            }
        }
    }
}

fn ping_result() -> Value {
    json!({
        "type": "ping",
        "target": "ping.bb",
        "resolvedAddress": "192.0.2.1",
        "packets": [
            { "seq": 0, "status": "reply", "rttMs": 1.5, "ttl": 64, "bytes": 64 },
        ],
        "stats": {
            "sent": 1,
            "received": 1,
            "lossPercent": 0.0,
            "rtt": { "minMs": 1.5, "avgMs": 1.5, "maxMs": 1.5, "mdevMs": 0.0 },
        },
    })
}

#[tokio::test]
async fn a_measurement_travels_to_a_probe_and_its_result_back() {
    let api = TestApi::start().await;
    let mut probe = api.connect_probe().await;

    let (status, location, created) = api
        .request_with_location(
            "POST",
            "/v1/measurements",
            Some(json!({ "type": "ping", "target": "ping.bb", "packets": 1 })),
        )
        .await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(created["probesCount"], 1);
    let id = created["id"].as_str().unwrap();
    let path = format!("/v1/measurements/{id}");
    assert_eq!(location.as_deref(), Some(path.as_str()));

    let measure = probe.receive().await;
    assert_eq!(measure["type"], "measure");
    assert_eq!(measure["measurementId"], id);
    assert_eq!(measure["request"]["type"], "ping");
    assert_eq!(measure["request"]["target"], "ping.bb");
    assert_eq!(measure["request"]["packets"], 1);

    let (status, pending) = api.get(&path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(pending["status"], "inProgress");
    assert_eq!(pending["results"][0]["status"], "inProgress");

    probe
        .send(json!({
            "type": "report",
            "measurementId": id,
            "state": { "status": "finished", "result": ping_result() },
        }))
        .await;

    let finished = api
        .eventually(&path, |measurement| measurement["status"] == "finished")
        .await;
    assert_eq!(finished["id"], id);
    assert_eq!(finished["request"]["target"], "ping.bb");
    assert_eq!(finished["results"].as_array().unwrap().len(), 1);
    let result = &finished["results"][0];
    assert_eq!(result["probe"]["version"], "0.0.0-test");
    assert_eq!(result["status"], "finished");
    assert_eq!(result["result"], ping_result());
}

#[tokio::test]
async fn a_probe_that_disconnects_fails_its_test() {
    let api = TestApi::start().await;
    let mut probe = api.connect_probe().await;
    let (_status, created) = api
        .create(json!({ "type": "ping", "target": "ping.bb" }))
        .await;
    let path = format!("/v1/measurements/{}", created["id"].as_str().unwrap());
    probe.receive().await;

    drop(probe);

    let finished = api
        .eventually(&path, |measurement| measurement["status"] == "finished")
        .await;
    assert_eq!(finished["results"][0]["status"], "failed");
    assert_eq!(finished["results"][0]["error"], "the probe disconnected");
    api.wait_for_probes(0).await;
}

#[tokio::test]
async fn without_probes_a_measurement_cannot_be_created() {
    let api = TestApi::start().await;

    let (status, body) = api
        .create(json!({ "type": "ping", "target": "ping.bb" }))
        .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["type"], "no_probes");
}

#[tokio::test]
async fn invalid_requests_are_rejected_before_reaching_a_probe() {
    let api = TestApi::start().await;
    let _probe = api.connect_probe().await;

    for body in [
        json!({ "type": "teleport", "target": "ping.bb" }),
        json!({ "type": "ping" }),
        json!({ "type": "ping", "target": "ping.bb", "packets": 1000 }),
        json!({ "type": "ping", "target": "ping.bb", "limit": 0 }),
        json!({ "type": "ping", "target": "ping.bb", "limit": 51 }),
        json!("not an object"),
    ] {
        let (status, error) = api.create(body.clone()).await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "for {body}");
        assert_eq!(error["error"]["type"], "invalid_request", "for {body}");
    }
}

#[tokio::test]
async fn unknown_measurements_and_routes_are_not_found() {
    let api = TestApi::start().await;

    for path in ["/v1/measurements/does-not-exist", "/v1/nothing-here"] {
        let (status, body) = api.get(path).await;

        assert_eq!(status, StatusCode::NOT_FOUND, "for {path}");
        assert_eq!(body["error"]["type"], "not_found", "for {path}");
    }
}

#[tokio::test]
async fn a_probe_speaking_another_protocol_version_is_refused() {
    let api = TestApi::start().await;
    let mut probe = api.open_socket().await;

    probe
        .send(json!({ "type": "hello", "protocol": 999, "version": "9.9.9" }))
        .await;

    assert_eq!(probe.close_reason().await, "unsupported protocol version");
    let (_status, probes) = api.get("/v1/probes").await;
    assert_eq!(probes, json!([]));
}

#[tokio::test]
async fn a_probe_must_open_with_a_hello() {
    let api = TestApi::start().await;
    let mut probe = api.open_socket().await;

    probe
        .send(json!({
            "type": "report",
            "measurementId": "m1",
            "state": { "status": "failed", "error": "boom" },
        }))
        .await;

    assert_eq!(
        probe.close_reason().await,
        "the first message must be a hello"
    );
}
