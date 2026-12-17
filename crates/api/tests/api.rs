//! Drives the API the way its two kinds of peers do: HTTP clients through the
//! router, and a stand-in probe over a real WebSocket.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use futures_util::{SinkExt, StreamExt};
use pingbb_api::auth::{NewToken, TokenSet};
use pingbb_api::{AppState, Auth, Config, router};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tower::ServiceExt;

struct TestApi {
    app: Router,
    address: SocketAddr,
    /// Sent with every request and probe connection unless a test says
    /// otherwise. `None` when the API runs without authentication.
    client_token: Option<String>,
    probe_token: Option<String>,
}

impl TestApi {
    /// An API without authentication.
    async fn start() -> Self {
        Self::serve(Auth::Disabled, None, None).await
    }

    /// An API that knows the probe `tokyo-1` and the client `website`.
    async fn start_with_tokens() -> Self {
        let probe = NewToken::generate().unwrap();
        let client = NewToken::generate().unwrap();
        let file = format!(
            "probe tokyo-1 {}\nclient website {}\n",
            probe.digest, client.digest
        );
        let auth = Auth::Tokens(TokenSet::parse(&file).unwrap());
        Self::serve(auth, Some(client.secret), Some(probe.secret)).await
    }

    async fn serve(auth: Auth, client_token: Option<String>, probe_token: Option<String>) -> Self {
        let app = router(AppState::new(Config::default(), auth));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let served = app.clone();
        tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
        Self {
            app,
            address,
            client_token,
            probe_token,
        }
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
        let token = self.client_token.as_deref();
        let (status, headers, body) = self.request_as(token, method, path, body).await;
        let location = headers
            .get(header::LOCATION)
            .map(|value| value.to_str().unwrap().to_owned());
        (status, location, body)
    }

    /// Sends a request with the given bearer token, or with none.
    async fn request_as(
        &self,
        token: Option<&str>,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = request
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();

        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, body)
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
        self.open_socket_as(self.probe_token.as_deref())
            .await
            .unwrap()
    }

    /// Attempts the WebSocket handshake with the given bearer token, or with
    /// none.
    async fn open_socket_as(&self, token: Option<&str>) -> Result<FakeProbe, tungstenite::Error> {
        let url = format!("ws://{}/v1/probes/ws", self.address);
        let mut request = url.into_client_request().unwrap();
        if let Some(token) = token {
            let value = format!("Bearer {token}").parse().unwrap();
            request.headers_mut().insert(header::AUTHORIZATION, value);
        }
        let (socket, _response) = tokio_tungstenite::connect_async(request).await?;
        Ok(FakeProbe { socket })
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
        json!({ "type": "traceroute", "target": "ping.bb", "maxHops": 31 }),
        json!({ "type": "traceroute", "target": "ping.bb", "queries": 0 }),
        json!({ "type": "dns", "target": "ping.bb", "queryType": "ANY" }),
        json!({ "type": "dns", "target": "ping.bb", "resolver": "1.1.1.1/53" }),
        json!({ "type": "dns", "target": "ping.bb", "timeoutMs": 60000 }),
        json!({ "type": "mtr", "target": "ping.bb", "packets": 17 }),
        json!({ "type": "mtr", "target": "ping.bb", "maxHops": 0 }),
        json!({ "type": "mtr", "target": "ping.bb", "timeoutMs": 5000 }),
        json!({ "type": "http", "target": "https://ping.bb/" }),
        json!({ "type": "http", "target": "ping.bb", "method": "POST" }),
        json!({ "type": "http", "target": "ping.bb", "protocol": "ftp" }),
        json!({ "type": "http", "target": "ping.bb", "port": 0 }),
        json!({ "type": "http", "target": "ping.bb", "port": 70000 }),
        json!({ "type": "http", "target": "ping.bb", "path": "/a b" }),
        json!({ "type": "http", "target": "ping.bb", "path": "/\r\nX-Injected: 1" }),
        json!({ "type": "http", "target": "ping.bb", "host": "evil\r\nX-Injected: 1" }),
        json!({ "type": "http", "target": "ping.bb", "timeoutMs": 60000 }),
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

#[tokio::test]
async fn with_tokens_a_measurement_names_the_probe_that_ran_it() {
    let api = TestApi::start_with_tokens().await;
    let mut probe = api.connect_probe().await;

    let (_status, probes) = api.get("/v1/probes").await;
    assert_eq!(probes[0]["name"], "tokyo-1");

    let (status, created) = api
        .create(json!({ "type": "ping", "target": "ping.bb" }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = created["id"].as_str().unwrap();
    probe.receive().await;
    probe
        .send(json!({
            "type": "report",
            "measurementId": id,
            "state": { "status": "finished", "result": ping_result() },
        }))
        .await;

    let finished = api
        .eventually(&format!("/v1/measurements/{id}"), |measurement| {
            measurement["status"] == "finished"
        })
        .await;
    assert_eq!(finished["results"][0]["probe"]["name"], "tokyo-1");
    assert_eq!(finished["results"][0]["status"], "finished");
}

#[tokio::test]
async fn without_authentication_a_probe_has_no_name() {
    let api = TestApi::start().await;
    let _probe = api.connect_probe().await;

    let (_status, probes) = api.get("/v1/probes").await;

    assert!(probes[0].get("name").is_none(), "{probes}");
}

#[tokio::test]
async fn client_endpoints_need_a_client_token() {
    let api = TestApi::start_with_tokens().await;
    let _probe = api.connect_probe().await;
    let ping = json!({ "type": "ping", "target": "ping.bb" });
    let endpoints = [
        ("POST", "/v1/measurements", Some(ping)),
        ("GET", "/v1/measurements/some-id", None),
        ("GET", "/v1/probes", None),
    ];
    let stranger = NewToken::generate().unwrap().secret;

    for (method, path, body) in endpoints {
        for token in [None, Some(stranger.as_str()), Some("")] {
            let (status, headers, error) = api.request_as(token, method, path, body.clone()).await;

            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
            assert_eq!(error["error"]["type"], "unauthorized", "{method} {path}");
            assert_eq!(headers[header::WWW_AUTHENTICATE], "Bearer");
        }

        // A probe's token must not double as a client's.
        let probe_token = api.probe_token.as_deref();
        let (status, _headers, error) = api.request_as(probe_token, method, path, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
        assert_eq!(error["error"]["type"], "forbidden", "{method} {path}");
    }

    // Nothing above reached a probe: the only measurement is still to come.
    let (status, _created) = api
        .create(json!({ "type": "ping", "target": "ping.bb" }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn an_invalid_body_does_not_get_past_a_missing_token() {
    let api = TestApi::start_with_tokens().await;

    let (status, _headers, _error) = api
        .request_as(None, "POST", "/v1/measurements", Some(json!("nonsense")))
        .await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_probe_needs_a_probe_token_to_connect() {
    let api = TestApi::start_with_tokens().await;
    let stranger = NewToken::generate().unwrap().secret;
    let attempts = [
        (None, StatusCode::UNAUTHORIZED),
        (Some(stranger.as_str()), StatusCode::UNAUTHORIZED),
        (api.client_token.as_deref(), StatusCode::FORBIDDEN),
    ];

    for (token, expected) in attempts {
        // The handshake is answered with an HTTP error: no WebSocket opens.
        match api.open_socket_as(token).await {
            Err(tungstenite::Error::Http(response)) => assert_eq!(response.status(), expected),
            Err(other) => panic!("expected an HTTP {expected}, got {other}"),
            Ok(_) => panic!("expected an HTTP {expected}, but the probe was let in"),
        }
    }

    let (_status, probes) = api.get("/v1/probes").await;
    assert_eq!(probes, json!([]));
}

#[tokio::test]
async fn a_reconnecting_probe_replaces_its_old_connection() {
    let api = TestApi::start_with_tokens().await;
    let mut old = api.connect_probe().await;
    let (_status, probes) = api.get("/v1/probes").await;
    let old_id = probes[0]["id"].as_str().unwrap().to_owned();
    let (_status, created) = api
        .create(json!({ "type": "ping", "target": "ping.bb" }))
        .await;
    let path = format!("/v1/measurements/{}", created["id"].as_str().unwrap());
    old.receive().await;

    // The same token connects again, as after a network change the API has
    // not noticed yet.
    let mut new = api.open_socket().await;
    new.send(json!({ "type": "hello", "protocol": 1, "version": "0.0.0-test" }))
        .await;

    assert_eq!(
        old.close_reason().await,
        "replaced by a newer connection with the same token"
    );
    let probes = api
        .eventually("/v1/probes", |probes| {
            probes.as_array().unwrap().len() == 1 && probes[0]["id"] != old_id.as_str()
        })
        .await;
    assert_eq!(probes[0]["name"], "tokyo-1");

    // The old connection's test is written off, and the new one gets work.
    let (_status, measurement) = api.get(&path).await;
    assert_eq!(measurement["results"][0]["error"], "the probe disconnected");
    let (status, _created) = api
        .create(json!({ "type": "ping", "target": "ping.bb" }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(new.receive().await["type"], "measure");
}

#[tokio::test]
async fn a_traceroute_travels_to_a_probe_and_its_hops_back() {
    let api = TestApi::start().await;
    let mut probe = api.connect_probe().await;

    let (status, created) = api
        .create(json!({ "type": "traceroute", "target": "ping.bb", "maxHops": 5 }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = created["id"].as_str().unwrap();

    // The probe is sent the options with the defaults filled in.
    let measure = probe.receive().await;
    assert_eq!(measure["request"]["type"], "traceroute");
    assert_eq!(measure["request"]["maxHops"], 5);
    assert_eq!(measure["request"]["queries"], 3);

    let result = json!({
        "type": "traceroute",
        "target": "ping.bb",
        "resolvedAddress": "192.0.2.1",
        "reached": true,
        "hops": [
            { "ttl": 1, "probes": [{ "status": "reply", "rttMs": 0.4 }] },
            { "ttl": 2, "probes": [{ "status": "timeout" }] },
            { "ttl": 3, "probes": [{ "status": "reply", "from": "192.0.2.1", "rttMs": 9.5 }] },
        ],
    });
    probe
        .send(json!({
            "type": "report",
            "measurementId": id,
            "state": { "status": "finished", "result": result },
        }))
        .await;

    let finished = api
        .eventually(&format!("/v1/measurements/{id}"), |measurement| {
            measurement["status"] == "finished"
        })
        .await;
    assert_eq!(finished["request"]["type"], "traceroute");
    assert_eq!(finished["results"][0]["result"], result);
}

#[tokio::test]
async fn a_dns_query_travels_to_a_probe_and_its_answer_back() {
    let api = TestApi::start().await;
    let mut probe = api.connect_probe().await;

    let (status, created) = api
        .create(
            json!({ "type": "dns", "target": "ping.bb", "queryType": "MX", "resolver": "1.1.1.1" }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = created["id"].as_str().unwrap();

    // The probe is sent the options with the defaults filled in.
    let measure = probe.receive().await;
    assert_eq!(measure["request"]["type"], "dns");
    assert_eq!(measure["request"]["queryType"], "MX");
    assert_eq!(measure["request"]["resolver"], "1.1.1.1");
    assert_eq!(measure["request"]["protocol"], "udp");

    let result = json!({
        "type": "dns",
        "target": "ping.bb",
        "queryName": "ping.bb.",
        "queryType": "MX",
        "resolver": "1.1.1.1",
        "protocol": "udp",
        "rttMs": 12.5,
        "rcode": "NOERROR",
        "flags": {
            "authoritative": false,
            "truncated": false,
            "recursionAvailable": true,
            "authenticData": false,
        },
        "answers": [{ "name": "ping.bb.", "type": "MX", "ttl": 300, "value": "10 mail.ping.bb." }],
        "authority": [],
    });
    probe
        .send(json!({
            "type": "report",
            "measurementId": id,
            "state": { "status": "finished", "result": result },
        }))
        .await;

    let finished = api
        .eventually(&format!("/v1/measurements/{id}"), |measurement| {
            measurement["status"] == "finished"
        })
        .await;
    assert_eq!(finished["request"]["queryType"], "MX");
    assert_eq!(finished["results"][0]["result"], result);
}

#[tokio::test]
async fn an_http_request_travels_to_a_probe_and_its_response_back() {
    let api = TestApi::start().await;
    let mut probe = api.connect_probe().await;

    let (status, created) = api
        .create(json!({ "type": "http", "target": "ping.bb", "method": "GET", "path": "/status" }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = created["id"].as_str().unwrap();

    // The probe is sent the options with the defaults filled in.
    let measure = probe.receive().await;
    assert_eq!(measure["request"]["type"], "http");
    assert_eq!(measure["request"]["protocol"], "https");
    assert_eq!(measure["request"]["method"], "GET");
    assert_eq!(measure["request"]["path"], "/status");
    assert_eq!(measure["request"]["timeoutMs"], 10000);

    let result = json!({
        "type": "http",
        "target": "ping.bb",
        "resolvedAddress": "192.0.2.1",
        "url": "https://ping.bb/status",
        "status": 200,
        "httpVersion": "1.1",
        "headers": [{ "name": "content-type", "value": "text/plain" }],
        "headersTruncated": false,
        "body": "ok\n",
        "bodyTruncated": false,
        "tls": {
            "version": "TLSv1.3",
            "cipherSuite": "TLS13_AES_256_GCM_SHA384",
            "verified": true,
            "certificate": {
                "subject": "CN=ping.bb",
                "issuer": "CN=Example CA",
                "subjectAltNames": ["ping.bb"],
                "notBefore": "2026-01-01T00:00:00Z",
                "notAfter": "2026-04-01T00:00:00Z",
                "fingerprintSha256": "00",
            },
        },
        "timings": {
            "dnsMs": 1.5,
            "tcpMs": 10.25,
            "tlsMs": 20.5,
            "firstByteMs": 30.0,
            "downloadMs": 0.5,
            "totalMs": 62.75,
        },
    });
    probe
        .send(json!({
            "type": "report",
            "measurementId": id,
            "state": { "status": "finished", "result": result },
        }))
        .await;

    let finished = api
        .eventually(&format!("/v1/measurements/{id}"), |measurement| {
            measurement["status"] == "finished"
        })
        .await;
    assert_eq!(finished["request"]["type"], "http");
    assert_eq!(finished["results"][0]["result"], result);
}

#[tokio::test]
async fn an_mtr_request_travels_to_a_probe_and_its_report_back() {
    let api = TestApi::start().await;
    let mut probe = api.connect_probe().await;

    let (status, created) = api
        .create(json!({ "type": "mtr", "target": "ping.bb", "packets": 2 }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = created["id"].as_str().unwrap();

    // The probe is sent the options with the defaults filled in.
    let measure = probe.receive().await;
    assert_eq!(measure["request"]["type"], "mtr");
    assert_eq!(measure["request"]["packets"], 2);
    assert_eq!(measure["request"]["maxHops"], 30);
    assert_eq!(measure["request"]["timeoutMs"], 1000);

    let result = json!({
        "type": "mtr",
        "target": "ping.bb",
        "resolvedAddress": "192.0.2.9",
        "reached": true,
        "hops": [
            {
                "ttl": 1,
                "hosts": [],
                "stats": { "sent": 2, "received": 0, "lossPercent": 100.0, "rtt": null },
                "rttsMs": [null, null],
            },
            {
                "ttl": 2,
                "hosts": [{ "address": "192.0.2.9", "hostname": "ping.bb" }],
                "stats": {
                    "sent": 2,
                    "received": 1,
                    "lossPercent": 50.0,
                    "rtt": { "minMs": 4.5, "avgMs": 4.5, "maxMs": 4.5, "mdevMs": 0.0 },
                },
                "rttsMs": [4.5, null],
            },
        ],
    });
    probe
        .send(json!({
            "type": "report",
            "measurementId": id,
            "state": { "status": "finished", "result": result },
        }))
        .await;

    let finished = api
        .eventually(&format!("/v1/measurements/{id}"), |measurement| {
            measurement["status"] == "finished"
        })
        .await;
    assert_eq!(finished["request"]["type"], "mtr");
    assert_eq!(finished["results"][0]["result"], result);
}
