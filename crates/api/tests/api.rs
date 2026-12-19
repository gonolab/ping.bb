//! Drives the API the way its two kinds of peers do: HTTP clients through the
//! router, and a stand-in probe over a real WebSocket.

use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use futures_util::{SinkExt, StreamExt};
use pingbb_api::auth::{NewToken, ProxySecret, TokenSet};
use pingbb_api::limits::Limits;
use pingbb_api::locations::ProbeLocations;
use pingbb_api::{AppState, Auth, Config, PublicProbes, router};
use pingbb_proto::blocklist::Blocklist;
use pingbb_proto::rate::Rate;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tower::ServiceExt;

struct TestApi {
    app: Router,
    /// For what an operator changes while the API runs.
    state: AppState,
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
        Self::start_with_tokens_and(Config::default()).await
    }

    /// [`TestApi::start_with_tokens`], with the given limits and settings.
    async fn start_with_tokens_and(config: Config) -> Self {
        let probe = NewToken::generate().unwrap();
        let client = NewToken::generate().unwrap();
        let file = format!(
            "probe tokyo-1 {}\nclient website {}\n",
            probe.digest, client.digest
        );
        let auth = Auth::Tokens(TokenSet::parse(&file).unwrap());
        let state = AppState::new(config, auth);
        Self::serve_state(state, Some(client.secret), Some(probe.secret)).await
    }

    /// An API that knows the probes `tokyo-1`, `tokyo-2` and `frankfurt-1`
    /// and where they are, with all three connected, in that order.
    async fn start_with_fleet() -> (Self, Vec<FakeProbe>) {
        Self::start_with_fleet_and(Config::default()).await
    }

    /// [`TestApi::start_with_fleet`], with the given limits and settings.
    async fn start_with_fleet_and(config: Config) -> (Self, Vec<FakeProbe>) {
        let names = ["tokyo-1", "tokyo-2", "frankfurt-1"];
        let tokens: Vec<NewToken> = names
            .iter()
            .map(|_| NewToken::generate().unwrap())
            .collect();
        let client = NewToken::generate().unwrap();
        let mut file = format!("client website {}\n", client.digest);
        for (name, token) in names.iter().zip(&tokens) {
            file.push_str(&format!("probe {name} {}\n", token.digest));
        }
        let locations = ProbeLocations::parse(
            r#"{
                "tokyo-1": {
                    "country": "JP", "city": "Tokyo", "latitude": 35.68, "longitude": 139.69,
                    "asn": 64500, "network": "Example Networks"
                },
                "tokyo-2": { "country": "JP", "city": "Tokyo", "asn": 64501 },
                "frankfurt-1": { "country": "DE", "city": "Frankfurt" }
            }"#,
        )
        .unwrap();
        let auth = Auth::Tokens(TokenSet::parse(&file).unwrap());
        let state = AppState::with_locations(config, auth, locations);
        let api = Self::serve_state(state, Some(client.secret), None).await;

        let mut probes = Vec::new();
        for token in &tokens {
            let mut probe = api.open_socket_as(Some(&token.secret)).await.unwrap();
            probe.say_hello().await;
            probes.push(probe);
        }
        api.wait_for_probes(names.len()).await;
        (api, probes)
    }

    async fn serve(auth: Auth, client_token: Option<String>, probe_token: Option<String>) -> Self {
        let state = AppState::new(Config::default(), auth);
        Self::serve_state(state, client_token, probe_token).await
    }

    async fn serve_state(
        state: AppState,
        client_token: Option<String>,
        probe_token: Option<String>,
    ) -> Self {
        let app = router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let served = app
            .clone()
            .into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
        Self {
            app,
            state,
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
        self.request_from(None, token, method, path, body).await
    }

    /// Sends a request the way a reverse proxy passes it on: with the
    /// client's address in `X-Forwarded-For`, if one is given.
    async fn request_from(
        &self,
        forwarded_for: Option<&str>,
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
        if let Some(addresses) = forwarded_for {
            request = request.header("x-forwarded-for", addresses);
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
        probe.say_hello().await;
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

    /// Attempts the WebSocket handshake without a token, as the reverse
    /// proxy passes it on for a probe at `address`.
    async fn open_socket_from(&self, address: &str) -> Result<FakeProbe, tungstenite::Error> {
        let url = format!("ws://{}/v1/probes/ws", self.address);
        let mut request = url.into_client_request().unwrap();
        let headers = request.headers_mut();
        headers.insert("x-forwarded-for", address.parse().unwrap());
        let (socket, _response) = tokio_tungstenite::connect_async(request).await?;
        Ok(FakeProbe { socket })
    }

    /// Opens the socket of the probe that has the token, as the reverse
    /// proxy passes it on for a probe at `address`.
    async fn open_socket_with_token_from(&self, address: &str) -> FakeProbe {
        let url = format!("ws://{}/v1/probes/ws", self.address);
        let mut request = url.into_client_request().unwrap();
        let token = self.probe_token.as_deref().unwrap();
        let headers = request.headers_mut();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        headers.insert("x-forwarded-for", address.parse().unwrap());
        let (socket, _response) = tokio_tungstenite::connect_async(request).await.unwrap();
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

    /// Opens the session and returns the API's answer: the addresses that
    /// must not be measured.
    async fn say_hello(&mut self) -> Value {
        self.say_hello_owning(&[]).await
    }

    /// [`FakeProbe::say_hello`], naming `addresses` as the probe's own.
    async fn say_hello_owning(&mut self, addresses: &[&str]) -> Value {
        let mut hello = json!({ "type": "hello", "protocol": 1, "version": "0.0.0-test" });
        if !addresses.is_empty() {
            hello["addresses"] = json!(addresses);
        }
        self.send(hello).await;
        let blocklist = self.receive().await;
        assert_eq!(blocklist["type"], "blocklist", "{blocklist}");
        blocklist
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

    /// Asserts that the API sends nothing for a moment, heartbeat pings
    /// aside.
    async fn expect_silence(&mut self) {
        let quiet = tokio::time::sleep(Duration::from_millis(100));
        tokio::pin!(quiet);
        loop {
            tokio::select! {
                () = &mut quiet => return,
                message = self.socket.next() => match message {
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    other => panic!("the probe was sent {other:?}"),
                },
            }
        }
    }

    /// The close reason the API gives, skipping anything sent before it.
    async fn close_reason(&mut self) -> String {
        self.close_frame().await.1
    }

    /// The close code and reason the API gives, skipping anything sent
    /// before them.
    async fn close_frame(&mut self) -> (u16, String) {
        loop {
            match self.socket.next().await {
                Some(Ok(Message::Close(Some(frame)))) => {
                    return (frame.code.into(), frame.reason.to_string());
                }
                Some(Ok(Message::Close(None))) | None => return (0, String::new()),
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
async fn a_probe_reports_once_on_what_it_was_asked_and_on_nothing_else() {
    let api = TestApi::start().await;
    let unasked = "the probe reported on a measurement it was not asked for";
    let report = |id: &str| {
        json!({
            "type": "report",
            "measurementId": id,
            "state": { "status": "failed", "error": "boom" },
        })
    };

    // Nothing was asked of this one.
    let mut probe = api.connect_probe().await;
    probe.send(report("0123456789abcdef0123456789abcdef")).await;
    assert_eq!(probe.close_reason().await, unasked);
    api.wait_for_probes(0).await;

    // What is no ID is not taken for one, whatever was asked.
    let mut probe = api.connect_probe().await;
    let (_status, created) = api
        .create(json!({ "type": "ping", "target": "ping.bb" }))
        .await;
    probe.receive().await;
    probe.send(report("m1\nprobe=forged")).await;
    assert_eq!(probe.close_reason().await, unasked);
    api.wait_for_probes(0).await;

    // One report for one measurement, and no second.
    let mut probe = api.connect_probe().await;
    let (_status, created_again) = api
        .create(json!({ "type": "ping", "target": "ping.bb" }))
        .await;
    probe.receive().await;
    let id = created_again["id"].as_str().unwrap();
    probe.send(report(id)).await;
    let path = format!("/v1/measurements/{id}");
    let finished = api
        .eventually(&path, |measurement| measurement["status"] == "finished")
        .await;
    assert_eq!(finished["results"][0]["error"], "boom");
    probe.send(report(id)).await;
    assert_eq!(probe.close_reason().await, unasked);

    // What the first probe was asked failed when it was dropped.
    let path = format!("/v1/measurements/{}", created["id"].as_str().unwrap());
    let (_status, lost) = api.get(&path).await;
    assert_eq!(lost["results"][0]["error"], "the probe disconnected");
}

#[tokio::test]
async fn a_ping_sent_one_hop_far_does_not_name_the_probes_gateway() {
    let api = TestApi::start().await;
    let mut probe = api.connect_probe().await;
    let result = |from: Option<&str>| {
        let mut exceeded = json!({ "seq": 0, "status": "timeExceeded" });
        if let Some(from) = from {
            exceeded["from"] = json!(from);
        }
        json!({
            "type": "ping",
            "target": "ping.bb",
            "resolvedAddress": "192.0.2.1",
            "packets": [exceeded],
            "stats": { "sent": 1, "received": 0, "lossPercent": 100.0, "rtt": null },
        })
    };

    for (ttl, shown) in [(1, None), (3, Some("203.0.113.9"))] {
        let (_status, created) = api
            .create(json!({ "type": "ping", "target": "ping.bb", "packets": 1, "ttl": ttl }))
            .await;
        let id = created["id"].as_str().unwrap().to_owned();
        probe.receive().await;
        probe
            .send(json!({
                "type": "report",
                "measurementId": id,
                "state": { "status": "finished", "result": result(Some("203.0.113.9")) },
            }))
            .await;

        let path = format!("/v1/measurements/{id}");
        let finished = api
            .eventually(&path, |measurement| measurement["status"] == "finished")
            .await;
        assert_eq!(finished["results"][0]["result"], result(shown), "ttl {ttl}");
    }
}

#[tokio::test]
async fn a_probe_is_not_asked_to_measure_the_address_it_connects_from() {
    let api = TestApi::start_with_tokens_and(open_to_probes(PublicProbes::default())).await;
    let mut own = api.open_socket_with_token_from("198.51.100.7").await;
    own.say_hello().await;
    let mut public = api.open_socket_from("203.0.113.9").await.unwrap();
    public.say_hello().await;
    api.wait_for_probes(2).await;

    // Whatever kind of probe it is, and however the address is written.
    // The operator's probe would be preferred; here the other one is asked.
    let (status, created) = api
        .create(json!({ "type": "http", "target": "198.51.100.7", "limit": 2 }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(created["probesCount"], 1);
    assert_eq!(public.receive().await["request"]["target"], "198.51.100.7");
    own.expect_silence().await;

    let (status, created) = api
        .create(
            json!({ "type": "dns", "target": "ping.bb", "resolver": "203.0.113.9", "limit": 2 }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(created["probesCount"], 1);
    assert_eq!(own.receive().await["request"]["resolver"], "203.0.113.9");
    public.expect_silence().await;

    // With nobody else to ask, there is no probe for it.
    public.socket.close(None).await.unwrap();
    api.wait_for_probes(1).await;
    let (status, body) = api
        .create(json!({ "type": "ping", "target": "198.51.100.7" }))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["type"], "no_probes");

    // A name can lead there as well, which only the probe finds out. If
    // it measures all the same, what it found is not handed out.
    let (_status, created) = api
        .create(json!({ "type": "ping", "target": "ping.bb" }))
        .await;
    let id = created["id"].as_str().unwrap().to_owned();
    own.receive().await;
    let mut result = ping_result();
    result["resolvedAddress"] = json!("198.51.100.7");
    own.send(json!({
        "type": "report",
        "measurementId": id,
        "state": { "status": "finished", "result": result },
    }))
    .await;
    let path = format!("/v1/measurements/{id}");
    let finished = api
        .eventually(&path, |measurement| measurement["status"] == "finished")
        .await;
    assert_eq!(finished["results"][0]["status"], "failed");
    assert_eq!(
        finished["results"][0]["error"],
        "the target is the probe's own address"
    );
}

#[tokio::test]
async fn a_probe_is_not_asked_to_measure_an_address_it_says_is_its_own() {
    // Both connect from 127.0.0.1, as a probe on the API's machine does:
    // where they are reached from outside is theirs to say.
    let api = TestApi::start().await;
    let mut here = api.open_socket().await;
    here.say_hello_owning(&["203.0.113.7", "2001:db8:7::1"])
        .await;
    let mut elsewhere = api.open_socket().await;
    elsewhere.say_hello().await;
    api.wait_for_probes(2).await;

    for own in ["203.0.113.7", "2001:db8:7:0::1"] {
        let (status, created) = api
            .create(json!({ "type": "http", "target": own, "limit": 2 }))
            .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(created["probesCount"], 1, "{own}");
        assert_eq!(elsewhere.receive().await["request"]["target"], own);
        here.expect_silence().await;
    }

    // Any other address is for both.
    let (_status, created) = api
        .create(json!({ "type": "ping", "target": "203.0.113.8", "limit": 2 }))
        .await;
    assert_eq!(created["probesCount"], 2);
    here.receive().await;
    elsewhere.receive().await;

    // Where a name leads only the probe finds out. If it measures its own
    // address all the same, what it found is not handed out.
    elsewhere.socket.close(None).await.unwrap();
    api.wait_for_probes(1).await;
    let (_status, created) = api
        .create(json!({ "type": "ping", "target": "ping.bb" }))
        .await;
    let id = created["id"].as_str().unwrap().to_owned();
    here.receive().await;
    let mut result = ping_result();
    result["resolvedAddress"] = json!("203.0.113.7");
    here.send(json!({
        "type": "report",
        "measurementId": id,
        "state": { "status": "finished", "result": result },
    }))
    .await;
    let path = format!("/v1/measurements/{id}");
    let finished = api
        .eventually(&path, |measurement| measurement["status"] == "finished")
        .await;
    assert_eq!(finished["results"][0]["status"], "failed");
    assert_eq!(
        finished["results"][0]["error"],
        "the target is the probe's own address"
    );
}

#[tokio::test]
async fn a_probe_that_names_too_many_addresses_of_its_own_is_refused() {
    let api = TestApi::start().await;
    let mut probe = api.open_socket().await;
    let addresses: Vec<String> = (1..=9).map(|last| format!("203.0.113.{last}")).collect();
    probe
        .send(json!({
            "type": "hello", "protocol": 1, "version": "0.0.0-test", "addresses": addresses,
        }))
        .await;

    let closed = probe.socket.next().await.unwrap().unwrap();
    let Message::Close(Some(frame)) = closed else {
        panic!("the API should close the connection: {closed:?}");
    };
    assert_eq!(
        frame.reason.as_str(),
        "too many addresses of the probe's own"
    );
}

#[tokio::test]
async fn a_probe_on_the_apis_own_machine_can_measure_that_machine() {
    // No proxy passes an address on, so the probe is seen at 127.0.0.1:
    // that says nothing of where it is, and the smoke test lives on it.
    let api = TestApi::start().await;
    let mut probe = api.connect_probe().await;

    let (status, created) = api
        .create(json!({ "type": "ping", "target": "127.0.0.1" }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(probe.receive().await["request"]["target"], "127.0.0.1");

    let mut result = ping_result();
    result["target"] = json!("127.0.0.1");
    result["resolvedAddress"] = json!("127.0.0.1");
    probe
        .send(json!({
            "type": "report",
            "measurementId": id,
            "state": { "status": "finished", "result": result },
        }))
        .await;
    let path = format!("/v1/measurements/{id}");
    let finished = api
        .eventually(&path, |measurement| measurement["status"] == "finished")
        .await;
    assert_eq!(finished["results"][0]["status"], "finished");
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
        json!({ "type": "ping", "target": "ping.bb", "locations": { "country": "JP" } }),
        json!({ "type": "ping", "target": "ping.bb", "locations": [{}] }),
        json!({ "type": "ping", "target": "ping.bb", "locations": [{ "country": "Japan" }] }),
        json!({ "type": "ping", "target": "ping.bb", "locations": [{ "county": "JP" }] }),
        json!({ "type": "ping", "target": "ping.bb", "locations": [{ "continent": "Asia" }] }),
        json!({ "type": "ping", "target": "ping.bb", "locations": [{ "country": "JP", "limit": 0 }] }),
        json!({
            "type": "ping", "target": "ping.bb", "limit": 2,
            "locations": [{ "country": "JP", "limit": 1 }],
        }),
        json!({
            "type": "ping", "target": "ping.bb",
            "locations": [{ "country": "JP", "limit": 1 }, { "country": "DE" }],
        }),
        json!({ "type": "traceroute", "target": "ping.bb", "maxHops": 31 }),
        json!({ "type": "traceroute", "target": "ping.bb", "queries": 0 }),
        json!({ "type": "traceroute", "target": "ping.bb", "protocol": "sctp" }),
        // Only TCP has a port to choose.
        json!({ "type": "traceroute", "target": "ping.bb", "port": 443 }),
        json!({ "type": "traceroute", "target": "ping.bb", "protocol": "udp", "port": 53 }),
        json!({ "type": "mtr", "target": "ping.bb", "protocol": "tcp", "port": 0 }),
        json!({ "type": "dns", "target": "ping.bb", "queryType": "ANY" }),
        json!({ "type": "dns", "target": "ping.bb", "resolver": "1.1.1.1/53" }),
        json!({ "type": "dns", "target": "ping.bb", "timeoutMs": 60000 }),
        // A port needs a resolver to be the port of, and not that of SSH.
        json!({ "type": "dns", "target": "ping.bb", "port": 5353 }),
        json!({ "type": "dns", "target": "ping.bb", "resolver": "1.1.1.1", "port": 22 }),
        json!({ "type": "dns", "target": "ping.bb", "resolver": "1.1.1.1", "port": 0 }),
        // A trace starts at the roots.
        json!({ "type": "dns", "target": "ping.bb", "trace": true, "resolver": "1.1.1.1" }),
        json!({ "type": "mtr", "target": "ping.bb", "packets": 17 }),
        json!({ "type": "mtr", "target": "ping.bb", "maxHops": 0 }),
        json!({ "type": "mtr", "target": "ping.bb", "timeoutMs": 5000 }),
        json!({ "type": "http", "target": "https://ping.bb/" }),
        json!({ "type": "http", "target": "ping.bb", "method": "POST" }),
        json!({ "type": "http", "target": "ping.bb", "protocol": "ftp" }),
        json!({ "type": "http", "target": "ping.bb", "port": 0 }),
        json!({ "type": "http", "target": "ping.bb", "port": 70000 }),
        json!({ "type": "http", "target": "ping.bb", "httpVersion": "3" }),
        // HTTP/2 needs TLS to be agreed on.
        json!({ "type": "http", "target": "ping.bb", "protocol": "http", "httpVersion": "2" }),
        // The SSH port: not something to send HTTP requests to.
        json!({ "type": "http", "target": "ping.bb", "port": 22 }),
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
    new.say_hello().await;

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
async fn a_path_does_not_name_the_routers_next_to_the_probe() {
    let api = TestApi::start_with_tokens_and(Config {
        client_ip_header: Some("x-forwarded-for".parse().unwrap()),
        ..Config::default()
    })
    .await;
    let mut probe = api.open_socket_with_token_from("198.51.100.7").await;
    probe.say_hello().await;
    api.wait_for_probes(1).await;

    let reply = |from: &str| json!({ "status": "reply", "from": from, "hostname": "router.example", "rttMs": 1.5 });
    let nameless = json!({ "status": "reply", "rttMs": 1.5 });
    let result = |first: &Value, second: &Value| {
        json!({
            "type": "traceroute",
            "target": "ping.bb",
            "resolvedAddress": "192.0.2.1",
            "reached": true,
            "hops": [
                { "ttl": 1, "probes": [first] },
                { "ttl": 2, "probes": [second] },
                { "ttl": 3, "probes": [reply("203.0.113.3")] },
                { "ttl": 4, "probes": [reply("192.0.2.1")] },
            ],
        })
    };

    let (status, created) = api
        .create(json!({ "type": "traceroute", "target": "ping.bb" }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let id = created["id"].as_str().unwrap();
    probe.receive().await;
    // The gateway has an address of its own, the router behind it one from
    // the network the probe connects from.
    probe
        .send(json!({
            "type": "report",
            "measurementId": id,
            "state": {
                "status": "finished",
                "result": result(&reply("203.0.113.1"), &reply("198.51.100.1")),
            },
        }))
        .await;

    let finished = api
        .eventually(&format!("/v1/measurements/{id}"), |measurement| {
            measurement["status"] == "finished"
        })
        .await;
    // Neither is named; the rest of the path is, and so is the target.
    assert_eq!(
        finished["results"][0]["result"],
        result(&nameless, &nameless),
        "{finished}"
    );
    assert!(!finished.to_string().contains("198.51.100."), "{finished}");
}

#[tokio::test]
async fn a_path_can_be_traced_with_udp_or_tcp_packets() {
    let api = TestApi::start().await;
    let mut probe = api.connect_probe().await;

    // Unless the request says otherwise, the packets are ICMP.
    let (status, _) = api
        .create(json!({ "type": "traceroute", "target": "ping.bb" }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let measure = probe.receive().await;
    assert_eq!(measure["request"]["protocol"], "icmp");
    assert!(measure["request"].get("port").is_none());

    let (status, _) = api
        .create(json!({ "type": "traceroute", "target": "ping.bb", "protocol": "udp" }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(probe.receive().await["request"]["protocol"], "udp");

    let (status, created) = api
        .create(json!({ "type": "mtr", "target": "ping.bb", "protocol": "tcp", "port": 443 }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let measure = probe.receive().await;
    assert_eq!(measure["request"]["type"], "mtr");
    assert_eq!(measure["request"]["protocol"], "tcp");
    assert_eq!(measure["request"]["port"], 443);

    // The measurement says how it was asked to be run.
    let id = created["id"].as_str().unwrap();
    let (_, stored) = api.get(&format!("/v1/measurements/{id}")).await;
    assert_eq!(stored["request"]["protocol"], "tcp");
    assert_eq!(stored["request"]["port"], 443);
}

#[tokio::test]
async fn a_dns_trace_travels_to_a_probe_and_its_steps_back() {
    let api = TestApi::start().await;
    let mut probe = api.connect_probe().await;

    let (status, created) = api
        .create(json!({
            "type": "dns", "target": "ping.bb", "queryType": "DNSKEY",
            "trace": true, "dnssec": true,
        }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = created["id"].as_str().unwrap();

    let measure = probe.receive().await;
    assert_eq!(measure["request"]["queryType"], "DNSKEY");
    assert_eq!(measure["request"]["trace"], true);
    assert_eq!(measure["request"]["dnssec"], true);
    assert!(measure["request"].get("port").is_none());

    let flags = json!({
        "authoritative": false, "truncated": false,
        "recursionAvailable": false, "authenticData": false,
    });
    let key =
        json!({ "name": "ping.bb.", "type": "DNSKEY", "ttl": 3600, "value": "257 3 13 a2V5" });
    let result = json!({
        "type": "dns",
        "target": "ping.bb",
        "queryName": "ping.bb.",
        "queryType": "DNSKEY",
        "resolver": "192.0.2.3",
        "protocol": "udp",
        "rttMs": 9.5,
        "rcode": "NOERROR",
        "flags": flags,
        "answers": [key],
        "authority": [],
        "trace": [
            {
                "zone": ".", "server": "198.41.0.4", "serverName": "a.root-servers.net.",
                "protocol": "udp", "rttMs": 20.0, "rcode": "NOERROR", "flags": flags,
                "answers": [],
                "authority": [{ "name": "bb.", "type": "NS", "ttl": 172800, "value": "ns1.nic.bb." }],
            },
            {
                "zone": "bb.", "server": "192.0.2.3", "serverName": "ns1.nic.bb.",
                "protocol": "udp", "rttMs": 9.5, "rcode": "NOERROR", "flags": flags,
                "answers": [key], "authority": [],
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
    assert_eq!(finished["results"][0]["result"], result);
    assert_eq!(finished["request"]["trace"], true);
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
    assert_eq!(measure["request"]["httpVersion"], "auto");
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

/// The names of the probes a measurement was handed to, sorted.
async fn probes_of(api: &TestApi, created: &Value) -> Vec<String> {
    let id = created["id"].as_str().unwrap();
    let (_status, measurement) = api.get(&format!("/v1/measurements/{id}")).await;
    let mut names: Vec<String> = measurement["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|report| report["probe"]["name"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn probes_are_listed_with_their_location() {
    let (api, _probes) = TestApi::start_with_fleet().await;

    let (status, probes) = api.get("/v1/probes").await;

    assert_eq!(status, StatusCode::OK);
    let location_of = |name: &str| {
        let probe = probes
            .as_array()
            .unwrap()
            .iter()
            .find(|probe| probe["name"] == name)
            .unwrap_or_else(|| panic!("{name} is not listed"));
        probe["location"].clone()
    };
    assert_eq!(
        location_of("tokyo-1"),
        json!({
            "continent": "AS",
            "country": "JP",
            "city": "Tokyo",
            "latitude": 35.68,
            "longitude": 139.69,
            "asn": 64500,
            "network": "Example Networks",
        })
    );
    assert_eq!(
        location_of("frankfurt-1"),
        json!({ "continent": "EU", "country": "DE", "city": "Frankfurt" })
    );
}

#[tokio::test]
async fn a_probe_without_a_declared_location_has_none() {
    let api = TestApi::start_with_tokens().await;
    let _probe = api.connect_probe().await;

    let (_status, probes) = api.get("/v1/probes").await;

    assert_eq!(probes[0]["name"], "tokyo-1");
    assert_eq!(probes[0].get("location"), None);
}

#[tokio::test]
async fn a_measurement_runs_where_it_asks_for_probes() {
    let (api, mut probes) = TestApi::start_with_fleet().await;

    // More probes are asked for than Japan has.
    let (status, created) = api
        .create(json!({
            "type": "ping", "target": "ping.bb", "limit": 5,
            "locations": [{ "country": "jp" }],
        }))
        .await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(created["probesCount"], 2);
    assert_eq!(probes_of(&api, &created).await, ["tokyo-1", "tokyo-2"]);
    for probe in &mut probes[..2] {
        assert_eq!(probe.receive().await["type"], "measure");
    }

    // The location of each probe comes back with its result.
    let id = created["id"].as_str().unwrap();
    let (_status, measurement) = api.get(&format!("/v1/measurements/{id}")).await;
    for report in measurement["results"].as_array().unwrap() {
        assert_eq!(report["probe"]["location"]["country"], "JP");
        assert_eq!(report["probe"]["location"]["city"], "Tokyo");
    }

    // The next thing the probe in Frankfurt hears is a measurement for it.
    let (_status, created) = api
        .create(json!({
            "type": "ping", "target": "ping.bb",
            "locations": [{ "city": "frankfurt" }],
        }))
        .await;
    assert_eq!(probes_of(&api, &created).await, ["frankfurt-1"]);
    let measure = probes[2].receive().await;
    assert_eq!(measure["measurementId"], created["id"]);
}

#[tokio::test]
async fn locations_can_each_ask_for_their_own_number_of_probes() {
    let (api, _probes) = TestApi::start_with_fleet().await;

    let (status, created) = api
        .create(json!({
            "type": "ping", "target": "ping.bb",
            "locations": [
                { "asn": 64501, "limit": 1 },
                { "continent": "EU", "limit": 3 },
                { "country": "BR", "limit": 2 },
            ],
        }))
        .await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(probes_of(&api, &created).await, ["frankfurt-1", "tokyo-2"]);
}

#[tokio::test]
async fn a_limit_is_spread_over_the_locations() {
    let (api, _probes) = TestApi::start_with_fleet().await;

    for _ in 0..10 {
        let (_status, created) = api
            .create(json!({
                "type": "ping", "target": "ping.bb", "limit": 2,
                "locations": [{ "country": "JP" }, { "country": "DE" }],
            }))
            .await;

        let names = probes_of(&api, &created).await;
        assert_eq!(names.len(), 2);
        assert_eq!(names[0], "frankfurt-1");
        assert!(names[1].starts_with("tokyo-"), "{names:?}");
    }
}

#[tokio::test]
async fn a_measurement_for_a_place_without_probes_cannot_be_created() {
    let (api, _probes) = TestApi::start_with_fleet().await;

    let (status, error) = api
        .create(json!({
            "type": "ping", "target": "ping.bb",
            "locations": [{ "country": "BR" }, { "country": "JP", "city": "Osaka" }],
        }))
        .await;

    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(error["error"]["type"], "no_probes");
}

#[tokio::test]
async fn the_web_page_is_served_without_a_token() {
    // Even an API that asks for tokens hands out the page: it holds no data.
    let api = TestApi::start_with_tokens().await;

    for (path, content_type, marker) in [
        ("/", "text/html; charset=utf-8", "<title>ping.bb"),
        (
            "/terms",
            "text/html; charset=utf-8",
            "<h1>Terms of use</h1>",
        ),
        ("/privacy", "text/html; charset=utf-8", "<h1>Privacy</h1>"),
        (
            "/abuse",
            "text/html; charset=utf-8",
            "<h1>Report abuse</h1>",
        ),
        ("/app.css", "text/css; charset=utf-8", "--accent"),
        ("/app.js", "text/javascript; charset=utf-8", "'use strict'"),
        ("/favicon.svg", "image/svg+xml", "<svg"),
    ] {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        let response = api.app.clone().oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let header = |name: header::HeaderName| {
            response
                .headers()
                .get(&name)
                .unwrap_or_else(|| panic!("{path} has no {name} header"))
                .to_str()
                .unwrap()
                .to_owned()
        };
        assert_eq!(header(header::CONTENT_TYPE), content_type, "{path}");
        assert_eq!(header(header::X_CONTENT_TYPE_OPTIONS), "nosniff", "{path}");
        assert_eq!(header(header::CACHE_CONTROL), "no-cache", "{path}");
        let policy = header(header::CONTENT_SECURITY_POLICY);
        assert!(policy.contains("default-src 'none'"), "{policy}");
        assert!(policy.contains("script-src 'self'"), "{policy}");
        assert!(!policy.contains("unsafe"), "{policy}");

        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains(marker), "{path} does not contain {marker}");
    }
}

#[tokio::test]
async fn the_web_pages_load_nothing_from_elsewhere_and_have_nothing_inline() {
    let api = TestApi::start().await;

    for (path, scripts) in [("/", 1), ("/terms", 0), ("/privacy", 0), ("/abuse", 0)] {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        let response = api.app.clone().oneshot(request).await.unwrap();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let page = String::from_utf8(body.to_vec()).unwrap();

        // The content security policy would block all of these; the pages
        // must not rely on any.
        for forbidden in [
            "http://",
            "https://",
            "//cdn",
            "<style",
            "style=\"",
            "onclick",
            "javascript:",
        ] {
            assert!(!page.contains(forbidden), "{path} contains {forbidden:?}");
        }
        assert_eq!(page.matches("<script").count(), scripts, "{path}");
        // Every page says where the terms, the privacy note and the abuse
        // contact are.
        for link in ["/terms", "/privacy", "/abuse"] {
            assert!(page.contains(&format!(r#"href="{link}""#)), "{path}");
        }
    }
}

#[tokio::test]
async fn the_pages_name_the_contact_the_api_was_started_with() {
    let config = Config {
        contact: Some("abuse@example.com".parse().unwrap()),
        ..Config::default()
    };
    let state = AppState::new(config, Auth::Disabled);
    let app = router(state);

    for path in ["/terms", "/privacy", "/abuse"] {
        let request = Request::builder().uri(path).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let page = String::from_utf8(body.to_vec()).unwrap();

        assert!(
            page.contains(r#"href="mailto:abuse@example.com""#),
            "{path} does not name the contact"
        );
    }
}

/// The value of a response header that holds a number.
fn number(headers: &HeaderMap, name: &str) -> Option<u64> {
    let value = headers.get(name)?.to_str().unwrap();
    Some(value.parse().unwrap())
}

fn ping() -> Value {
    json!({ "type": "ping", "target": "ping.bb" })
}

/// Limits small enough to run into.
fn tight(client: u32, anonymous: u32, target: u32) -> Config {
    Config {
        limits: Limits {
            client: Rate::per_hour(client),
            anonymous: Rate::per_hour(anonymous),
            target: Rate::per_minute(target),
            ..Limits::default()
        },
        ..Config::default()
    }
}

#[tokio::test]
async fn the_addresses_of_an_ipv6_network_are_counted_together_as_well() {
    let mut config = open_to_everyone(tight(100, 2, 100));
    config.limits.anonymous_per_48 = Rate::per_hour(3);
    let api = TestApi::start_with_tokens_and(config).await;
    let _probe = api.connect_probe().await;

    // Two subscribers of one /48, each within what an address may.
    for address in ["2001:db8:1:1::1", "2001:db8:1:1::2", "2001:db8:1:2::1"] {
        let (status, _headers, _body) = api.create_from(address, ping()).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{address}");
    }
    // The second has one left of its own, and its network has none.
    let (status, headers, body) = api.create_from("2001:db8:1:2::1", ping()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["type"], "rate_limited");
    assert_eq!(
        body["error"]["message"],
        "rate limit reached: the addresses of your network, a /48, may together run 3 tests \
         per hour without a token; try again in 20 minutes"
    );
    assert_eq!(number(&headers, "ratelimit-remaining"), Some(0));
    assert_eq!(number(&headers, "retry-after"), Some(20 * 60));

    // So is a third that has asked for nothing yet, and says so when asked.
    let (_status, headers, limits) = api
        .request_from(Some("2001:db8:1:3::1"), None, "GET", "/v1/limits", None)
        .await;
    assert_eq!(
        (limits["limit"].clone(), limits["remaining"].clone()),
        (json!(2), json!(0))
    );
    assert_eq!(number(&headers, "ratelimit-remaining"), Some(0));

    // The next /48 is someone else.
    let (status, _headers, _body) = api.create_from("2001:db8:2:1::1", ping()).await;
    assert_eq!(status, StatusCode::ACCEPTED);
}

/// An API that lets clients in without a token and is told their address by
/// a reverse proxy.
fn open_to_everyone(config: Config) -> Config {
    Config {
        anonymous: true,
        client_ip_header: Some("x-forwarded-for".parse().unwrap()),
        ..config
    }
}

impl TestApi {
    /// Creates a measurement as the client at `address`, without a token.
    async fn create_from(&self, address: &str, body: Value) -> (StatusCode, HeaderMap, Value) {
        self.request_from(Some(address), None, "POST", "/v1/measurements", Some(body))
            .await
    }

    async fn create_with_headers(&self, body: Value) -> (StatusCode, HeaderMap, Value) {
        let token = self.client_token.as_deref();
        self.request_as(token, "POST", "/v1/measurements", Some(body))
            .await
    }
}

#[tokio::test]
async fn what_the_api_answers_is_not_guessed_at_and_not_kept() {
    let api = TestApi::start_with_tokens().await;
    let token = api.client_token.as_deref();
    let header = |headers: &HeaderMap, name: &str| {
        let value = headers
            .get(name)
            .map(|value| value.to_str().unwrap().to_owned());
        value.unwrap_or_default()
    };

    // An answer, an error, and the answer to something there is not.
    for (token, path) in [
        (token, "/v1/probes"),
        (None, "/v1/limits"),
        (token, "/nowhere"),
    ] {
        let (_status, headers, _body) = api.request_as(token, "GET", path, None).await;
        assert_eq!(
            header(&headers, "x-content-type-options"),
            "nosniff",
            "{path}"
        );
        assert_eq!(header(&headers, "cache-control"), "no-store", "{path}");
    }
    // What a route says about itself stands.
    let (_status, headers, _body) = api.request_as(None, "GET", "/v1/credits", None).await;
    assert_eq!(header(&headers, "cache-control"), "max-age=300");
    assert_eq!(header(&headers, "x-content-type-options"), "nosniff");
}

#[tokio::test]
async fn a_measurement_says_what_is_left_of_the_allowance() {
    let api = TestApi::start_with_tokens().await;
    let _probe = api.connect_probe().await;

    let (status, headers, _body) = api.create_with_headers(ping()).await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(number(&headers, "ratelimit-limit"), Some(1000));
    assert_eq!(number(&headers, "ratelimit-remaining"), Some(999));
    // One test of a thousand per hour is back within four seconds.
    assert_eq!(number(&headers, "ratelimit-reset"), Some(4));

    let (status, limits) = api.get("/v1/limits").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(limits["authenticated"], true);
    assert_eq!(limits["limit"], 1000);
    assert_eq!(limits["remaining"], 999);
    assert_eq!(limits["windowSeconds"], 3600);
    assert_eq!(
        limits["target"],
        json!({ "limit": 100, "windowSeconds": 60 })
    );
}

#[tokio::test]
async fn a_client_over_its_limit_is_refused() {
    let api = TestApi::start_with_tokens_and(tight(3, 100, 100)).await;
    let mut probe = api.connect_probe().await;

    for left in [2, 1, 0] {
        let (status, headers, _body) = api.create_with_headers(ping()).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(number(&headers, "ratelimit-remaining"), Some(left));
        assert_eq!(probe.receive().await["type"], "measure");
    }

    let (status, headers, body) = api.create_with_headers(ping()).await;

    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["type"], "rate_limited");
    assert_eq!(
        body["error"]["message"],
        "rate limit reached: this measurement takes 1 test and 0 of your 3 per hour are left; \
         try again in 20 minutes"
    );
    // One of three tests per hour comes back after twenty minutes.
    assert_eq!(number(&headers, "retry-after"), Some(20 * 60));
    assert_eq!(number(&headers, "ratelimit-limit"), Some(3));
    assert_eq!(number(&headers, "ratelimit-remaining"), Some(0));

    // Reading is not limited, and the probe was not asked a fourth time.
    let (status, limits) = api.get("/v1/limits").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(limits["remaining"], 0);
    let (status, _probes) = api.get("/v1/probes").await;
    assert_eq!(status, StatusCode::OK);
    probe.expect_silence().await;
}

#[tokio::test]
async fn a_measurement_costs_one_test_for_each_probe_it_found() {
    let (api, _probes) = TestApi::start_with_fleet().await;

    // Asks for ten probes, but there are only three.
    let mut body = ping();
    body["limit"] = json!(10);
    let (status, headers, created) = api.create_with_headers(body).await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(created["probesCount"], 3);
    assert_eq!(number(&headers, "ratelimit-remaining"), Some(997));
}

#[tokio::test]
async fn a_measurement_that_is_not_created_costs_nothing() {
    let (api, _probes) = TestApi::start_with_fleet().await;

    let mut nowhere = ping();
    nowhere["locations"] = json!([{ "country": "BR" }]);
    let (status, _headers, _body) = api.create_with_headers(nowhere).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let invalid = json!({ "type": "ping", "target": "not a target" });
    let (status, _headers, _body) = api.create_with_headers(invalid).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (_status, limits) = api.get("/v1/limits").await;
    assert_eq!(limits["remaining"], 1000);
}

#[tokio::test]
async fn asking_for_more_probes_than_the_limit_ever_allows_is_refused_for_good() {
    let (api, _probes) = TestApi::start_with_fleet_and(tight(2, 100, 100)).await;

    let mut body = ping();
    body["limit"] = json!(3);
    let (status, headers, body) = api.create_with_headers(body).await;

    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        body["error"]["message"],
        "this measurement takes 3 tests, more than the limit of 2 per hour ever allows; ask \
         for fewer probes"
    );
    // Waiting would not help, so the response does not suggest it.
    assert_eq!(headers.get("retry-after"), None);
    assert_eq!(number(&headers, "ratelimit-remaining"), Some(2));
}

#[tokio::test]
async fn clients_without_a_token_are_let_in_only_if_the_api_says_so() {
    let closed = TestApi::start_with_tokens().await;
    let (status, _headers, _body) = closed.request_as(None, "GET", "/v1/limits", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let config = Config {
        anonymous: true,
        ..Config::default()
    };
    let api = TestApi::start_with_tokens_and(config).await;
    let _probe = api.connect_probe().await;

    let (status, headers, _body) = api
        .request_as(None, "POST", "/v1/measurements", Some(ping()))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(number(&headers, "ratelimit-limit"), Some(100));
    assert_eq!(number(&headers, "ratelimit-remaining"), Some(99));

    let (status, _headers, limits) = api.request_as(None, "GET", "/v1/limits", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(limits["authenticated"], false);
    assert_eq!(limits["limit"], 100);

    // A token still gets its own, larger allowance.
    let (_status, limits) = api.get("/v1/limits").await;
    assert_eq!(limits["authenticated"], true);
    assert_eq!(limits["limit"], 1000);
    assert_eq!(limits["remaining"], 1000);
}

#[tokio::test]
async fn a_wrong_token_is_refused_even_where_none_is_needed() {
    let config = Config {
        anonymous: true,
        ..Config::default()
    };
    let api = TestApi::start_with_tokens_and(config).await;

    let (status, _headers, _body) = api
        .request_as(Some("not-a-token"), "GET", "/v1/limits", None)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let probe_token = api.probe_token.as_deref();
    let (status, _headers, _body) = api.request_as(probe_token, "GET", "/v1/limits", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // And a probe still needs its token to connect.
    assert!(api.open_socket_as(None).await.is_err());
}

#[tokio::test]
async fn clients_without_a_token_are_counted_by_address() {
    let api = TestApi::start_with_tokens_and(open_to_everyone(tight(100, 2, 100))).await;
    let _probe = api.connect_probe().await;

    for _ in 0..2 {
        let (status, _headers, _body) = api.create_from("192.0.2.1", ping()).await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }
    let (status, _headers, body) = api.create_from("192.0.2.1", ping()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["type"], "rate_limited");

    // Someone else is not affected.
    let (status, headers, _body) = api.create_from("192.0.2.2", ping()).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(number(&headers, "ratelimit-remaining"), Some(1));

    // What a client writes into the header itself does not count: the proxy
    // adds the real address at the end.
    let (status, _headers, _body) = api.create_from("198.51.100.9, 192.0.2.1", ping()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // Addresses of one IPv6 /64 are one caller.
    for address in ["2001:db8::1", "2001:db8::2"] {
        let (status, _headers, _body) = api.create_from(address, ping()).await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }
    let (status, _headers, _body) = api.create_from("2001:db8::3", ping()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn the_address_header_is_ignored_unless_the_api_is_told_to_trust_it() {
    let config = Config {
        anonymous: true,
        ..tight(100, 1, 100)
    };
    let api = TestApi::start_with_tokens_and(config).await;
    let _probe = api.connect_probe().await;

    let (status, _headers, _body) = api.create_from("192.0.2.1", ping()).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    // Claiming another address does not get a second allowance.
    let (status, _headers, _body) = api.create_from("192.0.2.2", ping()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_target_is_limited_over_all_callers_together() {
    let api = TestApi::start_with_tokens_and(open_to_everyone(tight(100, 100, 2))).await;
    let _probe = api.connect_probe().await;

    let (status, _headers, _body) = api.create_from("192.0.2.1", ping()).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, _headers, _body) = api.create_with_headers(ping()).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    // A third caller, who has done nothing yet, is refused all the same.
    let (status, headers, body) = api.create_from("192.0.2.3", ping()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["type"], "target_rate_limited");
    assert_eq!(
        body["error"]["message"],
        "ping.bb is being measured too often: a domain and all the names under it get at most 2 \
         tests per minute, from everyone together; try again in 30 seconds"
    );
    assert_eq!(number(&headers, "retry-after"), Some(30));
    // It cost that caller nothing.
    assert_eq!(number(&headers, "ratelimit-remaining"), Some(100));

    // Another spelling, another kind of measurement or a name made up
    // under the same domain is the same target.
    for body in [
        json!({ "type": "ping", "target": "PING.BB." }),
        json!({ "type": "ping", "target": "x7f3a.cdn.ping.bb" }),
        json!({ "type": "dns", "target": "nothing-here.ping.bb" }),
        json!({ "type": "http", "target": "ping.bb" }),
        json!({ "type": "dns", "target": "example.com", "resolver": "ping.bb" }),
    ] {
        let (status, _headers, _body) = api.create_from("192.0.2.3", body).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    // Another target is not affected.
    let other = json!({ "type": "ping", "target": "example.com" });
    let (status, _headers, _body) = api.create_from("192.0.2.3", other).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    // An address is a target of its own, and is told so.
    let address = || json!({ "type": "ping", "target": "192.0.2.80" });
    for caller in ["192.0.2.4", "192.0.2.5"] {
        let (status, _headers, _body) = api.create_from(caller, address()).await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }
    let (status, _headers, body) = api.create_from("192.0.2.6", address()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let message = body["error"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("192.0.2.80 is being measured too often: one target gets at most 2"),
        "{message}"
    );
}

#[tokio::test]
async fn a_request_body_larger_than_any_measurement_is_refused() {
    let api = TestApi::start().await;
    let _probe = api.connect_probe().await;

    let mut body = ping();
    body["padding"] = json!("x".repeat(20_000));
    let (status, body) = api.create(body).await;

    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body["error"]["type"], "too_large");
}

fn blocklist(text: &str) -> Blocklist {
    Blocklist::parse(text).unwrap()
}

#[tokio::test]
async fn a_measurement_that_names_a_blocked_target_is_refused() {
    let api = TestApi::start_with_tokens().await;
    let mut probe = api.connect_probe().await;
    api.state
        .set_blocklist(blocklist("example.com\n192.0.2.0/24\n"));
    // The probe hears of the list; see the test of that below.
    probe.receive().await;

    for (request, named) in [
        (
            json!({ "type": "ping", "target": "example.com" }),
            "example.com",
        ),
        (
            json!({ "type": "traceroute", "target": "WWW.Example.com." }),
            "WWW.Example.com.",
        ),
        (json!({ "type": "mtr", "target": "192.0.2.9" }), "192.0.2.9"),
        (
            json!({ "type": "http", "target": "::ffff:192.0.2.9" }),
            "::ffff:192.0.2.9",
        ),
        // A site asked for by name at an address that is not listed.
        (
            json!({ "type": "http", "target": "198.51.100.1", "host": "example.com" }),
            "example.com",
        ),
        // The name a DNS measurement asks about, and the resolver it asks.
        (
            json!({ "type": "dns", "target": "mail.example.com" }),
            "mail.example.com",
        ),
        (
            json!({ "type": "dns", "target": "ping.bb", "resolver": "192.0.2.53" }),
            "192.0.2.53",
        ),
    ] {
        let (status, body) = api.create(request.clone()).await;

        assert_eq!(status, StatusCode::FORBIDDEN, "for {request}");
        assert_eq!(body["error"]["type"], "target_blocked", "for {request}");
        assert_eq!(
            body["error"]["message"],
            format!("{named} is on the list of targets this service does not measure"),
        );
    }
    probe.expect_silence().await;

    // None of it was charged for, and other targets are measured as before.
    let (_status, limits) = api.get("/v1/limits").await;
    assert_eq!(limits["remaining"], 1000);
    for target in ["example.org", "notexample.com", "192.0.3.9"] {
        let (status, _created) = api
            .create(json!({ "type": "ping", "target": target }))
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "for {target}");
        assert_eq!(probe.receive().await["request"]["target"], target);
    }
}

#[tokio::test]
async fn a_blocked_target_is_refused_as_such_even_without_probes() {
    let api = TestApi::start().await;
    api.state.set_blocklist(blocklist("example.com\n"));

    let (status, body) = api
        .create(json!({ "type": "ping", "target": "example.com" }))
        .await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["type"], "target_blocked");
}

#[tokio::test]
async fn a_probe_is_told_the_blocked_addresses_when_it_connects_and_when_they_change() {
    let api = TestApi::start().await;
    api.state
        .set_blocklist(blocklist("example.com\n192.0.2.0/24\n"));

    // Only the addresses: the names never reach a probe in a request.
    let mut probe = api.open_socket().await;
    assert_eq!(
        probe.say_hello().await,
        json!({ "type": "blocklist", "networks": ["192.0.2.0/24"] })
    );
    api.wait_for_probes(1).await;

    let changed = api
        .state
        .set_blocklist(blocklist("192.0.2.0/24\n2001:db8:1::/48\n198.51.100.7\n"));
    assert!(changed);
    assert_eq!(
        probe.receive().await,
        json!({
            "type": "blocklist",
            "networks": ["192.0.2.0/24", "2001:db8:1::/48", "198.51.100.7"],
        })
    );

    // The same list again is no news, however the file words it.
    let changed = api.state.set_blocklist(blocklist(
        "# Asked in May.\n192.0.2.0/24\n2001:DB8:1::/48\n\n198.51.100.7 # a single host\n",
    ));
    assert!(!changed);
    probe.expect_silence().await;

    // An emptied list is: the probe must stop refusing.
    api.state.set_blocklist(Blocklist::default());
    assert_eq!(
        probe.receive().await,
        json!({ "type": "blocklist", "networks": [] })
    );
}

/// An API with the tokens of two probes and one client, as a running API
/// would have read them from its tokens file.
struct Tokens {
    api: TestApi,
    tokyo: NewToken,
    osaka: NewToken,
    client: NewToken,
}

impl Tokens {
    async fn start() -> Self {
        let (tokyo, osaka, client) = (
            NewToken::generate().unwrap(),
            NewToken::generate().unwrap(),
            NewToken::generate().unwrap(),
        );
        let file = format!(
            "probe tokyo-1 {}\nprobe osaka-1 {}\nclient website {}\n",
            tokyo.digest, osaka.digest, client.digest
        );
        let auth = Auth::Tokens(TokenSet::parse(&file).unwrap());
        let state = AppState::new(Config::default(), auth);
        let api = TestApi::serve_state(state, Some(client.secret.clone()), None).await;
        Self {
            api,
            tokyo,
            osaka,
            client,
        }
    }

    /// What editing the tokens file to hold `lines` leads to.
    fn replace(&self, lines: &[String]) -> Option<usize> {
        let tokens = TokenSet::parse(&lines.join("\n")).unwrap();
        self.api.state.set_tokens(tokens)
    }

    async fn connect(&self, token: &NewToken) -> FakeProbe {
        let mut probe = self.api.open_socket_as(Some(&token.secret)).await.unwrap();
        probe.say_hello().await;
        probe
    }
}

#[tokio::test]
async fn a_heavier_measurement_takes_more_of_the_allowance() {
    let config = Config {
        limits: Limits {
            client: Rate::per_hour(20),
            ..Limits::default()
        },
        ..Config::default()
    };
    let (api, _probes) = TestApi::start_with_fleet_and(config).await;
    let remaining = async |body: Value| {
        let (status, headers, body) = api
            .request_as(
                api.client_token.as_deref(),
                "POST",
                "/v1/measurements",
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        headers["ratelimit-remaining"].to_str().unwrap().to_owned()
    };

    // One test for each of three probes.
    let ping = json!({ "type": "ping", "target": "example.com", "limit": 3 });
    assert_eq!(remaining(ping).await, "17");
    // Two for each.
    let traceroute = json!({ "type": "traceroute", "target": "example.com", "limit": 3 });
    assert_eq!(remaining(traceroute).await, "11");
    // Sixteen rounds count as five tests, and there are eleven left.
    let mtr = json!({ "type": "mtr", "target": "example.com", "packets": 16, "limit": 3 });
    let (status, body) = api.create(mtr.clone()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    let message = body["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("takes 15 tests and 11 of your 20"),
        "{message}"
    );
    let mut on_two = mtr;
    on_two["limit"] = json!(2);
    assert_eq!(remaining(on_two).await, "1");
}

#[tokio::test]
async fn a_client_whose_line_sets_an_allowance_has_that_allowance() {
    let tokens = Tokens::start().await;
    let api = &tokens.api;
    let limit = async || {
        let (_status, limits) = api.get("/v1/limits").await;
        (limits["limit"].clone(), limits["remaining"].clone())
    };
    assert_eq!(limit().await, (json!(1000), json!(1000)));
    tokens.connect(&tokens.tokyo).await;
    api.wait_for_probes(1).await;
    let (status, body) = api
        .create(json!({ "type": "ping", "target": "example.com" }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");

    // Raised while the API runs; what was used stays used.
    let lines = |limit: &str| {
        [
            format!("probe tokyo-1 {}", tokens.tokyo.digest),
            format!("probe osaka-1 {}", tokens.osaka.digest),
            format!("client website {}{limit}", tokens.client.digest),
        ]
    };
    assert_eq!(tokens.replace(&lines(" limit=5000")), Some(0));
    assert_eq!(limit().await, (json!(5000), json!(4999)));

    // And lowered to less than it has used.
    assert_eq!(tokens.replace(&lines(" limit=1")), Some(0));
    assert_eq!(limit().await, (json!(1), json!(0)));
    let (status, body) = api
        .create(json!({ "type": "ping", "target": "example.com" }))
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    let message = body["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("0 of your 1 per hour are left"),
        "{message}"
    );

    // Without it the client is back on what everybody gets.
    assert_eq!(tokens.replace(&lines("")), Some(0));
    assert_eq!(limit().await, (json!(1000), json!(999)));
}

#[tokio::test]
async fn an_address_is_only_believed_from_the_proxy_that_knows_the_secret() {
    const SECRET: &str = "a-secret-only-the-proxy-knows";
    let mut config = open_to_everyone(tight(100, 1, 100));
    config.proxy_secret = Some(ProxySecret::parse(SECRET).unwrap());
    let api = TestApi::start_with_tokens_and(config).await;
    let _probe = api.connect_probe().await;
    // A request as the proxy passes it on, and as something else on the
    // machine would send it to the API's port.
    let create = async |claimed: &str, secrets: &[&str]| {
        let mut request = Request::post("/v1/measurements")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", claimed);
        for secret in secrets {
            request = request.header("x-pingbb-proxy-secret", *secret);
        }
        let request = request.body(Body::from(ping().to_string())).unwrap();
        api.app.clone().oneshot(request).await.unwrap().status()
    };

    // Through the proxy, each address has its allowance of one test.
    assert_eq!(create("192.0.2.1", &[SECRET]).await, StatusCode::ACCEPTED);
    assert_eq!(create("192.0.2.2", &[SECRET]).await, StatusCode::ACCEPTED);
    assert_eq!(
        create("192.0.2.1", &[SECRET]).await,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Without the secret, whatever address is claimed, a request is counted
    // by where it really came from: all of these are one caller.
    assert_eq!(create("192.0.2.10", &[]).await, StatusCode::ACCEPTED);
    for (claimed, secrets) in [
        ("192.0.2.11", &[][..]),
        ("192.0.2.12", &["a-guess-that-is-long-enough"]),
        ("192.0.2.13", &[""]),
        // Sent twice, once right: not what the proxy does.
        ("192.0.2.14", &["a-guess-that-is-long-enough", SECRET]),
    ] {
        assert_eq!(
            create(claimed, secrets).await,
            StatusCode::TOO_MANY_REQUESTS,
            "{claimed}"
        );
    }
}

#[tokio::test]
async fn the_health_check_needs_no_token_and_is_not_counted() {
    let mut config = Config::default();
    config.limits.requests = Rate::per_minute(2);
    let api = TestApi::start_with_tokens_and(config).await;

    for _ in 0..5 {
        let (status, headers, body) = api.request_as(None, "GET", "/healthz", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({ "status": "ok", "probes": 0 }));
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    }

    let _probe = api.connect_probe().await;
    let (_status, _headers, body) = api.request_as(None, "GET", "/healthz", None).await;
    assert_eq!(body["probes"], 1);
}

#[tokio::test]
async fn the_metrics_count_what_the_api_did() {
    let (api, mut probes) = TestApi::start_with_fleet_and(tight(100, 100, 2)).await;
    let metrics = async || {
        let request = Request::get("/metrics").body(Body::empty()).unwrap();
        let response = pingbb_api::metrics_router(api.state.clone())
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    };
    let value = |text: &str, sample: &str| -> u64 {
        let line = text
            .lines()
            .find(|line| {
                line.rsplit_once(' ')
                    .is_some_and(|(name, _)| name == sample)
            })
            .unwrap_or_else(|| panic!("{sample} is missing from:\n{text}"));
        line.rsplit_once(' ').unwrap().1.parse().unwrap()
    };

    // Two probes are asked, one answers, and the next request is one too
    // many for the target.
    let (status, created) = api
        .create(json!({ "type": "ping", "target": "example.com", "limit": 2 }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let (status, _body) = api
        .create(json!({ "type": "ping", "target": "example.com" }))
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    for probe in &mut probes {
        // Whoever was asked says that it failed.
        let asked = tokio::time::timeout(Duration::from_millis(200), probe.receive()).await;
        if let Ok(message) = asked {
            probe
                .send(json!({
                    "type": "report",
                    "measurementId": message["measurementId"],
                    "state": { "status": "failed", "error": "no route" },
                }))
                .await;
            break;
        }
    }
    let path = format!("/v1/measurements/{}", created["id"].as_str().unwrap());
    api.eventually(&path, |measurement| {
        let results = measurement["results"].as_array().unwrap();
        results.iter().any(|result| result["status"] == "failed")
    })
    .await;

    let text = metrics().await;
    assert_eq!(value(&text, "pingbb_probes_connected"), 3);
    assert_eq!(value(&text, "pingbb_probe_connections_total"), 3);
    assert_eq!(value(&text, "pingbb_storage_up"), 1);
    assert_eq!(value(&text, "pingbb_stored_measurements"), 1);
    assert_eq!(value(&text, "pingbb_stored_tests"), 2);
    assert_eq!(
        value(&text, "pingbb_measurements_created_total{type=\"ping\"}"),
        1
    );
    assert_eq!(value(&text, "pingbb_tests_created_total{type=\"ping\"}"), 2);
    assert_eq!(
        value(
            &text,
            "pingbb_measurements_refused_total{reason=\"target_limit\"}"
        ),
        1
    );
    assert_eq!(
        value(&text, "pingbb_tests_reported_total{status=\"failed\"}"),
        1
    );
    // Nothing in it says who measured what.
    assert!(!text.contains("example.com") && !text.contains("website"));

    // The API's own routes do not serve it.
    let (status, _body) = api.get("/metrics").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_caller_that_asks_too_often_is_told_to_slow_down() {
    let mut config = open_to_everyone(Config::default());
    config.limits.requests = Rate::per_minute(3);
    let api = TestApi::start_with_tokens_and(config).await;
    let read = async |from: Option<&str>, token: Option<&str>, path: &str| {
        api.request_from(from, token, "GET", path, None).await
    };

    // Reading costs no tests, and used to be free altogether.
    for path in [
        "/v1/probes",
        "/v1/limits",
        "/v1/measurements/0123456789abcdef",
    ] {
        let (status, _headers, _body) = read(Some("192.0.2.1"), None, path).await;
        assert_ne!(status, StatusCode::TOO_MANY_REQUESTS, "{path}");
    }
    let (status, headers, body) = read(Some("192.0.2.1"), None, "/v1/probes").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["type"], "too_many_requests");
    assert_eq!(
        body["error"]["message"],
        "too many requests: at most 3 per minute; try again in 20 seconds"
    );
    assert_eq!(number(&headers, "retry-after"), Some(20));
    // Creating a measurement is a request like any other.
    let (status, _headers, body) = api.create_from("192.0.2.1", ping()).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"]["type"], "too_many_requests");

    // Another address, and a client with a token, are other callers.
    let (status, _headers, _body) = read(Some("192.0.2.2"), None, "/v1/probes").await;
    assert_eq!(status, StatusCode::OK);
    let token = api.client_token.as_deref();
    for _ in 0..3 {
        let (status, _headers, _body) = read(Some("192.0.2.1"), token, "/v1/probes").await;
        assert_eq!(status, StatusCode::OK);
    }
    let (status, _headers, _body) = read(Some("192.0.2.1"), token, "/v1/probes").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // The pages are not part of the API and are not counted.
    for path in ["/", "/app.js", "/abuse"] {
        let (status, _headers, _body) = read(Some("192.0.2.1"), None, path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
}

#[tokio::test]
async fn a_token_added_while_the_api_runs_is_accepted() {
    let tokens = Tokens::start().await;
    let api = &tokens.api;
    let (probe, client) = (NewToken::generate().unwrap(), NewToken::generate().unwrap());
    let limits = async |token: &NewToken| {
        let (status, _headers, _body) = api
            .request_as(Some(&token.secret), "GET", "/v1/limits", None)
            .await;
        status
    };
    assert_eq!(limits(&client).await, StatusCode::UNAUTHORIZED);
    assert!(api.open_socket_as(Some(&probe.secret)).await.is_err());

    let dropped = tokens.replace(&[
        format!("probe tokyo-1 {}", tokens.tokyo.digest),
        format!("probe osaka-1 {}", tokens.osaka.digest),
        format!("probe kyoto-1 {}", probe.digest),
        format!("client website {}", tokens.client.digest),
        format!("client dashboard {}", client.digest),
    ]);

    assert_eq!(dropped, Some(0));
    assert_eq!(limits(&client).await, StatusCode::OK);
    assert_eq!(limits(&tokens.client).await, StatusCode::OK);
    tokens.connect(&probe).await;
    api.wait_for_probes(1).await;
}

#[tokio::test]
async fn a_probe_whose_token_is_taken_off_the_list_is_disconnected() {
    let tokens = Tokens::start().await;
    let api = &tokens.api;
    let mut tokyo = tokens.connect(&tokens.tokyo).await;
    let mut osaka = tokens.connect(&tokens.osaka).await;
    api.wait_for_probes(2).await;
    // A test the probe that is about to go will never report on.
    let (status, created) = api
        .create(json!({ "type": "ping", "target": "example.com", "limit": 2 }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");

    let dropped = tokens.replace(&[
        format!("probe tokyo-1 {}", tokens.tokyo.digest),
        format!("client website {}", tokens.client.digest),
    ]);

    assert_eq!(dropped, Some(1));
    assert_eq!(
        osaka.close_reason().await,
        "the probe's token is no longer accepted"
    );
    let (_status, probes) = api.get("/v1/probes").await;
    let names: Vec<&str> = probes
        .as_array()
        .unwrap()
        .iter()
        .map(|probe| probe["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["tokyo-1"]);
    // Its test is failed at once, not left to time out.
    let path = format!("/v1/measurements/{}", created["id"].as_str().unwrap());
    let (_status, measurement) = api.get(&path).await;
    let of_osaka = measurement["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|result| result["probe"]["name"] == "osaka-1")
        .unwrap();
    assert_eq!(of_osaka["status"], "failed", "{measurement}");

    // It is not let back in, and the other probe was left alone.
    assert!(
        api.open_socket_as(Some(&tokens.osaka.secret))
            .await
            .is_err()
    );
    assert_eq!(tokyo.receive().await["type"], "measure");
    tokyo.expect_silence().await;
}

#[tokio::test]
async fn a_probe_whose_token_is_replaced_under_the_same_name_is_disconnected() {
    let tokens = Tokens::start().await;
    let mut old = tokens.connect(&tokens.tokyo).await;
    tokens.api.wait_for_probes(1).await;
    let rotated = NewToken::generate().unwrap();

    // What one does about a token that leaked.
    let dropped = tokens.replace(&[
        format!("probe tokyo-1 {}", rotated.digest),
        format!("probe osaka-1 {}", tokens.osaka.digest),
        format!("client website {}", tokens.client.digest),
    ]);

    assert_eq!(dropped, Some(1));
    assert_eq!(
        old.close_reason().await,
        "the probe's token is no longer accepted"
    );
    tokens.connect(&rotated).await;
    tokens.api.wait_for_probes(1).await;
}

#[tokio::test]
async fn the_same_tokens_again_change_nothing() {
    let tokens = Tokens::start().await;
    let mut tokyo = tokens.connect(&tokens.tokyo).await;
    tokens.api.wait_for_probes(1).await;

    // Another order, as after tidying the file.
    let dropped = tokens.replace(&[
        format!("client website {}", tokens.client.digest),
        format!("probe osaka-1 {}", tokens.osaka.digest),
        format!("probe tokyo-1 {}", tokens.tokyo.digest),
    ]);

    assert_eq!(dropped, None);
    tokyo.expect_silence().await;
    // Nor can a tokens file turn on what the API was started without.
    let open = TestApi::start().await;
    assert_eq!(open.state.set_tokens(TokenSet::default()), None);
    open.connect_probe().await;
}

#[tokio::test]
async fn new_locations_reach_the_probes_that_are_connected() {
    let (api, _probes) = TestApi::start_with_fleet().await;
    let place = async |name: &str| {
        let (_status, probes) = api.get("/v1/probes").await;
        let probe = probes
            .as_array()
            .unwrap()
            .iter()
            .find(|probe| probe["name"] == name)
            .unwrap()
            .clone();
        probe["location"]["city"].clone()
    };
    assert_eq!(place("tokyo-2").await, "Tokyo");

    let moved = ProbeLocations::parse(
        r#"{
            "tokyo-1": { "country": "JP", "city": "Tokyo" },
            "tokyo-2": { "country": "JP", "city": "Osaka" }
        }"#,
    )
    .unwrap();
    assert!(api.state.set_locations(moved.clone()));

    assert_eq!(place("tokyo-2").await, "Osaka");
    // A probe taken out of the file is no longer anywhere.
    assert_eq!(place("frankfurt-1").await, Value::Null);
    let (status, body) = api
        .create(json!({
            "type": "ping", "target": "example.com", "locations": [{ "city": "Osaka" }]
        }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["probesCount"], 1, "{body}");

    // The same file again is no change.
    assert!(!api.state.set_locations(moved));
}

#[tokio::test]
async fn a_probe_is_told_where_the_service_is_described() {
    let config = Config {
        public_url: Some("https://ping.example/".parse().unwrap()),
        ..Config::default()
    };
    let api = TestApi::serve_state(AppState::new(config, Auth::Disabled), None, None).await;

    let mut probe = api.open_socket().await;
    probe.say_hello().await;

    assert_eq!(
        probe.receive().await,
        json!({ "type": "about", "url": "https://ping.example/abuse" })
    );
}

#[tokio::test]
async fn a_probe_is_told_of_an_empty_blocklist_too() {
    let api = TestApi::start().await;
    let mut probe = api.open_socket().await;

    // So that a probe that reconnects drops what an earlier session told it.
    assert_eq!(
        probe.say_hello().await,
        json!({ "type": "blocklist", "networks": [] })
    );
}

/// An API that takes probes from anyone, behind a proxy that says where
/// each comes from.
fn open_to_probes(limits: PublicProbes) -> Config {
    Config {
        public_probes: Some(limits),
        client_ip_header: Some("x-forwarded-for".parse().unwrap()),
        ..Config::default()
    }
}

#[tokio::test]
async fn a_probe_without_a_token_is_not_told_who_asked_to_be_left_alone() {
    let api = TestApi::start_with_tokens_and(open_to_probes(PublicProbes::default())).await;
    api.state.set_blocklist(blocklist("192.0.2.0/24\n"));

    // The operator's probe is told the addresses, anybody's is told none.
    let token = api.probe_token.clone();
    let mut own = api.open_socket_as(token.as_deref()).await.unwrap();
    assert_eq!(
        own.say_hello().await,
        json!({ "type": "blocklist", "networks": ["192.0.2.0/24"] })
    );
    let mut public = api.open_socket_from("198.51.100.7").await.unwrap();
    assert_eq!(
        public.say_hello().await,
        json!({ "type": "blocklist", "networks": [] })
    );
    api.wait_for_probes(2).await;

    // Nor when the list changes.
    api.state
        .set_blocklist(blocklist("192.0.2.0/24\n203.0.113.5\n"));
    assert_eq!(
        own.receive().await,
        json!({ "type": "blocklist", "networks": ["192.0.2.0/24", "203.0.113.5"] })
    );
    public.expect_silence().await;
}

#[tokio::test]
async fn the_api_looks_into_a_name_before_a_probe_without_a_token_is_asked() {
    let api = TestApi::start_with_tokens_and(open_to_probes(PublicProbes::default())).await;
    // What this machine's own name leads to, with or without IPv6.
    api.state.set_blocklist(blocklist("127.0.0.0/8\n::1\n"));
    let mut public = api.open_socket_from("198.51.100.7").await.unwrap();
    public.say_hello().await;
    api.wait_for_probes(1).await;

    // The name is on no list. Where it leads is.
    let (status, body) = api
        .create(json!({ "type": "ping", "target": "localhost" }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"]["type"], "target_blocked");
    let text = api.state.metrics_text();
    assert!(
        text.contains("pingbb_measurements_refused_total{reason=\"blocked\"} 1"),
        "{text}"
    );

    // A name that leads nowhere the API can see is not for this probe.
    let (status, body) = api
        .create(json!({ "type": "http", "target": "no-such-name.invalid" }))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(body["error"]["type"], "no_probes");
    // An address is looked up nowhere, and asked of it as before.
    let (status, _body) = api
        .create(json!({ "type": "ping", "target": "198.51.100.1" }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(public.receive().await["request"]["target"], "198.51.100.1");

    // The operator's probe knows the list and is left to it: with one
    // connected, the name that could not be looked into goes to it alone.
    let token = api.probe_token.clone();
    let mut own = api.open_socket_as(token.as_deref()).await.unwrap();
    own.say_hello().await;
    api.wait_for_probes(2).await;
    let (status, created) = api
        .create(json!({ "type": "ping", "target": "no-such-name.invalid", "limit": 2 }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(created["probesCount"], 1);
    assert_eq!(
        own.receive().await["request"]["target"],
        "no-such-name.invalid"
    );
    // What is known to lead to a listed address is asked of nobody.
    let (status, _body) = api
        .create(json!({ "type": "ping", "target": "localhost" }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    own.expect_silence().await;
    public.expect_silence().await;
}

#[tokio::test]
async fn a_result_from_a_listed_address_is_not_handed_out_for_a_probe_without_a_token() {
    let api = TestApi::start_with_tokens_and(open_to_probes(PublicProbes::default())).await;
    api.state.set_blocklist(blocklist("192.0.2.0/24\n"));
    let mut public = api.open_socket_from("198.51.100.7").await.unwrap();
    public.say_hello().await;
    api.wait_for_probes(1).await;

    // Asked for one address, the probe says it went to another, a listed
    // one: as a name that leads elsewhere where the probe is would end.
    let (_status, created) = api
        .create(json!({ "type": "ping", "target": "198.51.100.1" }))
        .await;
    let id = created["id"].as_str().unwrap().to_owned();
    public.receive().await;
    public
        .send(json!({
            "type": "report",
            "measurementId": id,
            "state": { "status": "finished", "result": ping_result() },
        }))
        .await;

    let path = format!("/v1/measurements/{id}");
    let finished = api
        .eventually(&path, |measurement| measurement["status"] == "finished")
        .await;
    assert_eq!(finished["results"][0]["status"], "failed");
    assert_eq!(
        finished["results"][0]["error"],
        "the target is on the blocklist"
    );
}

/// The status a probe's request for a WebSocket was answered with.
fn status_of(attempt: Result<FakeProbe, tungstenite::Error>) -> StatusCode {
    match attempt {
        Err(tungstenite::Error::Http(response)) => response.status(),
        Err(other) => panic!("expected an HTTP error, got {other}"),
        Ok(_) => panic!("expected an HTTP error, but the probe was let in"),
    }
}

#[tokio::test]
async fn a_probe_without_a_token_is_let_in_only_if_the_api_says_so() {
    let closed = TestApi::start_with_tokens().await;
    assert_eq!(
        status_of(closed.open_socket_from("198.51.100.7").await),
        StatusCode::UNAUTHORIZED
    );

    let api = TestApi::start_with_tokens_and(open_to_probes(PublicProbes::default())).await;
    let mut probe = api.open_socket_from("198.51.100.7").await.unwrap();
    probe.say_hello().await;
    api.wait_for_probes(1).await;

    // It is listed as what it is: a stranger's, without a name, and without
    // the address it is known by.
    let (_status, probes) = api.get("/v1/probes").await;
    assert_eq!(probes[0]["public"], true, "{probes}");
    assert_eq!(probes[0].get("name"), None, "{probes}");
    assert!(!probes.to_string().contains("198.51.100.7"), "{probes}");

    // And it is handed measurements, whose results say who ran them.
    let (status, created) = api
        .create(json!({ "type": "ping", "target": "ping.bb" }))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let request = probe.receive().await;
    probe
        .send(json!({
            "type": "report",
            "measurementId": request["measurementId"],
            "state": { "status": "finished", "result": ping_result() },
        }))
        .await;
    let path = format!("/v1/measurements/{}", created["id"].as_str().unwrap());
    let measurement = api
        .eventually(&path, |measurement| measurement["status"] == "finished")
        .await;
    assert_eq!(
        measurement["results"][0]["probe"]["public"], true,
        "{measurement}"
    );
}

#[tokio::test]
async fn a_probe_with_a_token_is_judged_by_its_token_where_none_is_needed() {
    let api = TestApi::start_with_tokens_and(open_to_probes(PublicProbes::default())).await;
    let stranger = NewToken::generate().unwrap().secret;

    // A mistyped token does not quietly make a probe a stranger's.
    assert_eq!(
        status_of(api.open_socket_as(Some(&stranger)).await),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status_of(api.open_socket_as(api.client_token.as_deref()).await),
        StatusCode::FORBIDDEN
    );

    let _probe = api.connect_probe().await;
    let (_status, probes) = api.get("/v1/probes").await;
    assert_eq!(probes[0]["name"], "tokyo-1");
    assert_eq!(probes[0].get("public"), None, "{probes}");
}

#[tokio::test]
async fn a_second_probe_from_an_address_is_told_there_is_no_room() {
    let api = TestApi::start_with_tokens_and(open_to_probes(PublicProbes::default())).await;
    let mut first = api.open_socket_from("198.51.100.7").await.unwrap();
    first.say_hello().await;
    api.wait_for_probes(1).await;

    let mut second = api.open_socket_from("198.51.100.7").await.unwrap();
    second
        .send(json!({ "type": "hello", "protocol": 1, "version": "0.0.0-test" }))
        .await;

    // With the code that tells a probe not to come straight back.
    assert_eq!(
        second.close_frame().await,
        (
            1013,
            "another probe is already connected from this address".to_owned()
        )
    );
    // The first is untouched, and another address is welcome.
    first.expect_silence().await;
    let mut other = api.open_socket_from("203.0.113.9").await.unwrap();
    other.say_hello().await;
    api.wait_for_probes(2).await;
}

#[tokio::test]
async fn an_address_that_keeps_connecting_probes_is_told_to_slow_down() {
    let limits = PublicProbes {
        attempts: Rate::per_minute(2),
        ..PublicProbes::default()
    };
    let api = TestApi::start_with_tokens_and(open_to_probes(limits)).await;

    for _ in 0..2 {
        // Let in as far as the WebSocket, and gone again.
        drop(api.open_socket_from("198.51.100.7").await.unwrap());
    }

    match api.open_socket_from("198.51.100.7").await {
        Err(tungstenite::Error::Http(response)) => {
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(number(response.headers(), "retry-after"), Some(30));
        }
        other => panic!(
            "expected an HTTP 429, got {:?}",
            other.map(|_| "a WebSocket")
        ),
    }
    // Others are not held up, and neither is a probe with a token.
    assert!(api.open_socket_from("198.51.100.8").await.is_ok());
    let _named = api.connect_probe().await;
}

#[tokio::test]
async fn a_banned_address_is_turned_away_and_its_probe_dropped() {
    let api = TestApi::start_with_tokens_and(open_to_probes(PublicProbes::default())).await;
    let mut probe = api.open_socket_from("198.51.100.7").await.unwrap();
    probe.say_hello().await;
    api.wait_for_probes(1).await;

    assert_eq!(
        api.state.set_banned_probes(blocklist("198.51.100.0/24")),
        Some(1)
    );

    assert_eq!(
        probe.close_reason().await,
        "the API takes no probes from this address"
    );
    api.wait_for_probes(0).await;
    assert_eq!(
        status_of(api.open_socket_from("198.51.100.7").await),
        StatusCode::FORBIDDEN
    );
    // A token is the operator's word, which no list of strangers undoes.
    let _named = api.connect_probe().await;
}

#[tokio::test]
async fn a_web_page_cannot_open_the_probes_socket() {
    let api = TestApi::start_with_tokens_and(open_to_probes(PublicProbes::default())).await;
    // What a browser sends when a page opens the socket: where the page is
    // from, and no token, which a page has no way to add.
    let from_a_page = |token: Option<&str>| {
        let url = format!("ws://{}/v1/probes/ws", api.address);
        let mut request = url.into_client_request().unwrap();
        let headers = request.headers_mut();
        headers.insert(header::ORIGIN, "https://page.example".parse().unwrap());
        headers.insert("x-forwarded-for", "198.51.100.7".parse().unwrap());
        if let Some(token) = token {
            let value = format!("Bearer {token}").parse().unwrap();
            headers.insert(header::AUTHORIZATION, value);
        }
        tokio_tungstenite::connect_async(request)
    };

    match from_a_page(None).await {
        Err(tungstenite::Error::Http(response)) => {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            let body: Value = serde_json::from_slice(response.body().as_deref().unwrap()).unwrap();
            assert_eq!(body["error"]["type"], "not_a_probe");
        }
        other => panic!("a page was let in as a probe: {other:?}"),
    }
    // Nor with a token, which only something other than a browser could
    // have sent along.
    let token = api.probe_token.clone();
    assert!(matches!(
        from_a_page(token.as_deref()).await,
        Err(tungstenite::Error::Http(response)) if response.status() == StatusCode::FORBIDDEN
    ));
    api.wait_for_probes(0).await;

    // The same address is taken as a probe when it comes as one.
    let mut probe = api.open_socket_from("198.51.100.7").await.unwrap();
    probe.say_hello().await;
    api.wait_for_probes(1).await;
}

#[tokio::test]
async fn a_probe_older_than_the_api_accepts_is_told_to_upgrade() {
    let config = Config {
        min_probe_version: Some("0.2.0".parse().unwrap()),
        ..Config::default()
    };
    let api = TestApi::start_with_tokens_and(config).await;

    // A version that cannot be read is not known to be new enough.
    for version in ["0.1.9", "nightly"] {
        let mut old = api.open_socket().await;
        old.send(json!({ "type": "hello", "protocol": 1, "version": version }))
            .await;
        let (code, reason) = old.close_frame().await;
        assert_eq!(code, 4000, "for {version}");
        assert_eq!(
            reason, "this API takes probes from version 0.2.0 on: upgrade this one",
            "for {version}"
        );
    }
    let (_status, probes) = api.get("/v1/probes").await;
    assert_eq!(probes, json!([]));

    let mut current = api.open_socket().await;
    // A build that leads up to a version counts as that version.
    current
        .send(json!({ "type": "hello", "protocol": 1, "version": "0.2.0-rc.1" }))
        .await;
    assert_eq!(current.receive().await["type"], "blocklist");
    api.wait_for_probes(1).await;
    let text = api.state.metrics_text();
    assert!(
        text.contains("pingbb_probes_refused_total{reason=\"outdated\"} 2"),
        "{text}"
    );
}

#[tokio::test]
async fn the_credits_need_no_token_and_are_empty_without_databases() {
    let api = TestApi::start_with_tokens().await;

    let (status, headers, body) = api.request_as(None, "GET", "/v1/credits", None).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, json!({ "geoip": [] }));
    assert_eq!(headers[header::CACHE_CONTROL], "max-age=300");
}
