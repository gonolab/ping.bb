//! The DNS measurement: one query to one resolver, or a trace from the root
//! servers (see [`crate::dns_trace`]).

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use futures_util::stream::{self, StreamExt};
use hickory_proto::op::{Edns, Message, MessageType, Query};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use pingbb_proto::dns::{
    DNS_PORT, DnsFlags, DnsOptions, DnsProtocol, DnsRecord, DnsResult, MAX_RECORD_VALUE_CHARS,
    MAX_SECTION_RECORDS, QueryType,
};
use pingbb_proto::measurement::OptionsError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

use crate::admission::Admission;
use crate::dns_trace;
use crate::measure::{MeasureError, millis};
use crate::target::{self, TargetPolicy};

/// The UDP answer size we advertise. Answers up to this size cross the
/// Internet without being fragmented; larger ones come back truncated.
const UDP_PAYLOAD_SIZE: u16 = 1232;
const RESOLV_CONF: &str = "/etc/resolv.conf";
/// The longest name a host can have, as text without the root's dot.
const MAX_HOSTNAME_LEN: usize = 253;

/// How long a reverse lookup for a result may take. Names are a courtesy, so
/// they must not hold a measurement up for long.
const REVERSE_LOOKUP_TIMEOUT: Duration = Duration::from_secs(1);
/// How long all the reverse lookups for a result may take together.
const REVERSE_LOOKUPS_BUDGET: Duration = Duration::from_secs(3);
/// How many of them are under way at once. A path of thirty hops can name
/// a hundred routers and more, and each lookup takes a socket and a query
/// to the resolver of the probe's host.
const REVERSE_LOOKUPS_AT_ONCE: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    #[error("{0} is not a valid domain name")]
    Name(String),
    #[error("reverse lookups of private addresses are not allowed")]
    PrivateReverse,
    #[error("this probe has no system resolver configured; name a resolver")]
    NoSystemResolver,
    #[error("cannot reach the resolver: {0}")]
    Io(#[from] io::Error),
    #[error("the resolver did not answer within {0} ms")]
    Timeout(u64),
    #[error("the resolver sent a malformed answer: {0}")]
    Malformed(String),
    #[error("the answer names a private address or a host that is not public")]
    PrivateAnswer,
    #[error(
        "{0} is not a name of the public internet, and the probe's own resolver is not asked \
         for any other; name a resolver"
    )]
    PrivateName(String),
    #[error("none of the name servers of {0} has an address this probe may ask")]
    NoServers(String),
    #[error("the name servers of {0} did not answer: {1}")]
    ServersFailed(String, Box<DnsError>),
    #[error("the trace was referred from zone to zone {0} times without reaching an answer")]
    TooManyReferrals(usize),
    #[error("the trace did not reach an answer within {0} s")]
    TraceTimeout(u64),
}

/// Runs a complete DNS measurement: validate, pick the resolver, ask, report.
pub async fn measure(
    options: &DnsOptions,
    policy: TargetPolicy,
    admission: &Admission,
) -> Result<DnsResult, MeasureError> {
    options.validate().map_err(OptionsError::from)?;
    let name = query_name(options, policy)?;
    if options.trace {
        return dns_trace::measure(options, name, policy, admission).await;
    }

    let (resolver, whose) = match &options.resolver {
        // A resolver the client names is a target like any other.
        Some(resolver) => {
            let address = target::resolve(resolver, options.ip_version, policy).await?;
            admission.admit(address)?;
            (address, Resolver::Named)
        }
        // The probe's own resolver is its host's to load: it is not counted.
        // It may know the names of the network the probe sits in, which
        // are nobody else's to ask for.
        None => {
            if policy == TargetPolicy::PublicOnly && !is_public_name(&name) {
                return Err(DnsError::PrivateName(name.to_string()).into());
            }
            (system_resolver()?, Resolver::System)
        }
    };
    // Only a named resolver can have a port of its own.
    let server = SocketAddr::new(resolver, options.port.unwrap_or(DNS_PORT));
    Ok(ask(options, name, server, whose, policy).await?)
}

/// Who chose the resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resolver {
    /// The client named it.
    Named,
    /// It is the one the probe's own system uses, which says something about
    /// where the probe sits and may know names of the probe's own network.
    System,
}

/// Sends the query to `server` and turns the response into a result.
async fn ask(
    options: &DnsOptions,
    name: Name,
    server: SocketAddr,
    whose: Resolver,
    policy: TargetPolicy,
) -> Result<DnsResult, DnsError> {
    let timeout = Duration::from_millis(options.timeout_ms);
    let query = build_query(
        name.clone(),
        options.query_type,
        Recursion::Desired,
        options.dnssec,
    );
    let mut protocol = options.protocol;
    let (mut response, mut rtt) = exchange(&query, server, protocol, timeout).await?;
    // An answer that did not fit a datagram comes back cut off, often with
    // no record at all, and says so. The whole of it is asked for over TCP,
    // as a resolver would. If that fails, what came over UDP is still an
    // answer, and its flag tells that there was more.
    if response.metadata.truncation
        && protocol == DnsProtocol::Udp
        && let Ok((whole, took)) = exchange(&query, server, DnsProtocol::Tcp, timeout).await
    {
        (response, rtt, protocol) = (whole, took, DnsProtocol::Tcp);
    }

    // Neither the system resolver's address nor what it knows about the
    // probe's own network leaves the probe.
    let private = whose == Resolver::System && policy == TargetPolicy::PublicOnly;
    if private && reveals_private_network(&response) {
        return Err(DnsError::PrivateAnswer);
    }

    let (answers, authority, records_truncated) = sections(&response);
    Ok(DnsResult {
        target: options.target.clone(),
        query_name: name.to_string(),
        query_type: options.query_type,
        resolver: (!private).then_some(server.ip()),
        protocol,
        rtt_ms: millis(rtt),
        rcode: rcode_name(&response),
        flags: flags(&response),
        answers,
        authority,
        trace: Vec::new(),
        records_truncated,
    })
}

pub(crate) fn flags(response: &Message) -> DnsFlags {
    DnsFlags {
        authoritative: response.metadata.authoritative,
        truncated: response.metadata.truncation,
        recursion_available: response.metadata.recursion_available,
        authentic_data: response.metadata.authentic_data,
    }
}

/// Looks up the hostnames of `addresses` with the system resolver, a few
/// at a time. Addresses without a name, whose lookup fails, or whose turn
/// does not come in time are left out.
pub async fn reverse_names(addresses: &[IpAddr]) -> HashMap<IpAddr, String> {
    match system_resolver() {
        Ok(resolver) => {
            let server = SocketAddr::new(resolver, DNS_PORT);
            let patience = (REVERSE_LOOKUP_TIMEOUT, REVERSE_LOOKUPS_BUDGET);
            reverse_names_from(server, addresses, patience).await
        }
        Err(_) => HashMap::new(),
    }
}

/// `timeout` is how long one lookup may take, `budget` how long all of
/// them together.
async fn reverse_names_from(
    server: SocketAddr,
    addresses: &[IpAddr],
    (timeout, budget): (Duration, Duration),
) -> HashMap<IpAddr, String> {
    // Owned, so that the lookups borrow nothing a test's task would have
    // to promise to keep.
    let lookup = move |address: IpAddr| async move {
        let query = build_query(
            Name::from(address),
            QueryType::Ptr,
            Recursion::Desired,
            false,
        );
        let (response, _rtt) = exchange(&query, server, DnsProtocol::Udp, timeout)
            .await
            .ok()?;
        let name = response
            .answers
            .iter()
            .find_map(|record| match &record.data {
                RData::PTR(name) => Some(name.to_string()),
                _ => None,
            })?;
        // Hostnames are written without the root's trailing dot.
        let name = name.trim_end_matches('.');
        // Whoever has the reverse zone of a router's address writes this
        // name, once for every packet the router answered. A hostname is
        // no longer than this; anything longer is not one.
        let plausible = !name.is_empty() && name.len() <= MAX_HOSTNAME_LEN;
        plausible.then(|| (address, name.to_owned()))
    };
    let mut lookups = stream::iter(addresses.to_vec())
        .map(lookup)
        .buffer_unordered(REVERSE_LOOKUPS_AT_ONCE);

    let deadline = Instant::now() + budget;
    let mut names = HashMap::new();
    while let Ok(Some(found)) = tokio::time::timeout_at(deadline, lookups.next()).await {
        names.extend(found);
    }
    names
}

/// Turns the target into the fully qualified name to ask for. For a `PTR`
/// query an IP address becomes its reverse-lookup name.
fn query_name(options: &DnsOptions, policy: TargetPolicy) -> Result<Name, DnsError> {
    let address = options.target.parse::<IpAddr>().ok();
    let name = match (options.query_type, address) {
        (QueryType::Ptr, Some(address)) => Name::from(address),
        _ => {
            let mut name = Name::from_ascii(&options.target)
                .map_err(|_| DnsError::Name(options.target.clone()))?;
            name.set_fqdn(true);
            name
        }
    };

    // A reverse name spells out an address or a prefix. Asking for a private
    // one would reveal the hostnames of the probe's own network.
    if policy == TargetPolicy::PublicOnly
        && let Ok(network) = name.parse_arpa_name()
        && !target::is_public(network.network())
    {
        return Err(DnsError::PrivateReverse);
    }
    Ok(name)
}

fn record_type(query_type: QueryType) -> RecordType {
    match query_type {
        QueryType::A => RecordType::A,
        QueryType::Aaaa => RecordType::AAAA,
        QueryType::Caa => RecordType::CAA,
        QueryType::Cname => RecordType::CNAME,
        QueryType::Dnskey => RecordType::DNSKEY,
        QueryType::Ds => RecordType::DS,
        QueryType::Https => RecordType::HTTPS,
        QueryType::Mx => RecordType::MX,
        QueryType::Ns => RecordType::NS,
        QueryType::Nsec => RecordType::NSEC,
        QueryType::Nsec3param => RecordType::NSEC3PARAM,
        QueryType::Ptr => RecordType::PTR,
        QueryType::Rrsig => RecordType::RRSIG,
        QueryType::Soa => RecordType::SOA,
        QueryType::Srv => RecordType::SRV,
        QueryType::Svcb => RecordType::SVCB,
        QueryType::Txt => RecordType::TXT,
    }
}

/// Whether the server is asked to find the answer or only to say what it
/// knows itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Recursion {
    /// What a client asks of its resolver.
    Desired,
    /// What a resolver asks of the servers of a zone.
    NotDesired,
}

/// A query with a random ID. With `dnssec` it asks for the DNSSEC records
/// that go with the answer.
pub(crate) fn build_query(
    name: Name,
    query_type: QueryType,
    recursion: Recursion,
    dnssec: bool,
) -> Message {
    let mut query = Message::query();
    query.metadata.recursion_desired = recursion == Recursion::Desired;
    query.add_query(Query::query(name, record_type(query_type)));

    let mut edns = Edns::new();
    edns.set_version(0);
    edns.set_max_payload(UDP_PAYLOAD_SIZE);
    edns.set_dnssec_ok(dnssec);
    query.set_edns(edns);
    query
}

/// The first resolver the system is configured with.
pub(crate) fn system_resolver() -> Result<IpAddr, DnsError> {
    let config = std::fs::read_to_string(RESOLV_CONF).unwrap_or_default();
    parse_resolv_conf(&config)
        .into_iter()
        .next()
        .ok_or(DnsError::NoSystemResolver)
}

/// The `nameserver` addresses of a resolv.conf, in order. Entries this probe
/// cannot use as they stand, such as link-local addresses with a zone, are
/// skipped.
fn parse_resolv_conf(config: &str) -> Vec<IpAddr> {
    config
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            match (fields.next(), fields.next()) {
                (Some("nameserver"), Some(address)) => address.parse().ok(),
                _ => None,
            }
        })
        .collect()
}

/// Sends `query` to `server` and waits for the matching response. Returns it
/// with the time it took.
pub(crate) async fn exchange(
    query: &Message,
    server: SocketAddr,
    protocol: DnsProtocol,
    timeout: Duration,
) -> Result<(Message, Duration), DnsError> {
    let packet = query
        .to_vec()
        .map_err(|error| DnsError::Malformed(error.to_string()))?;
    let id = query.metadata.id;

    let started = Instant::now();
    let asking = async {
        match protocol {
            DnsProtocol::Udp => exchange_udp(&packet, id, server).await,
            DnsProtocol::Tcp => exchange_tcp(&packet, server).await,
        }
    };
    let response = tokio::time::timeout(timeout, asking)
        .await
        .map_err(|_elapsed| DnsError::Timeout(timeout.as_millis() as u64))??;
    let rtt = started.elapsed();

    if response.metadata.id != id || response.metadata.message_type != MessageType::Response {
        return Err(DnsError::Malformed(
            "it does not answer the query".to_owned(),
        ));
    }
    Ok((response, rtt))
}

async fn exchange_udp(packet: &[u8], id: u16, server: SocketAddr) -> Result<Message, DnsError> {
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(local).await?;
    // Connecting makes the kernel drop datagrams from anyone but the server.
    socket.connect(server).await?;
    socket.send(packet).await?;

    let mut buffer = [0u8; u16::MAX as usize];
    loop {
        let len = socket.recv(&mut buffer).await?;
        let response = decode(&buffer[..len])?;
        // A stray answer to an earlier query on this port is not ours.
        if response.metadata.id == id {
            return Ok(response);
        }
    }
}

/// Over TCP every message is preceded by its length as two bytes.
async fn exchange_tcp(packet: &[u8], server: SocketAddr) -> Result<Message, DnsError> {
    let mut stream = TcpStream::connect(server).await?;
    let mut framed = Vec::with_capacity(2 + packet.len());
    framed.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    framed.extend_from_slice(packet);
    stream.write_all(&framed).await?;

    let len = usize::from(stream.read_u16().await?);
    let mut buffer = vec![0u8; len];
    stream.read_exact(&mut buffer).await?;
    decode(&buffer)
}

fn decode(bytes: &[u8]) -> Result<Message, DnsError> {
    Message::from_vec(bytes).map_err(|error| DnsError::Malformed(error.to_string()))
}

/// The response code by its conventional name. The name comes from the
/// variant, which follows the IANA mnemonics (`NXDomain`, `ServFail`).
pub(crate) fn rcode_name(response: &Message) -> String {
    format!("{:?}", response.metadata.response_code).to_uppercase()
}

/// The answer and authority records of `response` as a result holds
/// them, and whether any were left out: see [`MAX_SECTION_RECORDS`].
pub(crate) fn sections(response: &Message) -> (Vec<DnsRecord>, Vec<DnsRecord>, bool) {
    let first = |section: &[Record]| -> Vec<DnsRecord> {
        section
            .iter()
            .take(MAX_SECTION_RECORDS)
            .map(record)
            .collect()
    };
    let left_out = response.answers.len() > MAX_SECTION_RECORDS
        || response.authorities.len() > MAX_SECTION_RECORDS;
    (
        first(&response.answers),
        first(&response.authorities),
        left_out,
    )
}

/// One record as a result holds it. What the server of a zone puts in a
/// record is up to that server, so the text is no longer than
/// [`MAX_RECORD_VALUE_CHARS`]: the rest is cut off, and the record says so.
pub(crate) fn record(record: &Record) -> DnsRecord {
    let mut value = record.data.to_string();
    let end = value.char_indices().nth(MAX_RECORD_VALUE_CHARS);
    if let Some((end, _)) = end {
        value.truncate(end);
    }
    DnsRecord {
        name: record.name.to_string(),
        record_type: record.record_type().to_string(),
        ttl: record.ttl,
        value,
        truncated: end.is_some(),
    }
}

/// The last labels of names that are only known inside a network: the ones
/// set aside for that (RFC 6761, 6762, 8375 and 9476, and ICANN's
/// `internal`), and the ones networks use regardless.
const PRIVATE_SUFFIXES: [&str; 13] = [
    "alt",
    "corp",
    "home",
    "home.arpa",
    "internal",
    "intranet",
    "invalid",
    "lan",
    "local",
    "localdomain",
    "localhost",
    "private",
    "test",
];

/// Whether `name` can be a name of the public internet: it does not end in
/// one of [`PRIVATE_SUFFIXES`], and it is not the reverse name of a private
/// address.
fn is_public_name(name: &Name) -> bool {
    let text = name.to_ascii().to_ascii_lowercase();
    let text = text.trim_end_matches('.');
    let private_suffix = PRIVATE_SUFFIXES.iter().any(|suffix| {
        text.strip_suffix(suffix)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    });
    let private_reverse = name
        .parse_arpa_name()
        .is_ok_and(|network| !target::is_public(network.network()));
    !private_suffix && !private_reverse
}

/// Whether a response from the probe's own resolver says something about
/// the network the probe sits in: whether any record in it, of whatever
/// type, belongs to a name that is not public, or holds such a name or a
/// private address.
///
/// The record's data is gone through as the text it is reported as, word
/// by word, and not type by type: a name can stand in a `CNAME`, an `MX`,
/// an `SRV`, a `PTR` and a dozen more, an address in an `A`, in the hints
/// of an `HTTPS` record or in a `TXT`, and a type added later would be
/// forgotten here.
fn reveals_private_network(response: &Message) -> bool {
    response
        .answers
        .iter()
        .chain(&response.authorities)
        .any(|record| !is_public_name(&record.name) || names_private(&record.data.to_string()))
}

/// Whether a word of a record's data, as text, is a private address or the
/// name of a host that is not public. Names in a record's data end in a
/// dot, and a host has a name of its own before the suffix: `localhost.`
/// as the server of a zone, which sloppy public zones have, names nobody.
fn names_private(data: &str) -> bool {
    data.split(|c: char| c.is_whitespace() || matches!(c, '"' | ',' | '=' | '/'))
        .any(|word| {
            if let Ok(address) = word.parse::<IpAddr>() {
                return !target::is_public(address);
            }
            word.ends_with('.')
                && word.trim_end_matches('.').contains('.')
                && Name::from_ascii(word).is_ok_and(|name| !is_public_name(&name))
        })
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::rdata::{A, AAAA, CNAME, PTR, SOA};
    use tokio::net::TcpListener;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(5);

    fn options(target: &str, query_type: QueryType) -> DnsOptions {
        DnsOptions {
            query_type,
            ..DnsOptions::new(target)
        }
    }

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    /// The response a resolver would give to `query`.
    fn response_to(query: &Message, answers: Vec<Record>) -> Message {
        let mut response = Message::response(query.metadata.id, query.metadata.op_code);
        response.metadata.recursion_desired = true;
        response.metadata.recursion_available = true;
        response.add_queries(query.queries.clone());
        response.add_answers(answers);
        response
    }

    fn a_record(owner: &str, address: [u8; 4]) -> Record {
        Record::from_rdata(name(owner), 300, RData::A(A(Ipv4Addr::from(address))))
    }

    #[test]
    fn the_target_becomes_a_fully_qualified_name() {
        for target in ["ping.bb", "ping.bb.", "_dmarc.Ping.bb"] {
            let name = query_name(&options(target, QueryType::Txt), TargetPolicy::PublicOnly);

            let name = name.unwrap().to_string();
            assert!(name.ends_with('.'), "{name}");
            assert_eq!(
                name.trim_end_matches('.').to_lowercase(),
                target.trim_end_matches('.').to_lowercase()
            );
        }
    }

    #[test]
    fn a_ptr_query_for_an_address_asks_its_reverse_name() {
        let v4 = query_name(
            &options("1.1.1.1", QueryType::Ptr),
            TargetPolicy::PublicOnly,
        );
        assert_eq!(v4.unwrap().to_string(), "1.1.1.1.in-addr.arpa.");

        let v6 = query_name(
            &options("2606:4700:4700::1111", QueryType::Ptr),
            TargetPolicy::PublicOnly,
        );
        assert_eq!(
            v6.unwrap().to_string(),
            "1.1.1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.0.0.7.4.6.0.6.2.ip6.arpa."
        );

        // Only PTR treats an address specially.
        let literal = query_name(&options("1.1.1.1", QueryType::A), TargetPolicy::PublicOnly);
        assert_eq!(literal.unwrap().to_string(), "1.1.1.1.");
    }

    #[test]
    fn reverse_lookups_of_private_addresses_are_refused() {
        for target in [
            "192.168.1.1",
            "fd00::1",
            "1.1.168.192.in-addr.arpa",
            // A whole private prefix.
            "168.192.in-addr.arpa.",
            "10.in-addr.arpa",
        ] {
            let refused = query_name(&options(target, QueryType::Ptr), TargetPolicy::PublicOnly);
            assert!(
                matches!(refused, Err(DnsError::PrivateReverse)),
                "{target}: {refused:?}"
            );

            let allowed = query_name(&options(target, QueryType::Ptr), TargetPolicy::AllowPrivate);
            assert!(allowed.is_ok(), "{target}: {allowed:?}");
        }
    }

    #[test]
    fn the_query_asks_for_recursion_and_advertises_edns() {
        let query = build_query(name("ping.bb."), QueryType::Aaaa, Recursion::Desired, false);

        assert!(query.metadata.recursion_desired);
        assert!(!query.edns.as_ref().unwrap().flags().dnssec_ok);
        assert_eq!(query.queries.len(), 1);
        assert_eq!(query.queries[0].query_type(), RecordType::AAAA);
        assert_eq!(query.max_payload(), UDP_PAYLOAD_SIZE);
        // It survives its own encoding.
        let decoded = Message::from_vec(&query.to_vec().unwrap()).unwrap();
        assert_eq!(decoded.queries[0].name().to_string(), "ping.bb.");
    }

    #[test]
    fn every_query_type_maps_to_the_record_type_of_the_same_name() {
        for query_type in QueryType::ALL {
            assert_eq!(record_type(query_type).to_string(), query_type.as_str());
        }
    }

    #[test]
    fn resolv_conf_lists_the_nameservers_in_order() {
        let config = "\
# generated
search example.com
nameserver 192.0.2.53
nameserver fe80::1%en0
nameserver   2001:db8::53   # trailing comment
options edns0
nameserver
nameserver not-an-address
";

        assert_eq!(
            parse_resolv_conf(config),
            [
                "192.0.2.53".parse::<IpAddr>().unwrap(),
                "2001:db8::53".parse().unwrap()
            ]
        );
        assert!(parse_resolv_conf("").is_empty());
    }

    #[test]
    fn records_are_reported_as_text() {
        let cname = Record::from_rdata(
            name("www.ping.bb."),
            60,
            RData::CNAME(CNAME(name("ping.bb."))),
        );

        assert_eq!(
            record(&cname),
            DnsRecord {
                name: "www.ping.bb.".into(),
                record_type: "CNAME".into(),
                ttl: 60,
                value: "ping.bb.".into(),
                truncated: false,
            }
        );
        assert_eq!(record(&a_record("ping.bb.", [1, 1, 1, 1])).value, "1.1.1.1");
    }

    #[test]
    fn a_record_and_a_section_are_only_so_long_in_a_result() {
        use hickory_proto::rr::rdata::TXT;

        let query = build_query(name("ping.bb."), QueryType::Txt, Recursion::Desired, false);
        let txt = |strings: usize| {
            let strings = vec!["x".repeat(200).into_bytes(); strings];
            let data = RData::TXT(TXT::try_new(strings.into_iter()).unwrap());
            Record::from_rdata(name("ping.bb."), 60, data)
        };

        // A record that fits is whole; a longer one is cut and says so.
        let short = record(&txt(2));
        assert!(!short.truncated);
        assert_eq!(short.value, txt(2).data.to_string());
        let long = record(&txt(40));
        assert!(long.truncated);
        assert_eq!(long.value.chars().count(), MAX_RECORD_VALUE_CHARS);
        assert!(txt(40).data.to_string().starts_with(&long.value));

        let mut response = response_to(&query, vec![a_record("ping.bb.", [1, 1, 1, 1]); 50]);
        let (answers, authority, left_out) = sections(&response);
        assert_eq!((answers.len(), authority.len(), left_out), (50, 0, false));

        response.add_answers(vec![a_record("ping.bb.", [1, 1, 1, 2])]);
        let (answers, _authority, left_out) = sections(&response);
        assert_eq!((answers.len(), left_out), (50, true));
        assert!(answers.iter().all(|record| record.value == "1.1.1.1"));
    }

    #[test]
    fn response_codes_use_their_conventional_names() {
        let query = build_query(name("ping.bb."), QueryType::A, Recursion::Desired, false);
        let mut response = response_to(&query, Vec::new());

        assert_eq!(rcode_name(&response), "NOERROR");
        response.metadata.response_code = ResponseCode::NXDomain;
        assert_eq!(rcode_name(&response), "NXDOMAIN");
        response.metadata.response_code = ResponseCode::ServFail;
        assert_eq!(rcode_name(&response), "SERVFAIL");
    }

    #[test]
    fn private_addresses_in_an_answer_are_noticed() {
        let query = build_query(name("nas.lan."), QueryType::A, Recursion::Desired, false);
        let public = response_to(&query, vec![a_record("ping.bb.", [1, 1, 1, 1])]);
        let private = response_to(&query, vec![a_record("nas.lan.", [192, 168, 1, 5])]);
        let private_v6 = response_to(
            &query,
            vec![Record::from_rdata(
                name("nas.lan."),
                300,
                RData::AAAA(AAAA("fd00::5".parse().unwrap())),
            )],
        );

        assert!(!reveals_private_network(&public));
        assert!(reveals_private_network(&private));
        assert!(reveals_private_network(&private_v6));
    }

    #[tokio::test]
    async fn the_probes_own_resolver_is_not_asked_for_a_name_that_is_not_public() {
        let admission = Admission::unrestricted();
        for (target, query_type) in [
            ("nas.lan", QueryType::Txt),
            ("_ldap._tcp.dc1.corp", QueryType::Srv),
            ("printer.local", QueryType::A),
        ] {
            let refused = measure(
                &options(target, query_type),
                TargetPolicy::PublicOnly,
                &admission,
            )
            .await
            .unwrap_err();

            assert!(
                matches!(refused, MeasureError::Dns(DnsError::PrivateName(_))),
                "{target}: {refused}"
            );
        }
        let message = DnsError::PrivateName("nas.lan.".to_owned()).to_string();
        assert_eq!(
            message,
            "nas.lan. is not a name of the public internet, and the probe's own resolver is \
             not asked for any other; name a resolver"
        );
    }

    #[test]
    fn a_name_of_a_private_network_is_told_from_a_public_one() {
        for public in [
            "ping.bb.",
            "com.",
            ".",
            "www.example.co.uk.",
            "_dmarc.ping.bb.",
            // Only the end of a name counts.
            "local.example.com.",
            "lan.net.",
            "mylocal.",
            "1.1.1.1.in-addr.arpa.",
            "arpa.",
        ] {
            assert!(is_public_name(&name(public)), "{public}");
        }
        for private in [
            "nas.lan.",
            "LAN.",
            "printer.local.",
            "db01.corp.",
            "host.Internal.",
            "router.home.arpa.",
            "home.arpa.",
            "localhost.",
            "wpad.localdomain.",
            "5.1.168.192.in-addr.arpa.",
            "168.192.in-addr.arpa.",
        ] {
            assert!(!is_public_name(&name(private)), "{private}");
        }
    }

    #[test]
    fn a_record_of_any_type_can_give_a_private_network_away() {
        use hickory_proto::rr::rdata::{MX, SRV, TXT};

        let query = build_query(
            name("corp.example.com."),
            QueryType::A,
            Recursion::Desired,
            false,
        );
        let with = |owner: &str, data: RData| {
            response_to(&query, vec![Record::from_rdata(name(owner), 300, data)])
        };
        let cname = |target: &str| RData::CNAME(CNAME(name(target)));
        let txt = |text: &str| RData::TXT(TXT::try_from(text.to_owned()).unwrap());

        // Names inside a record, whatever the record is.
        for private in [
            with("www.example.com.", cname("web01.corp.")),
            with(
                "example.com.",
                RData::MX(MX::new(10, name("mail.internal."))),
            ),
            with(
                "_ldap._tcp.example.com.",
                RData::SRV(SRV::new(0, 0, 389, name("dc1.example.lan."))),
            ),
            with("9.9.9.9.in-addr.arpa.", RData::PTR(PTR(name("nas.local.")))),
            // The name the record belongs to.
            with("nas.lan.", txt("the one in the cellar")),
            // An address where no address record is.
            with("example.com.", txt("192.168.1.5")),
            with("example.com.", txt("see 10.0.0.1, or fd00::5")),
        ] {
            assert!(reveals_private_network(&private), "{private:?}");
        }
        // In the authority section as well.
        let mut referral = response_to(&query, Vec::new());
        let soa = SOA::new(name("dc1.corp."), name("admin.corp."), 1, 2, 3, 4, 5);
        referral.add_authority(Record::from_rdata(
            name("example.com."),
            900,
            RData::SOA(soa),
        ));
        assert!(reveals_private_network(&referral));

        for public in [
            with("www.example.com.", cname("example.com.")),
            with(
                "example.com.",
                RData::MX(MX::new(10, name("mail.example.com."))),
            ),
            // A mail exchanger of "." says that there is none.
            with("example.com.", RData::MX(MX::new(0, name(".")))),
            with("example.com.", RData::MX(MX::new(0, name("localhost.")))),
            with(
                "example.com.",
                txt("v=spf1 ip4:192.0.2.0/24 include:_spf.example.com -all"),
            ),
            with(
                "example.com.",
                txt("a sentence that ends in local. And goes on."),
            ),
            with(
                "1.1.1.1.in-addr.arpa.",
                RData::PTR(PTR(name("one.one.one.one."))),
            ),
        ] {
            assert!(!reveals_private_network(&public), "{public:?}");
        }
    }

    /// A UDP resolver that answers every query with what `answer` makes of it.
    async fn udp_resolver(
        answer: impl Fn(&Message) -> Vec<Message> + Send + 'static,
    ) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let (len, client) = socket.recv_from(&mut buffer).await.unwrap();
                let query = Message::from_vec(&buffer[..len]).unwrap();
                for response in answer(&query) {
                    let packet = response.to_vec().unwrap();
                    socket.send_to(&packet, client).await.unwrap();
                }
            }
        });
        address
    }

    #[tokio::test]
    async fn a_query_over_udp_gets_its_answer() {
        let server = udp_resolver(|query| {
            assert!(query.metadata.recursion_desired);
            vec![response_to(query, vec![a_record("ping.bb.", [1, 1, 1, 1])])]
        })
        .await;
        let query = build_query(name("ping.bb."), QueryType::A, Recursion::Desired, false);

        let (response, rtt) = exchange(&query, server, DnsProtocol::Udp, TIMEOUT)
            .await
            .unwrap();

        assert_eq!(response.answers.len(), 1);
        assert_eq!(record(&response.answers[0]).value, "1.1.1.1");
        assert!(rtt < TIMEOUT);
    }

    #[tokio::test]
    async fn an_answer_to_another_query_is_skipped() {
        let server = udp_resolver(|query| {
            let mut stray = response_to(query, vec![a_record("ping.bb.", [9, 9, 9, 9])]);
            stray.metadata.id = query.metadata.id.wrapping_add(1);
            vec![
                stray,
                response_to(query, vec![a_record("ping.bb.", [1, 1, 1, 1])]),
            ]
        })
        .await;
        let query = build_query(name("ping.bb."), QueryType::A, Recursion::Desired, false);

        let (response, _rtt) = exchange(&query, server, DnsProtocol::Udp, TIMEOUT)
            .await
            .unwrap();

        assert_eq!(record(&response.answers[0]).value, "1.1.1.1");
    }

    #[tokio::test]
    async fn a_name_that_does_not_exist_is_an_answer_too() {
        let server = udp_resolver(|query| {
            let mut response = response_to(query, Vec::new());
            response.metadata.response_code = ResponseCode::NXDomain;
            let soa = SOA::new(name("ns.ping.bb."), name("admin.ping.bb."), 1, 2, 3, 4, 5);
            response.add_authority(Record::from_rdata(name("ping.bb."), 900, RData::SOA(soa)));
            vec![response]
        })
        .await;
        let query = build_query(
            name("nope.ping.bb."),
            QueryType::A,
            Recursion::Desired,
            false,
        );

        let (response, _rtt) = exchange(&query, server, DnsProtocol::Udp, TIMEOUT)
            .await
            .unwrap();

        assert_eq!(rcode_name(&response), "NXDOMAIN");
        assert!(response.answers.is_empty());
        assert_eq!(record(&response.authorities[0]).record_type, "SOA");
    }

    #[tokio::test]
    async fn a_silent_resolver_times_out() {
        let server = udp_resolver(|_query| Vec::new()).await;
        let query = build_query(name("ping.bb."), QueryType::A, Recursion::Desired, false);

        let result = exchange(&query, server, DnsProtocol::Udp, Duration::from_millis(100)).await;

        assert!(matches!(result, Err(DnsError::Timeout(100))), "{result:?}");
    }

    #[tokio::test]
    async fn garbage_from_the_resolver_is_an_error() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            let (_len, client) = socket.recv_from(&mut buffer).await.unwrap();
            socket.send_to(b"\x00\x01garbage", client).await.unwrap();
        });
        let query = build_query(name("ping.bb."), QueryType::A, Recursion::Desired, false);

        let result = exchange(&query, server, DnsProtocol::Udp, TIMEOUT).await;

        assert!(matches!(result, Err(DnsError::Malformed(_))), "{result:?}");
    }

    #[tokio::test]
    async fn the_result_describes_the_answer() {
        let server = udp_resolver(|query| {
            let mut response = response_to(query, vec![a_record("ping.bb.", [1, 1, 1, 1])]);
            response.metadata.authentic_data = true;
            vec![response]
        })
        .await;
        let options = options("ping.bb", QueryType::A);

        let result = ask(
            &options,
            name("ping.bb."),
            server,
            Resolver::Named,
            TargetPolicy::PublicOnly,
        )
        .await
        .unwrap();

        assert_eq!(result.target, "ping.bb");
        assert_eq!(result.query_name, "ping.bb.");
        assert_eq!(result.resolver, Some(server.ip()));
        assert_eq!(result.rcode, "NOERROR");
        assert_eq!(
            result.flags,
            DnsFlags {
                authoritative: false,
                truncated: false,
                recursion_available: true,
                authentic_data: true,
            }
        );
        assert_eq!(result.answers.len(), 1);
        assert_eq!(result.answers[0].value, "1.1.1.1");
        assert!(result.authority.is_empty());
    }

    /// A resolver whose answers do not fit a datagram: over UDP it sends
    /// them cut off, with no record left, and over TCP whole if `over_tcp`.
    async fn resolver_of_long_answers(over_tcp: bool) -> SocketAddr {
        // The same port number for both, as a resolver has it.
        let (udp, tcp) = loop {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                break (udp, tcp);
            }
        };
        let address = tcp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let (len, client) = udp.recv_from(&mut buffer).await.unwrap();
                let query = Message::from_vec(&buffer[..len]).unwrap();
                let mut response = response_to(&query, Vec::new());
                response.metadata.truncation = true;
                udp.send_to(&response.to_vec().unwrap(), client)
                    .await
                    .unwrap();
            }
        });
        if !over_tcp {
            // Nothing listens there any more: connections are refused.
            drop(tcp);
            return address;
        }
        tokio::spawn(async move {
            loop {
                let (mut stream, _client) = tcp.accept().await.unwrap();
                let len = usize::from(stream.read_u16().await.unwrap());
                let mut buffer = vec![0u8; len];
                stream.read_exact(&mut buffer).await.unwrap();
                let query = Message::from_vec(&buffer).unwrap();
                let answers = (1..=40).map(|last| a_record("ping.bb.", [192, 0, 2, last]));
                let packet = response_to(&query, answers.collect()).to_vec().unwrap();
                stream.write_u16(packet.len() as u16).await.unwrap();
                stream.write_all(&packet).await.unwrap();
            }
        });
        address
    }

    #[tokio::test]
    async fn an_answer_too_long_for_a_datagram_is_asked_for_again_over_tcp() {
        let server = resolver_of_long_answers(true).await;
        let options = options("ping.bb", QueryType::A);
        assert_eq!(options.protocol, DnsProtocol::Udp);

        let result = ask(
            &options,
            name("ping.bb."),
            server,
            Resolver::Named,
            TargetPolicy::PublicOnly,
        )
        .await
        .unwrap();

        assert_eq!(result.protocol, DnsProtocol::Tcp);
        assert!(!result.flags.truncated);
        assert_eq!(result.answers.len(), 40);
    }

    #[tokio::test]
    async fn a_cut_off_answer_is_kept_when_tcp_gives_nothing_better() {
        let server = resolver_of_long_answers(false).await;

        let result = ask(
            &options("ping.bb", QueryType::A),
            name("ping.bb."),
            server,
            Resolver::Named,
            TargetPolicy::PublicOnly,
        )
        .await
        .unwrap();

        assert_eq!(result.protocol, DnsProtocol::Udp);
        assert!(result.flags.truncated);
        assert_eq!(result.rcode, "NOERROR");
        assert!(result.answers.is_empty());
    }

    #[tokio::test]
    async fn the_system_resolver_stays_anonymous_and_keeps_private_answers() {
        let server = udp_resolver(|query| {
            let private = query.queries[0].name().to_string() == "nas.lan.";
            let address = if private {
                [192, 168, 1, 5]
            } else {
                [1, 1, 1, 1]
            };
            vec![response_to(query, vec![a_record("answer.", address)])]
        })
        .await;
        let ask = |target: &'static str, whose, policy| async move {
            let options = options(target, QueryType::A);
            let name = name(&format!("{target}."));
            ask(&options, name, server, whose, policy).await
        };

        // Its address is left out, whatever kind of address it is.
        let public = ask("ping.bb", Resolver::System, TargetPolicy::PublicOnly).await;
        assert_eq!(public.unwrap().resolver, None);
        // What it knows about the probe's network is not passed on.
        let private = ask("nas.lan", Resolver::System, TargetPolicy::PublicOnly).await;
        assert!(
            matches!(private, Err(DnsError::PrivateAnswer)),
            "{private:?}"
        );

        // A resolver the client named has nothing of the probe's to tell.
        let named = ask("nas.lan", Resolver::Named, TargetPolicy::PublicOnly).await;
        assert_eq!(named.unwrap().answers[0].value, "192.168.1.5");
        // And local development sees everything.
        let development = ask("nas.lan", Resolver::System, TargetPolicy::AllowPrivate).await;
        assert_eq!(development.unwrap().resolver, Some(server.ip()));
    }

    #[tokio::test]
    async fn reverse_names_are_looked_up_where_they_exist() {
        let named: IpAddr = "1.1.1.1".parse().unwrap();
        let unnamed: IpAddr = "9.9.9.9".parse().unwrap();
        let silent: IpAddr = "8.8.8.8".parse().unwrap();
        let overlong: IpAddr = "7.7.7.7".parse().unwrap();
        let server = udp_resolver(|query| {
            let asked = query.queries[0].name().clone();
            match asked.to_string().as_str() {
                "1.1.1.1.in-addr.arpa." => {
                    let ptr = RData::PTR(PTR(name("one.one.one.one.")));
                    vec![response_to(query, vec![Record::from_rdata(asked, 60, ptr)])]
                }
                "9.9.9.9.in-addr.arpa." => {
                    let mut response = response_to(query, Vec::new());
                    response.metadata.response_code = ResponseCode::NXDomain;
                    vec![response]
                }
                // As long as a name can be made: bytes that are written
                // as four characters each, as many as fit.
                "7.7.7.7.in-addr.arpa." => {
                    let labels = vec![[1u8; 60]; 4];
                    let host = Name::from_labels(labels.iter().map(|label| &label[..])).unwrap();
                    assert!(host.to_string().len() > 900);
                    let ptr = RData::PTR(PTR(host));
                    vec![response_to(query, vec![Record::from_rdata(asked, 60, ptr)])]
                }
                _ => Vec::new(),
            }
        })
        .await;

        let patience = (Duration::from_millis(200), TIMEOUT);
        let asked = [named, unnamed, silent, overlong];
        let names = reverse_names_from(server, &asked, patience).await;

        assert_eq!(
            names,
            HashMap::from([(named, "one.one.one.one".to_owned())])
        );
    }

    #[tokio::test]
    async fn reverse_lookups_go_out_a_few_at_a_time_and_stop_when_time_is_up() {
        // A resolver that counts what it is asked and never answers.
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while socket.recv_from(&mut buffer).await.is_ok() {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });
        let routers: Vec<IpAddr> = (1..=100u8)
            .map(|last| IpAddr::from([198, 51, 100, last]))
            .collect();

        // Each lookup would wait far longer than all of them are given.
        let started = Instant::now();
        let patience = (TIMEOUT, Duration::from_millis(300));
        let names = reverse_names_from(server, &routers, patience).await;

        assert!(names.is_empty());
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::Relaxed),
            REVERSE_LOOKUPS_AT_ONCE
        );
    }

    #[tokio::test]
    async fn a_query_over_tcp_is_framed_by_its_length() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _client) = listener.accept().await.unwrap();
            let len = usize::from(stream.read_u16().await.unwrap());
            let mut buffer = vec![0u8; len];
            stream.read_exact(&mut buffer).await.unwrap();
            let query = Message::from_vec(&buffer).unwrap();

            let response = response_to(&query, vec![a_record("ping.bb.", [1, 1, 1, 1])]);
            let packet = response.to_vec().unwrap();
            // In two writes, as a slow server might send it.
            stream
                .write_all(&(packet.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.flush().await.unwrap();
            stream.write_all(&packet).await.unwrap();
        });
        let query = build_query(name("ping.bb."), QueryType::A, Recursion::Desired, false);

        let (response, _rtt) = exchange(&query, server, DnsProtocol::Tcp, TIMEOUT)
            .await
            .unwrap();

        assert_eq!(record(&response.answers[0]).value, "1.1.1.1");
    }

    #[tokio::test]
    async fn a_resolver_that_refuses_connections_is_unreachable() {
        // Bound and dropped, so nothing listens on the port any more.
        let server = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let query = build_query(name("ping.bb."), QueryType::A, Recursion::Desired, false);

        let result = exchange(&query, server, DnsProtocol::Tcp, TIMEOUT).await;

        assert!(matches!(result, Err(DnsError::Io(_))), "{result:?}");
    }
}
