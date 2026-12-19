//! The DNS trace: finding an answer the way a resolver does.
//!
//! The probe asks a root server for the name. The root does not know it,
//! but says which servers know the top-level domain; those say which
//! servers know the zone below, and so on, until a server answers for
//! itself. Every server asked on the way is a step in the result, which
//! shows where a delegation is broken or slow, and what the zone's own
//! servers say as opposed to what resolvers remember.
//!
//! A referral is only followed downwards: to a zone below the one just
//! asked that the name lies in. That bounds the trace by the length of the
//! name and keeps a zone from sending the probe anywhere but towards the
//! answer. The servers it names are still of the zone's choosing, so each
//! one has to pass the target policy and the probe's admission like any
//! other target.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{Name, RData};
use pingbb_proto::dns::{DNS_PORT, DnsOptions, DnsProtocol, DnsResult, DnsTraceStep, QueryType};
use pingbb_proto::target::IpVersion;

use crate::admission::{Admission, Refused};
use crate::dns::{self, DnsError, Recursion};
use crate::icmp::Family;
use crate::measure::{MeasureError, millis};
use crate::target::{self, TargetPolicy};

/// The root servers: their names and their IPv4 and IPv6 addresses. These
/// change once in many years, and a trace needs only one of them to answer.
const ROOT_SERVERS: [(&str, &str, &str); 13] = [
    ("a.root-servers.net.", "198.41.0.4", "2001:503:ba3e::2:30"),
    ("b.root-servers.net.", "170.247.170.2", "2801:1b8:10::b"),
    ("c.root-servers.net.", "192.33.4.12", "2001:500:2::c"),
    ("d.root-servers.net.", "199.7.91.13", "2001:500:2d::d"),
    ("e.root-servers.net.", "192.203.230.10", "2001:500:a8::e"),
    ("f.root-servers.net.", "192.5.5.241", "2001:500:2f::f"),
    ("g.root-servers.net.", "192.112.36.4", "2001:500:12::d0d"),
    ("h.root-servers.net.", "198.97.190.53", "2001:500:1::53"),
    ("i.root-servers.net.", "192.36.148.17", "2001:7fe::53"),
    ("j.root-servers.net.", "192.58.128.30", "2001:503:c27::2:30"),
    ("k.root-servers.net.", "193.0.14.129", "2001:7fd::1"),
    ("l.root-servers.net.", "199.7.83.42", "2001:500:9f::42"),
    ("m.root-servers.net.", "202.12.27.33", "2001:dc3::35"),
];

/// A trace that has been referred onwards this often is not getting
/// anywhere. Real delegations are three or four deep.
const MAX_STEPS: usize = 10;

/// How long a whole trace may take, whatever the timeout of a single
/// answer: well within the time the API waits for a test.
const TRACE_BUDGET: Duration = Duration::from_secs(30);

/// How many servers of a zone are tried before the trace gives up on it.
const TRIES_PER_ZONE: usize = 3;

/// When a referral names servers without their addresses, this many of the
/// names are looked up.
const NAMES_LOOKED_UP: usize = 2;

/// And no more than this many are asked for, found or not. A zone names
/// as many servers as it likes, by names that lead nowhere if it likes:
/// without this the probe's resolver, which is its host's and maybe its
/// host's provider's, would be sent a query for every one of them.
const NAMES_ASKED_FOR: usize = 4;

/// Runs a trace for `name`. The options have been validated.
pub async fn measure(
    options: &DnsOptions,
    name: Name,
    policy: TargetPolicy,
    admission: &Admission,
) -> Result<DnsResult, MeasureError> {
    let family = match options.ip_version {
        Some(IpVersion::V6) => Family::V6,
        Some(IpVersion::V4) | None => Family::V4,
    };
    let trace = Trace {
        options,
        name,
        family,
        policy,
        admission,
        network: &Network,
        roots: root_servers(family),
        // Only a referral without addresses needs it.
        resolver: dns::system_resolver().ok(),
    };
    match tokio::time::timeout(TRACE_BUDGET, trace.run()).await {
        Ok(result) => result,
        Err(_elapsed) => Err(DnsError::TraceTimeout(TRACE_BUDGET.as_secs()).into()),
    }
}

/// How queries reach servers. The tests answer them without a network.
trait Ask {
    async fn ask(
        &self,
        query: &Message,
        server: SocketAddr,
        protocol: DnsProtocol,
        timeout: Duration,
    ) -> Result<(Message, Duration), DnsError>;
}

struct Network;

impl Ask for Network {
    async fn ask(
        &self,
        query: &Message,
        server: SocketAddr,
        protocol: DnsProtocol,
        timeout: Duration,
    ) -> Result<(Message, Duration), DnsError> {
        dns::exchange(query, server, protocol, timeout).await
    }
}

/// A name server and one address of it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Server {
    name: Name,
    address: IpAddr,
}

fn root_servers(family: Family) -> Vec<Server> {
    ROOT_SERVERS
        .iter()
        .map(|(name, v4, v6)| Server {
            name: Name::from_ascii(name).expect("a root server's name is a valid name"),
            address: match family {
                Family::V4 => v4,
                Family::V6 => v6,
            }
            .parse()
            .expect("a root server's address is a valid address"),
        })
        .collect()
}

/// What a server said when it did not answer the question itself: the zone
/// that knows more, and where its servers are.
#[derive(Debug, PartialEq, Eq)]
struct Referral {
    zone: Name,
    /// The zone's name servers.
    names: Vec<Name>,
    /// Those of their addresses the referral came with.
    glue: Vec<Server>,
}

/// One answer of a trace, and who gave it.
struct Answer {
    server: Server,
    /// How the server was asked in the end.
    protocol: DnsProtocol,
    response: Message,
    rtt: Duration,
}

struct Trace<'a, A: Ask> {
    options: &'a DnsOptions,
    name: Name,
    /// The address family of the servers that are asked.
    family: Family,
    policy: TargetPolicy,
    admission: &'a Admission,
    network: &'a A,
    roots: Vec<Server>,
    /// The probe's own resolver, if it has one.
    resolver: Option<IpAddr>,
}

impl<A: Ask> Trace<'_, A> {
    async fn run(&self) -> Result<DnsResult, MeasureError> {
        let mut zone = Name::root();
        let mut servers = self.roots.clone();
        let mut steps: Vec<DnsTraceStep> = Vec::new();

        let last = loop {
            let answer = self.ask_zone(&zone, &servers).await?;
            steps.push(step(&zone, &answer));

            let Some(referral) = referral(&answer.response, &zone, &self.name) else {
                break answer;
            };
            if steps.len() == MAX_STEPS {
                return Err(DnsError::TooManyReferrals(MAX_STEPS).into());
            }
            servers = self.servers_of(&referral).await?;
            zone = referral.zone;
        };

        Ok(DnsResult {
            target: self.options.target.clone(),
            query_name: self.name.to_string(),
            query_type: self.options.query_type,
            resolver: Some(last.server.address),
            protocol: last.protocol,
            rtt_ms: millis(last.rtt),
            rcode: dns::rcode_name(&last.response),
            flags: dns::flags(&last.response),
            answers: last.response.answers.iter().map(dns::record).collect(),
            authority: last.response.authorities.iter().map(dns::record).collect(),
            trace: steps,
        })
    }

    /// Asks one of `servers`, which are those of `zone`, for the name. A
    /// server that cannot be asked, does not answer or declines to is
    /// passed over for another, a few times.
    async fn ask_zone(&self, zone: &Name, servers: &[Server]) -> Result<Answer, MeasureError> {
        // A zone must not be able to point the probe at a private address.
        let mut candidates: Vec<&Server> = servers
            .iter()
            .filter(|server| target::is_visible(server.address, self.policy))
            .collect();
        // Spreads the load over a zone's servers, as resolvers do.
        fastrand::shuffle(&mut candidates);

        let mut refusal: Option<Refused> = None;
        let mut failure: Option<DnsError> = None;
        // The answer of a server that would not help, kept in case no
        // other server does better.
        let mut unwilling: Option<Answer> = None;
        let mut tries = 0;
        for server in candidates {
            if tries == TRIES_PER_ZONE {
                break;
            }
            if let Err(refused) = self.admission.admit(server.address) {
                refusal = Some(refused);
                continue;
            }
            tries += 1;
            match self.ask_server(server).await {
                Ok(answer) => {
                    let code = answer.response.metadata.response_code;
                    if !matches!(code, ResponseCode::ServFail | ResponseCode::Refused) {
                        return Ok(answer);
                    }
                    unwilling = Some(answer);
                }
                Err(error) => failure = Some(error),
            }
        }

        if let Some(answer) = unwilling {
            return Ok(answer);
        }
        Err(match (failure, refusal) {
            (Some(error), _) => DnsError::ServersFailed(zone.to_string(), Box::new(error)).into(),
            (None, Some(refused)) => refused.into(),
            (None, None) => DnsError::NoServers(zone.to_string()).into(),
        })
    }

    /// Asks one server what it knows itself. An answer that did not fit a
    /// datagram is asked for again over TCP.
    async fn ask_server(&self, server: &Server) -> Result<Answer, DnsError> {
        let options = self.options;
        let query = dns::build_query(
            self.name.clone(),
            options.query_type,
            Recursion::NotDesired,
            options.dnssec,
        );
        let address = SocketAddr::new(server.address, DNS_PORT);
        let timeout = Duration::from_millis(options.timeout_ms);

        let mut protocol = options.protocol;
        let (mut response, mut rtt) = self.network.ask(&query, address, protocol, timeout).await?;
        if response.metadata.truncation && protocol == DnsProtocol::Udp {
            protocol = DnsProtocol::Tcp;
            (response, rtt) = self.network.ask(&query, address, protocol, timeout).await?;
        }
        Ok(Answer {
            server: server.clone(),
            protocol,
            response,
            rtt,
        })
    }

    /// The servers a referral leads to, of the family this trace uses. If
    /// the referral came without their addresses, which it does when the
    /// servers are named in another zone, the probe's own resolver is asked
    /// for those of a few.
    async fn servers_of(&self, referral: &Referral) -> Result<Vec<Server>, DnsError> {
        let of_family = |server: &Server| Family::of(server.address) == self.family;
        let glue: Vec<Server> = referral
            .glue
            .iter()
            .filter(|s| of_family(s))
            .cloned()
            .collect();
        if !glue.is_empty() {
            return Ok(glue);
        }

        let resolver = self.resolver.ok_or(DnsError::NoSystemResolver)?;
        let resolver = SocketAddr::new(resolver, DNS_PORT);
        let address_type = match self.family {
            Family::V4 => QueryType::A,
            Family::V6 => QueryType::Aaaa,
        };
        let timeout = Duration::from_millis(self.options.timeout_ms);

        let mut servers = Vec::new();
        let mut names_found = 0;
        for name in referral.names.iter().take(NAMES_ASKED_FOR) {
            if names_found == NAMES_LOOKED_UP {
                break;
            }
            let query = dns::build_query(name.clone(), address_type, Recursion::Desired, false);
            let Ok((response, _rtt)) = self
                .network
                .ask(&query, resolver, DnsProtocol::Udp, timeout)
                .await
            else {
                continue;
            };
            let before = servers.len();
            servers.extend(response.answers.iter().filter_map(|record| {
                address_of(&record.data).map(|address| Server {
                    name: name.clone(),
                    address,
                })
            }));
            if servers.len() > before {
                names_found += 1;
            }
        }
        Ok(servers)
    }
}

/// The address an `A` or `AAAA` record holds.
fn address_of(data: &RData) -> Option<IpAddr> {
    match data {
        RData::A(address) => Some(IpAddr::V4(address.0)),
        RData::AAAA(address) => Some(IpAddr::V6(address.0)),
        _ => None,
    }
}

/// Reads `response`, which a server of `zone` gave, as a referral towards
/// `name`: no answer of its own, but the name servers of a zone below
/// `zone` that `name` lies in. Anything else ends the trace: an answer, an
/// error, or name servers that lead sideways or back up.
fn referral(response: &Message, zone: &Name, name: &Name) -> Option<Referral> {
    if response.metadata.response_code != ResponseCode::NoError || !response.answers.is_empty() {
        return None;
    }

    let mut below: Option<Name> = None;
    let mut names = Vec::new();
    for record in &response.authorities {
        let RData::NS(server) = &record.data else {
            continue;
        };
        let owner = record.name.to_lowercase();
        let downwards = owner.num_labels() > zone.num_labels() && zone.zone_of(&owner);
        if !downwards || !owner.zone_of(name) {
            continue;
        }
        // One referral is to one zone.
        match &below {
            None => below = Some(owner),
            Some(first) if *first != owner => continue,
            Some(_) => {}
        }
        names.push(server.0.to_lowercase());
    }
    let zone = below?;

    let glue = response
        .additionals
        .iter()
        .filter_map(|record| {
            let name = record.name.to_lowercase();
            let address = address_of(&record.data)?;
            names.contains(&name).then_some(Server { name, address })
        })
        .collect();
    Some(Referral { zone, names, glue })
}

fn step(zone: &Name, answer: &Answer) -> DnsTraceStep {
    DnsTraceStep {
        zone: zone.to_string(),
        server: answer.server.address,
        server_name: Some(answer.server.name.to_string()),
        protocol: answer.protocol,
        rtt_ms: millis(answer.rtt),
        rcode: dns::rcode_name(&answer.response),
        flags: dns::flags(&answer.response),
        answers: answer.response.answers.iter().map(dns::record).collect(),
        authority: answer
            .response
            .authorities
            .iter()
            .map(dns::record)
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    use hickory_proto::rr::rdata::{A, NS, SOA};
    use hickory_proto::rr::{Record, RecordType};
    use pingbb_proto::blocklist::Blocklist;

    use super::*;
    use crate::throttle::Throttle;

    // Real public addresses, so that they pass for servers a probe may ask;
    // the documentation ranges count as reserved. Nothing is sent to them.
    const ROOT: &str = "198.41.0.4";
    const TLD: &str = "192.5.6.30";
    const ZONE: &str = "108.162.192.1";
    const RESOLVER: &str = "9.9.9.9";

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    fn ns(zone: &str, server: &str) -> Record {
        Record::from_rdata(name(zone), 172_800, RData::NS(NS(name(server))))
    }

    fn a(owner: &str, address: &str) -> Record {
        let IpAddr::V4(address) = ip(address) else {
            panic!("{address} is not an IPv4 address");
        };
        Record::from_rdata(name(owner), 300, RData::A(A(address)))
    }

    /// What a server says: the parts of a response that are not copied
    /// from the query.
    #[derive(Clone, Default)]
    struct Says {
        code: Option<ResponseCode>,
        authoritative: bool,
        truncated_over_udp: bool,
        answers: Vec<Record>,
        authority: Vec<Record>,
        additional: Vec<Record>,
    }

    impl Says {
        fn referral(zone: &str, server: &str, glue: Option<&str>) -> Self {
            Self {
                authority: vec![ns(zone, server)],
                additional: glue.map(|address| a(server, address)).into_iter().collect(),
                ..Self::default()
            }
        }

        fn answer(records: Vec<Record>) -> Self {
            Self {
                authoritative: true,
                answers: records,
                ..Self::default()
            }
        }

        fn code(code: ResponseCode) -> Self {
            Self {
                code: Some(code),
                ..Self::default()
            }
        }
    }

    /// One query as a server saw it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Asked {
        server: IpAddr,
        port: u16,
        protocol: DnsProtocol,
        name: String,
        record_type: RecordType,
        recursion: bool,
        dnssec: bool,
    }

    /// Servers that answer from a script. One that is not in it does not
    /// answer at all.
    #[derive(Default)]
    struct Script {
        servers: HashMap<IpAddr, Says>,
        asked: Mutex<Vec<Asked>>,
    }

    impl Script {
        fn with(mut self, server: &str, says: Says) -> Self {
            self.servers.insert(ip(server), says);
            self
        }

        fn asked(&self) -> Vec<Asked> {
            self.asked.lock().unwrap().clone()
        }

        /// The servers that were asked, in order.
        fn path(&self) -> Vec<IpAddr> {
            self.asked().iter().map(|asked| asked.server).collect()
        }
    }

    impl Ask for Script {
        async fn ask(
            &self,
            query: &Message,
            server: SocketAddr,
            protocol: DnsProtocol,
            timeout: Duration,
        ) -> Result<(Message, Duration), DnsError> {
            let question = &query.queries[0];
            self.asked.lock().unwrap().push(Asked {
                server: server.ip(),
                port: server.port(),
                protocol,
                name: question.name().to_string(),
                record_type: question.query_type(),
                recursion: query.metadata.recursion_desired,
                dnssec: query.edns.as_ref().unwrap().flags().dnssec_ok,
            });
            let Some(says) = self.servers.get(&server.ip()) else {
                return Err(DnsError::Timeout(timeout.as_millis() as u64));
            };

            let mut response = Message::response(query.metadata.id, query.metadata.op_code);
            response.add_queries(query.queries.clone());
            response.metadata.authoritative = says.authoritative;
            if let Some(code) = says.code {
                response.metadata.response_code = code;
            }
            if says.truncated_over_udp && protocol == DnsProtocol::Udp {
                response.metadata.truncation = true;
            } else {
                response.add_answers(says.answers.clone());
                response.add_authorities(says.authority.clone());
                response.add_additionals(says.additional.clone());
            }
            Ok((response, Duration::from_millis(7)))
        }
    }

    /// The usual path: the root refers to the servers of `bb.`, they refer
    /// to those of `ping.bb.`, and those answer.
    fn delegated() -> Script {
        Script::default()
            .with(ROOT, Says::referral("bb.", "ns1.nic.bb.", Some(TLD)))
            .with(TLD, Says::referral("ping.bb.", "ns.ping.bb.", Some(ZONE)))
            .with(ZONE, Says::answer(vec![a("ping.bb.", "192.0.2.80")]))
    }

    async fn trace_with(
        script: &Script,
        options: &DnsOptions,
        policy: TargetPolicy,
        admission: &Admission,
    ) -> Result<DnsResult, MeasureError> {
        let mut query_name = name(&options.target);
        query_name.set_fqdn(true);
        let trace = Trace {
            options,
            name: query_name,
            family: Family::V4,
            policy,
            admission,
            network: script,
            roots: vec![Server {
                name: name("a.root-servers.net."),
                address: ip(ROOT),
            }],
            resolver: Some(ip(RESOLVER)),
        };
        trace.run().await
    }

    async fn trace(script: &Script, options: &DnsOptions) -> Result<DnsResult, MeasureError> {
        let admission = Admission::unrestricted();
        trace_with(script, options, TargetPolicy::PublicOnly, &admission).await
    }

    #[tokio::test]
    async fn a_trace_follows_the_delegations_from_the_root_to_the_answer() {
        let script = delegated();

        let result = trace(&script, &DnsOptions::new("ping.bb")).await.unwrap();

        assert_eq!(script.path(), [ip(ROOT), ip(TLD), ip(ZONE)]);
        for asked in script.asked() {
            // Every server is asked the whole question, and only for what
            // it knows itself.
            assert_eq!(asked.name, "ping.bb.");
            assert_eq!(asked.record_type, RecordType::A);
            assert_eq!(asked.port, 53);
            assert!(!asked.recursion && !asked.dnssec);
        }

        let zones: Vec<&str> = result.trace.iter().map(|step| step.zone.as_str()).collect();
        assert_eq!(zones, [".", "bb.", "ping.bb."]);
        assert_eq!(
            result.trace[0].server_name.as_deref(),
            Some("a.root-servers.net.")
        );
        assert_eq!(result.trace[0].authority[0].value, "ns1.nic.bb.");
        assert!(result.trace[0].answers.is_empty());
        assert_eq!(result.trace[1].server_name.as_deref(), Some("ns1.nic.bb."));
        assert_eq!(result.trace[2].rtt_ms, 7.0);

        // The result itself is the last step's answer.
        assert_eq!(result.resolver, Some(ip(ZONE)));
        assert_eq!(result.rcode, "NOERROR");
        assert!(result.flags.authoritative);
        assert_eq!(result.answers[0].value, "192.0.2.80");
        assert_eq!(result.query_name, "ping.bb.");
    }

    #[tokio::test]
    async fn a_trace_asks_for_dnssec_records_when_the_request_does() {
        let script = delegated();
        let options = DnsOptions {
            dnssec: true,
            query_type: QueryType::Dnskey,
            ..DnsOptions::new("ping.bb")
        };

        trace(&script, &options).await.unwrap();

        let asked = script.asked();
        assert_eq!(asked.len(), 3);
        assert!(asked.iter().all(|asked| asked.dnssec));
        assert!(
            asked
                .iter()
                .all(|asked| asked.record_type == RecordType::DNSKEY)
        );
    }

    #[tokio::test]
    async fn a_name_that_does_not_exist_ends_the_trace_where_that_is_said() {
        let soa = SOA::new(name("ns1.nic.bb."), name("admin.nic.bb."), 1, 2, 3, 4, 5);
        let script = Script::default()
            .with(ROOT, Says::referral("bb.", "ns1.nic.bb.", Some(TLD)))
            .with(
                TLD,
                Says {
                    authoritative: true,
                    authority: vec![Record::from_rdata(name("bb."), 900, RData::SOA(soa))],
                    ..Says::code(ResponseCode::NXDomain)
                },
            );

        let result = trace(&script, &DnsOptions::new("nope.bb")).await.unwrap();

        assert_eq!(script.path(), [ip(ROOT), ip(TLD)]);
        assert_eq!(result.rcode, "NXDOMAIN");
        assert_eq!(result.trace.len(), 2);
        assert_eq!(result.authority[0].record_type, "SOA");
    }

    #[tokio::test]
    async fn servers_named_without_an_address_are_looked_up_with_the_probes_resolver() {
        let script = Script::default()
            .with(ROOT, Says::referral("bb.", "ns1.nic.bb.", Some(TLD)))
            // The zone's server is named in another zone, so no address
            // comes with the referral.
            .with(TLD, Says::referral("ping.bb.", "ns.dns.example.", None))
            .with(RESOLVER, Says::answer(vec![a("ns.dns.example.", ZONE)]))
            .with(ZONE, Says::answer(vec![a("ping.bb.", "192.0.2.80")]));

        let result = trace(&script, &DnsOptions::new("ping.bb")).await.unwrap();

        assert_eq!(script.path(), [ip(ROOT), ip(TLD), ip(RESOLVER), ip(ZONE)]);
        // The resolver is asked to find the address, as a client would.
        let lookup = &script.asked()[2];
        assert_eq!(lookup.name, "ns.dns.example.");
        assert!(lookup.recursion);
        // It is not a step of the trace.
        assert_eq!(result.trace.len(), 3);
        assert_eq!(
            result.trace[2].server_name.as_deref(),
            Some("ns.dns.example.")
        );
    }

    #[tokio::test]
    async fn only_a_few_of_the_servers_a_zone_names_are_looked_up() {
        // A zone with a great many servers, none of which has an address.
        let servers: Vec<Record> = (0..200)
            .map(|index| ns("ping.bb.", &format!("ns{index}.dns.example.")))
            .collect();
        let script = Script::default()
            .with(ROOT, Says::referral("bb.", "ns1.nic.bb.", Some(TLD)))
            .with(
                TLD,
                Says {
                    authority: servers,
                    ..Says::default()
                },
            )
            .with(RESOLVER, Says::code(ResponseCode::NXDomain));

        let failed = trace(&script, &DnsOptions::new("ping.bb")).await;

        assert!(
            matches!(failed, Err(MeasureError::Dns(DnsError::NoServers(_)))),
            "{failed:?}"
        );
        let lookups = script
            .path()
            .iter()
            .filter(|&&server| server == ip(RESOLVER))
            .count();
        assert_eq!(lookups, NAMES_ASKED_FOR);
    }

    #[tokio::test]
    async fn an_answer_that_did_not_fit_a_datagram_is_asked_for_again_over_tcp() {
        let script = Script::default().with(
            ROOT,
            Says {
                truncated_over_udp: true,
                ..Says::answer(vec![ns(".", "a.root-servers.net.")])
            },
        );
        let options = DnsOptions {
            query_type: QueryType::Ns,
            ..DnsOptions::new(".")
        };

        let result = trace(&script, &options).await.unwrap();

        let protocols: Vec<DnsProtocol> = script.asked().iter().map(|a| a.protocol).collect();
        assert_eq!(protocols, [DnsProtocol::Udp, DnsProtocol::Tcp]);
        assert_eq!(result.trace.len(), 1);
        assert_eq!(result.trace[0].protocol, DnsProtocol::Tcp);
        assert!(!result.flags.truncated);
        assert_eq!(result.answers.len(), 1);
    }

    #[tokio::test]
    async fn a_server_that_does_not_help_is_passed_over_for_another_of_the_zone() {
        let silent = "192.33.14.30";
        let unwilling = "192.26.92.30";
        let mut referral = Says::referral("bb.", "a.nic.bb.", Some(silent));
        referral.authority.push(ns("bb.", "b.nic.bb."));
        referral.authority.push(ns("bb.", "c.nic.bb."));
        referral.additional.push(a("b.nic.bb.", unwilling));
        referral.additional.push(a("c.nic.bb.", TLD));
        let script = Script::default()
            .with(ROOT, referral)
            .with(unwilling, Says::code(ResponseCode::Refused))
            .with(TLD, Says::answer(vec![a("ping.bb.", "192.0.2.80")]));

        let result = trace(&script, &DnsOptions::new("ping.bb")).await.unwrap();

        // In whatever order the servers were tried, the one that answered
        // is the step.
        assert_eq!(result.trace.len(), 2);
        assert_eq!(result.trace[1].server, ip(TLD));
        assert_eq!(result.trace[1].server_name.as_deref(), Some("c.nic.bb."));
        assert_eq!(result.rcode, "NOERROR");
    }

    #[tokio::test]
    async fn a_zone_whose_servers_all_fail_ends_the_trace_with_an_error() {
        // The server the root refers to is not in the script: it is silent.
        let script = Script::default().with(ROOT, Says::referral("bb.", "ns1.nic.bb.", Some(TLD)));

        let error = trace(&script, &DnsOptions::new("ping.bb"))
            .await
            .unwrap_err();

        let text = error.to_string();
        assert!(
            text.contains("name servers of bb. did not answer"),
            "{text}"
        );

        // A server that only declines is the trace's last word instead.
        let script = Script::default()
            .with(ROOT, Says::referral("bb.", "ns1.nic.bb.", Some(TLD)))
            .with(TLD, Says::code(ResponseCode::ServFail));
        let result = trace(&script, &DnsOptions::new("ping.bb")).await.unwrap();
        assert_eq!(result.rcode, "SERVFAIL");
        assert_eq!(result.trace.len(), 2);
    }

    #[tokio::test]
    async fn a_referral_is_only_followed_towards_the_name() {
        for misleading in [
            // Sideways, to a zone the name is not in.
            Says::referral("example.", "ns.example.", Some(ZONE)),
            // Back up to where the trace came from.
            Says::referral(".", "a.root-servers.net.", Some(ROOT)),
            // To the zone the server was asked for itself.
            Says::referral("bb.", "ns1.nic.bb.", Some(TLD)),
        ] {
            let script = Script::default()
                .with(ROOT, Says::referral("bb.", "ns1.nic.bb.", Some(TLD)))
                .with(TLD, misleading);

            let result = trace(&script, &DnsOptions::new("ping.bb")).await.unwrap();

            // What the server said is reported, and that is where it ends.
            assert_eq!(script.path(), [ip(ROOT), ip(TLD)]);
            assert_eq!(result.trace.len(), 2);
            assert!(result.answers.is_empty());
        }
    }

    #[tokio::test]
    async fn a_trace_gives_up_on_a_chain_of_referrals_that_does_not_end() {
        // Every server refers one label further down a very long name.
        let labels: Vec<String> = (0..14).map(|index| format!("l{index}")).collect();
        let target = labels.join(".");
        let mut script = Script::default();
        let mut server = ROOT.to_owned();
        for depth in 1..=labels.len() {
            let zone = format!("{}.", labels[labels.len() - depth..].join("."));
            let next = Ipv4Addr::new(192, 5, 6, depth as u8).to_string();
            script = script.with(&server, Says::referral(&zone, "ns.example.", Some(&next)));
            server = next;
        }

        let error = trace(&script, &DnsOptions::new(target)).await.unwrap_err();

        assert_eq!(script.asked().len(), MAX_STEPS);
        assert!(error.to_string().contains("10 times"), "{error}");
    }

    #[tokio::test]
    async fn a_zone_cannot_point_the_probe_at_a_private_address() {
        let script = Script::default()
            .with(
                ROOT,
                Says::referral("bb.", "ns1.nic.bb.", Some("192.168.1.1")),
            )
            .with(
                "192.168.1.1",
                Says::answer(vec![a("ping.bb.", "192.0.2.80")]),
            );
        let admission = Admission::unrestricted();

        let refused = trace_with(
            &script,
            &DnsOptions::new("ping.bb"),
            TargetPolicy::PublicOnly,
            &admission,
        )
        .await
        .unwrap_err();
        assert_eq!(script.path(), [ip(ROOT)]);
        let text = refused.to_string();
        assert!(text.contains("none of the name servers of bb."), "{text}");

        // Where private targets are allowed, it is asked like any other.
        let allowed = trace_with(
            &script,
            &DnsOptions::new("ping.bb"),
            TargetPolicy::AllowPrivate,
            &admission,
        )
        .await
        .unwrap();
        assert_eq!(allowed.trace.len(), 2);
    }

    #[tokio::test]
    async fn a_server_on_the_blocklist_is_not_asked() {
        let script = delegated();
        let admission = Admission::new(Throttle::unlimited());
        admission.set_blocklist(Blocklist::parse(&format!("{TLD}/32\n")).unwrap());

        let refused = trace_with(
            &script,
            &DnsOptions::new("ping.bb"),
            TargetPolicy::PublicOnly,
            &admission,
        )
        .await
        .unwrap_err();

        assert_eq!(script.path(), [ip(ROOT)]);
        assert!(matches!(
            refused,
            MeasureError::Refused(Refused::Blocked(_))
        ));
    }

    #[test]
    fn a_referral_names_the_zone_its_servers_and_the_addresses_that_came_along() {
        let mut response = Message::response(1, hickory_proto::op::OpCode::Query);
        response.add_authorities(vec![
            ns("BB.", "NS1.nic.bb."),
            ns("bb.", "ns2.nic.bb."),
            // A second zone in the same referral is not followed.
            ns("ping.bb.", "ns.ping.bb."),
        ]);
        response.add_additionals(vec![
            a("ns1.nic.bb.", TLD),
            a("ns.ping.bb.", ZONE),
            // Nobody asked about this one.
            a("unrelated.example.", "192.0.2.1"),
        ]);

        let referral = referral(&response, &Name::root(), &name("ping.bb.")).unwrap();

        assert_eq!(referral.zone, name("bb."));
        assert_eq!(referral.names, [name("ns1.nic.bb."), name("ns2.nic.bb.")]);
        assert_eq!(
            referral.glue,
            [Server {
                name: name("ns1.nic.bb."),
                address: ip(TLD),
            }]
        );
    }

    #[test]
    fn the_root_servers_are_listed_in_both_families() {
        for family in [Family::V4, Family::V6] {
            let roots = root_servers(family);

            assert_eq!(roots.len(), 13);
            assert!(roots.iter().all(|root| Family::of(root.address) == family));
            assert!(roots.iter().all(|root| target::is_public(root.address)));
            let mut addresses: Vec<IpAddr> = roots.iter().map(|root| root.address).collect();
            addresses.sort_unstable();
            addresses.dedup();
            assert_eq!(addresses.len(), 13);
        }
        assert_eq!(
            root_servers(Family::V4)[0].name.to_string(),
            "a.root-servers.net."
        );
    }
}
