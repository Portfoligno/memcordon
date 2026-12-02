//! Bounded HTTPS reads share one absolute budget and throttling state.
use crate::{CiError, Result};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use ureq::unversioned::{
    resolver::DefaultResolver,
    transport::{
        ConnectionDetails, Connector, NextTimeout, TcpConnector, time::Instant as UreqInstant,
    },
};
use url::Url;

#[derive(Clone, Debug)]
pub struct Response {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct StreamedResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub length: u64,
}

/// Artifact transfers must implement a genuine bounded sink, not a buffered fallback.
pub trait StreamingTransport: Transport {
    fn request_to(
        &self,
        url: &Url,
        headers: &[(String, String)],
        deadline: Instant,
        maximum: u64,
        destination: &mut dyn Write,
    ) -> Result<StreamedResponse>;
}

pub trait Transport: Sync {
    fn request(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: &[u8],
        deadline: Instant,
        maximum: u64,
    ) -> Result<Response>;
}

#[derive(Clone, Default)]
pub struct HttpsTransport;
impl Transport for HttpsTransport {
    fn request(
        &self,
        method: &str,
        url: &Url,
        headers: &[(String, String)],
        body: &[u8],
        deadline: Instant,
        maximum: u64,
    ) -> Result<Response> {
        validate_https(url)?;
        wire_request(method, url, headers, body, deadline, maximum, false)
    }
}

impl StreamingTransport for HttpsTransport {
    fn request_to(
        &self,
        url: &Url,
        headers: &[(String, String)],
        deadline: Instant,
        maximum: u64,
        destination: &mut dyn Write,
    ) -> Result<StreamedResponse> {
        validate_https(url)?;
        wire_request_to(
            "GET",
            url,
            headers,
            &[],
            deadline,
            maximum,
            false,
            destination,
        )
    }
}

/// The fixture caller validates numeric loopback before reaching this shared wire boundary.
pub(crate) fn wire_request(
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    body: &[u8],
    deadline: Instant,
    maximum: u64,
    disable_proxy: bool,
) -> Result<Response> {
    let mut bytes = Vec::new();
    let response = wire_request_to(
        method,
        url,
        headers,
        body,
        deadline,
        maximum,
        disable_proxy,
        &mut bytes,
    )?;
    Ok(Response {
        status: response.status,
        headers: response.headers,
        body: bytes,
    })
}

#[derive(Debug)]
struct FixtureConnector(Instant);

impl Connector for FixtureConnector {
    type Out = <TcpConnector as Connector>::Out;

    fn connect(
        &self,
        details: &ConnectionDetails<'_>,
        _: Option<()>,
    ) -> std::result::Result<Option<Self::Out>, ureq::Error> {
        if details.uri.scheme_str() != Some("http")
            || details.addrs.len() != 1
            || !details.addrs[0].is_ipv4()
            || !details.addrs[0].ip().is_loopback()
        {
            return Err(ureq::Error::ConnectionFailed);
        }
        // This connector runs before ureq can send any HTTP bytes. A socket
        // retry cannot replay a write or hide a fixture's lost response.
        let tcp = TcpConnector::default();
        let UreqInstant::Exact(started) = details.now else {
            return Err(ureq::Error::Timeout(ureq::Timeout::Connect));
        };
        let cutoff = started
            .checked_add(*details.timeout.after)
            .map_or(self.0, |deadline| self.0.min(deadline));
        fixture_connect(cutoff, |remaining| {
            tcp.connect(
                &ConnectionDetails {
                    uri: details.uri,
                    addrs: details.addrs.clone(),
                    config: details.config,
                    request_level: details.request_level,
                    resolver: details.resolver,
                    now: UreqInstant::now(),
                    timeout: NextTimeout {
                        after: remaining.into(),
                        reason: details.timeout.reason,
                    },
                    current_time: details.current_time.clone(),
                    run_connector: details.run_connector.clone(),
                },
                None,
            )
        })
    }
}

fn fixture_connect<T>(
    cutoff: Instant,
    mut open: impl FnMut(Duration) -> std::result::Result<T, ureq::Error>,
) -> std::result::Result<T, ureq::Error> {
    // ureq's TCP connector floors its single-address timeout at 10 ms.
    const MINIMUM: Duration = Duration::from_millis(10);
    const BACKOFF: Duration = Duration::from_millis(10);
    let remaining = cutoff.saturating_duration_since(Instant::now());
    if remaining < MINIMUM {
        return Err(ureq::Error::Timeout(ureq::Timeout::Connect));
    }
    let first = open(remaining);
    if matches!(&first, Err(ureq::Error::Io(error)) if matches!(error.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset | io::ErrorKind::AddrInUse
            | io::ErrorKind::AddrNotAvailable | io::ErrorKind::Interrupted))
        && cutoff.saturating_duration_since(Instant::now()) >= BACKOFF + MINIMUM
    {
        std::thread::sleep(BACKOFF);
        let remaining = cutoff.saturating_duration_since(Instant::now());
        if remaining >= MINIMUM {
            return open(remaining);
        }
    }
    first
}

#[expect(
    clippy::too_many_arguments,
    reason = "the shared wire boundary binds request, deadline, admission, proxy policy and caller-owned sink"
)]
pub(crate) fn wire_request_to(
    method: &str,
    url: &Url,
    headers: &[(String, String)],
    body: &[u8],
    deadline: Instant,
    maximum: u64,
    disable_proxy: bool,
    destination: &mut dyn Write,
) -> Result<StreamedResponse> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|time| !time.is_zero())
        .ok_or_else(|| CiError::Message("HTTPS operation deadline expired".into()))?;
    let configuration = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .timeout_global(Some(remaining))
        .timeout_connect(Some(remaining.min(Duration::from_secs(30))));
    let agent: ureq::Agent = if disable_proxy {
        ureq::Agent::with_parts(
            configuration.proxy(None).build(),
            FixtureConnector(deadline),
            DefaultResolver::default(),
        )
    } else {
        configuration.build().into()
    };
    let mut request = ureq::http::Request::builder()
        .method(method)
        .uri(url.as_str());
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let request = request
        .body(body)
        .map_err(|_| CiError::Message("invalid HTTPS request fields".into()))?;
    // Never include underlying HTTP errors: those may contain a URL or authorization data.
    let mut response = agent.run(request).map_err(|error| {
        let detail = if disable_proxy {
            match error {
                ureq::Error::Io(error) => format!(
                    "fixture HTTP transport I/O failed: kind={:?}, os-code={:?}",
                    error.kind(),
                    error.raw_os_error()
                ),
                ureq::Error::Timeout(phase) => {
                    format!("fixture HTTP transport timed out: phase={phase:?}")
                }
                _ => "fixture HTTP transport failed before response headers".into(),
            }
        } else {
            "HTTPS transport failed or timed out".into()
        };
        CiError::Message(detail)
    })?;
    let status = response.status().as_u16();
    let mut observed = BTreeMap::new();
    for name in [
        "location",
        "retry-after",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "link",
    ] {
        if let Some(value) = response.headers().get(name) {
            observed.insert(
                name.into(),
                value
                    .to_str()
                    .map_err(|_| CiError::Message("invalid HTTP response header".into()))?
                    .into(),
            );
        }
    }
    if method == "GET" && is_throttled(status, &observed) {
        // A provider's error page must not consume the artifact byte budget
        // or prevent the shared budget from seeing its retry headers.
        return Ok(StreamedResponse {
            status,
            headers: observed,
            length: 0,
        });
    }
    // The wire bound is inclusive. ureq's LimitReader rejects its next EOF
    // probe once exactly the configured length was read. Probe at most one
    // extra byte ourselves, rejecting overflow before retaining that byte.
    let length = copy_bounded_body(
        &mut response.body_mut().as_reader(),
        destination,
        maximum,
        deadline,
    )?;
    Ok(StreamedResponse {
        status,
        headers: observed,
        length,
    })
}

fn copy_bounded_body(
    reader: &mut dyn Read,
    destination: &mut dyn Write,
    maximum: u64,
    deadline: Instant,
) -> Result<u64> {
    let mut length = 0u64;
    let mut chunk = [0_u8; 64 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err(CiError::Message("HTTPS operation deadline expired".into()));
        }
        let remaining = maximum.saturating_sub(length);
        let admission = usize::try_from(remaining.saturating_add(1))
            .unwrap_or(usize::MAX)
            .min(chunk.len());
        let count = reader.read(&mut chunk[..admission]).map_err(|_| {
            CiError::Message(format!("HTTPS body read failed after {length} bytes"))
        })?;
        if count == 0 {
            break;
        }
        if count as u64 > remaining {
            return Err(CiError::Message(format!(
                "HTTPS body exceeds bound: limit={maximum}; observed-at-least={}",
                length + count as u64
            )));
        }
        destination
            .write_all(&chunk[..count])
            .map_err(|_| CiError::Message("HTTPS body retention failed".into()))?;
        length += count as u64;
    }
    Ok(length)
}

pub fn validate_https(url: &Url) -> Result<()> {
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port().is_some()
    {
        return Err(CiError::Message("unsupported HTTPS destination".into()));
    }
    Ok(())
}

#[derive(Clone)]
pub struct ReadBudget {
    pub deadline: Instant,
    throttle: Arc<Mutex<Instant>>,
}
impl ReadBudget {
    pub fn new(deadline: Instant) -> Self {
        Self {
            deadline,
            throttle: Arc::new(Mutex::new(Instant::now())),
        }
    }
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
    fn wait(&self) -> Result<()> {
        loop {
            let next = *self
                .throttle
                .lock()
                .map_err(|_| CiError::Message("HTTP throttle owner failed".into()))?;
            let now = Instant::now();
            if now >= self.deadline {
                return Err(CiError::Message("HTTP phase deadline expired".into()));
            }
            if next <= now {
                return Ok(());
            }
            if next >= self.deadline {
                return Err(CiError::Message("HTTP retry exceeds phase deadline".into()));
            }
            std::thread::sleep((next - now).min(Duration::from_millis(100)));
        }
    }
    fn delay(&self, wait: Duration) -> Result<()> {
        let next = Instant::now()
            .checked_add(wait)
            .ok_or_else(|| CiError::Message("HTTP retry overflow".into()))?;
        let mut state = self
            .throttle
            .lock()
            .map_err(|_| CiError::Message("HTTP throttle owner failed".into()))?;
        *state = (*state).max(next);
        Ok(())
    }
    pub fn read(
        &self,
        transport: &impl Transport,
        url: &Url,
        headers: &[(String, String)],
        maximum: u64,
    ) -> Result<Response> {
        for attempt in 0..4 {
            self.wait()?;
            let response = transport.request("GET", url, headers, &[], self.deadline, maximum)?;
            if !is_throttled(response.status, &response.headers) {
                return Ok(response);
            }
            self.delay(retry_delay(&response.headers, attempt))?;
        }
        Err(CiError::Message("HTTP throttle retry limit reached".into()))
    }

    fn read_to(
        &self,
        transport: &impl StreamingTransport,
        url: &Url,
        headers: &[(String, String)],
        maximum: u64,
        destination: &mut File,
    ) -> Result<StreamedResponse> {
        for attempt in 0..4 {
            self.wait()?;
            destination.set_len(0)?;
            destination.seek(SeekFrom::Start(0))?;
            let response =
                transport.request_to(url, headers, self.deadline, maximum, destination)?;
            if !is_throttled(response.status, &response.headers) {
                return Ok(response);
            }
            self.delay(retry_delay(&response.headers, attempt))?;
        }
        Err(CiError::Message("HTTP throttle retry limit reached".into()))
    }
}

fn is_throttled(status: u16, headers: &BTreeMap<String, String>) -> bool {
    status == 429
        || (status == 403
            && (headers.contains_key("retry-after")
                || headers
                    .get("x-ratelimit-remaining")
                    .is_some_and(|remaining| remaining == "0")))
}

fn retry_delay(headers: &BTreeMap<String, String>, attempt: u32) -> Duration {
    let after = headers.get("retry-after").and_then(|value| {
        if let Ok(seconds) = value.parse::<u64>() {
            return Some(Duration::from_secs(seconds));
        }
        let date =
            time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc2822)
                .ok()?;
        Some(until_epoch_second(date.unix_timestamp()))
    });
    let reset = headers
        .get("x-ratelimit-remaining")
        .filter(|remaining| *remaining == "0")
        .and_then(|_| headers.get("x-ratelimit-reset"))
        .and_then(|value| value.parse().ok())
        .map(until_epoch_second);
    after
        .into_iter()
        .chain(reset)
        .max()
        .unwrap_or_else(|| Duration::from_secs(60 << attempt))
}

fn until_epoch_second(timestamp: i64) -> Duration {
    let now = time::OffsetDateTime::now_utc();
    // Convert the absolute instant without truncating a fractional wait.
    let seconds = timestamp.saturating_sub(now.unix_timestamp()).max(0);
    Duration::from_secs(seconds.unsigned_abs())
}

/// Artifact redirects never carry the caller's token to the storage destination.
pub fn download(
    transport: &impl Transport,
    budget: &ReadBudget,
    original: &Url,
    headers: &[(String, String)],
    maximum: u64,
) -> Result<Vec<u8>> {
    let mut url = original.clone();
    let mut visited = std::collections::BTreeSet::new();
    for redirect in 0..=5 {
        validate_https(&url)?;
        if !visited.insert(url.as_str().to_owned()) {
            return Err(CiError::Message("HTTPS redirect cycle".into()));
        }
        let response = budget.read(
            transport,
            &url,
            if redirect == 0 { headers } else { &[] },
            maximum,
        )?;
        match response.status {
            200 => return Ok(response.body),
            301 | 302 | 303 | 307 | 308 => {
                url = url
                    .join(
                        response.headers.get("location").ok_or_else(|| {
                            CiError::Message("HTTPS redirect lacks location".into())
                        })?,
                    )
                    .map_err(|_| CiError::Message("invalid HTTPS redirect".into()))?;
            }
            status => {
                return Err(CiError::Message(format!(
                    "HTTPS artifact unavailable; status={status}; redirect-index={redirect}"
                )));
            }
        }
    }
    Err(CiError::Message("HTTPS redirect limit exceeded".into()))
}

/// Stream an artifact into the caller's exclusively owned file under the same redirect and retry budget.
pub fn download_to_file(
    transport: &impl StreamingTransport,
    budget: &ReadBudget,
    original: &Url,
    headers: &[(String, String)],
    maximum: u64,
    destination: &mut File,
) -> Result<u64> {
    let mut url = original.clone();
    let mut visited = std::collections::BTreeSet::new();
    for redirect in 0..=5 {
        validate_https(&url)?;
        if !visited.insert(url.as_str().to_owned()) {
            return Err(CiError::Message("HTTPS redirect cycle".into()));
        }
        let response = budget.read_to(
            transport,
            &url,
            if redirect == 0 { headers } else { &[] },
            maximum,
            destination,
        )?;
        match response.status {
            200 => return Ok(response.length),
            301 | 302 | 303 | 307 | 308 => {
                url = url
                    .join(
                        response.headers.get("location").ok_or_else(|| {
                            CiError::Message("HTTPS redirect lacks location".into())
                        })?,
                    )
                    .map_err(|_| CiError::Message("invalid HTTPS redirect".into()))?;
            }
            status => {
                return Err(CiError::Message(format!(
                    "HTTPS artifact unavailable; status={status}; redirect-index={redirect}"
                )));
            }
        }
    }
    Err(CiError::Message("HTTPS redirect limit exceeded".into()))
}

#[cfg(test)]
#[path = "../../tests/private/http_streaming.rs"]
mod streaming_tests;

#[cfg(test)]
mod fixture_connector_tests {
    use super::*;

    #[test]
    fn fixture_connection_retries_a_transient_error_once_with_less_time() {
        let mut budgets = Vec::new();
        let result = fixture_connect(Instant::now() + Duration::from_secs(5), |remaining| {
            budgets.push(remaining);
            if budgets.len() == 1 {
                Err(io::Error::from(io::ErrorKind::ConnectionReset).into())
            } else {
                Ok(())
            }
        });
        assert!(result.is_ok());
        assert_eq!(budgets.len(), 2);
        assert!(budgets[1] < budgets[0]);

        let mut attempts = 0;
        let result = fixture_connect(Instant::now() + Duration::from_secs(5), |_| {
            attempts += 1;
            Err::<(), _>(io::Error::from(io::ErrorKind::ConnectionRefused).into())
        });
        assert!(result.is_err());
        assert_eq!(attempts, 2);
    }

    #[test]
    fn fixture_connection_does_not_retry_permanent_errors_or_timeouts() {
        for error in [
            ureq::Error::Timeout(ureq::Timeout::Connect),
            io::Error::from(io::ErrorKind::PermissionDenied).into(),
        ] {
            let mut first = Some(error);
            let result = fixture_connect(Instant::now() + Duration::from_secs(5), |_| {
                Err::<(), _>(first.take().expect("only one connection attempt"))
            });
            assert!(result.is_err());
            assert!(first.is_none());
        }
        let result = fixture_connect::<()>(Instant::now(), |_| {
            panic!("expired connection must not start");
        });
        assert!(matches!(result, Err(ureq::Error::Timeout(_))));
    }
}

pub fn json(response: &Response) -> Result<serde_json::Value> {
    memcordon_core::canonical_json::reject_duplicate_json_keys(&response.body)
        .map_err(CiError::Message)?;
    Ok(serde_json::from_slice(&response.body)?)
}

pub fn github_url(repository: &str, parts: &[&str]) -> Result<Url> {
    super::source::validate_repository(repository)?;
    let mut url = Url::parse("https://api.github.com").expect("constant HTTPS URL");
    {
        let mut path = url
            .path_segments_mut()
            .map_err(|_| CiError::Message("invalid API base".into()))?;
        path.push("repos");
        for component in repository.split('/') {
            path.push(component);
        }
        for part in parts {
            path.push(part);
        }
    }
    Ok(url)
}
