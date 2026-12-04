//! Contains structures needed to describe network requests.

use thiserror::Error;

use crate::url_parser;
use crate::utils;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum RequestMethod {
    Connect,
    Delete,
    Get,
    Head,
    Options,
    Patch,
    Post,
    Put,
    Other,
}

impl RequestMethod {
    pub const FILTER_METHODS: [(Self, &'static str); 8] = [
        (Self::Connect, "CONNECT"),
        (Self::Delete, "DELETE"),
        (Self::Get, "GET"),
        (Self::Head, "HEAD"),
        (Self::Options, "OPTIONS"),
        (Self::Patch, "PATCH"),
        (Self::Post, "POST"),
        (Self::Put, "PUT"),
    ];
}

impl std::str::FromStr for RequestMethod {
    type Err = ();

    fn from_str(raw_method: &str) -> Result<Self, Self::Err> {
        if raw_method.is_empty() {
            return Err(());
        }
        Ok(Self::FILTER_METHODS
            .into_iter()
            .find_map(|(method, name)| raw_method.eq_ignore_ascii_case(name).then_some(method))
            .unwrap_or(Self::Other))
    }
}

/// The type of resource requested from the URL endpoint.
#[derive(Clone, PartialEq, Debug)]
pub enum RequestType {
    Beacon,
    Csp,
    Document,
    Dtd,
    Fetch,
    Font,
    Image,
    Media,
    Object,
    Other,
    Ping,
    Script,
    Stylesheet,
    Subdocument,
    Websocket,
    Xlst,
    Xmlhttprequest,
}

/// Possible failure reasons when creating a [`Request`].
#[derive(Debug, Error, PartialEq)]
pub enum RequestError {
    #[error("hostname parsing failed")]
    HostnameParseError,
    #[error("source hostname parsing failed")]
    SourceHostnameParseError,
    #[error("invalid Unicode provided")]
    UnicodeDecodingError,
}

fn cpt_match_type(cpt: &str) -> RequestType {
    match cpt {
        "beacon" => RequestType::Ping,
        "csp_report" => RequestType::Csp,
        "document" | "main_frame" => RequestType::Document,
        "font" => RequestType::Font,
        "image" | "imageset" => RequestType::Image,
        "media" => RequestType::Media,
        "object" | "object_subrequest" => RequestType::Object,
        "ping" => RequestType::Ping,
        "script" => RequestType::Script,
        "stylesheet" => RequestType::Stylesheet,
        "sub_frame" | "subdocument" => RequestType::Subdocument,
        "websocket" => RequestType::Websocket,
        "xhr" | "xmlhttprequest" => RequestType::Xmlhttprequest,
        _ => RequestType::Other,
    }
}

/// A network [`Request`], used as an interface for network blocking in the [`crate::Engine`].
#[derive(Clone, Debug)]
pub struct Request {
    pub request_type: RequestType,
    pub method: Option<RequestMethod>,

    pub is_http: bool,
    pub is_https: bool,
    pub is_supported: bool,
    pub is_third_party: bool,
    pub url: String,
    pub hostname: String,
    pub hostname_hashes: Option<Vec<utils::Hash>>,
    pub source_hostname_hashes: Option<Vec<utils::Hash>>,
    /// Synthetic source predicates whose values are fixed by external request evidence.
    pub fixed_source_predicates: Vec<utils::Hash>,

    pub(crate) url_lower_cased: String,
    pub(crate) request_tokens: Vec<utils::Hash>,
    pub(crate) original_url: String,
    pub(crate) hostname_start: usize,
    pub(crate) hostname_end: usize,
}

impl Request {
    pub(crate) fn get_url(&self, case_sensitive: bool) -> &str {
        if case_sensitive {
            &self.url
        } else {
            &self.url_lower_cased
        }
    }

    pub fn get_tokens_for_match(&self) -> impl Iterator<Item = &utils::Hash> {
        self.get_tokens().iter()
    }

    pub fn get_tokens(&self) -> &Vec<utils::Hash> {
        &self.request_tokens
    }

    #[allow(clippy::too_many_arguments)]
    fn from_detailed_parameters(
        raw_type: &str,
        url: &str,
        schema: &str,
        hostname: &str,
        domain: &str,
        (hostname_start, hostname_end): (usize, usize),
        source_hostname: &str,
        source_domain: &str,
        third_party: bool,
        original_url: String,
        method: Option<RequestMethod>,
    ) -> Request {
        let is_http: bool;
        let is_https: bool;
        let is_supported: bool;
        let request_type: RequestType;

        if schema.is_empty() {
            // no ':' was found
            is_https = true;
            is_http = false;
            is_supported = true;
            request_type = cpt_match_type(raw_type);
        } else {
            is_http = schema == "http";
            is_https = !is_http && schema == "https";

            let is_websocket = !is_http && !is_https && (schema == "ws" || schema == "wss");
            is_supported = is_http || is_https || is_websocket;
            if is_websocket {
                request_type = RequestType::Websocket;
            } else {
                request_type = cpt_match_type(raw_type);
            }
        }

        let hostname_hashes = hostname_hashes_from_labels(hostname, domain);
        let source_hostname_hashes = hostname_hashes_from_labels(source_hostname, source_domain);

        let url_lower_cased = url.to_ascii_lowercase();

        Request {
            request_type,
            method,
            url: url.to_owned(),
            url_lower_cased: url_lower_cased.to_owned(),
            hostname: hostname.to_owned(),
            hostname_start,
            hostname_end,
            request_tokens: calculate_tokens(&url_lower_cased),
            hostname_hashes,
            source_hostname_hashes,
            fixed_source_predicates: Vec::new(),
            is_third_party: third_party,
            is_http,
            is_https,
            is_supported,
            original_url,
        }
    }

    /// Construct a new [`Request`].
    pub fn new(
        url: &str,
        source_url: &str,
        request_type: &str,
        method: &str,
    ) -> Result<Request, RequestError> {
        let parsed_url = url_parser::parse_url(url).ok_or(RequestError::HostnameParseError)?;
        let parsed_method = method.parse::<RequestMethod>().ok();

        let parsed_source = url_parser::parse_url(source_url);
        let (source_hostname, source_domain, third_party) = match &parsed_source {
            Some(parsed_source) => (
                parsed_source.hostname(),
                parsed_source.domain(),
                parsed_source.domain() != parsed_url.domain(),
            ),
            None => ("", "", true),
        };

        Ok(Request::from_detailed_parameters(
            request_type,
            &parsed_url.url,
            parsed_url.schema(),
            parsed_url.hostname(),
            parsed_url.domain(),
            parsed_url.hostname_pos,
            source_hostname,
            source_domain,
            third_party,
            url.to_string(),
            parsed_method,
        ))
    }

    /// If you're building a [`Request`] in a context that already has access to parsed
    /// representations of the input URLs, this constructor avoids parsing them again.
    /// Take care to pass the correct hostnames and party classification.
    pub fn preparsed(
        url: &str,
        hostname: &str,
        source_hostname: &str,
        request_type: &str,
        third_party: bool,
        method: &str,
    ) -> Request {
        let splitter = memchr::memchr(b':', url.as_bytes()).unwrap_or(0);
        let schema: &str = &url[..splitter];
        let hostname_start = url[splitter..].strip_prefix("://").map_or(0, |rest| {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
            splitter + 3 + authority.rfind('@').map_or(0, |index| index + 1)
        });
        let (start, end) = url_parser::get_host_domain(hostname);
        let (source_start, source_end) = url_parser::get_host_domain(source_hostname);

        Request::from_detailed_parameters(
            request_type,
            url,
            schema,
            hostname,
            &hostname[start..end],
            (hostname_start, hostname_start + hostname.len()),
            source_hostname,
            &source_hostname[source_start..source_end],
            third_party,
            url.to_string(),
            method.parse::<RequestMethod>().ok(),
        )
    }
}

fn hostname_hashes_from_labels(hostname: &str, domain: &str) -> Option<Vec<utils::Hash>> {
    let hostname = hostname.trim_end_matches('.');
    if hostname.is_empty() {
        return None;
    }
    let mut hashes = Vec::with_capacity(4);
    hashes.push(utils::fast_hash(hostname));
    for (i, c) in hostname.char_indices() {
        if c == '.' && i + 1 < hostname.len() {
            hashes.push(utils::fast_hash(&hostname[i + 1..]));
        }
    }
    if let Some(labels) = url_parser::entity_prefix(hostname, domain) {
        let mut entity = format!("{labels}.*");
        entity.make_ascii_lowercase();
        hashes.push(utils::fast_hash(&entity));
        for (index, _) in labels.match_indices('.') {
            hashes.push(utils::fast_hash(&entity[index + 1..]));
        }
    }
    Some(hashes)
}

fn calculate_tokens(url_lower_cased: &str) -> Vec<utils::Hash> {
    let mut tokens = utils::TokensBuffer::default();
    utils::tokenize_pooled(url_lower_cased, &mut tokens);
    // Add zero token as a fallback to wildcard rule bucket
    tokens.push(0);
    tokens.into_iter().collect()
}

#[cfg(test)]
#[path = "../tests/unit/request.rs"]
mod unit_tests;
