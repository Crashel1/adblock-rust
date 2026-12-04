//! Simplified URL parsing infrastructure, including the domain resolver
//! implementation if the `embedded-domain-resolver` feature is disabled.

mod parser;
// mod parser_regex;

#[cfg(not(feature = "embedded-domain-resolver"))]
static DOMAIN_RESOLVER: std::sync::OnceLock<Box<dyn ResolvesDomain>> = std::sync::OnceLock::new();

/// Sets the library's domain resolver implementation.
///
/// If the `embedded-domain-resolver` feature is disabled and the library is
/// used without this having been set, panics may occur!
///
/// Will return the resolver if it has already been previously set.
#[cfg(not(feature = "embedded-domain-resolver"))]
pub fn set_domain_resolver(
    resolver: Box<dyn ResolvesDomain>,
) -> Result<(), Box<dyn ResolvesDomain>> {
    DOMAIN_RESOLVER.set(resolver)
}

/// Default `addr`-based domain resolution implementation used when the
/// `embedded-domain-resolver` feature is enabled.
#[cfg(feature = "embedded-domain-resolver")]
struct DefaultResolver;

#[cfg(feature = "embedded-domain-resolver")]
impl ResolvesDomain for DefaultResolver {
    fn get_host_domain(&self, host: &str) -> (usize, usize) {
        use addr::parser::{DnsName, DomainName};
        use addr::psl::List;

        if host.is_empty() {
            return (0, 0);
        }
        let host_len = host.len();
        let domain_len = match List.parse_domain_name(host) {
            Ok(domain) => domain.root().unwrap_or_else(|| domain.suffix()).len(),
            Err(_)
                if host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_err() =>
            {
                // URL hosts can contain DNS labels that domain registries reject.
                List.parse_dns_name(host)
                    .ok()
                    .and_then(|parsed| parsed.root())
                    .map_or(host_len, str::len)
            }
            Err(_) => host_len,
        };
        (host_len - domain_len, host_len)
    }

    fn is_public_suffix(&self, domain: &str) -> bool {
        use addr::parser::DomainName;
        use addr::psl::List;

        match List.parse_domain_name(domain) {
            Ok(parsed) => parsed.root().is_none(),
            Err(_) => !domain.contains('.'),
        }
    }
}

/// Required trait for any domain resolution implementation used with this
/// crate.
pub trait ResolvesDomain: Send + Sync {
    /// Return the start and end indices of the domain (eTLD+1) of the given hostname.
    ///
    /// If there isn't a valid domain, `(0, host.len())` should be returned.
    ///
    /// ```
    /// # use adblock::url_parser::ResolvesDomain;
    /// # /// I'd use DefaultResolver here, but I can't use private structs in doctests.
    /// # /// Enjoy this mock implementation instead :(
    /// # struct Resolver;
    /// # impl ResolvesDomain for Resolver {
    /// #     fn get_host_domain(&self, host: &str) -> (usize, usize) {
    /// #         match host {
    /// #             "api.m.example.com" => (6, 17),
    /// #             "a.b.co.uk" => (2, 9),
    /// #             _ => unreachable!()
    /// #         }
    /// #     }
    /// # }
    /// # let resolver = Resolver;
    /// let host = "api.m.example.com";
    /// let (start, end) = resolver.get_host_domain(host);
    /// assert_eq!(&host[start..end], "example.com");
    ///
    /// let host = "a.b.co.uk";
    /// let (start, end) = resolver.get_host_domain(host);
    /// assert_eq!(&host[start..end], "b.co.uk");
    /// ```
    fn get_host_domain(&self, host: &str) -> (usize, usize);

    /// Return whether `domain` is itself only a public suffix (e.g. `co.uk`
    /// or `com`), rather than a specific registrable domain. Such domains
    /// are too broad to be useful for domain-specific filtering.
    ///
    /// The default implementation only treats domains without a `.` as
    /// broad; implementations with access to a full public suffix list
    /// should override this for more accurate results.
    fn is_public_suffix(&self, domain: &str) -> bool {
        !domain.contains('.')
    }
}

/// Parsed URL representation.
pub struct RequestUrl {
    pub url: String,
    schema_end: usize,
    pub hostname_pos: (usize, usize),
    domain: (usize, usize),
    canonical_host: Option<String>,
}

impl RequestUrl {
    pub fn schema(&self) -> &str {
        &self.url[..self.schema_end]
    }
    pub fn hostname(&self) -> &str {
        self.canonical_host
            .as_deref()
            .unwrap_or(&self.url[self.hostname_pos.0..self.hostname_pos.1])
    }
    pub fn domain(&self) -> &str {
        &self.hostname()[self.domain.0..self.domain.1]
    }
}

/// Return the start and end indices of the domain of the given hostname.
pub(crate) fn get_host_domain(host: &str) -> (usize, usize) {
    let host = host.trim_end_matches('.');
    if let Some((index, _)) = host.rmatch_indices('.').nth(3)
        && host[index + 1..].parse::<std::net::Ipv4Addr>().is_ok()
    {
        return (index + 1, host.len());
    }
    if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return domain_resolver().get_host_domain(&host.to_ascii_lowercase());
    }
    domain_resolver().get_host_domain(host)
}

pub(crate) fn is_public_suffix(domain: &str) -> bool {
    if domain.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return domain_resolver().is_public_suffix(&domain.to_ascii_lowercase());
    }
    domain_resolver().is_public_suffix(domain)
}

fn domain_resolver() -> &'static dyn ResolvesDomain {
    #[cfg(not(feature = "embedded-domain-resolver"))]
    return DOMAIN_RESOLVER.get().expect("An external domain resolver must be set when the `embedded-domain-resolver` feature is disabled.").as_ref();
    #[cfg(feature = "embedded-domain-resolver")]
    &DefaultResolver
}

/// The entity prefix shared by a valid, lowercase DNS root and every descendant,
/// given the embedded public suffix resolver.
#[cfg(feature = "embedded-domain-resolver")]
pub fn stable_entity_prefix(root: &str) -> Option<&str> {
    use addr::{parser::DomainName, psl::List};
    use psl_types::List as _;

    let suffix = List.parse_domain_name(root).ok()?.suffix();
    let mut labels = root.as_bytes().rsplit(|byte| *byte == b'.');
    let mut needs_child = false;
    // If lookup did not ask for another label, any descendants yield the same suffix.
    let suffix_info = List.find(std::iter::from_fn(|| {
        let label = labels.next();
        needs_child |= label.is_none();
        label
    }));
    if needs_child || suffix_info.len != suffix.len() {
        return None;
    }
    root.strip_suffix(suffix)?.strip_suffix('.')
}

pub(crate) fn entity_prefix<'a>(host: &'a str, domain: &str) -> Option<&'a str> {
    let host = host.trim_end_matches('.');
    let domain = domain.trim_end_matches('.');
    let (_, suffix) = domain.split_once('.')?;
    if (host == domain && is_public_suffix(domain))
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok()
    {
        return None;
    }
    host.strip_suffix(suffix)?.strip_suffix('.')
}

/// Return the string representation of the host (domain or IP address) for
/// this URL, if any together with the URL.
///
/// As part of hostname parsing, punycode decoding is used to convert URLs with
/// UTF characters to plain ASCII ones.  Serialisation then contains this
/// decoded URL that is used for further matching.
pub fn parse_url(url: &str) -> Option<RequestUrl> {
    let parsed = parser::Hostname::parse(url).ok();
    parsed.and_then(|h| match h.host_str() {
        Some(host) => Some(RequestUrl {
            url: h.url_str().to_owned(),
            schema_end: h.scheme_end,
            hostname_pos: (h.host_start, h.host_end),
            domain: get_host_domain(h.canonical_host.as_deref().unwrap_or(host)),
            canonical_host: h.canonical_host,
        }),
        _ => None,
    })
}

#[cfg(all(test, feature = "embedded-domain-resolver"))]
mod embedded_domain_resolver_tests {
    use super::*;

    #[test]
    fn test_get_host_domain() {
        fn domain(host: &str) -> &str {
            let resolver = DefaultResolver;
            let (a, b) = resolver.get_host_domain(host);
            &host[a..b]
        }
        assert_eq!(domain("www.google.com"), "google.com");
        assert_eq!(domain("google.com."), "google.com.");
        assert_eq!(domain("a.b.co.uk"), "b.co.uk");
        assert_eq!(domain("foo.bar"), "foo.bar");
    }
}
