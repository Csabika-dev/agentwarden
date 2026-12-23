//! Which site name this PC looked up for an address, from Windows' own memory of looked-up
//! names (the DNS cache). Nothing is looked up and nothing is sent.
//!
//! That memory also holds every site the person visits, so it is never listed. The caller
//! says which names it has a reason to ask about and which addresses it wants to know; what
//! comes back is only which of those names leads to which of those addresses. Everything else
//! an answer holds is dropped here and reaches no log, no file and no error message.
//!
//! Checked against Microsoft's documentation on 2026-12-23, and tried as an ordinary user on
//! Windows 11 (26H2):
//! - `DnsQuery_W` with `DNS_QUERY_NO_WIRE_QUERY` "directs DNS to perform a query on the local
//!   cache only". Tried with 300 names nobody had looked up: 9701 ("does not exist") for each,
//!   and this PC sent no UDP packet meanwhile.
//! - The three other options keep a name without a dot from being asked for in the local
//!   network (NetBIOS, multicast) and from getting this PC's own domain added.
//! - The list that comes back belongs to the caller, who frees it with `DnsFree` and
//!   `DnsFreeRecordList`.
//! - An ordinary user can no longer list the cache: `ipconfig /displaydns` answers "The
//!   requested operation requires elevation." That is Microsoft's decision, and no way around
//!   it is used here.
//! - What is asked for is the name a program looked up. When that is an alias
//!   (`www.shop.example` for `d3.cdn.example`), the answer holds the address of the target, so
//!   the name the person knows is the one that is found.
//!
//! On Linux and macOS an ordinary user cannot ask such a memory: there are no names.
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

/// Whether this system can say which name was looked up for an address.
pub const AVAILABLE: bool = cfg!(windows);

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Answer {
    /// The names that lead to a wanted address, in the order they were asked about.
    pub found: Vec<(IpAddr, String)>,
    /// How many names were asked about.
    pub asked: usize,
    /// The time was over before every name had its turn.
    pub cut_short: bool,
}

/// Which of `names` this PC looked up lately and got one of the `wanted` addresses for. Asks
/// about at most `MAX_ASKED` plain names and starts no new question after `at_most`.
///
/// Call it where waiting does no harm: Windows answers one question in about a thousandth of a
/// second, but nothing can interrupt one that hangs.
#[cfg(windows)]
pub fn names_for(names: &[String], wanted: &HashSet<IpAddr>, at_most: Duration) -> Answer {
    imp::names_for(names, wanted, at_most)
}

#[cfg(not(windows))]
pub fn names_for(_names: &[String], _wanted: &HashSet<IpAddr>, _at_most: Duration) -> Answer {
    Answer::default()
}

#[cfg(windows)]
mod imp {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::null_mut;
    use std::time::{Duration, Instant};

    use warden_core::netwatch::{clean_host, MAX_ASKED};
    use windows_sys::Win32::NetworkManagement::Dns::{
        DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_AAAA_DATA, DNS_A_DATA, DNS_QUERY_NO_MULTICAST, DNS_QUERY_NO_NETBT, DNS_QUERY_NO_WIRE_QUERY, DNS_QUERY_TREAT_AS_FQDN, DNS_RECORDA, DNS_RECORDW, DNS_TYPE_A,
        DNS_TYPE_AAAA,
    };

    use super::Answer;

    /// The local cache and nothing else, and the name exactly as it is given.
    const CACHE_ONLY: u32 = DNS_QUERY_NO_WIRE_QUERY | DNS_QUERY_NO_NETBT | DNS_QUERY_NO_MULTICAST | DNS_QUERY_TREAT_AS_FQDN;
    /// Records read from one answer, at most. Sites have up to a dozen or so.
    const MAX_RECORDS: usize = 64;

    /// The records of one answer. Given back to Windows once, whatever happens in between.
    struct Records(*mut DNS_RECORDA);
    impl Drop for Records {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the list came from `DnsQuery_W`, nothing points into it any more, and it is freed once.
                unsafe { DnsFree(self.0.cast(), DnsFreeRecordList) };
            }
        }
    }

    /// The addresses Windows remembers for `name`, or its error number (9701: it knows none).
    pub fn remembered(name: &str, kind: u16) -> Result<Vec<IpAddr>, u32> {
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut list = Records(null_mut());
        // SAFETY: `wide` ends with a zero and lives until after the call, the two reserved
        // pointers are null as documented, and `list` is a valid place for the answer.
        let rc = unsafe { DnsQuery_W(wide.as_ptr(), kind, CACHE_ONLY, null_mut(), &mut list.0, null_mut()) };
        if rc != 0 {
            return Err(rc);
        }
        let mut out = Vec::new();
        // The wide function fills the wide form of the record; the crate names only the other one.
        let mut next: *const DNS_RECORDW = list.0.cast();
        for _ in 0..MAX_RECORDS {
            // SAFETY: null, or a record of the list, which `list` keeps alive.
            let Some(r) = (unsafe { next.as_ref() }) else { break };
            next = r.pNext;
            // SAFETY: the two lowest bits of the flags are always set (which part of a DNS answer
            // the record is from). The last two parts are about name servers, not about the site.
            if unsafe { r.Flags.DW } & 3 > 1 {
                continue;
            }
            match (r.wType, r.wDataLength as usize) {
                // SAFETY: the record says it is an IPv4 address and holds that many bytes.
                (DNS_TYPE_A, n) if n >= size_of::<DNS_A_DATA>() => out.push(Ipv4Addr::from(unsafe { r.Data.A.IpAddress }.to_ne_bytes()).into()),
                // SAFETY: the same for an IPv6 address.
                (DNS_TYPE_AAAA, n) if n >= size_of::<DNS_AAAA_DATA>() => out.push(Ipv6Addr::from(unsafe { r.Data.AAAA.Ip6Address.IP6Byte }).into()),
                _ => {}
            }
        }
        Ok(out)
    }

    pub fn names_for(names: &[String], wanted: &HashSet<IpAddr>, at_most: Duration) -> Answer {
        let started = Instant::now();
        let mut answer = Answer::default();
        let kinds: Vec<u16> = [(DNS_TYPE_A, wanted.iter().any(IpAddr::is_ipv4)), (DNS_TYPE_AAAA, wanted.iter().any(IpAddr::is_ipv6))].into_iter().filter(|(_, any)| *any).map(|(kind, _)| kind).collect();
        if kinds.is_empty() {
            return answer;
        }
        // A name reaches Windows only in the plain spelling, so none can be read as anything else there.
        for name in names.iter().filter(|n| clean_host(n).as_ref() == Some(n)).take(MAX_ASKED) {
            if started.elapsed() >= at_most {
                answer.cut_short = true;
                break;
            }
            answer.asked += 1;
            for kind in &kinds {
                for ip in remembered(name, *kind).unwrap_or_default() {
                    if wanted.contains(&ip) && !answer.found.iter().any(|(at, n)| *at == ip && n == name) {
                        answer.found.push((ip, name.clone()));
                    }
                }
            }
        }
        answer
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Instant;
    use warden_core::netwatch::MAX_ASKED;
    use windows_sys::Win32::NetworkManagement::Dns::{DNS_TYPE_A, DNS_TYPE_AAAA};

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|n| n.to_string()).collect()
    }

    const LONG: Duration = Duration::from_secs(60);
    /// Windows' "DNS record does not exist": the answer for a name that is not in the cache.
    /// A DNS server that was asked would have said 9003 ("DNS name does not exist"), and
    /// without a network connection the error would be a time that ran out.
    const NOT_REMEMBERED: u32 = 9701;

    #[test]
    fn a_name_this_pc_knows_is_found_for_its_address_and_nothing_else_is() {
        // Windows always knows `localhost`, without a network connection.
        let (v4, v6): (IpAddr, IpAddr) = (Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into());
        if imp::remembered("localhost", DNS_TYPE_A).ok() != Some(vec![v4]) {
            eprintln!("skipped: the DNS cache of this PC does not answer for localhost (is the service \"DNS Client\" off?)");
            return;
        }
        let asked = names(&["not-looked-up.invalid", "localhost", "LocalHost", "", "two words", "a\0b", &"a".repeat(300)]);
        let of = |wanted: &[IpAddr]| names_for(&asked, &wanted.iter().copied().collect(), LONG);
        assert_eq!(of(&[v4]), Answer { found: vec![(v4, "localhost".into())], asked: 2, cut_short: false }, "only plain names are asked about, and each is asked about once");
        if imp::remembered("localhost", DNS_TYPE_AAAA).ok() == Some(vec![v6]) {
            assert_eq!(of(&[v4, v6]).found, [(v4, "localhost".into()), (v6, "localhost".into())]);
            assert_eq!(of(&[v6]).found, [(v6, "localhost".into())]);
        }
        // Privacy: `localhost` is in the cache here too, but nobody asked for its address. That it is there is not told.
        assert_eq!(of(&["203.0.113.7".parse().unwrap()]), Answer { found: vec![], asked: 2, cut_short: false });
        assert_eq!(of(&[]), Answer::default(), "without an address nothing is asked at all");
    }

    #[test]
    fn only_the_cache_is_asked_never_a_server() {
        let me = std::process::id();
        for i in 0..20 {
            for kind in [DNS_TYPE_A, DNS_TYPE_AAAA] {
                assert_eq!(imp::remembered(&format!("aw{me}-{i}.invalid"), kind), Err(NOT_REMEMBERED));
            }
            // A name without a dot: not asked for in the local network either.
            assert_eq!(imp::remembered(&format!("aw{me}-{i}"), DNS_TYPE_A), Err(NOT_REMEMBERED));
        }
    }

    #[test]
    fn it_is_quick_and_bounded() {
        let wanted: HashSet<IpAddr> = ["203.0.113.7".parse().unwrap(), "2001:db8::7".parse().unwrap()].into();
        let many: Vec<String> = (0..MAX_ASKED + 50).map(|i| format!("aw{}-n{i}.invalid", std::process::id())).collect();
        let started = Instant::now();
        let a = names_for(&many, &wanted, LONG);
        let took = started.elapsed();
        eprintln!("{} names, IPv4 and IPv6: {took:?}", a.asked);
        assert_eq!((a.asked, a.cut_short), (MAX_ASKED, false), "more names than that are not asked about");
        // 0.3 to 1.5 s here, depending on what else the PC is doing. The limit is far from that.
        assert!(took < Duration::from_secs(20), "took {took:?}");
        // When the time is over no further question is started.
        assert_eq!(names_for(&many, &wanted, Duration::ZERO), Answer { found: vec![], asked: 0, cut_short: true });
    }
}
