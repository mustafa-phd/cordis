use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use cordis_integrity::ssrf::{
  IpClass, SsrfIpPolicy, classify_ip, classify_ipv4, classify_ipv6, is_blocked_ip, is_blocked_ip_for_policy, is_loopback_ip, is_private_ip, is_private_ipv4, is_private_ipv6, normalize_ip,
};

fn v4(s: &str) -> Ipv4Addr {
  s.parse().unwrap()
}

fn v6(s: &str) -> Ipv6Addr {
  s.parse().unwrap()
}

#[test]
fn ipv4_iana_special_purpose_classification_and_boundaries() {
  let cases: &[(&str, IpClass)] = &[
    // Public
    ("1.1.1.1", IpClass::Public),
    ("8.8.8.8", IpClass::Public),
    ("9.255.255.255", IpClass::Public),
    ("11.0.0.0", IpClass::Public),
    ("100.63.255.255", IpClass::Public),
    ("100.128.0.0", IpClass::Public),
    ("169.253.255.255", IpClass::Public),
    ("169.255.0.0", IpClass::Public),
    ("172.15.255.255", IpClass::Public),
    ("172.32.0.0", IpClass::Public),
    ("192.0.1.1", IpClass::Public),
    ("192.0.3.1", IpClass::Public),
    ("198.17.255.255", IpClass::Public),
    ("198.20.0.0", IpClass::Public),
    ("198.51.99.255", IpClass::Public),
    ("203.0.112.255", IpClass::Public),
    ("223.255.255.255", IpClass::Public),
    // Unspecified (0.0.0.0/8)
    ("0.0.0.0", IpClass::Unspecified),
    ("0.255.255.255", IpClass::Unspecified),
    // Private (RFC 1918)
    ("10.0.0.0", IpClass::Private),
    ("10.255.255.255", IpClass::Private),
    ("172.16.0.0", IpClass::Private),
    ("172.31.255.255", IpClass::Private),
    ("192.168.0.0", IpClass::Private),
    ("192.168.255.255", IpClass::Private),
    // Loopback (127.0.0.0/8)
    ("127.0.0.1", IpClass::Loopback),
    ("127.255.255.255", IpClass::Loopback),
    // CGNAT (100.64.0.0/10)
    ("100.64.0.0", IpClass::CarrierGradeNat),
    ("100.127.255.255", IpClass::CarrierGradeNat),
    // Link-Local (169.254.0.0/16)
    ("169.254.0.1", IpClass::LinkLocal),
    ("169.254.169.254", IpClass::LinkLocal),
    // Reserved (192.0.0.0/24, 240.0.0.0/4 except broadcast)
    ("192.0.0.0", IpClass::Reserved),
    ("192.0.0.255", IpClass::Reserved),
    ("240.0.0.0", IpClass::Reserved),
    ("255.255.255.254", IpClass::Reserved),
    // Documentation (TEST-NET-1/2/3)
    ("192.0.2.0", IpClass::Documentation),
    ("198.51.100.1", IpClass::Documentation),
    ("203.0.113.42", IpClass::Documentation),
    // Benchmarking (198.18.0.0/15)
    ("198.18.0.0", IpClass::Benchmarking),
    ("198.19.255.255", IpClass::Benchmarking),
    // Multicast (224.0.0.0/4)
    ("224.0.0.1", IpClass::Multicast),
    ("239.255.255.255", IpClass::Multicast),
    // Broadcast
    ("255.255.255.255", IpClass::Broadcast),
  ];

  for &(addr, expected) in cases {
    let ip = v4(addr);
    assert_eq!(classify_ipv4(ip), expected, "classify_ipv4({addr})");
    assert_eq!(classify_ip(IpAddr::V4(ip)), expected, "classify_ip({addr})");
    assert_eq!(is_private_ipv4(ip), !expected.is_public(), "is_private_ipv4({addr})");
    assert_eq!(is_private_ip(IpAddr::V4(ip)), !expected.is_public(), "is_private_ip({addr})");
  }
}

#[test]
fn ipv6_iana_special_purpose_classification_including_extended_prefixes() {
  let cases: &[(&str, IpClass)] = &[
    // Public
    ("2606:4700:4700::1111", IpClass::Public),
    ("2001:4860:4860::8888", IpClass::Public),
    ("2003::1", IpClass::Public),
    ("3fff:1000::1", IpClass::Public),
    ("5f01::1", IpClass::Public),
    ("2001:2:1::1", IpClass::Public),
    ("2001:40::1", IpClass::Public),
    // Unspecified & Loopback
    ("::", IpClass::Unspecified),
    ("::1", IpClass::Loopback),
    // IPv4-mapped & IPv4-compatible
    ("::ffff:127.0.0.1", IpClass::Loopback),
    ("::ffff:10.0.0.1", IpClass::Private),
    ("::ffff:1.1.1.1", IpClass::Public),
    ("::127.0.0.1", IpClass::Loopback),
    ("::10.0.0.1", IpClass::Private),
    // IPv4-translated (::ffff:0:0:0/96)
    ("::ffff:0:1.1.1.1", IpClass::Reserved),
    // Discard (100::/64)
    ("100::1", IpClass::Discard),
    // NAT64 well-known (64:ff9b::/96) & local-use (64:ff9b:1::/48)
    ("64:ff9b::10.0.0.1", IpClass::Private),
    ("64:ff9b::127.0.0.1", IpClass::Loopback),
    ("64:ff9b::1.1.1.1", IpClass::Reserved),
    ("64:ff9b:1::1", IpClass::Private),
    // Teredo (2001::/32) — client IPv4 is bitwise-inverted in low 32 bits
    ("2001:0000:4136:e378:8000:63bf:f5ff:fffe", IpClass::Private),  // ~0xf5fffffe = 10.0.0.1
    ("2001:0000:4136:e378:8000:63bf:fefe:fefe", IpClass::Reserved), // ~0xfefefefe = 1.1.1.1
    // 6to4 (2002::/16)
    ("2002:0a00:0001::1", IpClass::Private),
    ("2002:7f00:0001::1", IpClass::Loopback),
    ("2002:0101:0101::1", IpClass::Reserved),
    // Documentation (2001:db8::/32 and 3fff::/20)
    ("2001:db8::1", IpClass::Documentation),
    ("3fff::1", IpClass::Documentation),
    ("3fff:0fff:ffff::1", IpClass::Documentation),
    // Benchmarking (2001:2::/48)
    ("2001:2::1", IpClass::Benchmarking),
    // IANA Reserved special-purpose blocks
    ("2001:10::1", IpClass::Reserved),
    ("2001:20::1", IpClass::Reserved),
    ("2001:30::1", IpClass::Reserved),
    ("5f00::1", IpClass::Reserved),
    ("fe00::1", IpClass::Reserved),
    ("fe7f:ffff::1", IpClass::Reserved),
    // ULA (fc00::/7), Site-local (fec0::/10), Link-local (fe80::/10), Multicast (ff00::/8)
    ("fc00::1", IpClass::Private),
    ("fd12:3456::1", IpClass::Private),
    ("fec0::1", IpClass::Private),
    ("fe80::1", IpClass::LinkLocal),
    ("ff02::1", IpClass::Multicast),
  ];

  for &(addr, expected) in cases {
    let ip = v6(addr);
    assert_eq!(classify_ipv6(ip), expected, "classify_ipv6({addr})");
    assert_eq!(classify_ip(IpAddr::V6(ip)), expected, "classify_ip({addr})");
    assert_eq!(is_private_ipv6(ip), !expected.is_public(), "is_private_ipv6({addr})");
    assert_eq!(is_private_ip(IpAddr::V6(ip)), !expected.is_public(), "is_private_ip({addr})");
  }

  // Verify all 12 IpClass::reason() labels.
  assert_eq!(IpClass::Public.reason(), "public");
  assert_eq!(IpClass::Loopback.reason(), "loopback");
  assert_eq!(IpClass::Private.reason(), "private");
  assert_eq!(IpClass::LinkLocal.reason(), "link-local");
  assert_eq!(IpClass::Unspecified.reason(), "unspecified");
  assert_eq!(IpClass::Multicast.reason(), "multicast");
  assert_eq!(IpClass::Broadcast.reason(), "broadcast");
  assert_eq!(IpClass::Discard.reason(), "discard");
  assert_eq!(IpClass::Documentation.reason(), "documentation");
  assert_eq!(IpClass::CarrierGradeNat.reason(), "cgnat");
  assert_eq!(IpClass::Benchmarking.reason(), "benchmarking");
  assert_eq!(IpClass::Reserved.reason(), "reserved");
}

#[test]
fn ssrf_ip_policy_normalize_and_loopback_handling() {
  let public_v4 = IpAddr::V4(v4("1.1.1.1"));
  let loopback_v4 = IpAddr::V4(v4("127.0.0.1"));
  let private_v4 = IpAddr::V4(v4("10.0.0.1"));
  let unspec_v4 = IpAddr::V4(v4("0.0.0.0"));

  let public_v6 = IpAddr::V6(v6("2606:4700:4700::1111"));
  let loopback_v6 = IpAddr::V6(v6("::1"));
  let mapped_loopback = IpAddr::V6(v6("::ffff:127.0.0.1"));
  let mapped_public = IpAddr::V6(v6("::ffff:1.1.1.1"));
  let nat64_loopback = IpAddr::V6(v6("64:ff9b::127.0.0.1"));
  let unspec_v6 = IpAddr::V6(v6("::"));

  // normalize_ip unwraps ::ffff:a.b.c.d only.
  assert_eq!(normalize_ip(mapped_loopback), loopback_v4);
  assert_eq!(normalize_ip(mapped_public), public_v4);
  assert_eq!(normalize_ip(loopback_v6), loopback_v6);
  assert!(is_loopback_ip(loopback_v4));
  assert!(is_loopback_ip(loopback_v6));
  assert!(is_loopback_ip(mapped_loopback));
  assert!(!is_loopback_ip(public_v4));

  // Default policy blocks loopback, private, and unspecified; allows public.
  assert_eq!(SsrfIpPolicy::default(), SsrfIpPolicy::DEFAULT);
  for ip in [public_v4, public_v6, mapped_public] {
    assert!(!SsrfIpPolicy::DEFAULT.is_blocked(ip));
    assert!(!is_blocked_ip(ip, false));
  }
  for ip in [loopback_v4, loopback_v6, mapped_loopback, nat64_loopback, private_v4, unspec_v4, unspec_v6] {
    assert!(SsrfIpPolicy::DEFAULT.is_blocked(ip), "DEFAULT must block {ip}");
    assert!(is_blocked_ip(ip, false), "is_blocked_ip(false) must block {ip}");
  }

  // ALLOW_LOOPBACK allows direct loopback (v4, ::1, ::ffff:127.0.0.1) but still blocks embedded NAT64 loopback, private, and unspecified.
  for ip in [loopback_v4, loopback_v6, mapped_loopback] {
    assert!(!SsrfIpPolicy::ALLOW_LOOPBACK.is_blocked(ip), "ALLOW_LOOPBACK must allow {ip}");
    assert!(!is_blocked_ip(ip, true), "is_blocked_ip(true) must allow {ip}");
  }
  assert!(SsrfIpPolicy::ALLOW_LOOPBACK.is_blocked(nat64_loopback));
  assert!(SsrfIpPolicy::ALLOW_LOOPBACK.is_blocked(private_v4));
  assert!(SsrfIpPolicy::ALLOW_LOOPBACK.is_blocked(unspec_v4));
  assert!(SsrfIpPolicy::ALLOW_LOOPBACK.is_blocked(unspec_v6));

  // ALLOW_ALL allows private & loopback (including NAT64 loopback) but ALWAYS blocks unspecified.
  assert!(!SsrfIpPolicy::ALLOW_ALL.is_blocked(private_v4));
  assert!(!SsrfIpPolicy::ALLOW_ALL.is_blocked(nat64_loopback));
  assert!(SsrfIpPolicy::ALLOW_ALL.is_blocked(unspec_v4));
  assert!(SsrfIpPolicy::ALLOW_ALL.is_blocked(unspec_v6));
  assert_eq!(SsrfIpPolicy::new(false, false).is_blocked(loopback_v4), is_blocked_ip_for_policy(loopback_v4, false, false));
  assert!(SsrfIpPolicy::new(false, false).is_blocked(loopback_v4));
}
