use std::{
    io::Cursor,
    net::{Ipv4Addr, UdpSocket},
};

use bytes::Bytes;

use crate::{
    parser::FromBytesCursor,
    query,
    types::{DnsPacket, DnsRecord, RecordType},
};

pub fn resolve(domain_name: &str, record_type: RecordType) -> Option<Ipv4Addr> {
    let mut nameserver = "198.41.0.4".to_string();
    loop {
        println!("Querying {} for {}", nameserver, domain_name);
        let mut response = send_query(&nameserver, domain_name, record_type);
        let packet = DnsPacket::from_bytes_cursor(&mut response);
        if let Some(ip) = get_ip(&packet.answers) {
            let octets: [u8; 4] = ip[..4]
                .try_into()
                .expect("a record must contain exactly 4 bits");
            let ip = Ipv4Addr::from_octets(octets);
            return Some(ip);
        } else if let Some(ns_ip) = get_ip(&packet.additionals) {
            let octets: [u8; 4] = ns_ip[..4]
                .try_into()
                .expect("a record must contain exactly 4 bits");
            let ip = Ipv4Addr::from_octets(octets);
            nameserver = ip.to_string();
        } else if let Some(ns) = get_ns(&packet.authorities) {
            let domain = String::from_utf8(ns.to_vec()).expect("failed to decode namesever domain");
            if let Some(ip) = resolve(&domain, record_type) {
                nameserver = ip.to_string();
            } else {
                return None;
            }
        } else {
            return None;
        }
    }
}

fn get_ip(records: &Vec<DnsRecord>) -> Option<Bytes> {
    for rec in records {
        if let RecordType::A = rec.r#type {
            return Some(rec.data.clone());
        }
    }
    None
}

fn get_ns(records: &Vec<DnsRecord>) -> Option<Bytes> {
    for rec in records {
        if let RecordType::NS = rec.r#type {
            return Some(rec.data.clone());
        }
    }
    None
}

fn send_query(ip_addr: &str, domain: &str, record_type: RecordType) -> Cursor<Bytes> {
    let query = query::build_query(domain, record_type);

    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket
        .send_to(&query, format!("{ip_addr}:53"))
        .expect("failed to query DNS resolver");
    let mut buf = [0u8; 1024];
    let (size, _src) = socket
        .recv_from(&mut buf)
        .expect("failed to recieve response");

    let response = Bytes::copy_from_slice(&buf[..size]);
    let response = Cursor::new(response);
    response
}
