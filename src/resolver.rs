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
    'resolve_loop: loop {
        println!("Querying {} for {}", nameserver, domain_name);

        let mut response = send_query(&nameserver, domain_name, record_type);
        let packet = DnsPacket::from_bytes_cursor(&mut response);

        if let Some(ip) = get_data(&packet.answers, RecordType::A) {
            let octets: [u8; 4] = ip[..4]
                .try_into()
                .expect("RecordType::A must contain exactly 4 bytes");
            let ip = Ipv4Addr::from_octets(octets);
            return Some(ip);
        }

        if let Some(cname) = get_data(&packet.answers, RecordType::CNAME) {
            let domain = String::from_utf8(cname.to_vec()).expect("failed to decode cname domain");
            return resolve(&domain, record_type);
        }

        for rec in packet
            .authorities
            .iter()
            .filter(|rec| rec.r#type == RecordType::NS)
        {
            let ns_domain = &rec.data;
            let glue_ip = packet
                .additionals
                .iter()
                .find(|a| a.name == ns_domain && a.r#type == RecordType::A)
                .map(|a| &a.data);

            if let Some(ip) = glue_ip {
                let octets: [u8; 4] = ip[..4]
                    .try_into()
                    .expect("RecordType::A must contain exactly 4 bytes");
                let ip = Ipv4Addr::from_octets(octets);
                nameserver = ip.to_string();
                continue 'resolve_loop;
            }
        }

        if let Some(ns) = get_data(&packet.authorities, RecordType::NS) {
            let domain =
                String::from_utf8(ns.to_vec()).expect("failed to decode nameserver domain");
            if let Some(ip) = resolve(&domain, RecordType::A) {
                nameserver = ip.to_string();
                continue;
            }
        }

        return None;
    }
}

fn get_data(records: &Vec<DnsRecord>, record_type: RecordType) -> Option<Bytes> {
    records
        .iter()
        .find(|rec| rec.r#type.eq(&record_type))
        .map(|rec| rec.data.clone())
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
