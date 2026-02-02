use std::io::Cursor;
use std::net::{Ipv4Addr, UdpSocket};

use bytes::Bytes;
use toy_dns::parser::FromBytesCursor;
use toy_dns::query;
use toy_dns::types::{DnsPacket, RecordClass, RecordType};

fn main() {
    // let mut response = send_query("198.41.0.4", "www.facebook.com", RecordType::A);

    // let packet = DnsPacket::from_bytes_cursor(&mut response);
    // println!("{:#?}", packet);

    // for ans in packet.answers {
    //     if let RecordClass::IN = ans.class {
    //         let octets: [u8; 4] = ans.data[..4]
    //             .try_into()
    //             .expect("a record must contain exactly 4 bits");
    //         let ip = Ipv4Addr::from_octets(octets);
    //         println!("{ip}");
    //     }
    // }

    let ip = toy_dns::resolver::resolve("www.facebook.com", RecordType::A);
    println!("{:?}", ip.unwrap());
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
