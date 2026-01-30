use std::io::Cursor;
use std::net::{Ipv4Addr, UdpSocket};

use bytes::Bytes;
use toy_dns::parser::FromBytesCursor;
use toy_dns::query;
use toy_dns::types::{DnsPacket, RecordClass, RecordType};

fn main() {
    let query = query::build_query("kodular.com", RecordType::A);

    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket
        .send_to(&query, "8.8.8.8:53")
        .expect("failed to query DNS resolver");
    let mut buf = [0u8; 1024];
    let (size, _src) = socket
        .recv_from(&mut buf)
        .expect("failed to recieve response");

    let response = Bytes::copy_from_slice(&buf[..size]);
    let mut response_cursor = Cursor::new(response);

    let packet = DnsPacket::from_bytes_cursor(&mut response_cursor);
    println!("{:#?}", packet);

    for ans in packet.answers {
        if ans.class == RecordClass::IN as u16 {
            let ip = Ipv4Addr::from_octets([ans.data[0], ans.data[1], ans.data[2], ans.data[3]]);
            println!("{ip}");
        }
    }
}
