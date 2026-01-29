use std::io::Cursor;
use std::net::UdpSocket;

use bytes::Bytes;
use toy_dns::parser::FromBytesCursor;
use toy_dns::query::build_query;
use toy_dns::types::{DnsHeader, DnsQuestion, DnsRecord, RecordType};

fn main() {
    let query = build_query("example.com", RecordType::A);

    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket
        .send_to(query.as_slice(), "8.8.8.8:53")
        .expect("failed to query DNS resolver");
    let mut buf = [0u8; 1024];
    let (size, _src) = socket
        .recv_from(&mut buf)
        .expect("failed to recieve response");

    let response = Bytes::copy_from_slice(&buf[..size]);
    let mut response_cursor = Cursor::new(response);

    let header = DnsHeader::from_bytes_cursor(&mut response_cursor);
    println!("{:?}", header);

    let question = DnsQuestion::from_bytes_cursor(&mut response_cursor);
    println!("{:?}", question);

    let record = DnsRecord::from_bytes_cursor(&mut response_cursor);
    println!("{:?}", record);
    // println!("{:?}", String::from_utf8_lossy(record.data.as_slice()));
    println!("{:?}", record.name);
}
