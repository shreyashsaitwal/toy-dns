use std::net::UdpSocket;

use toy_dns::query::build_query;
use toy_dns::types::RecordType;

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
    let response = &buf[..size];
}
