use toy_dns::query::{build_query, encode_dns_name};
use toy_dns::{DnsHeader, IntoBytes, RecordType};

fn main() {
    let header = DnsHeader {
        id: 0x1314,
        flags: 0,
        num_questions: 1,
        num_answers: 0,
        num_authorities: 0,
        num_additionals: 0,
    };
    let bytes = header.into_be_bytes();
    println!("{bytes:X?}");
    println!("{:02X?}", encode_dns_name("google.com"));
    println!("{:02X?}", b"\x06google\x03com\x00");
    let n: u16 = 1u16 << 8u16;
    println!("{:?}", n.to_be_bytes());

    let query = build_query("www.example.com", RecordType::A);
    println!("{:X?}", query);
}
