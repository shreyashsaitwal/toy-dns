use toy_dns::{DnsHeader, IntoBytes};

/// Encodes `name` into DNS wire format.
/// 
/// The DNS wire format is just the sequence of the DNS name parts ("www", 
/// "google", "com") as bytes where each part is prefixed with its length.
/// 
/// For instance, "google.com" encodes into b"\x06google\x03com\x00", i.e.,  
/// [0x06, 0x67, 0x6F, 0x6F, 0x67, 0x6C, 0x65, 0x03, 0x63, 0x6F, 0x6D, 0x00]
fn encode_dns_name(name: &str) -> Vec<u8> {
    assert!(name.is_ascii());

    let mut buf = Vec::with_capacity(name.len() + 1 + 1);
    
    for part in name.split('.') {
        assert!(part.len() <= 63, "DNS label too long");
        buf.push(part.len() as u8);
        buf.extend_from_slice(part.as_bytes());
    }
    buf.push(0x00);

    buf
}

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
    println!("{:?}", n.to_be_bytes())
}
