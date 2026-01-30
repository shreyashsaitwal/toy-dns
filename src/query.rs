use std::mem;

use bytes::{BufMut, Bytes, BytesMut};

use crate::types::{DnsHeader, DnsQuestion, RecordClass, RecordType};

impl From<RecordType> for u16 {
    fn from(val: RecordType) -> Self {
        match val {
            RecordType::A => 1,
            RecordType::NS => 2,
            RecordType::MD => 3,
            RecordType::MF => 4,
            RecordType::CNAME => 5,
            RecordType::SOA => 6,
            RecordType::MB => 7,
            RecordType::MG => 8,
            RecordType::MR => 9,
            RecordType::NULL => 10,
            RecordType::WKS => 11,
            RecordType::PTR => 12,
            RecordType::HINFO => 13,
            RecordType::MINFO => 14,
            RecordType::MX => 15,
            RecordType::TXT => 16,
            RecordType::Unknown(n) => n,
        }
    }
}

impl From<RecordClass> for u16 {
    fn from(val: RecordClass) -> Self {
        match val {
            RecordClass::IN => 1,
            RecordClass::CS => 2,
            RecordClass::CH => 3,
            RecordClass::HS => 4,
            RecordClass::Unknown(n) => n,
        }
    }
}

pub trait ToBytes {
    /// Returns the big-endian byte representation of the implementor.
    fn to_be_bytes(&self) -> Bytes;
}

impl ToBytes for DnsHeader {
    fn to_be_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(mem::size_of::<Self>());
        buf.put_u16(self.id);
        buf.put_u16(self.flags);
        buf.put_u16(self.num_questions);
        buf.put_u16(self.num_answers);
        buf.put_u16(self.num_authorities);
        buf.put_u16(self.num_additionals);
        buf.freeze()
    }
}

impl ToBytes for DnsQuestion {
    fn to_be_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.name.len() + 2 + 2);
        buf.extend_from_slice(&self.name);
        buf.put_u16(self.r#type.into());
        buf.put_u16(self.class.into());
        buf.freeze()
    }
}

/// Encodes `domain_name` into DNS wire format.
///
/// The DNS wire format is just the sequence of the DNS name parts ("www",
/// "google", "com") as bytes where each part is prefixed with its length.
///
/// For instance, "google.com" encodes into b"\x06google\x03com\x00", i.e.,
/// [0x06, 0x67, 0x6F, 0x6F, 0x67, 0x6C, 0x65, 0x03, 0x63, 0x6F, 0x6D, 0x00]
fn encode_domain_name(domain_name: &str) -> Bytes {
    assert!(domain_name.is_ascii());

    // +1 for length bytes, which are num(dots) + 1
    // +1 for the terminator byte 0x00
    let mut buf = BytesMut::with_capacity(domain_name.len() + 1 + 1);

    for part in domain_name.split('.') {
        // The length of each part can only be 63 or less
        assert!(part.len() <= 63, "DNS label too long");
        buf.put_u8(part.len() as u8);
        buf.extend_from_slice(part.as_bytes());
    }
    buf.put_u8(0x00);

    buf.freeze()
}

/// Constructs a complete DNS query message consisting of the `DnsHeader` and
/// `DnsQuestion` section, ready to be sent to a DNS resolver.
pub fn build_query(domain_name: &str, record_type: RecordType) -> Bytes {
    // RD (recursion desired) flag. If set, the server pursues the query recursively.
    // According to RFC 1035, the RD bit is the 9th bit from the right in the
    // flags section of the header.
    // RFC 1035: (https://datatracker.ietf.org/doc/html/rfc1035#section-4.1.1)
    //
    // By left shifting 1 by 8, we get a binary number that has 1 at its 9th
    // position from the right and 0 everywhere else.
    const RECURSION_DESIRED: u16 = 1u16 << 8; // equivalent of 0b1_0000_0000

    // +2 because `encode_dns_name` results in 2 extra bytes
    let mut buf =
        BytesMut::with_capacity(mem::size_of::<DnsHeader>() + (domain_name.len() + 4) + 2);

    let id = rand::random_range(0..u16::MAX);
    let header = DnsHeader {
        id,
        flags: RECURSION_DESIRED,
        num_questions: 1,
        num_answers: 0,
        num_authorities: 0,
        num_additionals: 0,
    };
    buf.extend_from_slice(&header.to_be_bytes());

    let name = encode_domain_name(domain_name);
    let question = DnsQuestion {
        name,
        r#type: record_type,
        class: RecordClass::IN,
    };
    buf.extend_from_slice(&question.to_be_bytes());

    buf.freeze()
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use crate::query::{ToBytes, encode_domain_name};
    use crate::types::{DnsHeader, DnsQuestion, RecordClass, RecordType};

    #[test]
    fn dns_name_encoding_works() {
        assert_eq!(
            encode_domain_name("rust-lang.org"),
            Bytes::from_static(b"\x09rust-lang\x03org\x00")
        );
        assert_eq!(
            encode_domain_name("example.com"),
            Bytes::from_static(b"\x07example\x03com\x00")
        );
        assert_eq!(
            encode_domain_name("google.com"),
            Bytes::from_static(b"\x06google\x03com\x00")
        );
        assert_eq!(
            encode_domain_name("amazon.in"),
            Bytes::from_static(b"\x06amazon\x02in\x00")
        );
    }

    #[test]
    fn dns_header_into_be_bytes_works() {
        let header = DnsHeader {
            id: 0x1314,
            flags: 0,
            num_questions: 1,
            num_answers: 0,
            num_authorities: 0,
            num_additionals: 0,
        };
        assert_eq!(
            header.to_be_bytes(),
            Bytes::from_static(b"\x13\x14\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        );
    }

    #[test]
    fn dns_question_into_be_bytes_works() {
        let question = DnsQuestion {
            name: Bytes::from_static(b"\x06google\x03com\x00"),
            r#type: RecordType::A,
            class: RecordClass::IN,
        };
        assert_eq!(
            question.to_be_bytes(),
            Bytes::from_static(b"\x06google\x03com\x00\x00\x01\x00\x01")
        );
    }
}
