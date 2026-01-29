use crate::types::{DnsHeader, DnsQuestion, RecordClass, RecordType};

pub trait ToBytes {
    /// Returns the big-endian byte representation of the implementor.
    fn to_be_bytes(&self) -> Vec<u8>;
}

impl ToBytes for DnsHeader {
    fn to_be_bytes(&self) -> Vec<u8> {
        let fields = vec![
            self.id,
            self.flags,
            self.num_questions,
            self.num_answers,
            self.num_authorities,
            self.num_additionals,
        ];
        let mut buf = Vec::new();
        for f in fields {
            // For network packets, integers are always encoded in big-endian
            buf.extend_from_slice(&f.to_be_bytes());
        }
        buf
    }
}

impl ToBytes for DnsQuestion {
    fn to_be_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(self.name.as_slice());
        buf.extend_from_slice(&self.r#type.to_be_bytes());
        buf.extend_from_slice(&self.class.to_be_bytes());
        buf
    }
}

/// Encodes `domain_name` into DNS wire format.
///
/// The DNS wire format is just the sequence of the DNS name parts ("www",
/// "google", "com") as bytes where each part is prefixed with its length.
///
/// For instance, "google.com" encodes into b"\x06google\x03com\x00", i.e.,
/// [0x06, 0x67, 0x6F, 0x6F, 0x67, 0x6C, 0x65, 0x03, 0x63, 0x6F, 0x6D, 0x00]
pub fn encode_dns_name(domain_name: &str) -> Vec<u8> {
    assert!(domain_name.is_ascii());

    let mut buf = Vec::with_capacity(domain_name.len() + 1 + 1);

    for part in domain_name.split('.') {
        // The length of each part can only be 63 or less
        assert!(part.len() <= 63, "DNS label too long");
        buf.push(part.len() as u8);
        buf.extend_from_slice(part.as_bytes());
    }
    buf.push(0x00);

    buf
}

/// Constructs a complete DNS query message consisting of the `DnsHeader` and
/// `DnsQuestion` section, ready to be sent to a DNS resolver.
pub fn build_query(domain_name: &str, record_type: RecordType) -> Vec<u8> {
    // RD (recursion desired) flag. If set, the server pursues the query recursively.
    // According to RFC 1035, the RD bit is the 9th bit from the right in the
    // flags section of the header.
    // RFC 1035: (https://datatracker.ietf.org/doc/html/rfc1035#section-4.1.1)
    //
    // By left shifting 1 by 8, we get a binary number that has 1 at its 9th
    // position from the right and 0 everywhere else.
    const RECURSION_DESIRED: u16 = 1u16 << 8; // equivalent of 0b1_0000_0000

    let id = rand::random_range(0..u16::MAX);
    let header = DnsHeader {
        id: id,
        flags: RECURSION_DESIRED,
        num_questions: 1,
        num_answers: 0,
        num_authorities: 0,
        num_additionals: 0,
    };

    let name = encode_dns_name(domain_name);
    let question = DnsQuestion {
        name: name,
        r#type: record_type as u16,
        class: RecordClass::IN as u16,
    };

    [header.to_be_bytes(), question.to_be_bytes()].concat()
}

#[cfg(test)]
mod tests {
    use crate::query::{encode_dns_name, ToBytes};
    use crate::types::{DnsHeader, DnsQuestion, RecordClass, RecordType};

    #[test]
    fn dns_name_encoding_works() {
        assert_eq!(
            encode_dns_name("rust-lang.org"),
            b"\x09rust-lang\x03org\x00"
        );
        assert_eq!(encode_dns_name("example.com"), b"\x07example\x03com\x00");
        assert_eq!(encode_dns_name("google.com"), b"\x06google\x03com\x00");
        assert_eq!(encode_dns_name("amazon.in"), b"\x06amazon\x02in\x00");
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
            b"\x13\x14\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        );
    }

    #[test]
    fn dns_question_into_be_bytes_works() {
        let question = DnsQuestion {
            name: b"\x06google\x03com\x00".to_vec(),
            r#type: RecordType::A as u16,
            class: RecordClass::IN as u16,
        };
        assert_eq!(
            question.to_be_bytes(),
            b"\x06google\x03com\x00\x00\x01\x00\x01"
        );
    }
}
