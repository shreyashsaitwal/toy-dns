pub mod query;

pub struct DnsHeader {
    pub id: u16,
    pub flags: u16,
    pub num_questions: u16,
    pub num_answers: u16,
    pub num_authorities: u16,
    pub num_additionals: u16,
}

pub struct DnsQuestion<'a> {
    pub name: &'a [u8],
    pub type_: u16,
    pub class: u16,
}

pub trait IntoBytes {
    /// Returns the big-endian byte representation of the implementor.
    fn into_be_bytes(&self) -> Vec<u8>;
}

impl IntoBytes for DnsHeader {
    fn into_be_bytes(&self) -> Vec<u8> {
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

impl<'a> IntoBytes for DnsQuestion<'a> {
    fn into_be_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(self.name);
        buf.extend_from_slice(&self.type_.to_be_bytes());
        buf.extend_from_slice(&self.class.to_be_bytes());
        buf
    }
}

/// https://datatracker.ietf.org/doc/html/rfc1035#section-3.2.2
pub enum RecordType {
    A     = 1,  // a host address
    NS    = 2,  // an authoritative name server
    MD    = 3,  // a mail destination (Obsolete - use MX)
    MF    = 4,  // a mail forwarder (Obsolete - use MX)
    CNAME = 5,  // the canonical name for an alias
    SOA   = 6,  // marks the start of a zone of authority
    MB    = 7,  // a mailbox domain name (EXPERIMENTAL)
    MG    = 8,  // a mail group member (EXPERIMENTAL)
    MR    = 9,  // a mail rename domain name (EXPERIMENTAL)
    NULL  = 10, // a null RR (EXPERIMENTAL)
    WKS   = 11, // a well known service description
    PTR   = 12, // a domain name pointer
    HINFO = 13, // host information
    MINFO = 14, // mailbox or mail list information
    MX    = 15, // mail exchange
    TXT   = 16, // text strings
}

/// https://datatracker.ietf.org/doc/html/rfc1035#section-3.2.4
pub enum RecordClass {
    IN = 1, // the Internet
    CS = 2, // the CSNET class (Obsolete - used only for examples in some obsolete RFCs)
    CH = 3, // the CHAOS class
    HS = 4, // Hesiod [Dyer 87]
}

#[cfg(test)]
mod tests {
    use crate::{DnsHeader, DnsQuestion, IntoBytes};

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
            header.into_be_bytes(),
            b"\x13\x14\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        );
    }

    #[test]
    fn dns_question_into_be_bytes_works() {
        let question = DnsQuestion {
            name: b"\x06google\x03com\x00",
            type_: 1,
            class: 1,
        };
        assert_eq!(
            question.into_be_bytes(),
            b"\x06google\x03com\x00\x00\x01\x00\x01"
        );
    }
}
