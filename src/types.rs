use bytes::Bytes;
use num_enum::{FromPrimitive, IntoPrimitive};

#[derive(Debug)]
pub struct DnsHeader {
    pub id: u16,
    pub flags: u16,
    pub num_questions: u16,
    pub num_answers: u16,
    pub num_authorities: u16,
    pub num_additionals: u16,
}

#[derive(Debug)]
pub struct DnsQuestion {
    pub name: Bytes,
    pub r#type: RecordType,
    pub class: RecordClass,
}

#[derive(Debug)]
pub struct DnsRecord {
    pub name: Bytes,
    pub r#type: RecordType,
    pub class: RecordClass,
    pub ttl: u32,
    pub data: Bytes,
}

#[derive(Debug)]
pub struct DnsPacket {
    pub header: DnsHeader,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    pub authorities: Vec<DnsRecord>,
    pub additionals: Vec<DnsRecord>,
}

/// https://datatracker.ietf.org/doc/html/rfc1035#section-3.2.2
#[derive(Debug, Clone, Copy, FromPrimitive, IntoPrimitive, PartialEq)]
#[repr(u16)]
pub enum RecordType {
    A     = 1,   // a host address
    NS    = 2,   // an authoritative name server
    CNAME = 5,   // the canonical name for an alias
    SOA   = 6,   // marks the start of a zone of authority
    PTR   = 12,  // a domain name pointer
    MX    = 15,  // mail exchange
    TXT   = 16,  // text strings
    AAAA  = 28,  // IPv6 address
    SRV   = 33,  // Service locator
    CAA   = 257, // Certification Authority Authorization
    ANY   = 255, // All records (also called *)
    #[num_enum(catch_all)]
    Unknown(u16),
}

/// https://datatracker.ietf.org/doc/html/rfc1035#section-3.2.4
#[derive(Debug, Clone, Copy, FromPrimitive, IntoPrimitive, PartialEq)]
#[repr(u16)]
pub enum RecordClass {
    IN = 1, // the Internet
    CS = 2, // the CSNET class (Obsolete - used only for examples in some obsolete RFCs)
    CH = 3, // the CHAOS class
    HS = 4, // Hesiod [Dyer 87]
    #[num_enum(catch_all)]
    Unknown(u16),
}
