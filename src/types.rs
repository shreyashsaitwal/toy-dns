use bytes::Bytes;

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
#[derive(Debug, Clone, Copy)]
pub enum RecordType {
    A,     // a host address
    NS,    // an authoritative name server
    MD,    // a mail destination (Obsolete - use MX)
    MF,    // a mail forwarder (Obsolete - use MX)
    CNAME, // the canonical name for an alias
    SOA,   // marks the start of a zone of authority
    MB,    // a mailbox domain name (EXPERIMENTAL)
    MG,    // a mail group member (EXPERIMENTAL)
    MR,    // a mail rename domain name (EXPERIMENTAL)
    NULL,  // a null RR (EXPERIMENTAL)
    WKS,   // a well known service description
    PTR,   // a domain name pointer
    HINFO, // host information
    MINFO, // mailbox or mail list information
    MX,    // mail exchange
    TXT,   // text strings
    Unknown(u16),
}

/// https://datatracker.ietf.org/doc/html/rfc1035#section-3.2.4
#[derive(Debug, Clone, Copy)]
pub enum RecordClass {
    IN, // the Internet
    CS, // the CSNET class (Obsolete - used only for examples in some obsolete RFCs)
    CH, // the CHAOS class
    HS, // Hesiod [Dyer 87]
    Unknown(u16),
}
