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
