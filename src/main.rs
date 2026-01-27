struct DnsHeader {
    id: u16,
    flags: u16,
    num_questions: u16,
    num_answers: u16,
    num_authorities: u16,
    num_additionals: u16,
}

struct DnsQuestion<'a> {
    name: &'a [u8],
    type_: u16,
    class: u16,
}

trait IntoBytes {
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
}
