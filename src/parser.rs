use std::{io::{Cursor, Read}, net::Ipv4Addr};

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::types::{DnsHeader, DnsPacket, DnsQuestion, DnsRecord, RecordClass, RecordType};

impl From<u16> for RecordType {
    fn from(value: u16) -> Self {
        match value {
            1 => Self::A,
            2 => Self::NS,
            3 => Self::MD,
            4 => Self::MF,
            5 => Self::CNAME,
            6 => Self::SOA,
            7 => Self::MB,
            8 => Self::MG,
            9 => Self::MR,
            10 => Self::NULL,
            11 => Self::WKS,
            12 => Self::PTR,
            13 => Self::HINFO,
            14 => Self::MINFO,
            15 => Self::MX,
            16 => Self::TXT,
            n => Self::Unknown(n),
        }
    }
}

impl From<u16> for RecordClass {
    fn from(value: u16) -> Self {
        match value {
            1 => Self::IN,
            2 => Self::CS,
            3 => Self::CH,
            4 => Self::HS,
            n => Self::Unknown(n),
        }
    }
}

pub trait FromBytesCursor {
    fn from_bytes_cursor(cursor: &mut Cursor<Bytes>) -> Self;
}

impl FromBytesCursor for DnsHeader {
    fn from_bytes_cursor(cursor: &mut Cursor<Bytes>) -> Self {
        DnsHeader {
            id: cursor.get_u16(),
            flags: cursor.get_u16(),
            num_questions: cursor.get_u16(),
            num_answers: cursor.get_u16(),
            num_authorities: cursor.get_u16(),
            num_additionals: cursor.get_u16(),
        }
    }
}

impl FromBytesCursor for DnsQuestion {
    fn from_bytes_cursor(cursor: &mut Cursor<Bytes>) -> Self {
        DnsQuestion {
            name: parse_domain_name(cursor),
            r#type: RecordType::from(cursor.get_u16()),
            class: RecordClass::from(cursor.get_u16()),
        }
    }
}

impl FromBytesCursor for DnsRecord {
    fn from_bytes_cursor(cursor: &mut Cursor<Bytes>) -> Self {
        let mut record = DnsRecord {
            name: parse_domain_name(cursor),
            r#type: RecordType::from(cursor.get_u16()),
            class: RecordClass::from(cursor.get_u16()),
            ttl: cursor.get_u32(),
            data: Bytes::new(),
        };
        let data_len = cursor.get_u16() as usize;
        if let RecordType::NS = record.r#type {
            record.data = parse_domain_name(cursor);
        } else {
            record.data = cursor.copy_to_bytes(data_len);
        }
        record
    }
}

impl FromBytesCursor for DnsPacket {
    fn from_bytes_cursor(cursor: &mut Cursor<Bytes>) -> Self {
        let header = DnsHeader::from_bytes_cursor(cursor);
        let questions = (0..header.num_questions)
            .map(|_| DnsQuestion::from_bytes_cursor(cursor))
            .collect::<Vec<_>>();
        let answers = (0..header.num_answers)
            .map(|_| DnsRecord::from_bytes_cursor(cursor))
            .collect::<Vec<_>>();
        let authorities = (0..header.num_authorities)
            .map(|_| DnsRecord::from_bytes_cursor(cursor))
            .collect::<Vec<_>>();
        let additionals = (0..header.num_additionals)
            .map(|_| DnsRecord::from_bytes_cursor(cursor))
            .collect::<Vec<_>>();
        DnsPacket {
            header,
            questions,
            answers,
            authorities,
            additionals,
        }
    }
}

/// Decodes a DNS domain name from the cursor.
///
/// This function decodes the domain name from the DNS wire format, which
/// represents the name as a sequence of labels (or parts) prefixed with the
/// length of the label, for eg, b"\x06google\x03com\x00".
///
/// It also handles DNS name compression as described in RFC RFC 1035, section
/// 4.1.4. If the first 2 bits of the label sequence are 0b11, then the name is
/// compressed and the next 14 bits point to the location where rest of the
/// name can be found.
fn parse_domain_name(cursor: &mut Cursor<Bytes>) -> Bytes {
    let mut parts = BytesMut::new();

    loop {
        let len = cursor.get_u8();
        if len == 0 {
            break;
        }

        // Dots aren't stored in the DNS wire format (see `query::encode_dns_name`),
        // so, we add them back.
        if !parts.is_empty() {
            parts.put_u8(b'.');
        }

        // If the first 2 bits of the length are 0b11, then the part is
        // compressed. To read it, we first need to uncompress it.
        if len & 0b1100_0000 == 0b1100_0000 {
            // The compression pointer is 2 bytes long, of which, first 2 bits
            // are the marker (0b11) and the next 14 are the offset. We have read
            // the first byte (len), now read second.
            let next = cursor.get_u8();

            // Next, combine len with the next byte to get the pointer. BUT we
            // need to make sure that we ignore the starting 2 bits (0b11).
            // We do that by masking with 0b0011_1111, which clears the first
            // 2 bits but keep the rest.
            let pointer = u16::from_be_bytes([len & 0b0011_1111, next]);

            // Finally, seek to the pointer...
            let curr_pos = cursor.position();
            cursor.set_position(pointer as u64);

            // ...decode the name
            let name = parse_domain_name(cursor);
            parts.extend_from_slice(&name);

            // ...and, return the cursor to its original position.
            cursor.set_position(curr_pos);

            // A compressed name is never followed by another label, so after
            // decompressing the label we immediately return.
            break;
        }

        // If the part isn't compressed, simply copy next `len` bytes.
        assert!(len <= 63, "DNS label too long (>63)");
        parts.put(cursor.copy_to_bytes(len as usize));
    }

    parts.freeze()
}
