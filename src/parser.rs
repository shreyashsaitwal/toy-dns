use std::io::Cursor;

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::types::{DnsHeader, DnsPacket, DnsQuestion, DnsRecord, RecordClass, RecordType};

pub trait FromBytesCursor {
    fn from_bytes_cursor(cursor: &mut Cursor<Bytes>) -> Self;
}

impl FromBytesCursor for RecordType {
    fn from_bytes_cursor(cursor: &mut Cursor<Bytes>) -> Self {
        match cursor.get_u16() {
            1 => RecordType::A,
            2 => RecordType::NS,
            3 => RecordType::MD,
            4 => RecordType::MF,
            5 => RecordType::CNAME,
            6 => RecordType::SOA,
            7 => RecordType::MB,
            8 => RecordType::MG,
            9 => RecordType::MR,
            10 => RecordType::NULL,
            11 => RecordType::WKS,
            12 => RecordType::PTR,
            13 => RecordType::HINFO,
            14 => RecordType::MINFO,
            15 => RecordType::MX,
            16 => RecordType::TXT,
            n => panic!("invalid record type: {n}"),
        }
    }
}

impl FromBytesCursor for RecordClass {
    fn from_bytes_cursor(cursor: &mut Cursor<Bytes>) -> Self {
        match cursor.get_u16() {
            1 => RecordClass::IN,
            2 => RecordClass::CS,
            3 => RecordClass::CH,
            4 => RecordClass::HS,
            n => panic!("invalid record class: {n}"),
        }
    }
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
            r#type: RecordType::from_bytes_cursor(cursor),
            class: RecordClass::from_bytes_cursor(cursor),
        }
    }
}

impl FromBytesCursor for DnsRecord {
    fn from_bytes_cursor(cursor: &mut Cursor<Bytes>) -> Self {
        let mut record = DnsRecord {
            name: parse_domain_name(cursor),
            r#type: RecordType::from_bytes_cursor(cursor),
            class: RecordClass::from_bytes_cursor(cursor),
            ttl: cursor.get_u32(),
            data: Bytes::new(),
        };
        let data_len = cursor.get_u16() as usize;
        record.data = cursor.copy_to_bytes(data_len);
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

        // Dots aren't stored in the DNS wire format (see `encode_dns_name`), so,
        // we add them back.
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
