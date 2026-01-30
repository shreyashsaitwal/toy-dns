use std::io::Cursor;

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::types::{DnsHeader, DnsQuestion, DnsRecord};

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
            name: decode_name(cursor),
            r#type: cursor.get_u16(),
            class: cursor.get_u16(),
        }
    }
}

impl FromBytesCursor for DnsRecord {
    fn from_bytes_cursor(cursor: &mut Cursor<Bytes>) -> Self {
        let mut record = DnsRecord {
            name: decode_name(cursor),
            r#type: cursor.get_u16(),
            class: cursor.get_u16(),
            ttl: cursor.get_u32(),
            data: Bytes::new(),
        };
        let data_len = cursor.get_u16() as usize;
        record.data = cursor.copy_to_bytes(data_len);
        record
    }
}

fn decode_name(cursor: &mut Cursor<Bytes>) -> Bytes {
    let mut parts = BytesMut::new();

    loop {
        let len = cursor.get_u8();
        if len == 0 {
            break;
        }

        if !parts.is_empty() {
            parts.put_u8(b'.');
        }

        // If the first 2 bytes of the length are 0b11, then the part is
        // compressed. To read it, we first need to uncompress it.
        if len & 0b1100_0000 == 0b1100_0000 {
            let next = cursor.get_u8();
            let pointer = u16::from_be_bytes([len & 0b0011_1111, next]);
            let curr_pos = cursor.position();

            cursor.set_position(pointer as u64);
            let result = decode_name(cursor);
            parts.extend_from_slice(&result);

            cursor.set_position(curr_pos);
            break;
        }

        assert!(len <= 63, "DNS label too long (>63)");
        parts.put(cursor.copy_to_bytes(len as usize));
    }

    parts.freeze()
}
