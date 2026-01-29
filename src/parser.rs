use std::{io::{Cursor, Read, Seek, SeekFrom}, vec};

use bytes::{Buf, Bytes};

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
        let name = decode_compressed_name(cursor).join(".");
        let mut record = DnsRecord {
            name,
            type_: cursor.get_u16(),
            class: cursor.get_u16(),
            ttl: cursor.get_u32(),
            data: Vec::new(),
        };
        let data_len = cursor.get_u16();
        record.data = vec![0u8; data_len as usize];
        cursor
            .read_exact(&mut record.data)
            .expect("failed to read the record data");
        record
    }
}

fn decode_name(cursor: &mut Cursor<Bytes>) -> Vec<u8> {
    let mut name = Vec::new();
    let mut next = cursor.get_u8();
    while next != 0 {
        let len = next;
        let mut buf: Vec<u8> = vec![0u8; len as usize];
        cursor
            .read_exact(buf.as_mut_slice())
            .expect("failed to read part from cursor");
        name.append(&mut buf);
        next = cursor.get_u8();
    }
    name
}

fn decode_compressed_name(cursor: &mut Cursor<Bytes>) -> Vec<String> {
    let mut parts = Vec::new();

    let mut next = cursor.get_u8();
    while next != 0 {
        let len = next;

        // If the first 2 bytes of the length start with 11, then the part
        // is compressed. To read it, we first need to uncompress it.
        if len & 0b1100_0000 == 0b1100_0000 {
            let next = cursor.get_u8();
            let pointer_bytes = u16::from_be_bytes([len & 0b0011_1111, next]);
            let curr = cursor.position();
            cursor
                .seek(SeekFrom::Start(pointer_bytes as u64))
                .expect("failed to seek to position");
            let mut result = decode_compressed_name(cursor);
            cursor.set_position(curr);
            parts.append(&mut result);
            break;
        } else {
            let mut buf: Vec<u8> = vec![0u8; len as usize];
            cursor
                .read_exact(buf.as_mut_slice())
                .expect("failed to read part from cursor");
            parts.push(String::from_utf8_lossy(buf.as_slice()).to_string());
        }

        next = cursor.get_u8();
    }

    parts
}
