use toy_dns::{resolver, types::RecordType};

fn main() {
    let ip = resolver::resolve("meta.com", RecordType::A);
    println!("{:?}", ip.expect("failed to resolve domain"));
}
