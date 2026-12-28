use super::*;
use dquic::{CertificateDer, PrivateKeyDer, Scope};
use qtls::PemObject;

fn hex(value: &str) -> Vec<u8> {
    let value = value.split_whitespace().collect::<String>();
    (0..value.len()).step_by(2).map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).unwrap()).collect()
}

#[test]
fn ddns_primary_e_record_wire_format() {
    let records = [Publication { name: local_name("init.device.dhttp.net"), sequence: 0,
        scopes: Scope::Loopback | Scope::Internal }];
    let packet = answer(0x1234, &records, &["192.168.4.1:4433".parse().unwrap()], None, 300);
    // ddns Packet::answer: QR, E=266, IN, TTL=300, primary, port, address.
    assert_eq!(packet, hex("1234 8000 0000 0001 0000 0000
        04 696e6974 06 646576696365 06 5f6468747470 05 6c6f63616c 00
        010a 0001 0000012c 0007 40 1151 c0a80401"));
    assert!(questions(&packet).is_none());

    let records = [Publication { name: local_name("walle.lamp.dhttp.net"), sequence: 1,
        scopes: Scope::Loopback | Scope::Internal | Scope::External }];
    let packet = answer(0, &records, &["[fe80::1%2]:4433".parse().unwrap()], None, 300);
    assert_eq!(packet, hex("0000 8000 0000 0001 0000 0000
        05 77616c6c65 04 6c616d70 06 5f6468747470 05 6c6f63616c 00
        010a 0001 0000012c 0014 e0 01 1151 fe800000000000000000000000000001"));
}

#[test]
fn compressed_queries_and_malformed_names() {
    let packet = hex("1234 0000 0002 0000 0000 0000
        04 696e6974 06 646576696365 06 5f6468747470 05 6c6f63616c 00 0001 8001
        c00c 010a 0001");
    let (id, names) = questions(&packet).unwrap();
    assert_eq!(id, 0x1234);
    assert_eq!(names, ["init.device._dhttp.local", "init.device._dhttp.local"]);
    assert!(questions(&hex("0000 0000 0001 0000 0000 0000 c00c 0001 0001")).is_none());
    for length in 0..packet.len() - 1 { assert!(questions(&packet[..length]).is_none()); }
}

#[test]
fn external_addresses_are_not_published_for_init() {
    let records = [
        Publication { name: local_name("init.device.dhttp.net"), sequence: 0, scopes: Scope::Loopback | Scope::Internal },
        Publication { name: local_name("walle.lamp.dhttp.net"), sequence: 1, scopes: Scope::Loopback | Scope::Internal | Scope::External },
    ];
    let addresses = ["192.168.4.1:4433".parse().unwrap(), "8.8.8.8:4433".parse().unwrap()];
    let packet = answer(0, &records, &addresses, Some(&["init.device._dhttp.local".into()]), 300);
    assert_eq!(u16::from_be_bytes([packet[6], packet[7]]), 1);
    let packet = answer(0, &records, &addresses, Some(&[SERVICE.into()]), 300);
    assert_eq!(u16::from_be_bytes([packet[6], packet[7]]), 3);
}

#[test]
fn publication_uses_the_certificate_device_sequences() -> Result<(), Error> {
    let mut identities = Vec::new();
    for (name, chain, key, ocsp) in [
        ("init.device.dhttp.net", include_bytes!("../../keychain/init.device/ssl/fullchain.crt").as_slice(),
            include_bytes!("../../keychain/init.device/ssl/privkey.pem").as_slice(), include_bytes!("../../keychain/init.device/ssl/stapling.ocsp").as_slice()),
        ("walle.lamp.dhttp.net", include_bytes!("../../keychain/walle.lamp/ssl/fullchain.crt").as_slice(),
            include_bytes!("../../keychain/walle.lamp/ssl/privkey.pem").as_slice(), include_bytes!("../../keychain/walle.lamp/ssl/stapling.ocsp").as_slice()),
    ] {
        let identity = Endpoint::new(name, CertificateDer::pem_slice_iter(chain).collect::<Result<Vec<_>, _>>()?,
            qtls::load_private_key(PrivateKeyDer::from_pem_slice(key)?)?, ocsp.to_vec());
        identities.push((identity, Scope::Loopback | Scope::Internal | Scope::External));
    }
    let mdns = Mdns::new(&identities)?;
    assert_eq!(mdns.publications[0].name, "init.device._dhttp.local");
    assert_eq!(mdns.publications[0].sequence, 0);
    assert_eq!(mdns.publications[1].name, "walle.lamp._dhttp.local");
    assert_eq!(mdns.publications[1].sequence, 1);
    Ok(())
}
