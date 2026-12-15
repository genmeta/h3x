use super::*;

#[test]
fn loopback_binding_selects_its_interface() -> Result<(), Error> {
    assert_eq!(interface_index("127.0.0.1:0".parse()?)?, nix::net::if_::if_nametoindex("lo0")?);
    Ok(())
}
