use qbase::varint::{VARINT_MAX, VarInt};

use crate::{Settings, frame};

#[tokio::test]
async fn empty_peer_settings_do_not_inherit_local_defaults() {
    let frame::Control::Settings(frame) = frame::be_control(&mut &[4, 0][..]).await.unwrap() else {
        panic!("expected SETTINGS");
    };
    assert!(frame.payload.values.is_empty());
    assert_eq!(
        crate::qpack::limits(&frame.payload),
        (crate::qpack::Settings::default(), VARINT_MAX)
    );
}

#[test]
fn settings_preserve_varint_limits_and_enable_connect() {
    let settings = Settings::new(VarInt::MAX, 2u32.into(), 3u32.into());
    assert_eq!(
        settings.get(crate::SETTINGS_MAX_FIELD_SECTION_SIZE),
        Some(VARINT_MAX)
    );
    assert_eq!(
        settings.get(crate::SETTINGS_QPACK_MAX_TABLE_CAPACITY),
        Some(2)
    );
    assert_eq!(settings.get(crate::SETTINGS_QPACK_BLOCKED_STREAMS), Some(3));
    assert_eq!(
        settings.get(crate::SETTINGS_ENABLE_CONNECT_PROTOCOL),
        Some(1)
    );
    assert_eq!(Settings::default().values.len(), 4);
}

#[test]
fn settings_get_distinguishes_zero_missing_and_extension_values() {
    let settings = Settings::new(0u32.into(), 0u32.into(), 0u32.into());
    assert_eq!(
        settings.get(crate::SETTINGS_MAX_FIELD_SECTION_SIZE),
        Some(0)
    );
    assert_eq!(
        settings.get(crate::SETTINGS_QPACK_MAX_TABLE_CAPACITY),
        Some(0)
    );
    assert_eq!(settings.get(crate::SETTINGS_QPACK_BLOCKED_STREAMS), Some(0));
    assert_eq!(
        settings.get(crate::SETTINGS_ENABLE_CONNECT_PROTOCOL),
        Some(1)
    );
    let mut absent = Settings {
        values: Default::default(),
    };
    assert_eq!(absent.get(crate::SETTINGS_ENABLE_CONNECT_PROTOCOL), None);
    let extension_id = (1u64 << 40) + 0x21;
    absent.values.insert(
        VarInt::try_from(extension_id).unwrap(),
        VarInt::try_from(VARINT_MAX).unwrap(),
    );
    assert_eq!(absent.get(extension_id), Some(VARINT_MAX));
    assert_eq!(absent.get(0x21), None);
    assert_eq!(absent.get(VARINT_MAX + 1), None);
    assert_eq!(absent.get(u64::MAX), None);
}
