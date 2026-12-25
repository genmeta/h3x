use crate::qpack::Field;

mod common {
    mod header;
    mod request;
    mod wnd_buf;
}
mod connection;
mod error;
mod frame;
mod qpack;
mod stream;

fn borrow_field(field: &Field) -> Field<&[u8]> {
    Field {
        name: &field.name,
        value: &field.value,
        never_index: field.never_index,
    }
}

fn borrow_fields<'a, const N: usize>(fields: &'a [Field; N]) -> impl Fn() -> [Field<&'a [u8]>; N] {
    move || fields.each_ref().map(borrow_field)
}
