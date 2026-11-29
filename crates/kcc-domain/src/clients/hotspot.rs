//! The shapes of `show ip hotspot` rows: the envelope, the `interface` object of a
//! connected host and the host name of a client the router has no name for.

use core::result::Result as CoreResult;

use kcc_rci::{DecodeDetail, decode_value};
use serde::{
    Deserialize as _, Deserializer,
    de::{Error as _, Unexpected},
};
use serde_json::Value;

use super::Client;
use crate::lenient;

/// Words of the interface rejection.
const INTERFACE: &str = "an interface id or an object with a text id";

/// Accepts an interface id as text or the router's `{"id", "name", "description"}` object,
/// whose `id` it keeps; `null` is `None`.
///
/// # Errors
///
/// Returns a value-free `invalid_type`, or `invalid_value` for an object without a text
/// `id`.
pub(crate) fn interface_id<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    match Value::deserialize(deserializer)? {
        Value::Null => Ok(None),
        Value::String(id) => Ok(Some(id)),
        Value::Object(mut fields) => match fields.remove("id") {
            Some(Value::String(id)) => Ok(Some(id)),
            Some(_) | None => Err(D::Error::invalid_value(
                Unexpected::Other("an object without a text id"),
                &INTERFACE,
            )),
        },
        Value::Bool(_) => Err(D::Error::invalid_type(
            Unexpected::Other("a boolean"),
            &INTERFACE,
        )),
        Value::Number(_) => Err(D::Error::invalid_type(
            Unexpected::Other("a number"),
            &INTERFACE,
        )),
        Value::Array(_) => Err(D::Error::invalid_type(
            Unexpected::Other("an array"),
            &INTERFACE,
        )),
    }
}

/// The completed clients of a `show ip hotspot` answer: its `host` rows, or a bare list.
///
/// # Errors
///
/// Returns the value-free detail of the first row that does not decode.
pub(super) fn rows(value: &Value) -> CoreResult<Vec<Client>, Box<DecodeDetail>> {
    let rows = lenient::unwrap_envelope(value, "host");
    let mut clients: Vec<Client> = decode_value("show ip hotspot", &rows)?;
    for (client, row) in clients
        .iter_mut()
        .zip(rows.as_array().into_iter().flatten())
    {
        complete(client, row);
    }
    Ok(clients)
}

/// One completed client of a `show ip hotspot` answer.
///
/// # Errors
///
/// Returns the value-free detail of why the row does not decode.
pub(super) fn row(row: &Value) -> CoreResult<Client, Box<DecodeDetail>> {
    let mut client: Client = decode_value("show ip hotspot", row)?;
    complete(&mut client, row);
    Ok(client)
}

/// Completes `client`, decoded from `row`: the interface name from the row's `interface`
/// object, and the host name as the name when the router reports none.
fn complete(client: &mut Client, row: &Value) {
    if client.interface_name.is_none() {
        client.interface_name = row
            .pointer("/interface/name")
            .and_then(Value::as_str)
            .map(str::to_owned);
    }
    if client.name.as_deref().is_none_or(str::is_empty)
        && let Some(hostname) = client.hostname.as_deref().filter(|name| !name.is_empty())
    {
        client.name = Some(hostname.to_owned());
    }
}
