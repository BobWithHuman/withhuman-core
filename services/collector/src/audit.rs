//! Writes the admin API's audit lines ([`AUDIT_TARGET`]) as plain text, one line each, and
//! nothing else. The company server sends them to stderr, which systemd hands to journald:
//! `journalctl -u withhuman-server | grep withhuman::audit`.

use std::{
    fmt::{self, Write as _},
    io::{self, Write},
    sync::Mutex,
};

use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span,
};

pub use crate::admin_access::AUDIT_TARGET;

/// A `tracing` subscriber that keeps the events of [`AUDIT_TARGET`] only.
pub struct AuditLog {
    out: Mutex<Box<dyn Write + Send>>,
}

impl AuditLog {
    /// Lines go to `out`.
    pub fn new(out: impl Write + Send + 'static) -> Self {
        Self {
            out: Mutex::new(Box::new(out)),
        }
    }

    /// Lines go to stderr.
    pub fn stderr() -> Self {
        Self::new(io::stderr())
    }
}

/// Makes [`AuditLog::stderr`] the process's subscriber. Fails if another one was set first.
pub fn install() -> Result<(), tracing::subscriber::SetGlobalDefaultError> {
    tracing::subscriber::set_global_default(AuditLog::stderr())
}

impl Subscriber for AuditLog {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.target() == AUDIT_TARGET
    }

    fn new_span(&self, _span: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _span: &span::Id, _values: &span::Record<'_>) {}

    fn record_follows_from(&self, _span: &span::Id, _follows: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut line = Line::default();
        event.record(&mut line);
        let text = format!("{AUDIT_TARGET}: {}{}\n", line.message, line.fields);
        if let Ok(mut out) = self.out.lock() {
            let _ = out.write_all(text.as_bytes());
            let _ = out.flush();
        }
    }

    fn enter(&self, _span: &span::Id) {}

    fn exit(&self, _span: &span::Id) {}
}

/// The most bytes of one field's value in a line. The admin API's own fields are shorter; this
/// keeps any other from making the journal split the line.
const MAX_FIELD: usize = 512;

/// `message key=value key=value`. Values are escaped as the admin path is
/// ([`crate::admin_access::audited`]), so none can carry a space or a line break into the line.
#[derive(Default)]
struct Line {
    message: String,
    fields: String,
}

impl Line {
    fn field(&mut self, field: &Field, value: &str) {
        let (value, _) = crate::admin_access::audited(value, MAX_FIELD);
        let _ = write!(self.fields, " {}={value}", field.name());
    }
}

impl Visit for Line {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            self.field(field, value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            self.field(field, &format!("{value:?}"));
        }
    }
}
