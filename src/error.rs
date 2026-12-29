use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    Malformed(String),
    Unsupported(String),
    Budget { limit: &'static str, max: usize },
}

impl fmt::Display for FormatError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FormatError::Malformed(reason) => write!(formatter, "malformed input: {reason}"),
            FormatError::Unsupported(reason) => write!(formatter, "unsupported input: {reason}"),
            FormatError::Budget { limit, max } => {
                write!(formatter, "{limit} allowance of {max} exceeded")
            }
        }
    }
}

impl std::error::Error for FormatError {}

pub(crate) fn malformed(reason: impl Into<String>) -> FormatError {
    FormatError::Malformed(reason.into())
}
