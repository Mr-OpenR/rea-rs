#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Observation,
    Derivation,
    Inference,
    Unknown,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Observation => "observation",
            Kind::Derivation => "derivation",
            Kind::Inference => "inference",
            Kind::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    pub kind: Kind,
    pub claim: String,
    pub source: String,
}

impl Fact {
    pub fn new(kind: Kind, claim: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            kind,
            claim: claim.into(),
            source: source.into(),
        }
    }
}
