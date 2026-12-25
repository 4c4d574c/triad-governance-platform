use serde::Serialize;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Allowed,
    AccountInactive,
    InactiveResource,
    ExplicitDeny,
    NoMatchingAllow,
}

impl Outcome {
    pub fn code(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::AccountInactive => "account_inactive",
            Self::InactiveResource => "inactive_resource",
            Self::ExplicitDeny => "explicit_deny",
            Self::NoMatchingAllow => "no_matching_allow",
        }
    }
}
