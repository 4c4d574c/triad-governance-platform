use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::{
    capability::{AttributeDecl, ResourceTypeDecl},
    policy::Outcome,
};

/// A rule condition over the attributes an application declared for the
/// resource type: every predicate must hold.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    pub all: Vec<Predicate>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Predicate {
    Eq {
        attribute: String,
        value: Value,
    },
    In {
        attribute: String,
        values: Vec<Value>,
    },
    EqSubject {
        attribute: String,
    },
}

impl Predicate {
    pub fn attribute(&self) -> &str {
        match self {
            Self::Eq { attribute, .. }
            | Self::In { attribute, .. }
            | Self::EqSubject { attribute } => attribute,
        }
    }

    fn matches(&self, facts: &Map<String, Value>, subject: &str) -> bool {
        match self {
            Self::Eq { attribute, value } => facts.get(attribute) == Some(value),
            Self::In { attribute, values } => facts
                .get(attribute)
                .is_some_and(|value| values.contains(value)),
            Self::EqSubject { attribute } => {
                facts.get(attribute).and_then(Value::as_str) == Some(subject)
            }
        }
    }
}

fn value_fits(attribute: &AttributeDecl, value: &Value) -> bool {
    if value.is_null() {
        return attribute.nullable;
    }
    matches_value_type(attribute, value)
}

fn matches_value_type(attribute: &AttributeDecl, value: &Value) -> bool {
    match attribute.kind.as_str() {
        "string" => value.is_string(),
        "uuid" => value
            .as_str()
            .is_some_and(|raw| Uuid::parse_str(raw).is_ok()),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64(),
        _ => false,
    }
}

fn parse_typed_value(attribute: &AttributeDecl, raw: &str) -> Result<Value, &'static str> {
    match attribute.kind.as_str() {
        "string" | "uuid" => Ok(Value::String(raw.to_owned())),
        "boolean" => match raw {
            "true" => Ok(Value::Bool(true)),
            "false" => Ok(Value::Bool(false)),
            _ => Err("布尔属性取值必须是 true 或 false"),
        },
        "integer" => raw
            .parse::<i64>()
            .map(Value::from)
            .map_err(|_| "整数属性取值必须是整数"),
        _ => Err("属性类型不受支持"),
    }
}

impl Condition {
    pub fn matches(&self, facts: &Map<String, Value>, subject: &str) -> bool {
        self.all
            .iter()
            .all(|predicate| predicate.matches(facts, subject))
    }

    pub fn attributes(&self) -> Vec<&str> {
        self.all.iter().map(Predicate::attribute).collect()
    }

    /// Builds a single-predicate condition from the console's generic
    /// attribute/operator/value inputs. Values are coerced to the declared
    /// attribute type.
    pub fn from_fields(
        resource: &ResourceTypeDecl,
        attribute: &str,
        op: &str,
        raw_value: &str,
    ) -> Result<Self, &'static str> {
        let Some(declared) = resource
            .attributes
            .iter()
            .find(|candidate| candidate.name == attribute)
        else {
            return Err("条件引用了未登记的资源属性");
        };
        let predicate = match op {
            "eq" => Predicate::Eq {
                attribute: attribute.to_owned(),
                value: parse_typed_value(declared, raw_value.trim())?,
            },
            "in" => {
                let values = raw_value
                    .split(',')
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(|value| parse_typed_value(declared, value))
                    .collect::<Result<Vec<_>, _>>()?;
                if values.is_empty() {
                    return Err("集合条件至少要包含一个取值");
                }
                Predicate::In {
                    attribute: attribute.to_owned(),
                    values,
                }
            }
            "eq_subject" => {
                if declared.kind != "string" {
                    return Err("与当前主体比较的条件只能用于字符串属性");
                }
                Predicate::EqSubject {
                    attribute: attribute.to_owned(),
                }
            }
            _ => return Err("请选择有效的比较方式"),
        };
        Ok(Self {
            all: vec![predicate],
        })
    }

    /// Conditions may only reference attributes the application declared, with
    /// values of the declared type, so the application can execute them.
    pub fn validate(&self, resource: &ResourceTypeDecl) -> Result<(), &'static str> {
        if self.all.is_empty() {
            return Err("条件至少要包含一个属性判断");
        }
        for predicate in &self.all {
            let Some(attribute) = resource
                .attributes
                .iter()
                .find(|candidate| candidate.name == predicate.attribute())
            else {
                return Err("条件引用了未登记的资源属性");
            };
            match predicate {
                Predicate::Eq { value, .. } => {
                    if !value_fits(attribute, value) {
                        return Err("条件取值与登记的属性类型不符");
                    }
                }
                Predicate::In { values, .. } => {
                    if values.is_empty() {
                        return Err("集合条件至少要包含一个取值");
                    }
                    if values.iter().any(|value| !value_fits(attribute, value)) {
                        return Err("条件取值与登记的属性类型不符");
                    }
                }
                Predicate::EqSubject { .. } => {
                    if attribute.kind != "string" {
                        return Err("与当前主体比较的条件只能用于字符串属性");
                    }
                }
            }
        }
        Ok(())
    }
}

/// The conditions a subject's decisions are built from; explicit deny wins.
#[derive(Clone, Debug, Serialize)]
pub struct ConditionFilter {
    pub subject: String,
    pub allow: Vec<Condition>,
    pub deny: Vec<Condition>,
}

impl ConditionFilter {
    pub fn check(&self, facts: &Map<String, Value>) -> Outcome {
        if facts.get("active") == Some(&Value::Bool(false)) {
            return Outcome::InactiveResource;
        }
        if self
            .deny
            .iter()
            .any(|condition| condition.matches(facts, &self.subject))
        {
            return Outcome::ExplicitDeny;
        }
        if self
            .allow
            .iter()
            .any(|condition| condition.matches(facts, &self.subject))
        {
            return Outcome::Allowed;
        }
        Outcome::NoMatchingAllow
    }
}
