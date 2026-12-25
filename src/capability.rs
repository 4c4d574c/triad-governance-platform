use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::{condition::Condition, store::check_text};

/// What an application declares it can do: the actions it exposes, the resource
/// types and attributes its backend can prove, optional list-query pushdown
/// hints, and the pages its menu may target.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub actions: Vec<ActionDecl>,
    pub resource_types: Vec<ResourceTypeDecl>,
    #[serde(default)]
    pub menu_targets: Vec<MenuTargetDecl>,
    /// Menu entries the application registers; they join the group-authored
    /// entries in the same tree.
    #[serde(default)]
    pub menu_items: Vec<MenuItemDecl>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ActionDecl {
    pub id: String,
    pub resource_type: String,
    /// Optional performance hint: the attributes and comparisons the
    /// application's list query can execute natively. It never gates rule
    /// storage: conditions that are not pushdown-able are evaluated by the
    /// platform over candidate facts (see the filter execution plan).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pushdown: Option<PushdownCapability>,
}

/// The attributes and comparisons an application's list query can apply itself.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PushdownCapability {
    pub attributes: Vec<String>,
    pub ops: Vec<String>,
}

pub const PUSHDOWN_OPS: [&str; 3] = ["eq", "in", "eq_subject"];

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ResourceTypeDecl {
    pub id: String,
    pub attributes: Vec<AttributeDecl>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AttributeDecl {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub source: String,
    #[serde(default)]
    pub nullable: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MenuTargetDecl {
    pub page: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MenuItemDecl {
    pub id: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    pub label: String,
    pub page: String,
    #[serde(default)]
    pub position: i32,
    #[serde(default = "everyone")]
    pub visible_to: String,
    #[serde(default)]
    pub organization_id: Option<Uuid>,
}

fn everyone() -> String {
    "all".to_owned()
}

const ATTRIBUTE_TYPES: [&str; 4] = ["string", "uuid", "boolean", "integer"];

impl Manifest {
    pub fn action(&self, id: &str) -> Option<&ActionDecl> {
        self.actions.iter().find(|action| action.id == id)
    }

    pub fn pushdown_capability(&self, action: &str) -> Option<&PushdownCapability> {
        self.action(action).and_then(|decl| decl.pushdown.as_ref())
    }

    /// Whether a saved rule can still be evaluated against this manifest. A
    /// manifest that drops an action or attribute used by an existing rule must
    /// not be published, otherwise a previously approved deny could silently
    /// stop matching. Pushdown declarations are performance hints and do not
    /// affect rule validity.
    pub fn validate_rule(&self, action: &str, scope: &Condition) -> Result<(), &'static str> {
        let Some(decl) = self.action(action) else {
            return Err("动作未在能力清单中登记");
        };
        let Some(resource) = self.resource_type(&decl.resource_type) else {
            return Err("动作引用了未登记的资源类型");
        };
        scope.validate(resource)
    }

    pub fn resource_type(&self, id: &str) -> Option<&ResourceTypeDecl> {
        self.resource_types
            .iter()
            .find(|resource| resource.id == id)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.actions.is_empty() {
            return Err("清单至少要登记一个动作");
        }
        if self.resource_types.is_empty() {
            return Err("清单至少要登记一个资源类型");
        }
        let mut types = HashSet::new();
        for resource in &self.resource_types {
            check_text(&resource.id, 100)?;
            if !types.insert(resource.id.as_str()) {
                return Err("资源类型标识重复");
            }
            if resource.attributes.is_empty() {
                return Err("资源类型至少要登记一个属性");
            }
            let mut names = HashSet::new();
            for attribute in &resource.attributes {
                check_text(&attribute.name, 100)?;
                check_text(&attribute.source, 100)?;
                if !ATTRIBUTE_TYPES.contains(&attribute.kind.as_str()) {
                    return Err("属性类型只支持 string、uuid、boolean 或 integer");
                }
                if !names.insert(attribute.name.as_str()) {
                    return Err("同一资源类型的属性名称重复");
                }
            }
        }
        let mut actions = HashSet::new();
        for action in &self.actions {
            check_text(&action.id, 100)?;
            if !actions.insert(action.id.as_str()) {
                return Err("动作标识重复");
            }
            let Some(resource) = self.resource_type(&action.resource_type) else {
                return Err("动作引用了未登记的资源类型");
            };
            if let Some(pushdown) = &action.pushdown {
                if pushdown.attributes.is_empty() || pushdown.ops.is_empty() {
                    return Err("下推能力至少要声明一个属性和一种比较方式");
                }
                if pushdown.attributes.iter().any(|attribute| {
                    !resource
                        .attributes
                        .iter()
                        .any(|declared| declared.name == *attribute)
                }) {
                    return Err("下推能力引用了未登记的资源属性");
                }
                if pushdown
                    .ops
                    .iter()
                    .any(|op| !PUSHDOWN_OPS.contains(&op.as_str()))
                {
                    return Err("下推能力声明了不支持的比较方式");
                }
            }
        }
        let mut pages = HashSet::new();
        for target in &self.menu_targets {
            check_text(&target.page, 250)?;
            if !pages.insert(target.page.as_str()) {
                return Err("菜单目标页面重复");
            }
        }
        let mut item_ids = HashSet::new();
        for item in &self.menu_items {
            check_text(&item.id, 100)?;
            check_text(&item.label, 100)?;
            check_text(&item.page, 250)?;
            if !item_ids.insert(item.id.as_str()) {
                return Err("菜单项标识重复");
            }
            if !pages.contains(item.page.as_str()) {
                return Err("菜单项指向的页面未在菜单目标中登记");
            }
            if let Some(parent) = &item.parent_id
                && parent == &item.id
            {
                return Err("菜单项不能以自身作为上级");
            }
            match (item.visible_to.as_str(), item.organization_id) {
                ("all", None) => {}
                ("organization", Some(_)) => {}
                _ => return Err("菜单项可见范围与机构必须匹配"),
            }
        }
        for item in &self.menu_items {
            if let Some(parent) = &item.parent_id
                && !item_ids.contains(parent.as_str())
            {
                return Err("菜单项的上级未在清单中登记");
            }
        }
        for item in &self.menu_items {
            let mut seen = HashSet::new();
            let mut current = item.parent_id.as_deref();
            while let Some(parent) = current {
                if !seen.insert(parent) {
                    return Err("菜单项的上级关系存在循环");
                }
                current = self
                    .menu_items
                    .iter()
                    .find(|candidate| candidate.id == parent)
                    .and_then(|candidate| candidate.parent_id.as_deref());
            }
        }
        Ok(())
    }

    /// Resource facts must carry exactly the attributes the application declared
    /// for the action's resource type, with matching types.
    pub fn validate_facts(
        &self,
        action: &str,
        facts: &Map<String, Value>,
    ) -> Result<(), &'static str> {
        let action = self.action(action).ok_or("未登记的动作")?;
        let resource = self
            .resource_type(&action.resource_type)
            .ok_or("动作引用了未登记的资源类型")?;
        for attribute in &resource.attributes {
            let value = facts
                .get(&attribute.name)
                .ok_or("资源事实缺少已登记的属性")?;
            if value.is_null() {
                if attribute.nullable {
                    continue;
                }
                return Err("资源事实的属性不能为空");
            }
            let matches = match attribute.kind.as_str() {
                "string" => value.is_string(),
                "uuid" => value
                    .as_str()
                    .is_some_and(|raw| Uuid::parse_str(raw).is_ok()),
                "boolean" => value.is_boolean(),
                "integer" => value.is_i64(),
                _ => false,
            };
            if !matches {
                return Err("资源事实的属性类型与登记不符");
            }
        }
        if facts.keys().any(|key| {
            !resource
                .attributes
                .iter()
                .any(|attribute| attribute.name == *key)
        }) {
            return Err("资源事实包含未登记的属性");
        }
        Ok(())
    }
}
