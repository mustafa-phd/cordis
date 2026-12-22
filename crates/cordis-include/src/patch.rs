use cordis_spec::value::{ConfigValue, DiagnosticWarning};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ChangeValue {
    Set(ConfigValue),
    Delete,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum JournalRecord {
    Update(Vec<(String, ChangeValue)>),
    Remove,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Journal {
    entries: Vec<(String, JournalRecord)>,
}

impl Journal {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &JournalRecord)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }
    pub fn clear(&mut self) {
        self.entries.clear();
    }
    pub fn upsert(&mut self, id: &str, record: JournalRecord) {
        let prev = self
            .entries
            .iter()
            .position(|(k, _)| k == id)
            .map(|i| self.entries.remove(i).1);
        let merged = match (prev, record) {
            (Some(JournalRecord::Update(mut old)), JournalRecord::Update(new)) => {
                for (k, v) in new {
                    if let Some(slot) = old.iter_mut().find(|(ek, _)| ek == &k) {
                        slot.1 = v;
                    } else {
                        old.push((k, v));
                    }
                }
                JournalRecord::Update(old)
            }
            (_, r) => r,
        };
        self.entries.push((id.to_owned(), merged));
    }
}

pub fn find_entry_mut<'a>(list: &'a mut [ConfigValue], id: &str) -> Option<&'a mut ConfigValue> {
    for item in list {
        if item.spec_id() == Some(id) {
            return Some(item);
        }
        if let Some(m) = item.group_members_mut()
            && let Some(found) = find_entry_mut(m, id)
        {
            return Some(found);
        }
    }
    None
}

fn detach(list: &mut Vec<ConfigValue>, id: &str) -> bool {
    if let Some(pos) = list.iter().position(|e| e.spec_id() == Some(id)) {
        list.remove(pos);
        return true;
    }
    list.iter_mut()
        .any(|i| i.group_members_mut().is_some_and(|m| detach(m, id)))
}

pub fn apply_journal(data: &mut Vec<ConfigValue>, journal: &Journal) {
    for (id, record) in journal.iter() {
        match record {
            JournalRecord::Remove => {
                detach(data, id);
            }
            JournalRecord::Update(changes) => {
                if let Some(ex) = find_entry_mut(data, id) {
                    for (k, v) in changes {
                        match v {
                            ChangeValue::Delete => {
                                ex.remove_field(k);
                            }
                            ChangeValue::Set(val) => {
                                ex.set_field(k.clone(), val.clone());
                            }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PatchOptions {
    pub id: Option<String>,
    pub insert: Option<Vec<ConfigValue>>,
    pub name: Option<String>,
    pub overrides: Vec<(String, ConfigValue)>,
}

impl PatchOptions {
    pub fn set_override(&mut self, key: String, value: ConfigValue) {
        if let Some(slot) = self.overrides.iter_mut().find(|(k, _)| k == &key) {
            slot.1 = value;
        } else {
            self.overrides.push((key, value));
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatchResult {
    pub data: Vec<ConfigValue>,
    pub warnings: Vec<DiagnosticWarning>,
}

pub fn apply_patches(data: &[ConfigValue], patches: &[PatchOptions]) -> PatchResult {
    let (mut out, mut warnings) = (data.to_vec(), Vec::new());
    for p in patches {
        if let Some(ref ins) = p.insert {
            match p.id.as_deref() {
                None => out.extend(ins.iter().cloned()),
                Some(gid) => {
                    if let Some(m) =
                        find_entry_mut(&mut out, gid).and_then(ConfigValue::group_members_mut)
                    {
                        m.extend(ins.iter().cloned());
                    } else {
                        warnings.push(DiagnosticWarning::new(
                            "cannot insert into group %C: not found",
                            vec![gid.to_owned()],
                        ));
                    }
                }
            }
            continue;
        }
        let Some(ref id) = p.id else { continue };
        let Some(entry) = find_entry_mut(&mut out, id) else {
            warnings.push(DiagnosticWarning::new(
                "cannot patch entry %C: not found",
                vec![id.clone()],
            ));
            continue;
        };
        if let Some(ref exp) = p.name
            && entry.spec_name() != Some(exp.as_str())
        {
            warnings.push(DiagnosticWarning::new(
                "patch name mismatch for %C: expected %C",
                vec![id.clone(), exp.clone()],
            ));
            continue;
        }
        for (k, v) in &p.overrides {
            entry.set_field(k.clone(), v.clone());
        }
    }
    PatchResult {
        data: out,
        warnings,
    }
}
