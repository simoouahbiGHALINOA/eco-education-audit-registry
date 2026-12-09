use sha2::{Digest, Sha256};

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubjectType {
    Learner,
    Instructor,
    Course,
    Enrollment,
    Assessment,
    Credential,
    TrainingSession,
}

impl SubjectType {
    fn as_str(self) -> &'static str {
        match self {
            Self::Learner => "learner",
            Self::Instructor => "instructor",
            Self::Course => "course",
            Self::Enrollment => "enrollment",
            Self::Assessment => "assessment",
            Self::Credential => "credential",
            Self::TrainingSession => "training_session",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Created,
    Updated,
    Deleted,
    Completed,
    Awarded,
    Revoked,
}

impl Action {
    fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Updated => "updated",
            Self::Deleted => "deleted",
            Self::Completed => "completed",
            Self::Awarded => "awarded",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditChange {
    pub record_id: String,
    pub occurred_at: String,
    pub actor: String,
    pub subject_type: SubjectType,
    pub subject_id: String,
    pub action: Action,
    pub field: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    sequence: u64,
    change: AuditChange,
    previous_hash: String,
    hash: String,
}

impl AuditRecord {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn change(&self) -> &AuditChange {
        &self.change
    }

    pub fn previous_hash(&self) -> &str {
        &self.previous_hash
    }

    pub fn hash(&self) -> &str {
        &self.hash
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    EmptyField(&'static str),
    NoChange,
    DuplicateRecordId(String),
    SequenceMismatch { expected: u64, actual: u64 },
    PreviousHashMismatch { sequence: u64 },
    HashMismatch { sequence: u64 },
    SequenceOverflow,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AuditRegistry {
    records: Vec<AuditRecord>,
}

impl AuditRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn records(&self) -> &[AuditRecord] {
        &self.records
    }

    pub fn append(&mut self, change: AuditChange) -> Result<&AuditRecord, AuditError> {
        validate_change(&change)?;
        if self
            .records
            .iter()
            .any(|record| record.change.record_id == change.record_id)
        {
            return Err(AuditError::DuplicateRecordId(change.record_id));
        }
        let sequence = u64::try_from(self.records.len())
            .ok()
            .and_then(|length| length.checked_add(1))
            .ok_or(AuditError::SequenceOverflow)?;
        let previous_hash = self
            .records
            .last()
            .map(|record| record.hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_owned());
        let hash = hash_record(sequence, &change, &previous_hash);
        self.records.push(AuditRecord {
            sequence,
            change,
            previous_hash,
            hash,
        });
        Ok(self.records.last().expect("record was just appended"))
    }

    pub fn verify(&self) -> Result<(), AuditError> {
        let mut previous_hash = GENESIS_HASH.to_owned();
        let mut seen_ids = std::collections::BTreeSet::new();
        for (index, record) in self.records.iter().enumerate() {
            let expected_sequence = u64::try_from(index)
                .ok()
                .and_then(|value| value.checked_add(1))
                .ok_or(AuditError::SequenceOverflow)?;
            if record.sequence != expected_sequence {
                return Err(AuditError::SequenceMismatch {
                    expected: expected_sequence,
                    actual: record.sequence,
                });
            }
            validate_change(&record.change)?;
            if !seen_ids.insert(record.change.record_id.as_str()) {
                return Err(AuditError::DuplicateRecordId(
                    record.change.record_id.clone(),
                ));
            }
            if record.previous_hash != previous_hash {
                return Err(AuditError::PreviousHashMismatch {
                    sequence: record.sequence,
                });
            }
            let expected_hash = hash_record(record.sequence, &record.change, &previous_hash);
            if record.hash != expected_hash {
                return Err(AuditError::HashMismatch {
                    sequence: record.sequence,
                });
            }
            previous_hash.clone_from(&record.hash);
        }
        Ok(())
    }
}

fn validate_change(change: &AuditChange) -> Result<(), AuditError> {
    for (field_name, value) in [
        ("record_id", change.record_id.as_str()),
        ("occurred_at", change.occurred_at.as_str()),
        ("actor", change.actor.as_str()),
        ("subject_id", change.subject_id.as_str()),
        ("field", change.field.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(AuditError::EmptyField(field_name));
        }
    }
    if change.before.is_none() && change.after.is_none()
        || change.before.is_some() && change.before == change.after
    {
        return Err(AuditError::NoChange);
    }
    Ok(())
}

fn hash_record(sequence: u64, change: &AuditChange, previous_hash: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"eco-education-audit-registry:v1");
    hasher.update(sequence.to_be_bytes());
    add_string(&mut hasher, previous_hash);
    add_string(&mut hasher, &change.record_id);
    add_string(&mut hasher, &change.occurred_at);
    add_string(&mut hasher, &change.actor);
    add_string(&mut hasher, change.subject_type.as_str());
    add_string(&mut hasher, &change.subject_id);
    add_string(&mut hasher, change.action.as_str());
    add_string(&mut hasher, &change.field);
    add_optional_string(&mut hasher, change.before.as_deref());
    add_optional_string(&mut hasher, change.after.as_deref());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut hex, "{byte:02x}").expect("writing to a string cannot fail");
    }
    hex
}

fn add_string(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value.as_bytes());
}

fn add_optional_string(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(value) => {
            hasher.update([1]);
            add_string(hasher, value);
        }
        None => hasher.update([0]),
    }
}

#[cfg(test)]
mod tests {
    use super::{Action, AuditChange, AuditError, AuditRegistry, SubjectType};

    fn change(id: &str, before: Option<&str>, after: Option<&str>) -> AuditChange {
        AuditChange {
            record_id: id.into(),
            occurred_at: "2026-03-15T12:30:00Z".into(),
            actor: "registrar-42".into(),
            subject_type: SubjectType::Enrollment,
            subject_id: "enrollment-9001".into(),
            action: Action::Updated,
            field: "completion_status".into(),
            before: before.map(str::to_owned),
            after: after.map(str::to_owned),
        }
    }

    #[test]
    fn appends_a_linked_chain_and_verifies_it() {
        let mut registry = AuditRegistry::new();
        registry
            .append(change("record-1", Some("in_progress"), Some("completed")))
            .expect("valid change");
        registry
            .append(change("record-2", Some("completed"), Some("credentialed")))
            .expect("valid next change");

        assert_eq!(registry.records()[0].sequence(), 1);
        assert_eq!(registry.records()[1].sequence(), 2);
        assert_eq!(
            registry.records()[1].previous_hash(),
            registry.records()[0].hash()
        );
        assert_eq!(registry.verify(), Ok(()));
    }

    #[test]
    fn handles_academic_and_training_changes_as_typed_records() {
        let mut registry = AuditRegistry::new();
        let mut course_change = change("course-update", Some("10"), Some("12"));
        course_change.subject_type = SubjectType::Course;
        course_change.action = Action::Updated;
        course_change.subject_id = "course-math-101".into();
        course_change.field = "credit_hours".into();
        registry.append(course_change).expect("course update");

        let mut training_change = change("training-complete", None, Some("completed"));
        training_change.subject_type = SubjectType::TrainingSession;
        training_change.action = Action::Completed;
        training_change.subject_id = "session-safety-2026".into();
        training_change.field = "status".into();
        registry
            .append(training_change)
            .expect("training completion");
        assert_eq!(registry.records().len(), 2);
        assert_eq!(registry.verify(), Ok(()));
    }

    #[test]
    fn rejects_empty_noop_and_duplicate_changes() {
        let mut registry = AuditRegistry::new();
        assert_eq!(
            registry.append(change("noop", Some("same"), Some("same"))),
            Err(AuditError::NoChange)
        );

        let mut empty = change("empty", None, Some("new"));
        empty.actor = "  ".into();
        assert_eq!(registry.append(empty), Err(AuditError::EmptyField("actor")));

        registry
            .append(change("record-1", None, Some("created")))
            .expect("valid record");
        assert_eq!(
            registry.append(change("record-1", None, Some("duplicate"))),
            Err(AuditError::DuplicateRecordId("record-1".into()))
        );
    }

    #[test]
    fn detects_payload_tampering_and_link_tampering() {
        let mut registry = AuditRegistry::new();
        registry
            .append(change("record-1", None, Some("created")))
            .expect("valid record");
        registry
            .append(change("record-2", Some("created"), Some("updated")))
            .expect("valid next record");

        registry.records[0].change.actor = "changed-actor".into();
        assert_eq!(
            registry.verify(),
            Err(AuditError::HashMismatch { sequence: 1 })
        );

        registry.records[0].change.actor = "registrar-42".into();
        registry.records[1].previous_hash = "f".repeat(64);
        assert_eq!(
            registry.verify(),
            Err(AuditError::PreviousHashMismatch { sequence: 2 })
        );
    }
}
