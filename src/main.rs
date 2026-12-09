use eco_education_audit_registry::{Action, AuditChange, AuditRegistry, SubjectType};

fn main() {
    let change = AuditChange {
        record_id: "training-2026-001".into(),
        occurred_at: "2026-03-15T12:30:00Z".into(),
        actor: "instructor-lee".into(),
        subject_type: SubjectType::TrainingSession,
        subject_id: "session-safety-101".into(),
        action: Action::Completed,
        field: "completion_status".into(),
        before: Some("in_progress".into()),
        after: Some("completed".into()),
    };

    let mut registry = AuditRegistry::new();
    let result = registry
        .append(change)
        .map(|_| ())
        .and_then(|()| registry.verify());
    match result {
        Ok(()) => {
            let record = registry.records().last().expect("record was appended");
            println!("Audit record {}: {}", record.sequence(), record.hash());
        }
        Err(error) => {
            eprintln!("audit append or verification failed: {error:?}");
            std::process::exit(1);
        }
    }
}
