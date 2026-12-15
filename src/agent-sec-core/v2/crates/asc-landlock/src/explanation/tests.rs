use std::path::Path;

use asc_policy_types::cedar::CedarPolicySource;

use crate::launch::file_access_for_abi;
use crate::report::access_names;
use crate::{Installation, Mode, Operation, ProjectedRule, Report, projection};

fn projection_for(abi: i32, policy: &str) -> Report {
    let source = CedarPolicySource {
        schema: asc_policy_cedar::schema::embedded_reference(),
        text: policy.into(),
    };
    let rights = file_access_for_abi(abi);
    let plan = projection::compile(&source, Path::new("/bin/sh"), 1000, rights).unwrap();
    let mut report = Report::new(Operation::Check, Mode::BestEffort);
    report.installation = Installation::Installed;
    report.kernel_abi = Some(abi);
    report.handled_access = access_names(rights);
    report.restrictions = plan.restrictions;
    report.projected = plan
        .access
        .into_iter()
        .map(|(scope, access)| ProjectedRule {
            path: scope.path,
            recursive: scope.tree,
            access: access_names(access),
        })
        .collect();
    report
}

#[test]
fn negative_scopes_and_exact_grants_cannot_explain_unrelated_denials() {
    let report = projection_for(
        3,
        r#"
@id("outside-tools")
forbid(principal, action == SecCore::Action::"file.exec", resource is SecCore::File)
unless { resource.path == "/tools" || resource.path like "/tools/*" };
permit(principal, action == SecCore::Action::"file.exec", resource is SecCore::File)
when { resource.path == "/tools/run" };
"#,
    );
    let explain = |path| report.explain("execute", path).unwrap();
    assert_eq!(explain("/tools/run").reason, "granted");
    assert_eq!(explain("/tools/run/child").reason, "default_deny");
    let forbidden = explain("/tools-2/go");
    assert_eq!(forbidden.reason, "explicit_forbid");
    assert_eq!(forbidden.statement_ids, ["outside-tools"]);
    assert!(forbidden.to_string().contains("outside-tools"));
    let read = report.explain("read_file", "/tools-2/[file]\n").unwrap();
    assert_eq!(read.action, "file.read");
    assert!(read.statement_ids.is_empty());
    assert!(!read.to_string().contains('\n'));
    assert!(report.explain("read_file", "/../bad").is_err());
    assert!(report.explain("not_a_right", "/").is_err());
}

#[test]
fn narrowing_a_directory_grant_is_distinct_from_an_explicit_file_forbid() {
    let report = projection_for(
        3,
        r#"
permit(principal, action == SecCore::Action::"file.write", resource is SecCore::File)
when { resource.path == "/out" || resource.path like "/out/*" };
@id("protect")
forbid(principal, action == SecCore::Action::"file.write", resource is SecCore::File)
when { resource.path == "/out/private" &&
       context.input.operation == SecCore::WriteOperation::"write" };
"#,
    );
    let sibling = report.explain("write_file", "/out/sibling").unwrap();
    assert_eq!(sibling.reason, "withheld");
    assert_eq!(sibling.statement_ids, ["protect"]);
    assert_eq!(
        report.explain("write_file", "/out/private").unwrap().reason,
        "explicit_forbid"
    );
    assert_eq!(
        report.explain("write_file", "/other").unwrap().reason,
        "default_deny"
    );
}

#[test]
fn distinguish_abi_limits_and_uninstalled_rules_from_missing_grants() {
    let mut report = projection_for(
        1,
        r#"
permit(principal, action == SecCore::Action::"file.write", resource is SecCore::File)
when { resource.path == "/out" || resource.path like "/out/*" };
"#,
    );
    assert_eq!(report.explain("refer", "/out").unwrap().reason, "abi_limit");
    assert_eq!(
        report.explain("truncate", "/out/a").unwrap().reason,
        "unhandled"
    );
    assert_eq!(
        report.explain("write_file", "/out/a").unwrap().reason,
        "granted"
    );
    assert_eq!(
        report.explain("remove_file", "/outside").unwrap().reason,
        "default_deny"
    );
    report.installation = Installation::Failed;
    assert!(report.explain("write_file", "/out").is_err());
}
