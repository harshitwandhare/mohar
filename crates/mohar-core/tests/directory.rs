//! Reporting lines read from an identity provider's SCIM 2.0 user export (`people.directory`). Each
//! listed member reports to the nearest listed, active person up their manager chain in the export, and
//! anything the export can't settle stops the policy from loading.
#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use mohar_core::policy::{Policy, PolicyError, Route};

static N: AtomicU32 = AtomicU32::new(0);

/// A fresh directory holding `users.json` with `users` as its Resources.
fn project(users: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mohar-directory-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    std::fs::write(
        dir.join("users.json"),
        format!(
            r#"{{"schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
                "totalResults": 0, "Resources": {users}}}"#
        ),
    )
    .expect("write export");
    dir
}

fn user(id: &str, name: &str, manager: Option<&str>, active: bool) -> String {
    let manager = manager.map_or(String::new(), |m| {
        format!(
            r#", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {{"manager": {{"value": "{m}"}}}}"#
        )
    });
    format!(r#"{{"id": "{id}", "userName": "{name}", "active": {active}{manager}}}"#)
}

fn load(users: &str, members: &str) -> Result<Policy, PolicyError> {
    let dir = project(users);
    Policy::from_json(
        &format!(
            r#"{{"version": 1,
                "capabilities": {{
                  "fs.edit.docs": {{"risk": "low", "reversible": true, "ceiling": 2}},
                  "fs.edit.code": {{"risk": "medium", "reversible": true, "ceiling": 2}}
                }},
                "rules": [{{"tools": ["Edit"], "paths": ["**"], "capability": "fs.edit.code"}}],
                "people": {{
                  "owners": ["user:owner-1"],
                  "directory": "users.json",
                  "members": {members},
                  "delegations": [{{"agent": "agent:docs/*", "from": "user:dev-1"}}]
                }}}}"#
        ),
        &dir,
    )
}

/// The dev reports to a manager Mohar doesn't list, who reports to the lead.
fn org() -> String {
    format!(
        "[{}, {}, {}, {}]",
        user("1", "user:dev-1", Some("2"), true),
        user("2", "user:mgr-1", Some("3"), true),
        user("3", "user:lead-1", Some("4"), true),
        user("4", "user:vp-1", None, true),
    )
}

const MEMBERS: &str =
    r#"{"user:dev-1": {"holds": ["fs.edit.docs"]}, "user:lead-1": {"holds": ["fs.edit.*"]}}"#;

#[test]
fn a_member_reports_to_the_nearest_listed_person_up_the_directory_chain() {
    let p = load(&org(), MEMBERS).expect("valid");
    assert_eq!(
        p.route("agent:docs/w", "fs.edit.code"),
        Some(Route {
            to: vec!["user:lead-1".into()],
            via: "reporting_tree"
        }),
        "the unlisted manager is passed over, not a dead end"
    );
    let levels = p.escalation_levels("agent:docs/w", "fs.edit.docs");
    let to: Vec<_> = levels.iter().map(|l| l.to.clone()).collect();
    assert_eq!(
        to,
        [
            vec!["user:dev-1".to_string()],
            vec!["user:lead-1".to_string()],
            vec!["user:owner-1".to_string()]
        ]
    );
}

#[test]
fn an_inactive_manager_is_passed_over() {
    let users = format!(
        "[{}, {}, {}]",
        user("1", "user:dev-1", Some("3"), true),
        user("3", "user:lead-1", Some("4"), false),
        user("4", "user:vp-1", None, true),
    );
    let members = r#"{"user:dev-1": {"holds": ["fs.edit.docs"]}, "user:lead-1": {"holds": ["fs.edit.*"]}, "user:vp-1": {"holds": ["fs.edit.*"]}}"#;
    // lead-1 is inactive but listed: refused, below. Unlisted and inactive is passed over here.
    let members_no_lead =
        r#"{"user:dev-1": {"holds": ["fs.edit.docs"]}, "user:vp-1": {"holds": ["fs.edit.*"]}}"#;
    let p = load(&users, members_no_lead).expect("valid");
    assert_eq!(
        p.route("agent:docs/w", "fs.edit.code").expect("route").to,
        ["user:vp-1"]
    );
    let e = load(&users, members).expect_err("an inactive member can't approve");
    assert!(e.to_string().contains("user:lead-1"), "{e}");
}

#[test]
fn a_reporting_line_in_the_policy_must_agree_with_the_directory() {
    let same = r#"{"user:dev-1": {"holds": ["fs.edit.docs"], "reports_to": "user:lead-1"}, "user:lead-1": {"holds": ["fs.edit.*"]}}"#;
    load(&org(), same).expect("agreeing line is fine");
    let other = r#"{"user:dev-1": {"holds": ["fs.edit.docs"], "reports_to": "user:vp-1"}, "user:lead-1": {"holds": ["fs.edit.*"]}, "user:vp-1": {}}"#;
    let e = load(&org(), other).expect_err("two answers to who the dev reports to");
    assert!(e.to_string().contains("user:dev-1"), "{e}");
}

#[test]
fn a_member_missing_from_the_directory_keeps_the_policy_line() {
    let members = r#"{"user:dev-1": {"holds": ["fs.edit.docs"]}, "user:lead-1": {"holds": ["fs.edit.*"]}, "user:contractor-1": {"reports_to": "user:lead-1"}}"#;
    let p = load(&org(), members).expect("valid");
    let to = p
        .escalation_levels("agent:none", "fs.edit.docs")
        .last()
        .expect("owners")
        .to
        .clone();
    assert_eq!(to, ["user:owner-1"]);
}

#[test]
fn field_names_are_matched_without_case_as_scim_says() {
    let users = r#"[{"ID": "1", "username": "user:dev-1", "Active": true,
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:user": {"Manager": {"Value": "3"}}},
        {"id": "3", "userName": "user:lead-1", "active": false}]"#;
    let e = load(users, MEMBERS).expect_err("lead-1 is inactive even with odd casing");
    assert!(e.to_string().contains("user:lead-1"), "{e}");
}

#[test]
fn an_export_that_cannot_be_settled_is_refused() {
    let cases = [
        ("[".to_string(), "not JSON"),
        (r#"{"id": "1"}"#.to_string(), "Resources not a list"),
        (
            format!("[{}]", user("1", "user:dev-1", Some("9"), true)),
            "a manager who isn't in the export",
        ),
        (
            format!(
                "[{}, {}]",
                user("1", "user:dev-1", None, true),
                user("1", "user:lead-1", None, true)
            ),
            "two users with one id",
        ),
        (
            format!(
                "[{}, {}]",
                user("1", "user:dev-1", None, true),
                user("2", "user:dev-1", None, true)
            ),
            "two users with one userName",
        ),
        (
            format!(
                "[{}, {}, {}]",
                user("1", "user:dev-1", Some("2"), true),
                user("2", "user:a", Some("5"), true),
                user("5", "user:b", Some("2"), true)
            ),
            "a manager loop among unlisted people",
        ),
        (
            format!("[{}]", user("1", "user:dev-1", Some("1"), true)),
            "a member who manages themself",
        ),
        (
            r#"[{"id": "1", "userName": "user:dev-1", "active": "yes"}]"#.to_string(),
            "active that isn't true or false",
        ),
        (
            r#"[{"id": "1", "userName": "user:dev-1", "username": "user:dev-1"}]"#.to_string(),
            "the same field twice in different case",
        ),
        (
            r#"[{"userName": "user:dev-1"}]"#.to_string(),
            "a user without an id",
        ),
        ("[1]".to_string(), "a user that isn't an object"),
        (
            r#"[{"id": "", "userName": "user:dev-1"}]"#.to_string(),
            "an empty id",
        ),
        (
            r#"[{"id": "1", "userName": "user:dev-1",
                "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"manager": "2"}}]"#
                .to_string(),
            "a manager that isn't an object",
        ),
        (
            r#"[{"id": "1", "userName": "user:dev-1",
                "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": "x"}]"#
                .to_string(),
            "an enterprise extension that isn't an object",
        ),
    ];
    for (users, why) in cases {
        assert!(load(&users, MEMBERS).is_err(), "accepted {why}: {users}");
    }
    let e = load(
        &format!("[{}]", user("1", "user:dev-1", Some("9"), true)),
        MEMBERS,
    )
    .expect_err("unknown manager");
    assert!(e.to_string().contains("\"9\""), "names the missing id: {e}");
}

#[test]
fn a_directory_file_that_is_missing_is_refused() {
    let dir = project("[]");
    std::fs::remove_file(dir.join("users.json")).expect("remove");
    let e = Policy::from_json(
        r#"{"version": 1, "capabilities": {}, "rules": [],
            "people": {"owners": ["user:o"], "directory": "users.json"}}"#,
        &dir,
    )
    .expect_err("missing export");
    assert!(e.to_string().contains("users.json"), "{e}");
}

// ---- Names, titles and teams for the team dashboard (issue 316) ----

use mohar_core::policy::DirectoryPerson;

/// A user with the fields the dashboard shows: a display name, a title, and a department or a manager.
fn named(
    id: &str,
    user_name: &str,
    display: &str,
    title: &str,
    team: Option<&str>,
    manager: Option<&str>,
) -> String {
    let mut ext = Vec::new();
    if let Some(t) = team {
        ext.push(format!(r#""department": "{t}""#));
    }
    if let Some(m) = manager {
        ext.push(format!(r#""manager": {{"value": "{m}"}}"#));
    }
    format!(
        r#"{{"id": "{id}", "userName": "{user_name}", "displayName": "{display}", "title": "{title}",
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {{{}}}}}"#,
        ext.join(", ")
    )
}

fn person(
    id: &str,
    name: Option<&str>,
    title: Option<&str>,
    team: Option<&str>,
) -> DirectoryPerson {
    DirectoryPerson {
        id: id.into(),
        name: name.map(Into::into),
        title: title.map(Into::into),
        team: team.map(Into::into),
        team_lead: None,
    }
}

/// A person whose team is named after their manager, `lead`.
fn led(person: DirectoryPerson, lead: &str) -> DirectoryPerson {
    DirectoryPerson {
        team_lead: Some(lead.into()),
        ..person
    }
}

#[test]
fn each_person_the_policy_names_gets_a_name_title_and_team_from_the_export() {
    let users = format!(
        "[{}, {}, {}, {}]",
        named(
            "1",
            "user:dev-1",
            "Sam Okafor",
            "Developer",
            None,
            Some("3")
        ),
        named(
            "3",
            "user:lead-1",
            "Lena Fischer",
            "Senior engineer",
            Some("Platform"),
            Some("4")
        ),
        named(
            "4",
            "user:vp-1",
            "Vera Park",
            "VP",
            Some("Engineering"),
            None
        ),
        // Listed in the export but named nowhere in the policy: not one of the people shown.
        named(
            "5",
            "user:other",
            "Ola Nowak",
            "Developer",
            Some("Sales tools"),
            None
        ),
    );
    let p = load(&users, MEMBERS).expect("valid");
    assert_eq!(
        p.people_directory(),
        vec![
            // An owner the export doesn't list: the id alone, and no team.
            person("user:owner-1", None, None, None),
            // No department: the team is the direct manager's, by the manager's name.
            led(
                person(
                    "user:dev-1",
                    Some("Sam Okafor"),
                    Some("Developer"),
                    Some("Lena Fischer's team")
                ),
                "user:lead-1"
            ),
            // A department wins over the manager chain.
            person(
                "user:lead-1",
                Some("Lena Fischer"),
                Some("Senior engineer"),
                Some("Platform")
            ),
        ]
    );
}

#[test]
fn a_person_with_neither_department_nor_manager_has_no_team() {
    let users = format!(
        "[{}, {}]",
        named("1", "user:dev-1", "Sam Okafor", "Developer", None, None),
        r#"{"id": "3", "userName": "user:lead-1", "name": {"formatted": "Lena Fischer"}}"#,
    );
    let p = load(&users, MEMBERS).expect("valid");
    let people = p.people_directory();
    assert_eq!(
        people[1],
        person("user:dev-1", Some("Sam Okafor"), Some("Developer"), None)
    );
    // Without displayName the formatted name stands in; without a title there is none.
    assert_eq!(
        people[2],
        person("user:lead-1", Some("Lena Fischer"), None, None)
    );
}

#[test]
fn without_a_directory_people_are_listed_by_id_only() {
    let p = Policy::from_json(
        r#"{"version": 1, "capabilities": {}, "rules": [],
            "people": {"owners": ["user:o"], "members": {"user:m": {}},
                       "delegations": [{"agent": "agent:x/*", "from": "user:m"}]}}"#,
        &std::env::temp_dir(),
    )
    .expect("valid");
    assert_eq!(
        p.people_directory(),
        vec![
            person("user:o", None, None, None),
            person("user:m", None, None, None)
        ]
    );
    let none = Policy::from_json(
        r#"{"version": 1, "capabilities": {}, "rules": []}"#,
        &std::env::temp_dir(),
    )
    .expect("valid");
    assert!(none.people_directory().is_empty());
}

#[test]
fn names_titles_and_departments_of_the_wrong_type_are_refused() {
    for (users, why) in [
        (
            r#"[{"id": "1", "userName": "user:dev-1", "displayName": 7}]"#,
            "a numeric displayName",
        ),
        (
            r#"[{"id": "1", "userName": "user:dev-1", "title": ""}]"#,
            "an empty title",
        ),
        (
            r#"[{"id": "1", "userName": "user:dev-1", "name": "Sam"}]"#,
            "a name that isn't an object",
        ),
        (
            r#"[{"id": "1", "userName": "user:dev-1",
                "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": ["a"]}}]"#,
            "a department that isn't a string",
        ),
    ] {
        assert!(load(users, MEMBERS).is_err(), "accepted {why}: {users}");
    }
}
