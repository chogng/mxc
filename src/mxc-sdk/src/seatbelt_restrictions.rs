// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Compile host-authored filesystem restrictions into trailing Seatbelt denials.

#[cfg(any(target_os = "macos", test))]
use crate::{Error, ErrorCode};
#[cfg(any(target_os = "macos", test))]
use globset::{GlobBuilder, GlobMatcher};
#[cfg(any(target_os = "macos", test))]
use std::collections::BTreeSet;
#[cfg(any(target_os = "macos", test))]
use std::fmt::Write;
#[cfg(any(target_os = "macos", test))]
use std::path::Path;
#[cfg(any(target_os = "macos", test))]
use std::time::{Duration, Instant};

/// Restrictive access only; these options cannot introduce a write grant.
#[derive(Debug, Clone, Copy)]
pub enum FilesystemRestrictionAccess {
    ReadOnly,
    Denied,
}

/// Host-authored restrictions appended to the SDK baseline profile.
#[derive(Debug, Clone)]
pub enum FilesystemRestriction {
    Subtree {
        path: String,
        access: FilesystemRestrictionAccess,
    },
    Pattern {
        root: String,
        pattern: String,
        access: FilesystemRestrictionAccess,
    },
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn compile(restrictions: &[FilesystemRestriction]) -> Result<String, Error> {
    let mut rules = BTreeSet::new();
    for restriction in restrictions {
        let (expression, access, continuous) = match restriction {
            FilesystemRestriction::Subtree { path, access } => {
                let path = resolve_path(path)?;
                (
                    format!("^{}", escape(path.trim_end_matches('/'))),
                    *access,
                    false,
                )
            }
            FilesystemRestriction::Pattern {
                root,
                pattern,
                access,
            } => {
                let root = resolve_path(root)?;
                if pattern.contains('\0')
                    || Path::new(pattern).is_absolute()
                    || pattern.split('/').any(|part| part == "..")
                {
                    return Err(unsupported(
                        "filesystem restriction patterns must be relative and cannot contain parent traversal or NUL",
                    ));
                }
                let glob = GlobBuilder::new(pattern)
                    .literal_separator(true)
                    .build()
                    .map_err(|error| unsupported(error.to_string()))?;
                if matches!(access, FilesystemRestrictionAccess::Denied) {
                    inspect_denied_matches(Path::new(&root), &glob.compile_matcher())?;
                }
                let expression = seatbelt_expression(glob.regex())?;
                (
                    format!(
                        "^{}/{}",
                        escape(root.trim_end_matches('/')),
                        &expression[1..expression.len() - 1]
                    ),
                    *access,
                    true,
                )
            }
        };
        let operations = match access {
            FilesystemRestrictionAccess::Denied => {
                "file-read* file-read-metadata file-write* network-bind network-outbound"
            }
            FilesystemRestrictionAccess::ReadOnly => "file-write* network-bind network-outbound",
        };
        rules.insert(format!(
            "(deny {operations} (regex #{}))",
            quote(&format!("{expression}(/.*)?$"))
        ));
        if continuous {
            rules.insert("(deny system-fcntl (fcntl-command 80 110))".to_owned());
            for ancestor in ancestor_expressions(&expression) {
                rules.insert(format!(
                    "(deny file-write-unlink (require-all (vnode-type DIRECTORY) (regex #{})))",
                    quote(&ancestor)
                ));
            }
        }
    }
    let mut output = String::new();
    for rule in rules {
        writeln!(output, "\n{rule}").unwrap();
    }
    Ok(output)
}

#[cfg(any(target_os = "macos", test))]
fn resolve_path(path: &str) -> Result<String, Error> {
    if !path.starts_with('/') || path.contains('\0') {
        return Err(unsupported(
            "Seatbelt restrictions require absolute Unicode paths without NUL",
        ));
    }
    #[cfg(target_os = "macos")]
    return crate::seatbelt_common::profile_preparation::resolve_policy_path(path)
        .map_err(|error| unsupported(error.to_string()));
    #[cfg(not(target_os = "macos"))]
    Ok(path.to_owned())
}
#[cfg(any(target_os = "macos", test))]
fn unsupported(message: impl Into<String>) -> Error {
    Error::new(ErrorCode::UnsupportedContainment, message.into())
}

#[cfg(any(target_os = "macos", test))]
fn seatbelt_expression(regex: &str) -> Result<String, Error> {
    // globset emits byte escapes for Unicode literals. Seatbelt accepts the
    // literal UTF-8 text, but does not interpret those escapes equivalently.
    let regex = regex
        .strip_prefix("(?-u)")
        .expect("globset byte expression")
        .replace("(?:", "(");
    let bytes = regex.as_bytes();
    let mut output = String::new();
    let mut index = 0;
    let mut class = false;
    while index < bytes.len() {
        match bytes[index] {
            b'[' => {
                class = true;
                output.push('[');
                index += 1;
            }
            b']' => {
                class = false;
                output.push(']');
                index += 1;
            }
            b'\\' if bytes.get(index + 1) == Some(&b'x') => {
                if class {
                    return Err(unsupported(
                        "Seatbelt cannot preserve byte-based non-ASCII glob character classes",
                    ));
                }
                let mut literal = Vec::new();
                while bytes.get(index..index + 2) == Some(b"\\x") {
                    literal.push(
                        u8::from_str_radix(&regex[index + 2..index + 4], 16)
                            .expect("globset hex escape"),
                    );
                    index += 4;
                }
                output.push_str(std::str::from_utf8(&literal).expect("globset Unicode literal"));
            }
            b'\\' => {
                output.push('\\');
                output.push(char::from(bytes[index + 1]));
                index += 2;
            }
            ch => {
                output.push(char::from(ch));
                index += 1;
            }
        }
    }
    Ok(output)
}

#[cfg(any(target_os = "macos", test))]
fn ancestor_expressions(expression: &str) -> BTreeSet<String> {
    let mut ancestors = BTreeSet::new();
    let mut groups = 0;
    let mut class = false;
    let mut escaped = false;
    for (index, ch) in expression.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        match ch {
            '[' if !class => class = true,
            ']' if class => class = false,
            '(' if !class => groups += 1,
            ')' if !class => groups -= 1,
            '/' if !class && index > 1 => {
                ancestors.insert(format!("{}{}$", &expression[..index], ")".repeat(groups)));
            }
            _ => {}
        }
    }
    ancestors
}

#[cfg(any(target_os = "macos", test))]
fn inspect_denied_matches(root: &Path, matcher: &GlobMatcher) -> Result<(), Error> {
    let started = Instant::now();
    let mut pending = vec![(root.to_owned(), false)];
    while let Some((directory, protected)) = pending.pop() {
        if started.elapsed() > Duration::from_secs(30) {
            return Err(unsupported(
                "continuous denied-path link inspection exceeded its preparation budget",
            ));
        }
        for entry in std::fs::read_dir(&directory).map_err(io_error)? {
            let entry = entry.map_err(io_error)?;
            let path = entry.path();
            let kind = entry.file_type().map_err(io_error)?;
            let denied = protected || matcher.is_match(path.strip_prefix(root).unwrap());
            if denied {
                if kind.is_symlink() {
                    return Err(unsupported(format!(
                        "continuous denied path is a symbolic link: {}",
                        path.display()
                    )));
                }
                let metadata = std::fs::metadata(&path).map_err(io_error)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if metadata.is_file() && metadata.nlink() != 1 {
                        return Err(unsupported(format!(
                            "protected file has multiple or unknown hard links: {}",
                            path.display()
                        )));
                    }
                }
                #[cfg(not(unix))]
                if metadata.is_file() {
                    return Err(unsupported(
                        "continuous denied-path link inspection requires Unix",
                    ));
                }
            }
            if kind.is_dir() {
                pending.push((path, denied));
            }
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn io_error(error: std::io::Error) -> Error {
    unsupported(error.to_string())
}

#[cfg(any(target_os = "macos", test))]
fn escape(text: &str) -> String {
    let mut escaped = String::new();
    for ch in text.chars() {
        if ".+*?()|[]{}^$\\".contains(ch) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

#[cfg(any(target_os = "macos", test))]
fn quote(text: &str) -> String {
    // Regex literals retain backslashes; only quote delimiters need escaping.
    format!("\"{}\"", text.replace('"', "\\\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_and_trailing_separators_keep_subtree_and_pattern_denials() {
        let subtree = compile(&[FilesystemRestriction::Subtree {
            path: "/".into(),
            access: FilesystemRestrictionAccess::ReadOnly,
        }])
        .unwrap();
        assert!(subtree.contains("(regex #\"^(/.*)?$\")"), "{subtree}");
        let pattern = |root: &str| {
            compile(&[FilesystemRestriction::Pattern {
                root: root.into(),
                pattern: "secret".into(),
                access: FilesystemRestrictionAccess::ReadOnly,
            }])
            .unwrap()
        };
        assert!(pattern("/").contains("^/secret(/.*)?$"));
        assert_eq!(pattern("/private/work/"), pattern("/private/work"));
    }

    #[test]
    fn continuous_rules_preserve_unicode_braces_and_ancestor_protection() {
        let output = compile(&[
            FilesystemRestriction::Pattern {
                root: "/private/work".into(),
                pattern: "src/**/*.{ts,tsx}".into(),
                access: FilesystemRestrictionAccess::ReadOnly,
            },
            FilesystemRestriction::Subtree {
                path: "/private/work/中文/.git".into(),
                access: FilesystemRestrictionAccess::ReadOnly,
            },
        ])
        .unwrap();
        assert!(output.contains("file-write-unlink"));
        assert!(output.contains("fcntl-command 80 110"));
        assert!(output.contains("中文"));
        assert!(output.contains("(ts|tsx)"));
    }

    #[cfg(unix)]
    #[test]
    fn denied_patterns_reject_existing_hard_links_and_symbolic_links() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        std::fs::write(&source, "canary").unwrap();
        for symbolic in [false, true] {
            let protected = temp.path().join("secret");
            if symbolic {
                std::os::unix::fs::symlink(&source, &protected).unwrap();
            } else {
                std::fs::hard_link(&source, &protected).unwrap();
            }
            let result = compile(&[FilesystemRestriction::Pattern {
                root: temp.path().to_str().unwrap().into(),
                pattern: "secret".into(),
                access: FilesystemRestrictionAccess::Denied,
            }]);
            assert!(result.is_err());
            std::fs::remove_file(protected).unwrap();
        }
    }

    #[test]
    fn patterns_reject_non_ascii_byte_classes_and_parent_traversal() {
        for pattern in ["[中文]", "../secret"] {
            assert!(compile(&[FilesystemRestriction::Pattern {
                root: "/private/work".into(),
                pattern: pattern.into(),
                access: FilesystemRestrictionAccess::ReadOnly
            }])
            .is_err());
        }
    }
}
